using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;

namespace Bower.Management.Api;

/// <summary>
/// Fleet-level dead-letter queue visibility (metadata only) and role-gated, audited replay
/// for the durable Azure Functions ingest collector (#137).
/// </summary>
internal static class DurableIngestEndpoints
{
    private const long ReplayBodyLimit = 32 * 1024;
    private const int MaximumBatchSize = 200;
    private const int MinimumJustificationLength = 3;
    private const int MaximumJustificationLength = 500;

    public static void Map(RouteGroupBuilder api)
    {
        api.MapGet(
                "/durable-ingest/dead-letters",
                async (
                    int? maxCount,
                    IDurableIngestClient client,
                    CancellationToken cancellationToken) =>
                {
                    int bounded = Math.Clamp(maxCount ?? 50, 1, MaximumBatchSize);
                    try
                    {
                        DurableIngestDeadLetterResponse response = await client.GetDeadLettersAsync(bounded, cancellationToken);
                        return Results.Ok(response);
                    }
                    catch (DurableIngestUnavailableException exception)
                    {
                        return Results.Json(
                            new ErrorResponse(exception.Message),
                            ManagementJsonContext.Default.ErrorResponse,
                            statusCode: StatusCodes.Status503ServiceUnavailable);
                    }
                })
            .RequireAuthorization("View");

        api.MapPost(
                "/durable-ingest/dead-letters/replay",
                async (
                    DurableIngestReplayRequest request,
                    ClaimsPrincipal user,
                    IDurableIngestClient client,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!client.Configured)
                    {
                        return Results.Json(
                            new ErrorResponse("Durable Azure ingest collector is not configured."),
                            ManagementJsonContext.Default.ErrorResponse,
                            statusCode: StatusCodes.Status503ServiceUnavailable);
                    }

                    string justification = request.Justification?.Trim() ?? string.Empty;
                    if (justification.Length is < MinimumJustificationLength or > MaximumJustificationLength)
                    {
                        return Results.BadRequest(new ErrorResponse(
                            $"A replay justification between {MinimumJustificationLength} and {MaximumJustificationLength} characters is required."));
                    }

                    if (request.MaxCount is < 1 or > MaximumBatchSize)
                    {
                        return Results.BadRequest(new ErrorResponse($"maxCount must be between 1 and {MaximumBatchSize}."));
                    }

                    if (request.SequenceNumbers is { Count: > MaximumBatchSize })
                    {
                        return Results.BadRequest(new ErrorResponse($"At most {MaximumBatchSize} sequence numbers may be replayed at once."));
                    }

                    if (request.SequenceNumbers is { } numbers && numbers.Any(value => value < 0))
                    {
                        return Results.BadRequest(new ErrorResponse("Sequence numbers must be non-negative."));
                    }

                    if (request.Reason is { Length: > 128 })
                    {
                        return Results.BadRequest(new ErrorResponse("Reason filter must be 128 characters or fewer."));
                    }

                    DateTimeOffset now = clock.GetUtcNow();
                    string actorId = ManagementApplication.ObjectId(user);
                    string actorName = ManagementApplication.DisplayName(user);
                    string targetHost = client.CollectorHost ?? "durable-ingest";

                    try
                    {
                        DurableIngestReplayResponse result = await client.ReplayDeadLettersAsync(request, now, cancellationToken);
                        string targetSummary = BuildAuditTarget(targetHost, result.Replayed, result.Skipped, request.Reason);
                        await store.RecordAuditAsync(
                            "durable-ingest.dlq.replay",
                            "durable-ingest-dlq",
                            targetSummary,
                            actorId,
                            actorName,
                            now,
                            cancellationToken);
                        return Results.Ok(result);
                    }
                    catch (DurableIngestUnavailableException exception)
                    {
                        await store.RecordAuditAsync(
                            "durable-ingest.dlq.replay-failed",
                            "durable-ingest-dlq",
                            targetHost,
                            actorId,
                            actorName,
                            now,
                            cancellationToken);
                        return Results.Json(
                            new ErrorResponse(exception.Message),
                            ManagementJsonContext.Default.ErrorResponse,
                            statusCode: StatusCodes.Status503ServiceUnavailable);
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(ReplayBodyLimit))
            .RequireAuthorization("Operate");
    }

    private static string BuildAuditTarget(string host, int replayed, int skipped, string? reason)
    {
        string safeReason = string.IsNullOrWhiteSpace(reason) ? "all" : reason.Trim();
        if (safeReason.Length > 64)
        {
            safeReason = safeReason[..64];
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"{host}:replayed={replayed}:skipped={skipped}:reason={safeReason}");
    }
}
