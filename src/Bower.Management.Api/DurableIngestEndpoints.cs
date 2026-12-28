using System.Globalization;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bower.Abstractions;
using Bower.Redaction;
using Microsoft.AspNetCore.Mvc;

namespace Bower.Management.Api;

/// <summary>
/// Fleet-level dead-letter queue visibility (metadata only) and role-gated, audited replay
/// for the durable Azure Functions ingest collector (#137).
/// </summary>
internal static partial class DurableIngestEndpoints
{
    private const long ReplayBodyLimit = 32 * 1024;
    private const int MaximumBatchSize = 200;
    private const int MinimumJustificationLength = 3;
    private const int MaximumJustificationLength = 500;
    private static readonly JsonEventRedactor JustificationRedactor = new();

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
                        return ApiResults.ServiceUnavailable(exception.Message);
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
                        return ApiResults.ServiceUnavailable("Durable Azure ingest collector is not configured.");
                    }

                    string justification = request.Justification?.Trim() ?? string.Empty;
                    int visibleJustificationChars = justification.Count(ch => !char.IsControl(ch) && !char.IsWhiteSpace(ch));
                    if (justification.Length is < MinimumJustificationLength or > MaximumJustificationLength
                        || justification.Contains('\0', StringComparison.Ordinal)
                        || visibleJustificationChars < MinimumJustificationLength)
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

                    if (request.Reason is not null
                        && (request.Reason.Any(char.IsControl) || HttpDurableIngestClient.HasUnpairedSurrogate(request.Reason)))
                    {
                        return Results.BadRequest(new ErrorResponse("Reason filter must not contain control or unpaired surrogate characters."));
                    }

                    DateTimeOffset now = clock.GetUtcNow();
                    string actorId = ManagementApplication.ObjectId(user);
                    string actorName = ManagementApplication.DisplayName(user);
                    string targetHost = client.CollectorHost ?? "durable-ingest";
                    string redactedJustification = RedactJustification(justification);

                    // Persist the operator replay attempt (with redacted justification) BEFORE
                    // dispatching to the collector so a failure or client disconnect after dispatch
                    // can never leave an unaudited replay.
                    string attemptSummary = BuildAttemptAuditTarget(targetHost, request);
                    try
                    {
                        await store.RecordAuditAsync(
                            "durable-ingest.dlq.replay-attempt",
                            "durable-ingest-dlq",
                            attemptSummary,
                            actorId,
                            actorName,
                            now,
                            cancellationToken,
                            justification: redactedJustification);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        return ApiResults.ServiceUnavailable(
                            "Audit store unavailable; dead-letter replay refused before dispatch.");
                    }

                    try
                    {
                        DurableIngestReplayResponse result = await client.ReplayDeadLettersAsync(request, now, cancellationToken);
                        string targetSummary = BuildAuditTarget(targetHost, result.Replayed, result.Skipped, request.Reason);
                        bool outcomeAuditRecorded = await TryRecordOutcomeAuditAsync(
                            store,
                            "durable-ingest.dlq.replay",
                            targetSummary,
                            actorId,
                            actorName,
                            clock.GetUtcNow(),
                            redactedJustification);
                        return Results.Ok(result with { OutcomeAuditRecorded = outcomeAuditRecorded });
                    }
                    catch (DurableIngestUnavailableException exception)
                    {
                        _ = await TryRecordOutcomeAuditAsync(
                            store,
                            "durable-ingest.dlq.replay-failed",
                            targetHost,
                            actorId,
                            actorName,
                            clock.GetUtcNow(),
                            redactedJustification);
                        return ApiResults.ServiceUnavailable(exception.Message);
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(ReplayBodyLimit))
            .RequireAuthorization("Operate");
    }

    private static async Task<bool> TryRecordOutcomeAuditAsync(
        ManagementStore store,
        string action,
        string target,
        string actorId,
        string actorName,
        DateTimeOffset recordedAt,
        string redactedJustification)
    {
        try
        {
            await store.RecordAuditAsync(
                action,
                "durable-ingest-dlq",
                target,
                actorId,
                actorName,
                recordedAt,
                CancellationToken.None,
                justification: redactedJustification);
            return true;
        }
        catch (Exception)
        {
            // Pre-dispatch durable-ingest.dlq.replay-attempt is already persisted; signal the gap
            // via OutcomeAuditRecorded=false without rolling back or hiding the completed replay.
            return false;
        }
    }

    internal static string RedactJustification(string rawJustification)
    {
        if (string.IsNullOrEmpty(rawJustification))
        {
            return "[REDACTED]";
        }

        string bounded = ScrubEmbeddedCredentials(SanitizeBoundedText(rawJustification, MaximumJustificationLength).Trim());
        using MemoryStream stream = new();
        using (Utf8JsonWriter writer = new(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("justification", bounded);
            writer.WriteEndObject();
        }

        string wrapped = Encoding.UTF8.GetString(stream.ToArray());
        RedactionResult redacted = JustificationRedactor.Redact(wrapped);
        if (!redacted.Succeeded || string.IsNullOrEmpty(redacted.RedactedJson))
        {
            return "[REDACTED]";
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(redacted.RedactedJson);
            if (doc.RootElement.TryGetProperty("justification", out JsonElement prop)
                && prop.ValueKind == JsonValueKind.String
                && prop.GetString() is { Length: > 0 } safe)
            {
                return TruncateSurrogateSafe(safe, MaximumJustificationLength);
            }
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            // Fall closed to redacted placeholder if the redacted envelope cannot be parsed.
        }

        return "[REDACTED]";
    }

    internal static string SanitizeBoundedText(string value, int maxLength)
    {
        StringBuilder cleaned = new(Math.Min(value.Length, maxLength));
        for (int index = 0; index < value.Length; index++)
        {
            if (cleaned.Length >= maxLength)
            {
                break;
            }

            char ch = value[index];
            if (char.IsHighSurrogate(ch))
            {
                if (index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    if (cleaned.Length + 2 > maxLength)
                    {
                        break;
                    }

                    cleaned.Append(ch);
                    cleaned.Append(value[index + 1]);
                    index++;
                }
                else
                {
                    cleaned.Append(' ');
                }
            }
            else if (char.IsLowSurrogate(ch) || char.IsControl(ch))
            {
                cleaned.Append(' ');
            }
            else
            {
                cleaned.Append(ch);
            }
        }

        return cleaned.ToString();
    }

    internal static string TruncateSurrogateSafe(string value, int maxLength)
    {
        if (value.Length <= maxLength)
        {
            return value;
        }

        int end = maxLength;
        if (end > 0 && char.IsHighSurrogate(value[end - 1]))
        {
            end--;
        }

        return value[..end];
    }

    private static string ScrubEmbeddedCredentials(string text)
    {
        try
        {
            string scrubbed = EmbeddedAuthHeaderRegex().Replace(text, "[REDACTED]");
            return EmbeddedKeyParamRegex().Replace(scrubbed, "$1=[REDACTED]");
        }
        catch (RegexMatchTimeoutException)
        {
            return "[REDACTED]";
        }
    }

    [GeneratedRegex(
        @"(?i)\b(?:authorization\s*[:=]\s*)?(?:bearer|basic|token)\s+[A-Za-z0-9\-._~+/]+=*",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex EmbeddedAuthHeaderRegex();

    [GeneratedRegex(
        @"(?i)\b(SharedAccessKey|AccountKey|sig)\s*=\s*[^\s;&""']+",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex EmbeddedKeyParamRegex();

    private static string BuildAttemptAuditTarget(string host, DurableIngestReplayRequest request)
    {
        string safeReason = RedactAuditReason(request.Reason);
        int targeted = request.SequenceNumbers?.Count ?? 0;
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{host}:max={request.MaxCount}:targeted={targeted}:reason={safeReason}");
    }

    private static string BuildAuditTarget(string host, int replayed, int skipped, string? reason)
    {
        string safeReason = RedactAuditReason(reason);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{host}:replayed={replayed}:skipped={skipped}:reason={safeReason}");
    }

    private static string RedactAuditReason(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            return "all";
        }

        // Scrub embedded credentials and secrets BEFORE truncating to 64 characters so
        // truncation cannot split a bearer token or key past the scrubber's pattern.
        string scrubbed = RedactJustification(reason.Trim());
        return TruncateSurrogateSafe(scrubbed, 64);
    }
}
