using System.Globalization;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace Bower.Management.Api;

internal static class PipelineLiveEndpoints
{
    private const long BodyLimit = 16 * 1024;
    public static void Map(RouteGroupBuilder api)
    {
        api.MapGet(
                "/pipelines/live",
                async (ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    Results.Ok(await store.ListLivePipelinesAsync(clock.GetUtcNow(), cancellationToken)))
            .RequireAuthorization("View");

        // Operator-only redacted sample tap. Enforced server-side; Viewers receive 403.
        // Never connects to user-supplied URLs and always audits each tap request.
        api.MapPost(
                "/pipelines/collectors/{id}/tap",
                async (
                    string id,
                    PipelineTapRequest? request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    CollectorRecord? collector = await store.GetAsync(id, cancellationToken);
                    if (collector is null)
                    {
                        return Results.NotFound();
                    }

                    int limit = Math.Clamp(request?.Limit ?? 10, 1, 25);
                    string? source = SanitizeFilter(request?.Source);
                    string? eventType = SanitizeFilter(request?.EventType);
                    PipelineTapRequest normalized = new(source, eventType, limit);

                    DateTimeOffset now = clock.GetUtcNow();
                    string actorId = ManagementApplication.ObjectId(user);
                    string actorName = ManagementApplication.DisplayName(user);
                    await store.RecordPipelineTapAuditAsync(id, actorId, actorName, now, cancellationToken);

                    return Results.Ok(new PipelineTapResponse(
                        id,
                        "cli",
                        BuildCliCommand(normalized),
                        "Collectors communicate outbound only, so management does not open inbound connections to them. Run this command on the collector host to inspect live redacted frames.",
                        [],
                        now));
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");
    }

    private static string? SanitizeFilter(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        if (trimmed.Length > 128)
        {
            trimmed = trimmed[..128];
        }

        StringBuilder safe = new(trimmed.Length);
        foreach (char ch in trimmed)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '.' or '_' or '-' or '/' or ':')
            {
                safe.Append(ch);
            }
        }

        if (safe.Length == 0 || safe[0] == '-')
        {
            return null;
        }

        return safe.ToString();
    }

    private static string BuildCliCommand(PipelineTapRequest request)
    {
        StringBuilder sb = new("bower tap --collector http://127.0.0.1:4319 --limit ");
        sb.Append((request.Limit ?? 10).ToString(CultureInfo.InvariantCulture));
        sb.Append(" --duration 15");
        if (!string.IsNullOrWhiteSpace(request.Source))
        {
            sb.Append(" --source ").Append(request.Source);
        }

        if (!string.IsNullOrWhiteSpace(request.EventType))
        {
            sb.Append(" --event-type ").Append(request.EventType);
        }

        return sb.ToString();
    }
}
