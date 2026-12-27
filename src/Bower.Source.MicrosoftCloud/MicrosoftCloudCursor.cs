using System.Text.Json;
using System.Text.Json.Serialization;

namespace Bower.Source.MicrosoftCloud;

/// <summary>
/// Durable position of one input, stored in the queue database's <c>source_cursors</c> table.
/// Window kinds keep <see cref="Committed"/> (every record before it is durably handled) and an
/// open window with the next page to read. Snapshot kinds keep the last completed UTC day and
/// an open snapshot. A page link is only ever stored after every record of the page before it
/// was durably enqueued or definitively dropped, so a crash re-reads at most one page.
/// </summary>
/// <param name="SchemaVersion">Always 1. Any other value fails closed (<see cref="MicrosoftCloudFailures.CursorInvalid"/>).</param>
/// <param name="SourceKind">Must equal the input's kind; a changed kind fails closed.</param>
/// <param name="Committed">Window kinds: the exclusive upper bound of the last completed window.</param>
/// <param name="WindowStart">Window kinds: inclusive lower bound of the open window (null when none is open).</param>
/// <param name="WindowEnd">Window kinds: exclusive upper bound of the open window.</param>
/// <param name="Page">The next page of the open window or snapshot; null means its first page.</param>
/// <param name="CompletedDate">Snapshot kinds: the last UTC day whose snapshot finished (yyyy-MM-dd).</param>
/// <param name="SnapshotDate">Snapshot kinds: the UTC day of the open snapshot.</param>
/// <param name="SnapshotAt">Snapshot kinds: when the open snapshot started; the event time of its records.</param>
/// <param name="PendingBlobs">power-platform-activity only: remaining validated content blob URIs from the current listing page.</param>
/// <param name="BlobOffset">power-platform-activity only: 0-based index of the next item to process inside <c>PendingBlobs[0]</c>.</param>
public sealed record MicrosoftCloudCursor(
    int SchemaVersion,
    string SourceKind,
    DateTimeOffset? Committed = null,
    DateTimeOffset? WindowStart = null,
    DateTimeOffset? WindowEnd = null,
    string? Page = null,
    string? CompletedDate = null,
    string? SnapshotDate = null,
    DateTimeOffset? SnapshotAt = null,
    IReadOnlyList<string>? PendingBlobs = null,
    int? BlobOffset = null)
{
    public const int CurrentSchemaVersion = 1;
    internal const int MaximumPendingBlobs = 2_000;

    public string Serialize() => JsonSerializer.Serialize(this, MicrosoftCloudCursorJsonContext.Default.MicrosoftCloudCursor);

    /// <summary>Null for anything that is not a valid schema 1 cursor of <paramref name="kind"/>.</summary>
    public static MicrosoftCloudCursor? Deserialize(string? value, string kind)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (value[0] == '\uFEFF')
        {
            value = value[1..];
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }
        }

        MicrosoftCloudCursor? cursor;
        try
        {
            cursor = JsonSerializer.Deserialize(value, MicrosoftCloudCursorJsonContext.Default.MicrosoftCloudCursor);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }

        if (cursor is null || cursor.SchemaVersion != CurrentSchemaVersion
            || !string.Equals(cursor.SourceKind, kind, StringComparison.Ordinal)
            || (cursor.WindowStart is null) != (cursor.WindowEnd is null)
            || cursor.WindowStart > cursor.WindowEnd
            || (cursor.Page is not null && cursor.WindowStart is null && cursor.SnapshotDate is null)
            || (cursor.SnapshotDate is null) != (cursor.SnapshotAt is null)
            || cursor.Page?.Length > MicrosoftCloudHttp.MaximumUriLength
            || (cursor.Page is not null
                && (cursor.Page.Any(char.IsControl)
                    || MicrosoftCloudSourceConfigurationLoader.HasUnpairedSurrogate(cursor.Page)
                    || !Uri.TryCreate(cursor.Page, UriKind.Absolute, out _)))
            || !IsDate(cursor.CompletedDate)
            || !IsDate(cursor.SnapshotDate))
        {
            return null;
        }

        // Window kinds carry window fields only, snapshot kinds snapshot fields only.
        bool snapshotKind = string.Equals(kind, MicrosoftCloudKinds.IntuneDeviceCompliance, StringComparison.Ordinal);
        bool windowFields = cursor.Committed is not null || cursor.WindowStart is not null;
        bool snapshotFields = cursor.CompletedDate is not null || cursor.SnapshotDate is not null;
        if (snapshotKind ? windowFields : snapshotFields)
        {
            return null;
        }

        // Content blob tracking belongs to power-platform-activity only.
        bool activityKind = string.Equals(kind, MicrosoftCloudKinds.PowerPlatformActivity, StringComparison.Ordinal);
        if (!activityKind && (cursor.PendingBlobs is not null || cursor.BlobOffset is not null))
        {
            return null;
        }

        if (cursor.PendingBlobs is not null)
        {
            if (cursor.WindowStart is null
                || cursor.PendingBlobs.Count is < 1 or > MaximumPendingBlobs
                || cursor.PendingBlobs.Any(blob => string.IsNullOrWhiteSpace(blob)
                    || blob.Length > MicrosoftCloudHttp.MaximumUriLength
                    || blob.Any(char.IsControl)
                    || MicrosoftCloudSourceConfigurationLoader.HasUnpairedSurrogate(blob)
                    || !Uri.TryCreate(blob, UriKind.Absolute, out _)))
            {
                return null;
            }
        }

        if (cursor.BlobOffset is { } offset && (cursor.PendingBlobs is null || offset < 0))
        {
            return null;
        }

        return cursor;
    }

    private static bool IsDate(string? value) =>
        value is null || DateOnly.TryParseExact(value, "yyyy'-'MM'-'dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _);
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    NumberHandling = JsonNumberHandling.Strict,
    AllowDuplicateProperties = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(MicrosoftCloudCursor))]
internal sealed partial class MicrosoftCloudCursorJsonContext : JsonSerializerContext;
