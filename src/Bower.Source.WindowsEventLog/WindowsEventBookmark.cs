using System.Text.Json;

namespace Bower.Source.WindowsEventLog;

/// <summary>
/// Durable position in one channel, stored in the queue database's source cursor table.
/// Every event up to and including <see cref="RecordId"/> is durably queued or
/// definitively dropped. The native reader resumes after this receiving-log position.
/// </summary>
public sealed record WindowsEventBookmark(int SchemaVersion, string Channel, long RecordId)
{
    public const int CurrentSchemaVersion = 2;

    public static WindowsEventBookmark At(string channel, long recordId) => new(CurrentSchemaVersion, channel, recordId);

    public string Serialize() => JsonSerializer.Serialize(this, WindowsEventLogJsonContext.Default.WindowsEventBookmark);

    /// <summary>Recognizes legacy v1 for explicit replay migration; unknown versions and channels fail closed.</summary>
    public static WindowsEventBookmark Deserialize(string value, string channel)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > 0 && value[0] == '\uFEFF')
        {
            value = value[1..];
        }

        WindowsEventBookmark? bookmark;
        try
        {
            bookmark = JsonSerializer.Deserialize(value, WindowsEventLogJsonContext.Default.WindowsEventBookmark);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException("Windows Event Log bookmark is invalid.", exception);
        }

        if (bookmark is null || bookmark.SchemaVersion is not (1 or CurrentSchemaVersion) || bookmark.RecordId < 0
            || !string.Equals(bookmark.Channel, channel, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Windows Event Log bookmark version or channel does not match the subscription.");
        }

        return bookmark;
    }
}
