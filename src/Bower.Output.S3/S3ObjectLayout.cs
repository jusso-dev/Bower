using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;

namespace Bower.Output.S3;

/// <summary>One planned object: its events in queue order, key and uncompressed NDJSON body.</summary>
public sealed record S3PlannedObject(string Key, IReadOnlyList<string> EventIds, byte[] Body);

/// <summary>
/// Deterministic object layout, pinned by
/// <c>tests/fixtures/s3-output/vectors.json</c>. Keys are
/// <c>&lt;prefix&gt;/&lt;collectorId&gt;/yyyy/MM/dd/HH/&lt;object hash&gt;.jsonl[.gz]</c>, partitioned by
/// the first event's queue receive time (UTC). Receive time is set once by the collector and
/// never changes, so a retry of the same batch rewrites the same key; delivery time would
/// move a retry into a later partition and duplicate the object. The collector segment keeps
/// collectors that share a bucket and prefix apart. The object hash binds the exact event
/// ids and the uncompressed body (<see cref="ObjectHash"/>), so an existing key (412) always
/// holds byte-identical content.
/// </summary>
public static class S3ObjectLayout
{
    public const string InvalidJsonCode = "payload-invalid-json";
    public const string TooLargeCode = "payload-too-large";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Splits events, in order, into objects under the byte and count caps. A payload that
    /// can never be written (invalid JSON, a line break, larger than one object) fails alone
    /// and permanently.
    /// </summary>
    public static (IReadOnlyList<S3PlannedObject> Objects, IReadOnlyList<DeliveryFailure> Rejected) Plan(
        IReadOnlyList<QueuedEvent> events,
        string prefix,
        string collectorId,
        int maximumObjectBytes,
        int maximumObjectEvents,
        bool gzip)
    {
        ArgumentNullException.ThrowIfNull(events);
        List<S3PlannedObject> objects = [];
        List<DeliveryFailure> rejected = [];
        List<(QueuedEvent Item, byte[] Utf8)> current = [];
        long currentBytes = 0;
        foreach (QueuedEvent item in events)
        {
            if (TryEncodeSingleLineJson(item.Payload) is not { } utf8)
            {
                rejected.Add(new DeliveryFailure(item.EventId, InvalidJsonCode, false, null));
                continue;
            }

            long recordBytes = utf8.Length + 1L;
            if (recordBytes > maximumObjectBytes)
            {
                rejected.Add(new DeliveryFailure(item.EventId, TooLargeCode, false, null));
                continue;
            }

            if (current.Count > 0 && (currentBytes + recordBytes > maximumObjectBytes || current.Count >= maximumObjectEvents))
            {
                objects.Add(Build(current, prefix, collectorId, currentBytes, gzip));
                current = [];
                currentBytes = 0;
            }

            current.Add((item, utf8));
            currentBytes += recordBytes;
        }

        if (current.Count > 0)
        {
            objects.Add(Build(current, prefix, collectorId, currentBytes, gzip));
        }

        return (objects, rejected);
    }

    /// <summary>Object key for these events, in this order, with this uncompressed body.</summary>
    public static string Key(
        string prefix, string collectorId, DateTimeOffset firstReceivedAt, IReadOnlyList<string> eventIds, byte[] body, bool gzip)
    {
        DateTimeOffset utc = firstReceivedAt.ToUniversalTime();
        return string.Create(CultureInfo.InvariantCulture,
            $"{prefix}/{collectorId}/{utc:yyyy}/{utc:MM}/{utc:dd}/{utc:HH}/{ObjectHash(eventIds, body)}{(gzip ? ".jsonl.gz" : ".jsonl")}");
    }

    /// <summary>
    /// Lowercase hex SHA-256 of an unambiguous encoding: the id count, then each UTF-8 id
    /// prefixed with its byte length (all 32-bit big-endian), then the 32-byte SHA-256 of the
    /// uncompressed NDJSON body. Gzip bytes differ between runtimes; the body does not.
    /// </summary>
    public static string ObjectHash(IReadOnlyList<string> eventIds, byte[] body)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)eventIds.Count);
        hash.AppendData(length);
        foreach (string eventId in eventIds)
        {
            byte[] id = Encoding.UTF8.GetBytes(eventId);
            BinaryPrimitives.WriteUInt32BigEndian(length, (uint)id.Length);
            hash.AppendData(length);
            hash.AppendData(id);
        }

        hash.AppendData(SHA256.HashData(body));
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private static S3PlannedObject Build(List<(QueuedEvent Item, byte[] Utf8)> events, string prefix, string collectorId, long bytes, bool gzip)
    {
        byte[] body = new byte[bytes];
        int offset = 0;
        foreach ((_, byte[] utf8) in events)
        {
            utf8.CopyTo(body.AsSpan(offset));
            offset += utf8.Length;
            body[offset++] = (byte)'\n';
        }

        string[] ids = [.. events.Select(entry => entry.Item.EventId)];
        return new S3PlannedObject(Key(prefix, collectorId, events[0].Item.ReceivedAt, ids, body, gzip), ids, body);
    }

    /// <summary>Encodes one JSON object with no raw line break as UTF-8 in a single pass.</summary>
    private static byte[]? TryEncodeSingleLineJson(string payload)
    {
        if (string.IsNullOrEmpty(payload) || payload.AsSpan().IndexOfAny('\n', '\r') >= 0)
        {
            return null;
        }

        byte[] utf8;
        try
        {
            utf8 = StrictUtf8.GetBytes(payload);
        }
        catch (EncoderFallbackException)
        {
            return null;
        }

        try
        {
            Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = 64 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
                {
                    _ = reader.GetString();
                }
            }

            using JsonDocument document = JsonDocument.Parse(
                utf8,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 });
            return document.RootElement.ValueKind == JsonValueKind.Object ? utf8 : null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }
}
