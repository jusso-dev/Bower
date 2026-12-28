using System.IO.Compression;
using System.Text;
using System.Text.Json;

namespace Bower.Source.Aws;

public sealed record FirehoseLogObjectOptions
{
    public required string SourceId { get; init; }

    /// <summary>Upper bound on the decompressed object, so a gzip bomb cannot exhaust memory.</summary>
    public long MaximumDecompressedBytes { get; init; } = 64L * 1024 * 1024;

    public int MaximumLogEventBytes { get; init; } = 1_048_576;

    public int MaximumEnvelopes { get; init; } = 50_000;
}

/// <summary>
/// Candidate Bower events found in an object, plus counts of what was skipped.
/// <see cref="Origins"/> has one entry per envelope (same index): the CloudWatch Logs log group
/// and stream of the subscription payload it came from, or null when the object was not a
/// subscription payload (#253).
/// </summary>
public sealed record FirehoseLogObject(IReadOnlyList<string> Envelopes, int LogEvents, int Skipped)
{
    public IReadOnlyList<CloudWatchLogsOrigin?> Origins { get; init; } = [];
}

/// <summary>The CloudWatch Logs log group and stream a log event was written to.</summary>
public sealed record CloudWatchLogsOrigin(string LogGroup, string LogStream);

/// <summary>
/// Reads CloudWatch Logs data that Amazon Data Firehose delivered to S3 (gzip, possibly
/// several concatenated gzip members, each holding a subscription payload; or decompressed,
/// newline-delimited messages). Only log messages that are Bower event envelopes are kept;
/// everything else is ordinary application logging and is dropped here.
/// </summary>
public static class FirehoseLogObjectReader
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static FirehoseLogObject Read(Stream content, FirehoseLogObjectOptions options)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.SourceId);
        if (options.SourceId.Any(char.IsControl) || AwsSourceOptions.HasUnpairedSurrogate(options.SourceId))
        {
            throw new ArgumentException("Source identifier cannot contain control or unpaired surrogate characters.", nameof(options));
        }
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaximumDecompressedBytes, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaximumLogEventBytes, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaximumEnvelopes, 0);
        byte[] data = ReadBounded(content, options);

        List<string> envelopes = [];
        List<CloudWatchLogsOrigin?> origins = [];
        int logEvents = 0;
        int skipped = 0;

        void Consider(string message, CloudWatchLogsOrigin? origin)
        {
            logEvents++;
            if (Encoding.UTF8.GetByteCount(message) > options.MaximumLogEventBytes
                || TryExtractEnvelope(message) is not { } envelope)
            {
                skipped++;
                return;
            }

            if (envelopes.Count >= options.MaximumEnvelopes)
            {
                throw new AwsTelemetryBatchTooLargeException(options.SourceId, envelopes.Count + 1, options.MaximumEnvelopes);
            }

            envelopes.Add(envelope);
            origins.Add(origin);
        }

        ReadOnlySpan<byte> payload = data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF
            ? data.AsSpan(3)
            : data;
        if (!TryReadJsonSequence(payload, Consider))
        {
            // Firehose message extraction writes raw messages, which need not be JSON.
            envelopes.Clear();
            origins.Clear();
            logEvents = 0;
            skipped = 0;
            foreach (string line in Encoding.UTF8.GetString(payload).Split('\n'))
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    // Extracted messages carry no log group or stream.
                    Consider(line.TrimEnd('\r'), null);
                }
            }
        }

        return new FirehoseLogObject(envelopes, logEvents, skipped) { Origins = origins };
    }

    /// <summary>
    /// Returns the envelope JSON when a log message is a Bower event: either the whole message,
    /// a Lambda JSON log whose "message" is the envelope, or text with an envelope after a prefix.
    /// </summary>
    public static string? TryExtractEnvelope(string message)
    {
        if (string.IsNullOrEmpty(message))
        {
            return null;
        }

        int start = message.IndexOf('{', StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        if (TryReadObject(message.AsSpan(start)) is not { } document)
        {
            int marker = message.IndexOf("{\"schemaVersion\"", start + 1, StringComparison.Ordinal);
            if (marker < 0 || TryReadObject(message.AsSpan(marker)) is not { } fallback)
            {
                return null;
            }

            document = fallback;
        }

        using (document)
        {
            try
            {
                JsonElement root = document.RootElement;
                if (IsEnvelope(root))
                {
                    return root.GetRawText();
                }

                return root.TryGetProperty("message", out JsonElement inner) && IsEnvelope(inner)
                    ? inner.GetRawText()
                    : null;
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        }
    }

    private static bool IsEnvelope(JsonElement element) =>
        element.ValueKind == JsonValueKind.Object
        && element.TryGetProperty("schemaVersion", out JsonElement version) && version.ValueKind == JsonValueKind.String
        && SafeGetString(version) is not null
        && element.TryGetProperty("eventId", out JsonElement id) && id.ValueKind == JsonValueKind.String
        && SafeGetString(id) is not null
        && element.TryGetProperty("eventType", out JsonElement type) && type.ValueKind == JsonValueKind.String
        && SafeGetString(type) is not null;

    private static JsonDocument? TryReadObject(ReadOnlySpan<char> text)
    {
        // Encode strictly from the span so unpaired UTF-16 surrogates never silently turn into U+FFFD.
        byte[] bytes;
        try
        {
            bytes = new byte[StrictUtf8.GetByteCount(text)];
            StrictUtf8.GetBytes(text, bytes);
        }
        catch (EncoderFallbackException)
        {
            return null;
        }

        Utf8JsonReader reader = new(bytes, new JsonReaderOptions { MaxDepth = 32, AllowMultipleValues = true });
        try
        {
            if (!JsonDocument.TryParseValue(ref reader, out JsonDocument? document))
            {
                return null;
            }

            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                document.Dispose();
                return null;
            }

            return document;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static bool TryReadJsonSequence(ReadOnlySpan<byte> data, Action<string, CloudWatchLogsOrigin?> consider)
    {
        List<(string Message, CloudWatchLogsOrigin? Origin)> messages = [];
        Utf8JsonReader reader = new(data, new JsonReaderOptions { MaxDepth = 64, AllowMultipleValues = true });
        try
        {
            while (reader.Read())
            {
                using (JsonDocument document = JsonDocument.ParseValue(ref reader))
                {
                    JsonElement root = document.RootElement;
                    if (root.ValueKind != JsonValueKind.Object)
                    {
                        return false;
                    }

                    if (root.TryGetProperty("logEvents", out JsonElement logEvents) && logEvents.ValueKind == JsonValueKind.Array)
                    {
                        // CONTROL_MESSAGE payloads are CloudWatch reachability checks with no data.
                        if (root.TryGetProperty("messageType", out JsonElement type)
                            && type.ValueKind == JsonValueKind.String
                            && type.ValueEquals("CONTROL_MESSAGE"))
                        {
                            continue;
                        }

                        // The subscription payload names the log group and stream for all its events.
                        CloudWatchLogsOrigin? origin = TryReadOrigin(root);
                        foreach (JsonElement logEvent in logEvents.EnumerateArray())
                        {
                            messages.Add((logEvent.ValueKind == JsonValueKind.Object
                                && logEvent.TryGetProperty("message", out JsonElement message)
                                && message.ValueKind == JsonValueKind.String
                                    ? SafeGetString(message) ?? string.Empty
                                    : string.Empty, origin));
                        }
                    }
                    else
                    {
                        messages.Add((root.GetRawText(), null));
                    }
                }
            }
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            return false;
        }

        foreach ((string message, CloudWatchLogsOrigin? origin) in messages)
        {
            consider(message, origin);
        }

        return true;
    }

    private static CloudWatchLogsOrigin? TryReadOrigin(JsonElement root)
    {
        if (!root.TryGetProperty("logGroup", out JsonElement group) || group.ValueKind != JsonValueKind.String
            || !root.TryGetProperty("logStream", out JsonElement stream) || stream.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        string? groupText = SafeGetString(group);
        string? streamText = SafeGetString(stream);
        if (!IsValidOriginComponent(groupText) || !IsValidOriginComponent(streamText))
        {
            return null;
        }

        return new CloudWatchLogsOrigin(groupText!, streamText!);
    }

    private static string? SafeGetString(JsonElement element)
    {
        try
        {
            return element.GetString();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static bool IsValidOriginComponent(string? value) =>
        value is { Length: >= 1 and <= 512 }
        && !value.Any(char.IsControl)
        && !AwsSourceOptions.HasUnpairedSurrogate(value);

    private static byte[] ReadBounded(Stream content, FirehoseLogObjectOptions options)
    {
        using MemoryStream raw = new();
        CopyBounded(content, raw, options);
        raw.Position = 0;
        bool gzip = raw.Length >= 2 && raw.GetBuffer()[0] == 0x1f && raw.GetBuffer()[1] == 0x8b;
        if (!gzip)
        {
            return raw.ToArray();
        }

        // GZipStream reads concatenated members, which is how Firehose writes CloudWatch Logs records.
        using GZipStream decompressed = new(raw, CompressionMode.Decompress);
        using MemoryStream output = new();
        try
        {
            CopyBounded(decompressed, output, options);
        }
        catch (InvalidDataException)
        {
            throw new AwsTelemetryMalformedRecordException(options.SourceId, JsonValueKind.Undefined);
        }

        return output.ToArray();
    }

    private static void CopyBounded(Stream source, Stream destination, FirehoseLogObjectOptions options)
    {
        byte[] buffer = new byte[81_920];
        long total = 0;
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (total > options.MaximumDecompressedBytes)
            {
                throw new AwsTelemetryPayloadTooLargeException(
                    options.SourceId,
                    (int)Math.Min(total, int.MaxValue),
                    (int)Math.Min(options.MaximumDecompressedBytes, int.MaxValue));
            }

            destination.Write(buffer, 0, read);
        }
    }
}
