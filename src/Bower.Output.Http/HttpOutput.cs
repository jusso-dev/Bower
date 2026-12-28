using System.Buffers;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bower.Abstractions;

namespace Bower.Output.Http;

/// <summary>
/// Output to Splunk HTTP Event Collector or a generic NDJSON endpoint (BOWER_OUTPUT=http).
/// Posts leased events, already redacted and decided, in bounded batches, one at a time. An
/// event is acknowledged only when the endpoint accepted its request (2xx, and for HEC a
/// <c>code</c> of 0): that is acceptance by the endpoint, not Sentinel delivery and not
/// proof of indexing. Everything else stays in the queue or is dead-lettered with a bounded
/// code. The token is held in memory only and never appears in failures or logs.
/// </summary>
public sealed partial class HttpOutput : IOutputAdapter, IDisposable
{
    public const string OutputId = "http";

    /// <summary>Largest response body read (HEC replies are a few dozen bytes).</summary>
    public const int MaximumResponseBytes = 64 * 1024;

    /// <summary>
    /// Bisections (ambiguous 400/422 and 413) per delivery, so a hostile endpoint cannot
    /// multiply requests. Batches left when it runs out are held, not dead-lettered.
    /// </summary>
    public const int SplitBudget = 16;

    public const string SplunkHecContentType = "application/json; charset=utf-8";
    public const string NdjsonContentType = "application/x-ndjson; charset=utf-8";
    public const string ChannelHeader = "X-Splunk-Request-Channel";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromHours(1);
    private static readonly DateTimeOffset MinimumEventTime = DateTimeOffset.UnixEpoch;

    private readonly HttpOutputOptions options;
    private readonly HttpClient client;
    private readonly X509Certificate2Collection? customRoots;
    private readonly TimeProvider time;
    private readonly string authorizationName;
    private readonly string authorizationValue;
    private readonly byte[] hecMetadata;
    private int disposed;

    /// <param name="token">The endpoint token (BOWER_HTTP_TOKEN_FILE or BOWER_HTTP_TOKEN). Kept in memory only.</param>
    /// <param name="handler">Test seam; production builds a handler with the TLS policy of <paramref name="options"/>.</param>
    public HttpOutput(HttpOutputOptions options, string token, HttpMessageHandler? handler = null, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!HttpOutputOptions.IsValidToken(token))
        {
            // Never echo the value.
            throw new InvalidOperationException(
                "The HTTP output token (BOWER_HTTP_TOKEN_FILE or BOWER_HTTP_TOKEN) must be 1 to 4096 printable " +
                "ASCII characters without spaces.");
        }

        this.options = options;
        time = clock ?? TimeProvider.System;
        (authorizationName, authorizationValue) = options.Format == HttpOutputFormat.SplunkHec
            ? ("Authorization", "Splunk " + token)
            : options.AuthorizationHeader is null
                || string.Equals(options.AuthorizationHeader, "Authorization", StringComparison.OrdinalIgnoreCase)
                ? ("Authorization", "Bearer " + token)
                : (options.AuthorizationHeader, token);
        hecMetadata = HecMetadata(options);
        using (HttpRequestMessage probe = new())
        {
            // Fail closed: a header .NET refuses (a content header, for example) would
            // otherwise be dropped and the request sent without the token.
            if (!probe.Headers.TryAddWithoutValidation(authorizationName, authorizationValue))
            {
                throw new InvalidOperationException("BOWER_HTTP_AUTH_HEADER cannot carry the token on an HTTP request.");
            }
        }

        HttpMessageHandler effectiveHandler;
        if (handler is null)
        {
            effectiveHandler = CreateHandler(options, out customRoots);
        }
        else
        {
            effectiveHandler = handler;
        }

        client = new HttpClient(effectiveHandler, disposeHandler: handler is null)
        {
            Timeout = System.Threading.Timeout.InfiniteTimeSpan
        };
    }

    public string Id => options.Id;

    /// <summary>Queue acknowledgement text: acceptance by the endpoint, nothing more.</summary>
    public string Acknowledgement => options.Format == HttpOutputFormat.SplunkHec
        ? "http:splunk-hec:endpoint-accepted"
        : "http:ndjson:endpoint-accepted";

    /// <summary>
    /// The acknowledgement for one delivery: <see cref="Acknowledgement"/>, plus
    /// <c>:near-capacity:hec-&lt;n&gt;</c> for each HEC near-capacity code (24, 25) an
    /// accepted request of the delivery reported. Metadata only, kept with every event the
    /// delivery acknowledged.
    /// </summary>
    public string AcknowledgementFor(IEnumerable<int> nearCapacityCodes)
    {
        ArgumentNullException.ThrowIfNull(nearCapacityCodes);
        return Acknowledgement + string.Concat(nearCapacityCodes.Distinct().Order().Select((code, index) =>
            string.Create(CultureInfo.InvariantCulture, $"{(index == 0 ? ":near-capacity" : string.Empty)}:hec-{code}")));
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        client.Dispose();
        if (customRoots is not null)
        {
            foreach (X509Certificate2 root in customRoots)
            {
                root.Dispose();
            }
        }
    }

    public async Task<DeliveryResult> DeliverAsync(
        IReadOnlyList<QueuedEvent> events,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        List<DeliveryFailure> failures = [];
        List<(int Lineage, List<Record> Batch)> pending = [];
        List<Record> current = [];
        int bytes = 0;
        for (int index = 0; index < events.Count; index++)
        {
            QueuedEvent item = events[index];
            byte[]? record = Encode(item, out string? poison);
            if (record is null)
            {
                // Never succeeds anywhere: dead-letter it alone, as the other outputs do.
                failures.Add(new DeliveryFailure(item.EventId, poison!, false, null));
                continue;
            }

            // Every record is followed by a newline, which counts against the cap.
            int length = record.Length + 1;
            if (length > options.MaximumBatchBytes)
            {
                failures.Add(new DeliveryFailure(item.EventId, "payload-too-large", false, null));
                continue;
            }

            if (current.Count > 0
                && (current.Count == options.MaximumBatchEvents || bytes + length > options.MaximumBatchBytes))
            {
                pending.Add((pending.Count, current));
                current = [];
                bytes = 0;
            }

            current.Add(new Record(index, item.EventId, record));
            bytes += length;
        }

        if (current.Count > 0)
        {
            pending.Add((pending.Count, current));
        }

        List<string> acknowledged = [];
        SortedDictionary<int, DeliveryFailure> sent = [];
        HashSet<int> acceptedLineages = [];
        List<(int Lineage, Record Record, DeliveryFailure Held)> isolated = [];
        List<int> nearCapacity = [];
        int splits = SplitBudget;
        for (int index = 0; index < pending.Count; index++)
        {
            (int lineage, List<Record> batch) = pending[index];
            (int Status, DeliveryFailure? Failure, bool Isolate, int? NearCapacity) outcome;
            try
            {
                outcome = await SendAsync(batch, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested && acknowledged.Count > 0)
            {
                // Keep the acknowledged batches; never replay known acceptances.
                foreach (Record record in pending.Skip(index).SelectMany(item => item.Batch))
                {
                    sent[record.Index] = new DeliveryFailure(record.EventId, "destination-http-cancelled", true, null);
                }

                break;
            }

            if (outcome.Failure is not { } failure)
            {
                acknowledged.AddRange(batch.Select(record => record.EventId));
                acceptedLineages.Add(lineage);
                if (outcome.NearCapacity is { } code)
                {
                    nearCapacity.Add(code);
                }

                continue;
            }

            if (!outcome.Isolate || failure.RetryAfter is not null)
            {
                // The endpoint is unavailable, rate-limited with Retry-After, refuses this
                // collector, or is misconfigured: hold this batch and the rest behind the
                // destination circuit instead of sending them into the same failure.
                foreach (Record record in pending.Skip(index).SelectMany(item => item.Batch))
                {
                    sent[record.Index] = failure with { EventId = record.EventId };
                }

                break;
            }

            // An ambiguous 400 or 422, or a 413, is not proof of record poison. Bounded
            // bisection lets valid siblings progress; a single record is dead-lettered only
            // when a sibling from the same original batch was accepted.
            if (batch.Count > 1 && splits > 0)
            {
                splits--;
                int middle = batch.Count / 2;
                pending.Insert(index + 1, (lineage, batch.GetRange(0, middle)));
                pending.Insert(index + 2, (lineage, batch.GetRange(middle, batch.Count - middle)));
                continue;
            }

            if (batch.Count == 1)
            {
                isolated.Add((lineage, batch[0], failure));
                continue;
            }

            // Out of split budget: hold the batch; the next delivery splits it again without
            // spending attempt budgets.
            foreach (Record record in batch)
            {
                sent[record.Index] = failure with { EventId = record.EventId };
            }
        }

        foreach ((int lineage, Record record, DeliveryFailure held) in isolated)
        {
            sent[record.Index] = acceptedLineages.Contains(lineage)
                ? new DeliveryFailure(record.EventId, held.Code["destination-".Length..], false, null)
                : held with { EventId = record.EventId };
        }

        failures.AddRange(sent.Values);
        return new DeliveryResult(acknowledged, failures, acknowledged.Count == 0 ? null : AcknowledgementFor(nearCapacity));
    }

    /// <summary>
    /// The request body of one batch: every record followed by a newline. Public for the
    /// shared request vectors.
    /// </summary>
    public static byte[] Join(IEnumerable<byte[]> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        using MemoryStream body = new();
        foreach (byte[] record in records)
        {
            body.Write(record);
            body.WriteByte((byte)'\n');
        }

        return body.ToArray();
    }

    /// <summary>
    /// One record without its newline, or null with a poison code. The payload is embedded
    /// as stored (raw CR and LF, which valid JSON holds only as whitespace, are removed).
    /// </summary>
    public byte[]? Encode(QueuedEvent item, out string? poison)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (string.IsNullOrEmpty(item.Payload)
            || (options.Format == HttpOutputFormat.SplunkHec && item.Fingerprint is null))
        {
            poison = "payload-invalid-json";
            return null;
        }

        byte[] originalUtf8;
        try
        {
            originalUtf8 = StrictUtf8.GetBytes(item.Payload);
            if (options.Format == HttpOutputFormat.SplunkHec)
            {
                // Validate metadata strings for unpaired UTF-16 surrogates before Utf8JsonWriter runs.
                _ = StrictUtf8.GetByteCount(item.Fingerprint);
            }
        }
        catch (EncoderFallbackException)
        {
            poison = "payload-invalid-json";
            return null;
        }

        // Validate the original JSON before stripping raw CR/LF so unescaped line breaks inside
        // JSON string literals are rejected rather than silently mutated into valid JSON.
        if (!TryInspect(originalUtf8, out string? eventId, out string? timeGenerated))
        {
            poison = "payload-invalid-json";
            return null;
        }

        if (!string.Equals(eventId, item.EventId, StringComparison.Ordinal))
        {
            poison = "payload-event-id-mismatch";
            return null;
        }

        byte[] payload = item.Payload.Contains('\r', StringComparison.Ordinal)
            || item.Payload.Contains('\n', StringComparison.Ordinal)
                ? StrictUtf8.GetBytes(item.Payload
                    .Replace("\r", string.Empty, StringComparison.Ordinal)
                    .Replace("\n", string.Empty, StringComparison.Ordinal))
                : originalUtf8;

        poison = null;
        if (options.Format == HttpOutputFormat.Ndjson)
        {
            return payload;
        }

        using MemoryStream record = new(payload.Length + hecMetadata.Length + 160);
        record.WriteByte((byte)'{');
        if (EventTime(timeGenerated) is { } seconds)
        {
            record.Write("\"time\":"u8);
            record.Write(Encoding.ASCII.GetBytes(seconds));
            record.WriteByte((byte)',');
        }

        record.Write(hecMetadata);
        record.Write(",\"event\":"u8);
        record.Write(payload);
        record.Write(",\"fields\":{\"bower_event_id\":"u8);
        record.Write(JsonString(item.EventId));
        record.Write(",\"bower_fingerprint\":"u8);
        record.Write(JsonString(item.Fingerprint));
        record.Write("}}"u8);
        return record.ToArray();
    }

    /// <summary>
    /// HEC <c>time</c>: Unix seconds with three decimals (milliseconds, truncated) from a
    /// strict ISO 8601 <c>timeGenerated</c>. Null (the field is omitted and Splunk uses
    /// receipt time) when it is missing, not strict, or before 1970.
    /// </summary>
    public static string? EventTime(string? timeGenerated)
    {
        if (timeGenerated is null || !StrictTimestamp().IsMatch(timeGenerated)
            || !DateTimeOffset.TryParseExact(timeGenerated, "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTimeOffset parsed)
            || parsed < MinimumEventTime)
        {
            return null;
        }

        long milliseconds = (parsed.UtcTicks - MinimumEventTime.UtcTicks) / TimeSpan.TicksPerMillisecond;
        return string.Create(CultureInfo.InvariantCulture, $"{milliseconds / 1000}.{milliseconds % 1000:000}");
    }

    /// <summary>
    /// HEC codes that mean the destination or token is misconfigured, not that an event is
    /// bad (Splunk "Troubleshoot HTTP Event Collector"): 7 incorrect index, 10 data channel
    /// is missing, 11 invalid data channel, 14 ACK is disabled, 16 query string
    /// authorization is not enabled, 21 invalid token, 22 token disabled (all HTTP 400).
    /// </summary>
    public static bool IsHecConfigurationCode(int code) => code is 7 or 10 or 11 or 14 or 16 or 21 or 22;

    /// <summary>
    /// HEC codes Splunk returns with 200 OK when it accepted the request but is near a limit
    /// ("Troubleshoot HTTP Event Collector"): 24 "HEC queue is approaching its capacity
    /// limit", 25 "HEC ACK is approaching its capacity limit". Accepted, never resent.
    /// </summary>
    public static bool IsHecNearCapacityCode(int code) => code is 24 or 25;

    /// <summary>
    /// The outcome of one response: accepted (no failure) or a bounded failure code. HEC
    /// error codes are added as <c>:hec-&lt;n&gt;</c> metadata; response text never is.
    /// Every failure is held as <c>destination-http-*</c>. <c>Isolate</c> marks the
    /// ambiguous ones (400 without a configuration code, 422, 413): the batch is bisected,
    /// and a single event becomes <c>http-&lt;status&gt;</c> poison only when a sibling from
    /// the same original batch was accepted. <c>NearCapacity</c> is the HEC near-capacity
    /// code of an accepted response, or null.
    /// </summary>
    public static (int Status, DeliveryFailure? Failure, bool Isolate, int? NearCapacity) Classify(
        HttpOutputFormat format, int status, DateTimeOffset? retryAfter, byte[]? body)
    {
        int? hec = format == HttpOutputFormat.SplunkHec ? ReadHecCode(body) : null;
        if (status is >= 200 and < 300)
        {
            return format == HttpOutputFormat.Ndjson || hec == 0 ? (status, null, false, null)
                : hec is { } accepted && IsHecNearCapacityCode(accepted) ? (status, null, false, accepted)
                // Any other 2xx (a captive portal, a proxy page, another code) is not acceptance.
                : (status, new DeliveryFailure(string.Empty, "destination-http-response-invalid", true, null), false, null);
        }

        string suffix = hec is { } code ? string.Create(CultureInfo.InvariantCulture, $":hec-{code}") : string.Empty;
        bool isolate = status is 413 or 422 || (status == 400 && !(hec is { } value && IsHecConfigurationCode(value)));
        return (status,
            new DeliveryFailure(string.Empty, $"destination-http-{status.ToString(CultureInfo.InvariantCulture)}{suffix}", true, retryAfter),
            isolate,
            null);
    }

    /// <summary>The integer HEC <c>code</c> (0-99) of a JSON object body, or null.</summary>
    public static int? ReadHecCode(byte[]? body)
    {
        if (body is null || body.Length == 0)
        {
            return null;
        }

        try
        {
            ReadOnlyMemory<byte> payload = body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF
                ? body.AsMemory(3)
                : body;
            // Shared cross-language vector hec-400-duplicate-code-last-wins pins last-wins semantics for "code".
            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { MaxDepth = 64 });
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("code", out JsonElement code)
                && code.ValueKind == JsonValueKind.Number
                && code.TryGetInt64(out long value)
                && value is >= 0 and <= 99
                    ? (int)value
                    : null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>
    /// Retry-After as delta seconds or an HTTP date; past values are ignored and future ones
    /// capped at one hour.
    /// </summary>
    public static DateTimeOffset? ReadRetryAfter(RetryConditionHeaderValue? header, DateTimeOffset now) =>
        HttpGuardHelpers.ReadRetryAfter(header, now, MaximumRetryAfter);

    private async Task<(int Status, DeliveryFailure? Failure, bool Isolate, int? NearCapacity)> SendAsync(List<Record> batch, CancellationToken cancellationToken)
    {
        byte[] body = Join(batch.Select(record => record.Utf8Json));
        using HttpRequestMessage request = new(HttpMethod.Post, options.Endpoint)
        {
            Content = new ByteArrayContent(options.Gzip ? Compress(body) : body)
        };
        request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(
            options.Format == HttpOutputFormat.SplunkHec ? SplunkHecContentType : NdjsonContentType);
        if (options.Gzip)
        {
            request.Content.Headers.ContentEncoding.Add("gzip");
        }

        if (!request.Headers.TryAddWithoutValidation(authorizationName, authorizationValue)
            || (options.HecChannel is not null && !request.Headers.TryAddWithoutValidation(ChannelHeader, options.HecChannel)))
        {
            // Never send a request without its token (validated at start-up, checked again here).
            throw new InvalidOperationException("The HTTP output could not add its request headers.");
        }

        // One deadline (driven by time) from connect to the end of the bounded body read,
        // so a stalled endpoint cannot hold delivery.
        using CancellationTokenSource timeout = new(options.Timeout, time);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        int status;
        DateTimeOffset? retryAfter;
        byte[]? response = null;
        try
        {
            using HttpResponseMessage message = await client.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            status = (int)message.StatusCode;
            retryAfter = ReadRetryAfter(message.Headers.RetryAfter, time.GetUtcNow());
            if (options.Format == HttpOutputFormat.SplunkHec)
            {
                if (status is >= 200 and < 300)
                {
                    response = await ReadBoundedAsync(message.Content, deadline.Token);
                }
                else
                {
                    try
                    {
                        response = await ReadBoundedAsync(message.Content, deadline.Token);
                    }
                    catch (Exception exception) when (exception is HttpRequestException or IOException
                        || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        // Preserve HTTP status and Retry-After even if the HEC error body stalls or resets.
                    }
                }
            }
            else if (status is >= 200 and < 300)
            {
                await HttpGuardHelpers.DrainBoundedAsync(message.Content, MaximumResponseBytes, deadline.Token);
            }
            else
            {
                try
                {
                    await HttpGuardHelpers.DrainBoundedAsync(message.Content, MaximumResponseBytes, deadline.Token);
                }
                catch (Exception exception) when (exception is HttpRequestException or IOException
                    || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    // Preserve HTTP status and Retry-After even if the error body stalls.
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (0, new DeliveryFailure(string.Empty, "destination-http-timeout", true, null), false, null);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Transport and TLS failures (an untrusted certificate included). Text is never kept.
            return (0, new DeliveryFailure(string.Empty, "destination-http-unavailable", true, null), false, null);
        }

        return Classify(options.Format, status, retryAfter, response);
    }

    private static byte[] Compress(byte[] body)
    {
        using MemoryStream compressed = new();
        using (GZipStream gzip = new(compressed, CompressionLevel.Fastest, leaveOpen: true))
        {
            gzip.Write(body);
        }

        return compressed.ToArray();
    }

    private static async Task<byte[]?> ReadBoundedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        byte[]? body = await HttpGuardHelpers.ReadBoundedAsync(content, MaximumResponseBytes + 3, cancellationToken);
        if (body is null)
        {
            return null;
        }

        if (body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF)
        {
            body = body[3..];
        }

        return body.Length <= MaximumResponseBytes ? body : null;
    }

    /// <summary>
    /// One JSON object within 64 levels, nothing after it, no duplicate properties or
    /// unpaired UTF-16 escape sequences, with optional string/null <c>eventId</c> and
    /// <c>timeGenerated</c>.
    /// </summary>
    private static bool TryInspect(byte[] utf8, out string? eventId, out string? timeGenerated)
    {
        eventId = null;
        timeGenerated = null;
        try
        {
            Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = 64 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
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
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (document.RootElement.TryGetProperty("eventId", out JsonElement idElement))
            {
                if (idElement.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                {
                    return false;
                }

                eventId = idElement.ValueKind == JsonValueKind.String ? idElement.GetString() : null;
            }

            if (document.RootElement.TryGetProperty("timeGenerated", out JsonElement timeElement))
            {
                if (timeElement.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                {
                    return false;
                }

                timeGenerated = timeElement.ValueKind == JsonValueKind.String ? timeElement.GetString() : null;
            }

            return true;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static byte[] HecMetadata(HttpOutputOptions options)
    {
        using MemoryStream metadata = new();
        metadata.Write("\"host\":"u8);
        metadata.Write(JsonString(options.HecHost));
        metadata.Write(",\"source\":"u8);
        metadata.Write(JsonString(options.HecSource));
        metadata.Write(",\"sourcetype\":"u8);
        metadata.Write(JsonString(options.HecSourceType));
        if (options.HecIndex is not null)
        {
            metadata.Write(",\"index\":"u8);
            metadata.Write(JsonString(options.HecIndex));
        }

        return metadata.ToArray();
    }

    /// <summary>A JSON string with System.Text.Json's default escaping.</summary>
    private static byte[] JsonString(string value)
    {
        ArrayBufferWriter<byte> buffer = new();
        using (Utf8JsonWriter writer = new(buffer))
        {
            writer.WriteStringValue(value);
        }

        return buffer.WrittenSpan.ToArray();
    }

    internal static SocketsHttpHandler CreateHandler(HttpOutputOptions options) =>
        CreateHandler(options, out _);

    private static SocketsHttpHandler CreateHandler(
        HttpOutputOptions options,
        out X509Certificate2Collection? roots)
    {
        roots = null;
        SocketsHttpHandler handler = new()
        {
            // Plain http or loopback endpoints never route through a proxy, keeping local
            // traffic and its token on the host. Remote HTTPS keeps the standard proxy
            // variables, like the Azure output.
            UseProxy = options.Endpoint.Scheme == Uri.UriSchemeHttps && !options.Endpoint.IsLoopback,
            // A redirect is a misconfigured URL; it would also resend the token elsewhere.
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = options.Timeout < TimeSpan.FromSeconds(10) ? options.Timeout : TimeSpan.FromSeconds(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        try
        {
            if (options.CaBundlePath is not null)
            {
                X509Certificate2Collection loaded = ReadCaBundle(options.CaBundlePath);
                roots = loaded;
                handler.SslOptions.RemoteCertificateValidationCallback =
                    (_, certificate, chain, errors) => Validate(certificate, chain, errors, loaded);
            }

            return handler;
        }
        catch
        {
            handler.Dispose();
            throw;
        }
    }

    private static bool Validate(
        X509Certificate? certificate,
        X509Chain? presented,
        SslPolicyErrors errors,
        X509Certificate2Collection roots) =>
        HttpGuardHelpers.ValidateCustomRootCertificate(certificate, presented, errors, roots);

    private static X509Certificate2Collection ReadCaBundle(string path) =>
        HttpGuardHelpers.ReadCaBundle(path, "BOWER_HTTP_CA_BUNDLE", requireSelfSignedRoots: true);

    [GeneratedRegex(@"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?(Z|[+-][0-9]{2}:[0-9]{2})\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex StrictTimestamp();

    private sealed record Record(int Index, string EventId, byte[] Utf8Json);
}
