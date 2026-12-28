using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Bower.Source.MicrosoftCloud;

/// <summary>
/// Access tokens for one input. Implementations keep tokens in memory only and never log
/// them. <paramref name="forceRefresh"/> is set once after a 401.
/// </summary>
public interface IMicrosoftCloudTokenProvider
{
    ValueTask<string> GetTokenAsync(
        MicrosoftCloudInputOptions input,
        string scope,
        bool forceRefresh,
        CancellationToken cancellationToken);
}

/// <summary>Stable, metadata-only failure codes. Never carry a body, URL query or token.</summary>
public static class MicrosoftCloudFailures
{
    /// <summary>403: the app registration lacks the permission or admin consent.</summary>
    public const string PermissionDenied = "mscloud-permission-denied";

    /// <summary>401 after one token refresh, or the token could not be acquired.</summary>
    public const string Unauthorised = "mscloud-unauthorised";

    /// <summary>429 or 5xx after every retry.</summary>
    public const string Throttled = "mscloud-throttled";
    public const string Unavailable = "mscloud-unavailable";

    /// <summary>Another 4xx (bad filter, expired page link).</summary>
    public const string RequestRefused = "mscloud-request-refused";

    /// <summary>Office 365 Management Activity API Audit.General subscription is not enabled.</summary>
    public const string SubscriptionMissing = "subscription-missing";

    /// <summary>A next link or content URI is not HTTPS on the host allow-listed for the input's kind.</summary>
    public const string HostRefused = "mscloud-host-refused";
    public const string RedirectRefused = "mscloud-redirect-refused";
    public const string ResponseTooLarge = "mscloud-response-too-large";
    public const string ResponseInvalid = "mscloud-response-invalid";
    public const string CursorInvalid = "mscloud-cursor-invalid";
    public const string CursorConflict = "mscloud-cursor-conflict";
    public const string SourceFailed = "mscloud-source-failed";
}

public sealed class MicrosoftCloudException(string code, HttpStatusCode? status = null, Exception? innerException = null)
    : Exception(status is null ? code : $"{code} (HTTP {(int)status})", innerException)
{
    public string Code { get; } = code;

    public HttpStatusCode? Status { get; } = status;
}

/// <summary>One response: the parsed JSON body and the headers callers may page with.</summary>
public sealed class MicrosoftCloudResponse(JsonDocument document, string? nextPageUri) : IDisposable
{
    public JsonDocument Document { get; } = document;

    /// <summary>The Office 365 Management Activity API's <c>NextPageUri</c> header, if any.</summary>
    public string? NextPageUri { get; } = nextPageUri;

    public void Dispose() => Document.Dispose();
}

/// <summary>Retry counters for status. Metadata only.</summary>
internal sealed class MicrosoftCloudRetryCounters
{
    public long Retries;
    public long Throttled;
}

/// <summary>
/// Bounded HTTPS client for Microsoft cloud APIs. A bearer token is only ever sent to the
/// one host the caller allow-lists, over HTTPS on the default port; redirects are refused
/// (the handler must not follow them). Responses are capped in size and JSON depth.
/// 429, 5xx and transport failures are retried with exponential backoff and full jitter,
/// honouring <c>Retry-After</c>. A 401 refreshes the token once. A 403 is never retried.
/// </summary>
public sealed class MicrosoftCloudHttp(
    HttpClient client,
    IMicrosoftCloudTokenProvider tokens,
    TimeProvider clock,
    Func<double>? jitter = null)
{
    public const int DefaultMaximumResponseBytes = 16 * 1024 * 1024;
    public const int MaximumUriLength = 4_096;
    private static readonly TimeSpan MaximumRequestTimeout = TimeSpan.FromDays(1);

    private readonly Func<double> jitter = jitter ?? Random.Shared.NextDouble;

    public int MaximumAttempts { get; init; } = 6;

    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromSeconds(1);

    public TimeSpan MaximumDelay { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Longest <c>Retry-After</c> honoured; a longer one fails the poll, which backs off itself.</summary>
    public TimeSpan MaximumRetryAfter { get; init; } = TimeSpan.FromMinutes(5);

    public int MaximumResponseBytes { get; init; } = DefaultMaximumResponseBytes;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, MicrosoftCloudRetryCounters> counters =
        new(StringComparer.Ordinal);

    /// <summary>Retry and throttle counts for one input (inputs share this client).</summary>
    internal MicrosoftCloudRetryCounters Counters(string inputId) => counters.GetOrAdd(inputId, static _ => new());

    /// <summary>True when <paramref name="uri"/> is HTTPS on <paramref name="host"/> at the default port.</summary>
    public static bool IsAllowed(Uri uri, string host) =>
        uri.IsAbsoluteUri
        && string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
        && uri.IsDefaultPort
        && string.IsNullOrEmpty(uri.UserInfo)
        && string.IsNullOrEmpty(uri.Fragment)
        && string.Equals(uri.IdnHost, host, StringComparison.OrdinalIgnoreCase)
        && uri.OriginalString.Length <= MaximumUriLength
        && !uri.OriginalString.Any(char.IsControl)
        && !MicrosoftCloudSourceConfigurationLoader.HasUnpairedSurrogate(uri.OriginalString);

    public async Task<MicrosoftCloudResponse> SendAsync(
        HttpMethod method,
        Uri uri,
        MicrosoftCloudInputOptions input,
        string scope,
        string allowedHost,
        CancellationToken cancellationToken,
        IReadOnlyList<KeyValuePair<string, string>>? extraHeaders = null)
    {
        if (!IsAllowed(uri, allowedHost))
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.HostRefused);
        }

        MicrosoftCloudRetryCounters inputCounters = Counters(input.Id);
        bool refreshed = false;
        bool forceRefresh = false;
        for (int attempt = 1; ; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool retryTransport = false;
            TimeSpan? retryDelay = null;
            using (CancellationTokenSource attemptTimeout = new(ResolveRequestTimeout(), clock))
            using (CancellationTokenSource attemptCts = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, attemptTimeout.Token))
            {
                string? token = null;
                try
                {
                    token = await tokens.GetTokenAsync(input, scope, forceRefresh, attemptCts.Token);
                    // Refresh exactly once after a 401, never on the retries that follow it.
                    forceRefresh = false;
                    if (string.IsNullOrWhiteSpace(token)
                        || token.Length > 16_384
                        || token.Any(static ch => ch < 0x21 || ch > 0x7E))
                    {
                        throw new MicrosoftCloudException(MicrosoftCloudFailures.Unauthorised, innerException: null);
                    }
                }
                catch (OperationCanceledException) when (attemptTimeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
                {
                    retryTransport = true;
                }
                catch (MicrosoftCloudException)
                {
                    throw;
                }
                catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    // The credential's own message can name files or claims; report the code only.
                    throw new MicrosoftCloudException(MicrosoftCloudFailures.Unauthorised, innerException: null);
                }

                HttpResponseMessage? response = null;
                if (!retryTransport)
                {
                    using HttpRequestMessage request = new(method, uri);
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                    if (extraHeaders is not null)
                    {
                        foreach (KeyValuePair<string, string> header in extraHeaders)
                        {
                            request.Headers.TryAddWithoutValidation(header.Key, header.Value);
                        }
                    }

                    if (method == HttpMethod.Post)
                    {
                        request.Content = new ByteArrayContent([]);
                    }

                    try
                    {
                        response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptCts.Token);
                    }
                    catch (Exception exception) when (IsTransport(exception, cancellationToken))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        retryTransport = true;
                    }
                }

                if (!retryTransport && response is not null)
                {
                    using (response)
                    {
                        HttpStatusCode status = response.StatusCode;
                        if (status == HttpStatusCode.Unauthorized && !refreshed)
                        {
                            await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                            refreshed = true;
                            forceRefresh = true;
                            continue;
                        }

                        if (status == HttpStatusCode.Unauthorized)
                        {
                            await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                            throw new MicrosoftCloudException(MicrosoftCloudFailures.Unauthorised, status);
                        }

                        if (status == HttpStatusCode.Forbidden)
                        {
                            await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                            throw new MicrosoftCloudException(MicrosoftCloudFailures.PermissionDenied, status);
                        }

                        if ((int)status is >= 300 and < 400)
                        {
                            await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                            throw new MicrosoftCloudException(MicrosoftCloudFailures.RedirectRefused, status);
                        }

                        bool throttled = status == HttpStatusCode.TooManyRequests;
                        if (throttled || IsTransient(status))
                        {
                            if (throttled)
                            {
                                Interlocked.Increment(ref inputCounters.Throttled);
                            }

                            TimeSpan? retryAfter = RetryAfter(response.Headers.RetryAfter);
                            if (attempt >= MaximumAttempts || retryAfter > MaximumRetryAfter)
                            {
                                await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                                throw new MicrosoftCloudException(
                                    throttled ? MicrosoftCloudFailures.Throttled : MicrosoftCloudFailures.Unavailable, status);
                            }

                            Interlocked.Increment(ref inputCounters.Retries);
                            await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                            // A zero or past Retry-After falls back to jittered backoff, never a burst.
                            retryDelay = retryAfter is { } after && after > TimeSpan.Zero ? after : Backoff(attempt);
                        }
                        else if (!response.IsSuccessStatusCode)
                        {
                            if (status == HttpStatusCode.BadRequest && await IsSubscriptionMissingAsync(response, attemptCts.Token, cancellationToken))
                            {
                                throw new MicrosoftCloudException(MicrosoftCloudFailures.SubscriptionMissing, status);
                            }

                            if (status != HttpStatusCode.BadRequest)
                            {
                                await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                            }

                            throw new MicrosoftCloudException(MicrosoftCloudFailures.RequestRefused, status);
                        }
                        else
                        {
                            if (!TryReadSingleHeader(response.Headers, "NextPageUri", out string? nextPage))
                            {
                                await TryDrainAsync(response.Content, attemptCts.Token, cancellationToken);
                                throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid, status);
                            }

                            try
                            {
                                // Headers arrived; the body can still fail or stall in transit. Retry that the same way.
                                JsonDocument document = await ReadJsonAsync(response, attemptCts.Token);
                                return new MicrosoftCloudResponse(document, nextPage);
                            }
                            catch (Exception exception) when (IsTransport(exception, cancellationToken))
                            {
                                cancellationToken.ThrowIfCancellationRequested();
                                retryTransport = true;
                            }
                        }
                    }
                }
            }

            if (retryTransport)
            {
                await RetryTransportAsync(attempt, inputCounters, cancellationToken);
                continue;
            }

            if (retryDelay is { } wait)
            {
                await WaitAsync(wait, cancellationToken);
            }
        }
    }

    private TimeSpan ResolveRequestTimeout()
    {
        TimeSpan configured = client.Timeout;
        if (configured <= TimeSpan.Zero || configured == Timeout.InfiniteTimeSpan)
        {
            return TimeSpan.FromSeconds(100);
        }

        return configured > MaximumRequestTimeout ? MaximumRequestTimeout : configured;
    }

    private static bool TryReadSingleHeader(HttpResponseHeaders headers, string name, out string? value)
    {
        value = null;
        if (!headers.TryGetValues(name, out IEnumerable<string>? values))
        {
            return true;
        }

        using IEnumerator<string> enumerator = values.GetEnumerator();
        if (!enumerator.MoveNext())
        {
            return true;
        }

        string first = enumerator.Current;
        if (enumerator.MoveNext())
        {
            return false;
        }

        value = first;
        return true;
    }

    private static async Task TryDrainAsync(HttpContent content, CancellationToken attemptToken, CancellationToken callerToken)
    {
        try
        {
            await Bower.Abstractions.HttpGuardHelpers.DrainBoundedAsync(content, 16 * 1024, attemptToken);
        }
        catch (Exception exception) when (exception is IOException or HttpRequestException
            || (exception is OperationCanceledException && !callerToken.IsCancellationRequested))
        {
            callerToken.ThrowIfCancellationRequested();
            // Best-effort drain so a slow error body does not hang or mask the status code.
        }
    }

    private static bool IsTransport(Exception exception, CancellationToken cancellationToken) =>
        exception is HttpRequestException or IOException
            || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested);

    private async Task RetryTransportAsync(int attempt, MicrosoftCloudRetryCounters inputCounters, CancellationToken cancellationToken)
    {
        if (attempt >= MaximumAttempts)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.Unavailable);
        }

        Interlocked.Increment(ref inputCounters.Retries);
        await WaitAsync(Backoff(attempt), cancellationToken);
    }

    private static bool IsTransient(HttpStatusCode status) =>
        status is HttpStatusCode.InternalServerError or HttpStatusCode.BadGateway
            or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout or HttpStatusCode.RequestTimeout;

    private TimeSpan? RetryAfter(RetryConditionHeaderValue? header)
    {
        if (header?.Delta is { } delta)
        {
            return delta < TimeSpan.Zero ? TimeSpan.Zero : delta;
        }

        if (header?.Date is { } date)
        {
            TimeSpan wait = date - clock.GetUtcNow();
            return wait < TimeSpan.Zero ? TimeSpan.Zero : wait;
        }

        return null;
    }

    /// <summary>Full jitter: a uniform wait between zero and the capped exponential delay.</summary>
    internal TimeSpan Backoff(int attempt)
    {
        double ceiling = Math.Min(MaximumDelay.Ticks, BaseDelay.Ticks * Math.Pow(2, Math.Min(attempt - 1, 16)));
        double sample = jitter();
        double factor = double.IsFinite(sample) ? Math.Clamp(sample, 0, 1) : 1.0;
        return TimeSpan.FromTicks((long)(ceiling * factor));
    }

    private Task WaitAsync(TimeSpan wait, CancellationToken cancellationToken) =>
        wait <= TimeSpan.Zero ? Task.CompletedTask : Task.Delay(wait, clock, cancellationToken);

    private async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        byte[]? bytes;
        try
        {
            int maximumRawBytes = MaximumResponseBytes <= int.MaxValue - 3 ? MaximumResponseBytes + 3 : int.MaxValue;
            bytes = await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(
                response.Content, maximumRawBytes, cancellationToken);
        }
        catch (InvalidDataException)
        {
            // Corrupt gzip or deflate content.
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid, response.StatusCode);
        }

        if (bytes is null)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseTooLarge, response.StatusCode);
        }

        ReadOnlyMemory<byte> payload = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes.AsMemory(3)
            : bytes;
        if (payload.Length > MaximumResponseBytes)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseTooLarge, response.StatusCode);
        }

        try
        {
            return JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid, response.StatusCode);
        }
    }

    internal static string Escape(string value) => Uri.EscapeDataString(value);

    internal static string Time(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'Z'", CultureInfo.InvariantCulture);

    /// <summary>
    /// Office 365 Management Activity API returns HTTP 400 with error code AF20024 when the
    /// Audit.General subscription has not been started. Never exposes the body text.
    /// </summary>
    private static async Task<bool> IsSubscriptionMissingAsync(
        HttpResponseMessage response,
        CancellationToken attemptToken,
        CancellationToken callerToken)
    {
        try
        {
            const int maximumErrorBytes = 8_192;
            byte[]? bytes = await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(
                response.Content, maximumErrorBytes + 3, attemptToken);
            if (bytes is null || bytes.Length == 0)
            {
                return false;
            }

            ReadOnlyMemory<byte> payload = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
                ? bytes.AsMemory(3)
                : bytes;
            if (payload.Length == 0 || payload.Length > maximumErrorBytes)
            {
                return false;
            }
            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 });
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("error", out JsonElement error)
                && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("code", out JsonElement code)
                && code.ValueKind == JsonValueKind.String
                && string.Equals(code.GetString(), "AF20024", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !callerToken.IsCancellationRequested)
        {
            callerToken.ThrowIfCancellationRequested();
            return false;
        }
    }
}
