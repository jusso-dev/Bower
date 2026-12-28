using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using Bower.Abstractions;

namespace Bower.Management.Api;

/// <summary>
/// Client for inspecting metadata-only dead letters and executing audited replays against a
/// durable Azure Functions collector (<see cref="Bower.Functions.Collector"/>).
/// </summary>
public interface IDurableIngestClient
{
    bool Configured { get; }

    string? CollectorHost { get; }

    Task<DurableIngestDeadLetterResponse> GetDeadLettersAsync(int maxCount, CancellationToken cancellationToken);

    Task<DurableIngestReplayResponse> ReplayDeadLettersAsync(
        DurableIngestReplayRequest request,
        DateTimeOffset auditedAtUtc,
        CancellationToken cancellationToken);
}

public sealed class DurableIngestUnavailableException(string message) : Exception(message);

/// <summary>
/// HTTPS client using managed identity (<see cref="TokenCredential"/>) and source-generated
/// JSON so <c>Bower.Management.Api</c> remains Native AOT clean with zero new NuGet packages.
/// </summary>
public sealed class HttpDurableIngestClient : IDurableIngestClient, IDisposable
{
    public const string UrlSetting = "BOWER_AZURE_INGEST_URL";
    public const string AudienceSetting = "BOWER_AZURE_INGEST_AUDIENCE";
    public const string ClientIdSetting = "BOWER_AZURE_INGEST_CLIENT_ID";
    public const int MaximumResponseBytes = 256 * 1024;

    private static readonly TimeSpan FallbackRequestTimeout = TimeSpan.FromSeconds(20);
    private readonly Uri? baseUri;
    private readonly TokenRequestContext? tokenContext;
    private readonly TokenCredential? credential;
    private readonly HttpClient? httpClient;
    private readonly bool ownsClient;
    private readonly TimeProvider clock;
    private int disposed;

    private HttpDurableIngestClient(
        Uri? baseUri,
        TokenRequestContext? tokenContext,
        TokenCredential? credential,
        HttpClient? httpClient,
        bool ownsClient,
        TimeProvider? clock = null)
    {
        this.baseUri = baseUri;
        this.tokenContext = tokenContext;
        this.credential = credential;
        this.httpClient = httpClient;
        this.ownsClient = ownsClient;
        this.clock = clock ?? TimeProvider.System;
    }

    public bool Configured => baseUri is not null;

    public string? CollectorHost => baseUri?.Host;

    public static HttpDurableIngestClient Unconfigured() => new(null, null, null, null, false);

    public static HttpDurableIngestClient Create(
        Uri collectorBaseUri,
        string? audience,
        TokenCredential? credential,
        HttpClient? httpClient = null,
        bool allowLoopbackHttp = false,
        TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(collectorBaseUri);
        if (!collectorBaseUri.IsAbsoluteUri
            || collectorBaseUri.OriginalString.Any(char.IsControl)
            || HasUnpairedSurrogate(collectorBaseUri.OriginalString))
        {
            throw new InvalidOperationException(
                $"{UrlSetting} must be an HTTPS URL without credentials, query parameters or fragments.");
        }

        bool validScheme = collectorBaseUri.Scheme == Uri.UriSchemeHttps
            || (allowLoopbackHttp && collectorBaseUri.Scheme == Uri.UriSchemeHttp && collectorBaseUri.IsLoopback);
        if (!validScheme
            || string.IsNullOrWhiteSpace(collectorBaseUri.Host)
            || !string.IsNullOrEmpty(collectorBaseUri.UserInfo)
            || !string.IsNullOrEmpty(collectorBaseUri.Query)
            || !string.IsNullOrEmpty(collectorBaseUri.Fragment))
        {
            throw new InvalidOperationException(
                $"{UrlSetting} must be an HTTPS URL without credentials, query parameters or fragments.");
        }

        Uri normalized = new(collectorBaseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/') + "/");
        TokenRequestContext? scope = null;
        if (!string.IsNullOrWhiteSpace(audience))
        {
            string trimmed = audience.Trim().TrimEnd('/');
            if (trimmed.Length == 0
                || trimmed.Length > 256
                || trimmed.Contains('*', StringComparison.Ordinal)
                || trimmed.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
                || HasUnpairedSurrogate(trimmed))
            {
                throw new InvalidOperationException(
                    $"{AudienceSetting} must be an exact application ID or URI without wildcards, whitespace or control characters.");
            }

            string scopeValue = trimmed.EndsWith("/.default", StringComparison.Ordinal)
                ? trimmed
                : $"{trimmed}/.default";
            scope = new TokenRequestContext([scopeValue]);
        }

        HttpClient client = httpClient ?? new HttpClient(CreateHttpHandler(normalized))
        {
            Timeout = FallbackRequestTimeout
        };
        return new HttpDurableIngestClient(normalized, scope, credential, client, ownsClient: httpClient is null, clock: clock);
    }

    internal static SocketsHttpHandler CreateHttpHandler(Uri? endpoint = null)
    {
        SocketsHttpHandler handler = new()
        {
            UseProxy = endpoint is null
                || (string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                    && !endpoint.IsLoopback),
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return handler;
    }

    public static HttpDurableIngestClient FromConfiguration(IConfiguration configuration, bool isDevelopment, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        string? rawUrl = configuration[UrlSetting];
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return Unconfigured();
        }

        string trimmedUrl = rawUrl.Trim();
        if (trimmedUrl.Length > 2048
            || trimmedUrl.Any(char.IsControl)
            || HasUnpairedSurrogate(trimmedUrl)
            || !Uri.TryCreate(trimmedUrl, UriKind.Absolute, out Uri? uri))
        {
            throw new InvalidOperationException($"{UrlSetting} must be an absolute HTTPS URL.");
        }

        string? audience = configuration[AudienceSetting];
        string? clientId = configuration[ClientIdSetting];
        string? trimmedClientId = string.IsNullOrWhiteSpace(clientId) ? null : clientId.Trim();
        if (trimmedClientId is not null && (!Guid.TryParse(trimmedClientId, out Guid parsedClientId) || parsedClientId == Guid.Empty))
        {
            throw new InvalidOperationException($"{ClientIdSetting} must be a non-empty user-assigned managed identity GUID.");
        }

        TokenCredential? credential = null;
        if (!string.IsNullOrWhiteSpace(audience))
        {
            credential = isDevelopment && string.Equals(configuration["BOWER_AZURE_CREDENTIAL"], "azure-cli", StringComparison.OrdinalIgnoreCase)
                ? new AzureCliCredential()
                : trimmedClientId is null
                    ? new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned)
                    : new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(trimmedClientId));
        }

        return Create(uri, audience, credential, allowLoopbackHttp: isDevelopment, clock: clock);
    }

    public async Task<DurableIngestDeadLetterResponse> GetDeadLettersAsync(int maxCount, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        if (!Configured || baseUri is null || httpClient is null)
        {
            return new DurableIngestDeadLetterResponse(false, null, null, 0, 0, 0, [], []);
        }

        int bounded = Math.Clamp(maxCount, 1, 200);
        Uri target = new(baseUri, string.Create(CultureInfo.InvariantCulture, $"v1/dead-letters?maxCount={bounded}"));
        using HttpRequestMessage request = new(HttpMethod.Get, target);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using RequestDeadline deadline = CreateRequestDeadline(cancellationToken);
        await AttachBearerAsync(request, deadline.Token, cancellationToken);
        HttpResponseMessage response = await SendAsync(request, deadline.Token, cancellationToken);
        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                await DrainOrThrowUnavailableAsync(response.Content, deadline.Token, cancellationToken);
                throw new DurableIngestUnavailableException("Durable Azure ingest collector returned an error for dead-letter listing.");
            }

            ReadOnlyMemory<byte>? json = await ReadBodyOrThrowUnavailableAsync(response.Content, deadline.Token, cancellationToken);
            if (json is null)
            {
                throw new DurableIngestUnavailableException("Dead-letter response exceeded the maximum allowed size.");
            }

            FunctionDeadLetterWireSnapshot? snapshot;
            try
            {
                using (JsonDocument document = JsonDocument.Parse(
                    json.Value,
                    new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 }))
                {
                    if (document.RootElement.ValueKind != JsonValueKind.Object
                        || HasCaseInsensitiveDuplicateProperties(document.RootElement))
                    {
                        throw new DurableIngestUnavailableException("Dead-letter response was malformed.");
                    }
                }

                snapshot = JsonSerializer.Deserialize(json.Value.Span, ManagementJsonContext.Default.FunctionDeadLetterWireSnapshot);
            }
            catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
            {
                throw new DurableIngestUnavailableException("Dead-letter response was malformed.");
            }

            if (snapshot is null
                || !IsSafeText(snapshot.QueueName, 260, allowEmpty: false)
                || snapshot.ActiveMessages < 0
                || snapshot.DeadLetterMessages < 0
                || snapshot.ScheduledMessages < 0
                || snapshot.ReasonCounts is null
                || snapshot.Items is null
                || snapshot.ReasonCounts.Any(entry => entry is null || entry.Count < 0 || !IsSafeText(entry.Reason, 256, allowEmpty: false))
                || snapshot.Items.Any(item =>
                    item is null
                    || item.SequenceNumber < 0
                    || item.DeliveryCount < 0
                    || item.SizeBytes < 0
                    || !IsSafeText(item.MessageId, 256, allowEmpty: true)
                    || (item.EventId is not null && !IsSafeText(item.EventId, 256, allowEmpty: true))
                    || (item.EventType is not null && !IsSafeText(item.EventType, 256, allowEmpty: true))
                    || !IsSafeText(item.Reason, 256, allowEmpty: false)))
            {
                throw new DurableIngestUnavailableException("Dead-letter response was malformed.");
            }

            return new DurableIngestDeadLetterResponse(
                Configured: true,
                CollectorHost: baseUri.Host,
                QueueName: snapshot.QueueName,
                ActiveMessages: snapshot.ActiveMessages,
                DeadLetterMessages: snapshot.DeadLetterMessages,
                ScheduledMessages: snapshot.ScheduledMessages,
                ReasonCounts: snapshot.ReasonCounts,
                Items: snapshot.Items);
        }
    }

    public async Task<DurableIngestReplayResponse> ReplayDeadLettersAsync(
        DurableIngestReplayRequest request,
        DateTimeOffset auditedAtUtc,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        if (!Configured || baseUri is null || httpClient is null)
        {
            throw new DurableIngestUnavailableException("Durable Azure ingest collector is not configured.");
        }

        string? cleanedReason = string.IsNullOrWhiteSpace(request.Reason) ? null : request.Reason.Trim();
        if (cleanedReason is not null
            && (cleanedReason.Length > 128 || cleanedReason.Any(char.IsControl) || HasUnpairedSurrogate(cleanedReason)))
        {
            throw new ArgumentException("Replay reason must be at most 128 valid characters without control characters.", nameof(request));
        }

        if (request.SequenceNumbers is { Count: > 200 }
            || (request.SequenceNumbers is { } numbers && numbers.Any(value => value < 0)))
        {
            throw new ArgumentException("Replay sequence numbers must contain at most 200 non-negative values.", nameof(request));
        }

        Uri target = new(baseUri, "v1/dead-letters/replay");
        FunctionDeadLetterWireReplayRequest wire = new(
            request.SequenceNumbers,
            cleanedReason,
            Math.Clamp(request.MaxCount, 1, 200));
        string payload = JsonSerializer.Serialize(wire, ManagementJsonContext.Default.FunctionDeadLetterWireReplayRequest);

        using HttpRequestMessage httpRequest = new(HttpMethod.Post, target);
        httpRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        httpRequest.Content = new StringContent(payload, Encoding.UTF8, "application/json");

        using RequestDeadline deadline = CreateRequestDeadline(cancellationToken);
        await AttachBearerAsync(httpRequest, deadline.Token, cancellationToken);
        HttpResponseMessage response = await SendAsync(httpRequest, deadline.Token, cancellationToken);
        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                await DrainOrThrowUnavailableAsync(response.Content, deadline.Token, cancellationToken);
                throw new DurableIngestUnavailableException("Durable Azure ingest collector refused or failed dead-letter replay.");
            }

            ReadOnlyMemory<byte>? json = await ReadBodyOrThrowUnavailableAsync(response.Content, deadline.Token, cancellationToken);
            if (json is null)
            {
                throw new DurableIngestUnavailableException("Dead-letter replay response exceeded the maximum allowed size.");
            }

            FunctionDeadLetterWireReplayResult? result;
            try
            {
                using (JsonDocument document = JsonDocument.Parse(
                    json.Value,
                    new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 }))
                {
                    if (document.RootElement.ValueKind != JsonValueKind.Object
                        || HasCaseInsensitiveDuplicateProperties(document.RootElement))
                    {
                        throw new DurableIngestUnavailableException("Dead-letter replay response was malformed.");
                    }
                }

                result = JsonSerializer.Deserialize(json.Value.Span, ManagementJsonContext.Default.FunctionDeadLetterWireReplayResult);
            }
            catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
            {
                throw new DurableIngestUnavailableException("Dead-letter replay response was malformed.");
            }

            if (result is null
                || result.Replayed < 0
                || result.Skipped < 0
                || result.ReplayedSequenceNumbers is null
                || result.ReplayedSequenceNumbers.Any(value => value < 0))
            {
                throw new DurableIngestUnavailableException("Dead-letter replay response was malformed.");
            }

            return new DurableIngestReplayResponse(
                result.Replayed,
                result.Skipped,
                result.ReplayedSequenceNumbers,
                auditedAtUtc);
        }
    }

    private async Task AttachBearerAsync(
        HttpRequestMessage request,
        CancellationToken deadlineToken,
        CancellationToken callerToken)
    {
        if (credential is null || tokenContext is null)
        {
            return;
        }

        try
        {
            AccessToken token = await credential.GetTokenAsync(tokenContext.Value, deadlineToken);
            if (string.IsNullOrWhiteSpace(token.Token)
                || token.Token.Length > 16 * 1024
                || token.Token.Any(ch => ch < 0x21 || ch > 0x7E))
            {
                throw new DurableIngestUnavailableException("Managed identity token for durable ingest was invalid.");
            }

            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (DurableIngestUnavailableException)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            throw new DurableIngestUnavailableException("Failed to acquire managed identity token for durable ingest.");
        }
    }

    private static bool IsSafeText(string? value, int maximumLength, bool allowEmpty) =>
        value is not null
        && (allowEmpty || !string.IsNullOrWhiteSpace(value))
        && value.Length <= maximumLength
        && !value.Any(char.IsControl)
        && !HasUnpairedSurrogate(value);

    private static readonly TimeSpan MaximumCancelAfterTimeout = TimeSpan.FromMilliseconds(int.MaxValue);

    private RequestDeadline CreateRequestDeadline(CancellationToken cancellationToken)
    {
        TimeSpan timeout = httpClient is not null
            && httpClient.Timeout != Timeout.InfiniteTimeSpan
            && httpClient.Timeout > TimeSpan.Zero
            ? httpClient.Timeout
            : FallbackRequestTimeout;
        if (timeout > MaximumCancelAfterTimeout)
        {
            timeout = MaximumCancelAfterTimeout;
        }

        CancellationTokenSource timer = new(timeout, clock);
        CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        return new RequestDeadline(timer, linked);
    }

    private readonly struct RequestDeadline(CancellationTokenSource timer, CancellationTokenSource linked) : IDisposable
    {
        public CancellationToken Token => linked.Token;

        public void Dispose()
        {
            linked.Dispose();
            timer.Dispose();
        }
    }

    internal static bool HasUnpairedSurrogate(string value) =>
        HttpGuardHelpers.ContainsUnpairedSurrogate(value);

    private static bool HasCaseInsensitiveDuplicateProperties(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!seen.Add(property.Name) || HasCaseInsensitiveDuplicateProperties(property.Value))
                    {
                        return true;
                    }
                }

                return false;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    if (HasCaseInsensitiveDuplicateProperties(item))
                    {
                        return true;
                    }
                }

                return false;
            default:
                return false;
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken deadlineToken,
        CancellationToken callerToken)
    {
        try
        {
            return await httpClient!.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadlineToken);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            throw new DurableIngestUnavailableException("Could not reach the durable Azure ingest collector.");
        }
    }

    private static async Task<ReadOnlyMemory<byte>?> ReadBodyOrThrowUnavailableAsync(
        HttpContent content,
        CancellationToken deadlineToken,
        CancellationToken callerToken)
    {
        try
        {
            byte[]? raw = await HttpGuardHelpers.ReadBoundedAsync(content, MaximumResponseBytes + 3, deadlineToken);
            if (raw is null)
            {
                return null;
            }

            ReadOnlyMemory<byte> payload = StripUtf8Bom(raw);
            return payload.Length <= MaximumResponseBytes ? payload : null;
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            throw new DurableIngestUnavailableException("Timed out or failed while reading response from the durable Azure ingest collector.");
        }
    }

    private static async Task DrainOrThrowUnavailableAsync(
        HttpContent content,
        CancellationToken deadlineToken,
        CancellationToken callerToken)
    {
        try
        {
            await HttpGuardHelpers.DrainBoundedAsync(content, 16 * 1024, deadlineToken);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            // Ignore body drain timeout on error paths so the caller receives the error classification.
        }
    }

    private static ReadOnlyMemory<byte> StripUtf8Bom(byte[] data) =>
        data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF
            ? data.AsMemory(3)
            : data.AsMemory();

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0 && ownsClient)
        {
            httpClient?.Dispose();
        }
    }
}
