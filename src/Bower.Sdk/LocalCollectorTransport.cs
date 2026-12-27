using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Authentication;
using Bower.Contracts;

namespace Bower.Sdk;

internal sealed class LocalCollectorTransport : IDisposable
{
    private const int MaximumDrainBytes = 64 * 1024;
    private static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromSeconds(30);
    private readonly HttpClient client;
    private readonly string? ingestToken;
    private readonly TimeProvider clock;
    private readonly TimeSpan requestTimeout;
    private int disposed;

    public LocalCollectorTransport(LocalCollectorOptions options, TimeProvider? clock = null)
    {
        this.clock = clock ?? TimeProvider.System;
        ingestToken = options.IngestToken;
        requestTimeout = options.RequestTimeout;
        Uri baseAddress = new(EnsureTrailingSlash(options.Endpoint));
        SocketsHttpHandler handler = CreateHttpHandler(baseAddress, options.RequestTimeout);
        client = new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = baseAddress,
            // timeoutCts (driven by clock) enforces the single connect-to-drain deadline.
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    internal static SocketsHttpHandler CreateHttpHandler(Uri baseAddress, TimeSpan requestTimeout)
    {
        SocketsHttpHandler handler = new()
        {
            // Never route cleartext or loopback traffic (and IngestToken) through HTTP_PROXY.
            UseProxy = string.Equals(baseAddress.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                && !baseAddress.IsLoopback,
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = requestTimeout < TimeSpan.FromSeconds(10) ? requestTimeout : TimeSpan.FromSeconds(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return handler;
    }

    public async Task SendAsync(
        SecurityEventEnvelope securityEvent,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        using HttpRequestMessage request = new(HttpMethod.Post, "v1/events")
        {
            Content = JsonContent.Create(securityEvent, BowerJson.Envelope)
        };
        if (!string.IsNullOrEmpty(ingestToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ingestToken);
        }

        using CancellationTokenSource timeoutCts = new(requestTimeout, clock);
        using CancellationTokenSource attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptCts.Token);
        if (!response.IsSuccessStatusCode)
        {
            TimeSpan? retryAfter = response.StatusCode is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable
                ? ParseRetryAfter(response.Headers.RetryAfter, clock.GetUtcNow())
                : null;
            try
            {
                await DrainBoundedAsync(response.Content, attemptCts.Token);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // Keep the original HTTP status code if draining the error body fails or times out.
            }

            throw new CollectorHttpException(response.StatusCode, retryAfter);
        }

        // Drain the small JSON response body within the request timeout so HTTP/1.1 returns the
        // connection to the pool, without failing an already-accepted event if the tail resets.
        try
        {
            await DrainBoundedAsync(response.Content, attemptCts.Token);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
        }
    }

    internal static TimeSpan? ParseRetryAfter(RetryConditionHeaderValue? header, DateTimeOffset now)
    {
        if (header is null)
        {
            return null;
        }

        TimeSpan? raw = header.Delta ?? (header.Date is { } date ? date - now : null);
        if (raw is null)
        {
            return null;
        }

        if (raw.Value <= TimeSpan.Zero)
        {
            return TimeSpan.Zero;
        }

        return raw.Value > MaximumRetryAfter ? MaximumRetryAfter : raw.Value;
    }

    private static async Task DrainBoundedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is > MaximumDrainBytes)
        {
            return;
        }

        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken);
        byte[] buffer = new byte[4096];
        int drained = 0;
        while (drained < MaximumDrainBytes)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, MaximumDrainBytes - drained)), cancellationToken);
            if (read == 0)
            {
                break;
            }

            drained += read;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0)
        {
            client.Dispose();
        }
    }

    private static string EnsureTrailingSlash(string value)
    {
        string trimmed = value.Trim();
        return trimmed.EndsWith('/') ? trimmed : $"{trimmed}/";
    }
}

internal sealed class CollectorHttpException(HttpStatusCode statusCode, TimeSpan? retryAfter)
    : HttpRequestException("collector-http-failure", null, statusCode)
{
    public TimeSpan? RetryAfter { get; } = retryAfter;
}
