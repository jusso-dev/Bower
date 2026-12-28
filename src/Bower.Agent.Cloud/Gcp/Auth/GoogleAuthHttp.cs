using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Bower.Agent.Cloud.Gcp.Auth;

/// <summary>
/// HTTP for credential flows. Redirects are never followed, every body is read with a
/// hard size limit, and error bodies are never surfaced (only the status and a short OAuth
/// error code). Metadata endpoints (link-local or loopback, plain HTTP) go through a
/// handler without a proxy so instance tokens never cross a forward proxy.
/// </summary>
internal sealed partial class GoogleAuthHttp : IDisposable
{
    /// <summary>Token, metadata and credential-file responses are small; STS tokens are at most 12 KiB.</summary>
    public const int MaximumResponseBytes = 64 * 1024;

    /// <summary>Subject tokens (OIDC JWTs, SAML assertions) can be larger than access tokens.</summary>
    public const int MaximumSubjectTokenBytes = 256 * 1024;

    private static readonly TimeSpan MaximumRequestTimeout = TimeSpan.FromDays(1);

    private readonly HttpClient metadata;
    private readonly HttpClient web;
    private readonly TimeProvider clock;
    private int disposed;

    public GoogleAuthHttp(
        HttpMessageHandler metadataHandler,
        HttpMessageHandler webHandler,
        bool disposeHandlers,
        TimeProvider? clock = null)
    {
        metadata = new HttpClient(metadataHandler, disposeHandlers) { Timeout = TimeSpan.FromSeconds(10) };
        web = new HttpClient(webHandler, disposeHandlers) { Timeout = TimeSpan.FromSeconds(30) };
        this.clock = clock ?? TimeProvider.System;
    }

    public static GoogleAuthHttp CreateDefault()
    {
        SocketsHttpHandler metadataHandler = new()
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            UseProxy = false,
            UseCookies = false
        };
        metadataHandler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;

        SocketsHttpHandler webHandler = new()
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            UseCookies = false
        };
        webHandler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return new GoogleAuthHttp(metadataHandler, webHandler, disposeHandlers: true);
    }

    /// <summary>
    /// Sends a request and returns the bounded body of a 2xx response. Plain HTTP is only
    /// allowed for metadata (link-local) and loopback hosts.
    /// </summary>
    public async Task<HttpResult> SendAsync(
        HttpRequestMessage request,
        string operation,
        int maximumBytes,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        Uri url = request.RequestUri ?? throw new InvalidOperationException($"{operation}: no request URL.");
        if (!url.IsAbsoluteUri || string.IsNullOrWhiteSpace(url.Host))
        {
            throw new InvalidOperationException($"{operation}: request URL must have a host.");
        }

        bool local = IsMetadataOrLoopback(url);
        if (url.Scheme != Uri.UriSchemeHttps && !(url.Scheme == Uri.UriSchemeHttp && local))
        {
            throw new InvalidOperationException($"{operation}: HTTPS is required for {url.Host}.");
        }

        HttpClient client = local ? metadata : web;
        TimeSpan effectiveTimeout = timeout ?? client.Timeout;
        if (effectiveTimeout > MaximumRequestTimeout)
        {
            effectiveTimeout = MaximumRequestTimeout;
        }

        using CancellationTokenSource? timer = effectiveTimeout != Timeout.InfiniteTimeSpan && effectiveTimeout > TimeSpan.Zero
            ? new CancellationTokenSource(effectiveTimeout, clock)
            : null;
        using CancellationTokenSource limit = timer is not null
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token)
            : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            limit.Token);
        if (!response.IsSuccessStatusCode)
        {
            // Never echo the body: OAuth errors can quote subject tokens or assertions.
            string? code = await TryReadErrorCodeAsync(
                response.Content,
                Math.Min(maximumBytes, MaximumResponseBytes),
                limit.Token,
                cancellationToken);
            throw new HttpRequestException(
                $"{operation} returned {(int)response.StatusCode}{(code is null ? string.Empty : $" ({code})")}.",
                null,
                response.StatusCode);
        }

        byte[] body = await ReadBoundedAsync(response.Content, maximumBytes, operation, limit.Token);
        return new HttpResult(response.Headers, body);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0)
        {
            metadata.Dispose();
            web.Dispose();
        }
    }

    /// <summary>The metadata servers (GCE, AWS IMDS, Azure IMDS) and loopback.</summary>
    internal static bool IsMetadataOrLoopback(Uri url) => url.IsLoopback || IsMetadataHost(url);

    /// <summary>The well-known metadata server names and addresses.</summary>
    internal static bool IsMetadataHost(Uri url) =>
        url.DnsSafeHost is "metadata.google.internal" or "169.254.169.254" or "fd00:ec2::254";

    internal static async Task<byte[]> ReadBoundedAsync(
        HttpContent content,
        int maximumBytes,
        string operation,
        CancellationToken cancellationToken) =>
        await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(content, maximumBytes, cancellationToken)
            ?? throw new InvalidOperationException($"{operation}: response exceeds {maximumBytes} bytes.");

    private static async Task<string?> TryReadErrorCodeAsync(
        HttpContent content,
        int maximumBytes,
        CancellationToken requestToken,
        CancellationToken callerToken)
    {
        byte[]? errorBody = null;
        try
        {
            errorBody = await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(
                content,
                maximumBytes,
                requestToken);
            return errorBody is null ? null : ErrorCode(errorBody);
        }
        catch (Exception exception) when (exception is IOException or HttpRequestException or OperationCanceledException)
        {
            callerToken.ThrowIfCancellationRequested();
            return null;
        }
        finally
        {
            if (errorBody is not null)
            {
                CryptographicOperations.ZeroMemory(errorBody);
            }
        }
    }

    /// <summary>The RFC 6749 <c>error</c> code only, when it is a short token.</summary>
    private static string? ErrorCode(byte[] body)
    {
        try
        {
            ReadOnlyMemory<byte> payload = body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF
                ? body.AsMemory(3)
                : body;
            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { MaxDepth = 8, AllowDuplicateProperties = false });
            JsonElement root = document.RootElement;
            JsonElement error = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("error", out JsonElement value)
                ? value
                : default;
            // Google APIs nest {"error":{"status":"PERMISSION_DENIED"}}; OAuth uses {"error":"invalid_grant"}.
            string? code = error.ValueKind switch
            {
                JsonValueKind.String => error.GetString(),
                JsonValueKind.Object when error.TryGetProperty("status", out JsonElement status)
                    && status.ValueKind == JsonValueKind.String => status.GetString(),
                _ => null
            };
            return code is not null && ErrorCodePattern().IsMatch(code) ? code : null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    [GeneratedRegex(@"^[A-Za-z_]{1,64}\z")]
    private static partial Regex ErrorCodePattern();
}

internal sealed record HttpResult(System.Net.Http.Headers.HttpResponseHeaders Headers, byte[] Body);
