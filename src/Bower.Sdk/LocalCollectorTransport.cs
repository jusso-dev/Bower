using System.Net.Http.Headers;
using System.Net.Http.Json;
using Bower.Contracts;

namespace Bower.Sdk;

internal sealed class LocalCollectorTransport : IDisposable
{
    private const int MaximumDrainBytes = 64 * 1024;
    private readonly HttpClient client;
    private readonly string? ingestToken;

    public LocalCollectorTransport(LocalCollectorOptions options)
    {
        ingestToken = options.IngestToken;
        Uri baseAddress = new(EnsureTrailingSlash(options.Endpoint));
        SocketsHttpHandler handler = new()
        {
            // Never route cleartext loopback traffic (and IngestToken) through HTTP_PROXY.
            UseProxy = string.Equals(baseAddress.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase),
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };
        client = new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = baseAddress,
            Timeout = options.RequestTimeout
        };
    }

    public async Task SendAsync(
        SecurityEventEnvelope securityEvent,
        CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, "v1/events")
        {
            Content = JsonContent.Create(securityEvent, BowerJson.Envelope)
        };
        if (!string.IsNullOrEmpty(ingestToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ingestToken);
        }

        using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException("collector-http-failure", null, response.StatusCode);

        // Drain the small JSON response body so HTTP/1.1 returns the connection to the pool.
        await DrainBoundedAsync(response.Content, cancellationToken);
    }

    private static async Task DrainBoundedAsync(HttpContent content, CancellationToken cancellationToken)
    {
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
        client.Dispose();
    }

    private static string EnsureTrailingSlash(string value)
    {
        return value.EndsWith('/') ? value : $"{value}/";
    }
}
