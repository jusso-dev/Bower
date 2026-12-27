using System.IO.Compression;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Xml;
using System.Xml.Linq;
using Bower.DevSinks;
using Bower.ServiceDefaults;

// Local stand-in destinations for the Aspire harness (src/Bower.AppHost). Development only:
// an NDJSON HTTP endpoint for BOWER_OUTPUT=http, a Unix datagram socket for
// BOWER_OUTPUT=ama-syslog, and a read-only view of the S3 emulator bucket. Never deployed.
WebApplicationBuilder builder = WebApplication.CreateSlimBuilder(args);
builder.AddBowerServiceDefaults();
builder.Services.ConfigureHttpJsonOptions(options =>
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, DevSinkJsonContext.Default));
builder.Services.AddSingleton<DevSinkStore>();
builder.Services.AddHttpClient("s3", client =>
{
    client.Timeout = TimeSpan.FromSeconds(30);
    client.MaxResponseContentBufferSize = S3ListPage.MaximumDecodedBytes;
}).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    UseCookies = false,
    ConnectTimeout = TimeSpan.FromSeconds(10)
});
builder.Services.AddHostedService<SyslogSocketListener>();

WebApplication app = builder.Build();
DevSinkStore store = app.Services.GetRequiredService<DevSinkStore>();
string? httpToken = app.Configuration["DEVSINKS_HTTP_TOKEN"];

app.MapGet("/health", () => Results.Text("healthy"));

// BOWER_OUTPUT=http with BOWER_HTTP_FORMAT=ndjson: one envelope per line, bearer token.
app.MapPost("/ndjson", async (HttpRequest request, CancellationToken cancellationToken) =>
{
    if (string.IsNullOrEmpty(httpToken)
        || request.Headers.Authorization.Count != 1
        || !S3ListPage.IsAuthorizedBearer(request.Headers.Authorization[0], httpToken))
    {
        return Results.StatusCode(StatusCodes.Status401Unauthorized);
    }

    if (request.ContentLength is > S3ListPage.MaximumDecodedBytes)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    bool gzip = request.Headers.ContentEncoding.ToString().Contains("gzip", StringComparison.OrdinalIgnoreCase);
    List<string> lines;
    try
    {
        lines = await S3ListPage.ReadLinesFromStreamAsync(request.Body, gzip, cancellationToken);
    }
    catch (InvalidDataException)
    {
        return Results.StatusCode(StatusCodes.Status400BadRequest);
    }

    foreach (string line in lines)
    {
        store.Add("http", DevSinkStore.ReadEventId(Encoding.UTF8.GetBytes(line)), line);
    }

    return Results.Ok();
});

app.MapGet("/api/summary", () => store.Summary());
app.MapGet("/api/{sink}", (string sink) => store.Records(sink));
app.MapGet("/api/events/{eventId}", (string eventId) =>
    store.Contains(eventId) ? Results.Ok() : Results.NotFound());

// Pulls every object from the S3 emulator bucket into the "s3" sink (S3Mock serves
// unauthenticated reads). Idempotent: an object is marked read only after all its records
// were stored, and refreshes run one at a time.
HashSet<string> readKeys = new(StringComparer.Ordinal);
SemaphoreSlim refreshGate = new(1, 1);
app.MapPost("/api/s3/refresh", async (IHttpClientFactory clients, CancellationToken cancellationToken) =>
{
    string? endpoint = app.Configuration["DEVSINKS_S3_ENDPOINT"];
    string? bucket = app.Configuration["DEVSINKS_S3_BUCKET"];
    if (string.IsNullOrEmpty(endpoint) || string.IsNullOrEmpty(bucket))
    {
        return Results.Problem("DEVSINKS_S3_ENDPOINT and DEVSINKS_S3_BUCKET are not set.");
    }

    await refreshGate.WaitAsync(cancellationToken);
    try
    {
        HttpClient client = clients.CreateClient("s3");
        Uri bucketUri = new(new Uri(endpoint.TrimEnd('/') + "/"), bucket + "/");
        int added = 0;
        string? continuation = null;
        do
        {
            string query = continuation is null ? "?list-type=2" : "?list-type=2&continuation-token=" + Uri.EscapeDataString(continuation);
            S3ListPage page = S3ListPage.Parse(await client.GetStringAsync(new Uri(bucketUri, query), cancellationToken));
            foreach (string key in page.Keys.Where(key => !readKeys.Contains(key)))
            {
                byte[] content = await client.GetByteArrayAsync(
                    new Uri(bucketUri, Uri.EscapeDataString(key).Replace("%2F", "/", StringComparison.Ordinal)), cancellationToken);
                // Decode the whole object before storing any record, so a corrupt object
                // stores nothing and stays retryable without duplicates.
                List<string> lines = await S3ListPage.ReadLinesAsync(content, cancellationToken);
                foreach (string line in lines)
                {
                    store.Add("s3", DevSinkStore.ReadEventId(Encoding.UTF8.GetBytes(line)), line);
                }

                added += lines.Count;
                readKeys.Add(key);
            }

            continuation = page.NextContinuationToken;
        }
        while (continuation is not null);

        return Results.Ok(new S3RefreshResponse(readKeys.Count, added));
    }
    finally
    {
        refreshGate.Release();
    }
});

app.Run();

/// <summary>Receives AmaSyslog datagrams on DEVSINKS_SYSLOG_SOCKET (Unix only).</summary>
internal sealed class SyslogSocketListener(DevSinkStore store, IConfiguration configuration, ILogger<SyslogSocketListener> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string? path = configuration["DEVSINKS_SYSLOG_SOCKET"];
        if (string.IsNullOrEmpty(path) || OperatingSystem.IsWindows())
        {
            return;
        }

        if (Path.GetDirectoryName(path) is { Length: > 0 } directory)
        {
            Directory.CreateDirectory(directory);
        }
        File.Delete(path);
        using Socket socket = new(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
        // Room for a burst of default-size (7680 byte) Bower frames.
        socket.ReceiveBufferSize = 1024 * 1024;
        socket.Bind(new UnixDomainSocketEndPoint(path));
        Log.Listening(logger, path);
        byte[] buffer = new byte[65536];
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                int received = await socket.ReceiveAsync(buffer, SocketFlags.None, stoppingToken);
                if (SyslogFrame.DecodeEnvelope(buffer.AsSpan(0, received)) is { } envelope)
                {
                    store.Add("syslog", DevSinkStore.ReadEventId(Encoding.UTF8.GetBytes(envelope)), envelope);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        finally
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }
}

internal static partial class Log
{
    [LoggerMessage(1, LogLevel.Information, "Syslog stand-in listening on {Path}")]
    public static partial void Listening(ILogger logger, string path);
}

/// <summary>One ListObjectsV2 page from the S3 emulator.</summary>
internal sealed record S3ListPage(IReadOnlyList<string> Keys, string? NextContinuationToken)
{
    private static readonly XNamespace Ns = "http://s3.amazonaws.com/doc/2006-03-01/";

    public static bool IsAuthorizedBearer(string? authorizationHeader, string expectedToken)
    {
        if (string.IsNullOrEmpty(authorizationHeader) || string.IsNullOrEmpty(expectedToken))
        {
            return false;
        }

        string expected = "Bearer " + expectedToken;
        byte[] actualHash = SHA256.HashData(Encoding.UTF8.GetBytes(authorizationHeader));
        byte[] expectedHash = SHA256.HashData(Encoding.UTF8.GetBytes(expected));
        return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
    }

    public static S3ListPage Parse(string xml)
    {
        if (string.IsNullOrWhiteSpace(xml) || xml.Length > MaximumDecodedBytes)
        {
            throw new InvalidDataException("Empty or oversized S3 listing.");
        }

        XmlReaderSettings settings = new()
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaximumDecodedBytes,
            MaxCharactersFromEntities = 1024
        };
        XElement root;
        try
        {
            using StringReader stringReader = new(xml);
            using XmlReader xmlReader = XmlReader.Create(stringReader, settings);
            root = XDocument.Load(xmlReader).Root ?? throw new InvalidDataException("Empty S3 listing.");
        }
        catch (XmlException exception)
        {
            throw new InvalidDataException("Invalid S3 listing XML.", exception);
        }

        bool truncated = string.Equals(root.Element(Ns + "IsTruncated")?.Value, "true", StringComparison.OrdinalIgnoreCase);
        string? next = root.Element(Ns + "NextContinuationToken")?.Value;
        return new S3ListPage(
            [.. root.Elements(Ns + "Contents").Select(item => item.Element(Ns + "Key")?.Value).OfType<string>()],
            truncated && !string.IsNullOrEmpty(next) ? next : null);
    }

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Largest decoded object read; Bower's S3 output caps objects at 64 MiB, the sink far lower.</summary>
    public const int MaximumDecodedBytes = 8 * 1024 * 1024;

    /// <summary>
    /// Non-empty NDJSON lines of an object, gunzipped when it starts with the gzip magic. Throws
    /// <see cref="InvalidDataException"/> before returning anything when the decoded object
    /// exceeds <see cref="MaximumDecodedBytes"/>, a line exceeds
    /// <see cref="DevSinkStore.MaximumRecordBytes"/> or is not valid UTF-8, or it holds more than
    /// <see cref="DevSinkStore.Capacity"/> lines.
    /// </summary>
    public static async Task<List<string>> ReadLinesAsync(byte[] content, CancellationToken cancellationToken)
    {
        bool gzip = content.Length > 2 && content[0] == 0x1f && content[1] == 0x8b;
        await using MemoryStream raw = new(content);
        return await ReadLinesFromStreamAsync(raw, gzip, cancellationToken);
    }

    public static async Task<List<string>> ReadLinesFromStreamAsync(
        Stream rawStream,
        bool gzip,
        CancellationToken cancellationToken)
    {
        Stream source = gzip
            ? new GZipStream(rawStream, CompressionMode.Decompress, leaveOpen: true)
            : rawStream;
        try
        {
            // Limits count UTF-8 bytes, as DevSinkStore does, so a record accepted here is stored.
            List<string> lines = [];
            long decoded = 0;
            byte[] buffer = new byte[4096];
            using MemoryStream current = new();
            int read;
            while ((read = await source.ReadAsync(buffer, cancellationToken)) > 0)
            {
                decoded += read;
                if (decoded > MaximumDecodedBytes)
                {
                    throw new InvalidDataException("Payload exceeds the dev sink decode limit.");
                }

                ReadOnlySpan<byte> chunk = buffer.AsSpan(0, read);
                while (!chunk.IsEmpty)
                {
                    int newline = chunk.IndexOf((byte)'\n');
                    ReadOnlySpan<byte> part = newline < 0 ? chunk : chunk[..newline];
                    if (current.Length + part.Length > DevSinkStore.MaximumRecordBytes + 1)
                    {
                        // +1 allows the CR of a CRLF line ending, trimmed in AddLine.
                        throw new InvalidDataException("Payload holds a record above the dev sink record limit.");
                    }

                    current.Write(part);
                    if (newline < 0)
                    {
                        break;
                    }

                    AddLine(lines, current);
                    chunk = chunk[(newline + 1)..];
                }
            }

            AddLine(lines, current);
            return lines;
        }
        finally
        {
            if (gzip)
            {
                await source.DisposeAsync();
            }
        }
    }

    private static void AddLine(List<string> lines, MemoryStream current)
    {
        ReadOnlySpan<byte> bytes = current.GetBuffer().AsSpan(0, (int)current.Length);
        if (!bytes.IsEmpty && bytes[^1] == (byte)'\r')
        {
            bytes = bytes[..^1];
        }

        if (bytes.Length > DevSinkStore.MaximumRecordBytes)
        {
            throw new InvalidDataException("S3 object holds a record above the dev sink record limit.");
        }

        string line;
        try
        {
            // Strict: replacement characters would make the stored record larger than these bytes.
            line = bytes.IsEmpty ? string.Empty : StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new InvalidDataException("S3 object holds a record that is not valid UTF-8.");
        }

        current.SetLength(0);
        if (line.Length == 0)
        {
            return;
        }

        if (lines.Count == DevSinkStore.Capacity)
        {
            throw new InvalidDataException("S3 object holds more records than the dev sink keeps.");
        }

        lines.Add(line);
    }
}

internal sealed record S3RefreshResponse(int Objects, int Added);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(DevSinkSummary))]
[JsonSerializable(typeof(IReadOnlyList<DevSinkRecord>))]
[JsonSerializable(typeof(S3RefreshResponse))]
internal sealed partial class DevSinkJsonContext : JsonSerializerContext;
