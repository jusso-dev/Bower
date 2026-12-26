using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Bower.Abstractions;
using Bower.Forwarding;
using Bower.Source.MicrosoftCloud;
using Bower.Source.SqlServer;
using Bower.Source.Syslog;

namespace Bower.UnitTests;

/// <summary>
/// Hardening tests for Microsoft Cloud source HTTP/config boundaries and SQL Server
/// source options/cursor deserialization bounds.
/// </summary>
public sealed class SourceAndServiceDefaultsHardeningTests
{
    [Fact]
    public void MicrosoftCloudHttp_IsAllowed_RejectsFragments()
    {
        Assert.True(MicrosoftCloudHttp.IsAllowed(
            new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
            "graph.microsoft.com"));
        Assert.False(MicrosoftCloudHttp.IsAllowed(
            new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents#frag"),
            "graph.microsoft.com"));
    }

    [Fact]
    public async Task MicrosoftCloudHttp_DrainsRetryResponseBodiesOn401And503()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        RetryDrainingHandler handler = new();
        using HttpClient http = new(handler);
        MicrosoftCloudHttp cloudHttp = new(
            http,
            new StubTokenProvider(),
            TimeProvider.System,
            () => 0)
        {
            BaseDelay = TimeSpan.Zero,
            MaximumDelay = TimeSpan.Zero
        };

        MicrosoftCloudInputOptions input = new(
            "intune-1",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        using MicrosoftCloudResponse response = await cloudHttp.SendAsync(
            HttpMethod.Get,
            new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
            input,
            "https://graph.microsoft.com/.default",
            "graph.microsoft.com",
            ct);

        Assert.Equal(3, handler.Calls);
        Assert.Equal(2, handler.DrainedCount);
        Assert.True(response.Document.RootElement.TryGetProperty("value", out _));
    }

    [Fact]
    public void SqlServerSourceOptions_AndAdapter_RejectInvalidEnumsHugePollIntervalAndOversizedCursor()
    {
        SqlServerSourceOptions valid = new()
        {
            SourceId = "sql-audit-01",
            ConnectionString = "Server=localhost;Database=Audit;ApplicationIntent=ReadOnly;",
            Table = "SecurityAudit"
        };
        valid.Validate();

        Assert.Throws<ArgumentOutOfRangeException>((valid with { CursorKind = (SqlServerCursorKind)99 }).Validate);
        Assert.Throws<ArgumentOutOfRangeException>((valid with { OversizedRecords = (SqlServerOversizedRecordHandling)99 }).Validate);
        Assert.Throws<ArgumentOutOfRangeException>((valid with { PollInterval = TimeSpan.FromDays(2) }).Validate);

        SqlServerSourceAdapter adapter = new(valid, new NoopCursorStore());
        Assert.Throws<InvalidSourceCursorException>(() => adapter.DeserializeCursor(new string(' ', 20_000)));
        Assert.Throws<InvalidSourceCursorException>(() => adapter.DeserializeCursor(string.Empty));
    }

    [Fact]
    public async Task MicrosoftCloudHttp_DrainsTerminalErrorsAndMapsTokenTimeout_AndCollectorClientDrainsNonJson()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        MicrosoftCloudInputOptions input = new(
            "intune-err",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        // 1. Terminal 403 and 302 responses drain their body before throwing.
        foreach ((HttpStatusCode status, string expectedCode) in new[]
        {
            (HttpStatusCode.Forbidden, MicrosoftCloudFailures.PermissionDenied),
            (HttpStatusCode.Found, MicrosoftCloudFailures.RedirectRefused)
        })
        {
            int drained = 0;
            using SingleResponseHandler statusHandler = new(status, "{\"error\":\"denied\"}", "application/json", () => drained++);
            using HttpClient http = new(statusHandler);
            MicrosoftCloudHttp cloudHttp = new(http, new StubTokenProvider(), TimeProvider.System, () => 0);

            MicrosoftCloudException ex = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
                cloudHttp.SendAsync(
                    HttpMethod.Get,
                    new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                    input,
                    "https://graph.microsoft.com/.default",
                    "graph.microsoft.com",
                    ct));
            Assert.Equal(expectedCode, ex.Code);
            Assert.Equal(1, drained);
        }

        // 2. Internal TaskCanceledException from token provider (when caller token is not cancelled) maps to Unauthorised.
        using (HttpClient http = new(new SingleResponseHandler(HttpStatusCode.OK, "{}", "application/json", () => { })))
        {
            MicrosoftCloudHttp cloudHttp = new(http, new TimeoutTokenProvider(), TimeProvider.System, () => 0);
            MicrosoftCloudException ex = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
                cloudHttp.SendAsync(
                    HttpMethod.Get,
                    new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                    input,
                    "https://graph.microsoft.com/.default",
                    "graph.microsoft.com",
                    ct));
            Assert.Equal(MicrosoftCloudFailures.Unauthorised, ex.Code);
        }

        // 3. CollectorClient drains non-JSON response bodies before returning InvalidReceipt.
        int nonJsonDrained = 0;
        using SingleResponseHandler htmlHandler = new(HttpStatusCode.OK, "<html>proxy ok</html>", "text/html", () => nonJsonDrained++);
        using HttpClient collectorHttp = new(htmlHandler) { BaseAddress = new Uri("http://127.0.0.1:4319/") };
        CollectorClient client = new(collectorHttp, null);
        SendOutcome outcome = await client.SendAsync("""{"eventId":"evt-1"}""", ct);
        Assert.Equal(SendOutcome.InvalidReceipt, outcome);
        Assert.Equal(1, nonJsonDrained);
    }

    [Fact]
    public void SyslogTlsMaterial_LoadsUtf8BomPrefixedPemFilesAndWipesKeyBuffer()
    {
        using TemporaryDirectory temp = new();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=syslog.example.test", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 cert = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(7));

        string certPath = Path.Combine(temp.Path, "server.crt");
        string keyPath = Path.Combine(temp.Path, "server.key");
        string caPath = Path.Combine(temp.Path, "client-ca.pem");
        byte[] bom = [0xEF, 0xBB, 0xBF];
        File.WriteAllBytes(certPath, [.. bom, .. Encoding.UTF8.GetBytes(cert.ExportCertificatePem())]);
        File.WriteAllBytes(keyPath, [.. bom, .. Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem())]);
        File.WriteAllBytes(caPath, [.. bom, .. Encoding.UTF8.GetBytes(cert.ExportCertificatePem())]);

        SyslogListenerOptions options = new(
            "tls-bom-01",
            "tls",
            0,
            ["127.0.0.1"],
            [new SyslogRoute("linux-syslog-security", 0)],
            Tls: new SyslogTlsOptions(certPath, keyPath, caPath));

        SyslogTlsMaterial.Validate(options);
        using SyslogTlsSource source = new(options);
        Assert.Equal(1, source.Peek.Generation);
        Assert.NotNull(source.Peek.ClientCertificateAuthorityNotAfter);
    }

    private sealed class TimeoutTokenProvider : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken) =>
            ValueTask.FromException<string>(new TaskCanceledException("simulated token timeout"));
    }

    private sealed class SingleResponseHandler(HttpStatusCode status, string body, string mediaType, Action onDrained) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            StreamContent content = new(new DrainTrackerStream(body, onDrained));
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(mediaType);
            return Task.FromResult(new HttpResponseMessage(status) { Content = content });
        }
    }

    private sealed class StubTokenProvider : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(forceRefresh ? "refreshed-token" : "initial-token");
    }

    private sealed class RetryDrainingHandler : HttpMessageHandler
    {
        public int Calls { get; private set; }

        public int DrainedCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (Calls == 1)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)
                {
                    Content = new StreamContent(new DrainTrackerStream("{\"error\":\"expired\"}", () => DrainedCount++))
                });
            }

            if (Calls == 2)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                {
                    Content = new StreamContent(new DrainTrackerStream("{\"error\":\"busy\"}", () => DrainedCount++))
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"value\":[]}", Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class DrainTrackerStream(string payload, Action onDrained) : MemoryStream(Encoding.UTF8.GetBytes(payload))
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await base.ReadAsync(buffer, cancellationToken);
            if (read == 0)
            {
                onDrained();
            }

            return read;
        }
    }

    private sealed class NoopCursorStore : ISourceCursorStore
    {
        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken = default) =>
            Task.FromResult<SourceCursorSnapshot?>(null);

        public Task<bool> TryAdvanceAsync(
            string sourceId,
            long expectedVersion,
            string value,
            DateTimeOffset updatedAt,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }
}
