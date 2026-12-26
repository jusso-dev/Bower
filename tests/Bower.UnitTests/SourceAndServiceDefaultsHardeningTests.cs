using System.Net;
using System.Text;
using Bower.Abstractions;
using Bower.Source.MicrosoftCloud;
using Bower.Source.SqlServer;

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
