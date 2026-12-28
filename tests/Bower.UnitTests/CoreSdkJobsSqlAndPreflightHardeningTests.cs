using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Core;
using Bower.Dcr;
using Bower.Jobs;
using Bower.Sdk;
using Bower.Source.SqlServer;
using Microsoft.Extensions.DependencyInjection;

namespace Bower.UnitTests;

public sealed class CoreSdkJobsSqlAndPreflightHardeningTests
{
    [Fact]
    public void ProducerAuthorization_RejectsSurrogatesAndDuplicateKeys()
    {
        const string validJson = """[{"producer":"svc-a","application":{"name":"payroll","environment":"prod"}}]""";
        ProducerAuthorization auth = ProducerAuthorization.FromJson(validJson);
        Assert.Equal(1, auth.ScopeCount);

        using JsonDocument candidate = JsonDocument.Parse("""{"application":{"name":"payroll","environment":"prod"}}""");
        Assert.True(auth.IsAuthorized("svc-a", candidate.RootElement));
        Assert.False(auth.IsAuthorized("svc-b", candidate.RootElement));

        // Raw lone surrogates and duplicate keys fail closed.
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(
            """[{"producer":"svc-a","application":{"name":"pay\uD800roll","environment":"prod"}}]""".Replace("\\uD800", "\uD800", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(
            """[{"producer":"svc-a","producer":"svc-b","application":{"name":"payroll","environment":"prod"}}]"""));
    }

    [Fact]
    public void SecurityEventProcessor_ArchiveReplayOrigin_EnforcesBomExactLimitAndRejectsDuplicateKeys()
    {
        const string replayPrefix = """{"labels":{"bowerReplay":"archive","bowerReplayCollectorId":"collector-origin"},"pad":""";
        int paddingChars = RedactedEventIdentity.MaximumDocumentBytes - Encoding.UTF8.GetByteCount(replayPrefix) - 3;
        string exactReplay = replayPrefix + "\"" + new string('x', paddingChars) + "\"}";
        Assert.Equal(RedactedEventIdentity.MaximumDocumentBytes, Encoding.UTF8.GetByteCount(exactReplay));

        // Leading BOM must not push an exact-1-MiB archive replay over the cap and skip the collector mismatch check.
        Assert.Equal("collector-origin", SecurityEventProcessor.ArchiveReplayOrigin("\uFEFF" + exactReplay));

        // Duplicate keys in labels fail closed (returns null rather than ambiguous last-wins).
        const string dupReplay = """{"labels":{"bowerReplay":"archive","bowerReplayCollectorId":"origin-a","bowerReplayCollectorId":"origin-b"}}""";
        Assert.Null(SecurityEventProcessor.ArchiveReplayOrigin(dupReplay));
    }

    [Fact]
    public void SqlServerSource_RejectsSurrogateSourceIdAndAllowsExactLimitBomCursor()
    {
        SqlServerSourceOptions baseOptions = new()
        {
            SourceId = "sql-audit-01",
            ConnectionString = "Server=127.0.0.1;Database=Audit;ApplicationIntent=ReadOnly;",
            Table = "SecurityAudit"
        };
        baseOptions.Validate();

        Assert.Throws<ArgumentException>(() => (baseOptions with { SourceId = "sql-\uD800" }).Validate());

        SqlServerSourceAdapter adapter = new(baseOptions, new StubCursorStore());
        const string validCursor = """{"schemaVersion":3,"kind":0,"sequence":42,"eventTime":"2026-12-27T00:00:00Z"}""";
        int pad = (16 * 1024) - Encoding.UTF8.GetByteCount(validCursor);
        string exactBomCursor = "\uFEFF" + validCursor + new string(' ', pad);
        SqlServerSourceCursor parsed = adapter.DeserializeCursor(exactBomCursor);
        Assert.Equal(42, parsed.Sequence);

        Assert.Throws<InvalidSourceCursorException>(() => adapter.DeserializeCursor(exactBomCursor + " "));

        // BuildBatch must not throw ArgumentOutOfRangeException when clock is near DateTimeOffset.MinValue and CommitSettleDelay > 0.
        SqlServerSourceAdapter minClockAdapter = new(
            baseOptions with { CommitSettleDelay = TimeSpan.FromSeconds(5) },
            new StubCursorStore(),
            new MinClockProvider());
        SqlServerPollBatch batch = minClockAdapter.BuildBatch(
            [new SqlServerAuditRow { Sequence = 1, EventTime = DateTimeOffset.MinValue }],
            SqlServerSourceCursor.Initial(baseOptions),
            0);
        Assert.Single(batch.Records);
    }

    private sealed class MinClockProvider : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.MinValue;
    }

    [Fact]
    public void SdkOptions_JobsAndIngestionPreflight_RejectUnpairedSurrogates()
    {
        // BowerOptions rejects unpaired UTF-16 surrogates in application metadata and endpoint.
        Assert.Throws<ArgumentException>(() => new ServiceCollection().AddBower(options =>
        {
            options.Application.Name = "app-\uD800";
            options.Application.Environment = "prod";
        }));

        Assert.Throws<ArgumentException>(() => new ServiceCollection().AddBower(options =>
        {
            options.Application.Name = "app";
            options.Application.Environment = "prod";
            options.LocalCollector.Endpoint = "https://collector.example.test/\uD800";
        }));

        // BackgroundJobs rejects unpaired UTF-16 surrogates in server name and job id.
        ServiceCollection services = new();
        Assert.Throws<ArgumentException>(() => services.AddBowerBackgroundJobs("srv-\uD800"));

        RecurringJobRegistry registry = new();
        Assert.Throws<ArgumentException>(() => registry.AddOrUpdate<object>("job-\uD800", (_, _) => Task.CompletedTask, Cron.Hourly()));

        // IngestionPreflight flags escaped lone surrogates in string columns as type-mismatch.
        byte[] badStringColumn = Encoding.UTF8.GetBytes(
            """{"eventId":"evt-1","timeGenerated":"2026-12-27T00:00:00Z","eventType":"\uD800"}""");
        IReadOnlyList<PreflightIssue> issues = IngestionPreflight.Check(badStringColumn, SentinelSchema.Default);
        Assert.Contains(issues, issue => issue.Code == "type-mismatch" && issue.Field == "eventType");
    }

    private sealed class StubCursorStore : ISourceCursorStore
    {
        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken = default) =>
            Task.FromResult<SourceCursorSnapshot?>(null);

        public Task<bool> TryAdvanceAsync(string sourceId, long expectedVersion, string value, DateTimeOffset updatedAt, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }
}
