using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Integrity;
using Bower.Packs;
using Bower.Source.MicrosoftCloud;

namespace Bower.UnitTests;

/// <summary>
/// Power Platform Microsoft cloud sources (#319): Dataverse audit (dataverse-audit),
/// Power Platform and Power Automate activity (power-platform-activity), and the signed
/// microsoft-power-platform pack. All fixtures are synthetic; no live tenant calls.
/// </summary>
public sealed class MicrosoftCloudPowerPlatformTests
{
    private const string Tenant = "a1b2c3d4-0000-4000-8000-00000000aaaa";
    private const string DataverseUrl = "https://contoso-prod.crm6.dynamics.com";
    private static readonly DateTimeOffset Now = new(2026, 11, 22, 10, 0, 0, TimeSpan.Zero);
    private static string PackSource => Path.Combine(AppContext.BaseDirectory, "packs", "microsoft-power-platform");

    [Fact]
    public void Pack_BuildsSignsAndPassesItsSamples()
    {
        using TemporaryDirectory directory = new();
        (string privateKey, string publicKey, _) = DetachedSigner.GenerateKeyPair();
        string archive = PackArchive.Build(PackSource, privateKey, directory.Path);
        LoadedPack pack = PackArchive.Load(archive, [publicKey]);

        IReadOnlyList<PackSampleResult> results = PackTester.Run(pack, PackArchive.TestPrivacyPolicy(pack.PrivacyProfileYaml));

        Assert.Equal("microsoft-power-platform", pack.Manifest.Id);
        Assert.Equal(2, pack.Policies.Count);
        Assert.Equal(2, pack.Parsers.Count);
        Assert.Equal(4, pack.Detections.Count);
        Assert.Null(pack.PrivacyProfileYaml);
        Assert.All(results, result => Assert.True(result.Passed, $"{result.Name}: {string.Join(" ", result.Problems)}"));
    }

    [Fact]
    public async Task DataverseAudit_PagesRecordsFiltersActionsNeverRequestsChangeDataAndDeduplicates()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FakeApi api = new();
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/api/data/v9.2/audits", StringComparison.Ordinal)
                && !req.RequestUri.Query.Contains("skiptoken", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("dataverse-audit-page1.json", Now));
        api.Respond(
            req => req.RequestUri!.Query.Contains("skiptoken=dv-page2", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("dataverse-audit-page2.json", Now));

        MicrosoftCloudSourceTests.MemorySink sink = new();
        FileTailSourceTests.MemoryCursors cursors = new();
        MicrosoftCloudSource source = Source(api, sink, cursors, Dataverse());

        MicrosoftCloudPollResult result = await source.PollOnceAsync("dv-prod", cancellation);

        Assert.False(result.Backpressure);
        Assert.Equal(2, sink.Records.Count);
        Assert.All(sink.Records, record => Assert.DoesNotContain("secret-business-row", record, StringComparison.Ordinal));
        using JsonDocument first = JsonDocument.Parse(sink.Records[0]);
        Assert.Equal("110", first.RootElement.GetProperty("actionCode").GetString());
        Assert.Equal("AuditDisabled", first.RootElement.GetProperty("actionName").GetString());
        Assert.Equal("contoso-prod.crm6.dynamics.com", first.RootElement.GetProperty("environmentHost").GetString());
        using JsonDocument second = JsonDocument.Parse(sink.Records[1]);
        Assert.Equal("57", second.RootElement.GetProperty("actionCode").GetString());
        Assert.Equal("AddPrivilegesToRole", second.RootElement.GetProperty("actionName").GetString());

        // Action 2 (row Update) in page 1 was not in the default allow-list: dropped as out of scope.
        MicrosoftCloudInputStatus status = Assert.Single(source.Snapshot());
        Assert.Equal(2, status.Pages);
        Assert.Equal(3, status.Items);
        Assert.Equal(1, status.OutOfScope);
        Assert.Equal(2, status.Queued);

        // Request checks: $select never asks for changedata, Prefer header is set, scope matches host.
        CapturedRequest firstReq = api.Requests[0];
        string query = Uri.UnescapeDataString(firstReq.Uri.Query);
        Assert.Contains("$select=" + DataverseAuditReader.Select, query, StringComparison.Ordinal);
        Assert.DoesNotContain("changedata", query, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("attributemask", query, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("$orderby=createdon asc", query, StringComparison.Ordinal);
        Assert.Contains("action eq 110", query, StringComparison.Ordinal);
        Assert.DoesNotContain("action eq 2 ", query, StringComparison.Ordinal);
        Assert.Equal("odata.maxpagesize=500", firstReq.PreferHeader);

        // Overlap re-read produces identical event IDs.
        FakeApi again = new();
        again.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/api/data/v9.2/audits", StringComparison.Ordinal)
                && !req.RequestUri.Query.Contains("skiptoken", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("dataverse-audit-page1.json", Now));
        again.Respond(
            req => req.RequestUri!.Query.Contains("skiptoken=dv-page2", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("dataverse-audit-page2.json", Now));
        MicrosoftCloudSourceTests.MemorySink secondSink = new();
        await Source(again, secondSink, new FileTailSourceTests.MemoryCursors(), Dataverse()).PollOnceAsync("dv-prod", cancellation);
        Assert.Equal(
            sink.Records.Select(Id),
            secondSink.Records.Select(Id));
    }

    [Fact]
    public async Task DataverseAudit_OffHostNextLinkIsRefusedBeforeCommit()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FakeApi api = new();
        api.Respond(
            _ => true,
            """{"value":[],"@odata.nextLink":"https://evil.example/api/data/v9.2/audits?$skiptoken=x"}""");
        MicrosoftCloudSource source = Source(api, new MicrosoftCloudSourceTests.MemorySink(), new FileTailSourceTests.MemoryCursors(), Dataverse());

        MicrosoftCloudException failure = await Assert.ThrowsAsync<MicrosoftCloudException>(
            () => source.PollOnceAsync("dv-prod", cancellation));

        Assert.Equal(MicrosoftCloudFailures.HostRefused, failure.Code);
    }

    [Fact]
    public async Task ActivityFeed_MissingSubscriptionReportsSubscriptionMissingWithoutRetryStorms()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FakeApi api = new();
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/list", StringComparison.Ordinal),
            """[{"contentType":"Audit.Exchange","status":"enabled"}]""");
        FileTailSourceTests.MemoryCursors cursors = new();
        MicrosoftCloudSource source = Source(api, new MicrosoftCloudSourceTests.MemorySink(), cursors, Activity(startSubscription: false));

        MicrosoftCloudException failure = await Assert.ThrowsAsync<MicrosoftCloudException>(
            () => source.PollOnceAsync("pp-activity", cancellation));

        Assert.Equal(MicrosoftCloudFailures.SubscriptionMissing, failure.Code);
        MicrosoftCloudInputStatus status = Assert.Single(source.Snapshot());
        Assert.Equal("subscription-missing", status.State);
        Assert.Equal(0, status.Retries);
        Assert.Single(api.Requests);
    }

    [Fact]
    public async Task ActivityFeed_StartSubscriptionStartsAuditGeneralAndDropsOutOfScopeWorkloads()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FakeApi api = new();
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/list", StringComparison.Ordinal),
            "[]");
        api.Respond(
            req => req.Method == HttpMethod.Post && req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/start", StringComparison.Ordinal),
            """{"contentType":"Audit.General","status":"enabled"}""");
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/content", StringComparison.Ordinal),
            """[{"contentType":"Audit.General","contentId":"b1","contentUri":"https://manage.office.com/api/v1.0/a1b2c3d4-0000-4000-8000-00000000aaaa/activity/feed/audit/blob1"}]""");
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/audit/blob1", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("power-platform-blob1.json", Now));

        MicrosoftCloudSourceTests.MemorySink sink = new();
        FileTailSourceTests.MemoryCursors cursors = new();
        MicrosoftCloudSource source = Source(api, sink, cursors, Activity(startSubscription: true));

        await source.PollOnceAsync("pp-activity", cancellation);

        // Exchange RecordType 1 dropped in memory; only 187 and 30 reached the sink.
        Assert.Equal(2, sink.Records.Count);
        Assert.All(sink.Records, record => Assert.DoesNotContain("exchange.user", record, StringComparison.Ordinal));
        MicrosoftCloudInputStatus status = Assert.Single(source.Snapshot());
        Assert.Equal(3, status.Items);
        Assert.Equal(1, status.OutOfScope);
        Assert.Equal(2, status.Queued);
        Assert.Contains(api.Requests, req => req.Method == HttpMethod.Post && req.Uri.AbsolutePath.EndsWith("/subscriptions/start", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ActivityFeed_ResumesMidContentBlobAndMidListingAfterRestart()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FakeApi api = new();
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/list", StringComparison.Ordinal),
            """[{"contentType":"Audit.General","status":"enabled"}]""");
        // Listing page 1 points to blob1 and has NextPageUri -> listing page 2.
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/content", StringComparison.Ordinal)
                && !req.RequestUri.Query.Contains("nextPage=2", StringComparison.Ordinal),
            """[{"contentType":"Audit.General","contentId":"b1","contentUri":"https://manage.office.com/api/v1.0/a1b2c3d4-0000-4000-8000-00000000aaaa/activity/feed/audit/blob1"}]""",
            nextPageUri: "https://manage.office.com/api/v1.0/a1b2c3d4-0000-4000-8000-00000000aaaa/activity/feed/subscriptions/content?contentType=Audit.General&nextPage=2");
        // Listing page 2 points to blob2.
        api.Respond(
            req => req.RequestUri!.Query.Contains("nextPage=2", StringComparison.Ordinal),
            """[{"contentType":"Audit.General","contentId":"b2","contentUri":"https://manage.office.com/api/v1.0/a1b2c3d4-0000-4000-8000-00000000aaaa/activity/feed/audit/blob2"}]""");
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/audit/blob1", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("power-platform-blob1.json", Now));
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/audit/blob2", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("power-platform-blob2.json", Now));

        FileTailSourceTests.MemoryCursors cursors = new();
        MicrosoftCloudSourceTests.MemorySink sink = new();

        // Poll 1 with maxRecordsPerPoll = 1: stops mid-blob1 after record 0!
        MicrosoftCloudSource first = Source(api, sink, cursors, Activity(maxRecordsPerPoll: 1));
        MicrosoftCloudPollResult poll1 = await first.PollOnceAsync("pp-activity", cancellation);
        Assert.True(poll1.More);
        Assert.Single(sink.Records);
        MicrosoftCloudCursor midBlob = MicrosoftCloudCursor.Deserialize(cursors.Value("mscloud:pp-activity")!, MicrosoftCloudKinds.PowerPlatformActivity)!;
        Assert.NotNull(midBlob.PendingBlobs);
        Assert.Equal(1, midBlob.BlobOffset);
        Assert.Contains("nextPage=2", midBlob.Page, StringComparison.Ordinal);

        // Simulated restart 1: resumes blob1 at offset 1, finishes blob1, stops with nextPage=2 pending!
        MicrosoftCloudSource second = Source(api, sink, cursors, Activity(maxRecordsPerPoll: 1));
        MicrosoftCloudPollResult poll2 = await second.PollOnceAsync("pp-activity", cancellation);
        Assert.True(poll2.More);
        Assert.Equal(2, sink.Records.Count);
        MicrosoftCloudCursor midListing = MicrosoftCloudCursor.Deserialize(cursors.Value("mscloud:pp-activity")!, MicrosoftCloudKinds.PowerPlatformActivity)!;
        Assert.Null(midListing.PendingBlobs);
        Assert.Contains("nextPage=2", midListing.Page, StringComparison.Ordinal);

        // Simulated restart 2: resumes listing page 2, reads blob2, drops SharePoint RecordType 15, closes window!
        MicrosoftCloudSource third = Source(api, sink, cursors, Activity(maxRecordsPerPoll: 10));
        MicrosoftCloudPollResult poll3 = await third.PollOnceAsync("pp-activity", cancellation);
        Assert.False(poll3.Backpressure);
        Assert.Equal(3, sink.Records.Count);
        Assert.All(sink.Records, record => Assert.DoesNotContain("sharepoint.user", record, StringComparison.Ordinal));
        MicrosoftCloudCursor closed = MicrosoftCloudCursor.Deserialize(cursors.Value("mscloud:pp-activity")!, MicrosoftCloudKinds.PowerPlatformActivity)!;
        Assert.Equal(Now - TimeSpan.FromSeconds(300), closed.Committed);
        Assert.Null(closed.PendingBlobs);
        Assert.Null(closed.Page);
    }

    [Fact]
    public async Task ActivityFeed_OffHostContentUriIsRefused()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FakeApi api = new();
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/list", StringComparison.Ordinal),
            """[{"contentType":"Audit.General","status":"enabled"}]""");
        api.Respond(
            req => req.RequestUri!.AbsolutePath.EndsWith("/subscriptions/content", StringComparison.Ordinal),
            """[{"contentType":"Audit.General","contentId":"b1","contentUri":"https://evil.example/audit/blob1"}]""");
        MicrosoftCloudSource source = Source(api, new MicrosoftCloudSourceTests.MemorySink(), new FileTailSourceTests.MemoryCursors(), Activity());

        MicrosoftCloudException failure = await Assert.ThrowsAsync<MicrosoftCloudException>(
            () => source.PollOnceAsync("pp-activity", cancellation));

        Assert.Equal(MicrosoftCloudFailures.HostRefused, failure.Code);
    }

    [Theory]
    [InlineData("http://contoso-prod.crm6.dynamics.com")]
    [InlineData("https://evil.example")]
    [InlineData("https://contoso-prod.crm6.dynamics.com/api/data")]
    [InlineData("https://contoso-prod.crm6.dynamics.com:8443")]
    public void Configuration_RefusesInvalidDataverseEnvironmentUrl(string url)
    {
        string json = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "MicrosoftCloudSource",
          "inputs": [
            {
              "id": "dv-prod",
              "sourceKind": "dataverse-audit",
              "tenantId": "{{Tenant}}",
              "environmentUrl": "{{url}}",
              "route": { "pack": "microsoft-power-platform", "parser": 0 }
            }
          ]
        }
        """;

        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(json));
    }

    [Fact]
    public void Configuration_RefusesRowCrudWithoutAuditTablesAndNonPowerPlatformRecordTypes()
    {
        string rowCrudWithoutTables = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "MicrosoftCloudSource",
          "inputs": [
            {
              "id": "dv-prod",
              "sourceKind": "dataverse-audit",
              "tenantId": "{{Tenant}}",
              "environmentUrl": "{{DataverseUrl}}",
              "auditActions": [1, 2, 3],
              "route": { "pack": "microsoft-power-platform", "parser": 0 }
            }
          ]
        }
        """;
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(rowCrudWithoutTables));

        string ualRecordType = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "MicrosoftCloudSource",
          "inputs": [
            {
              "id": "pp-activity",
              "sourceKind": "power-platform-activity",
              "tenantId": "{{Tenant}}",
              "recordTypes": [1, 256],
              "route": { "pack": "microsoft-power-platform", "parser": 1 }
            }
          ]
        }
        """;
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(ualRecordType));
    }

    private static MicrosoftCloudInputOptions Dataverse() =>
        new("dv-prod", MicrosoftCloudKinds.DataverseAudit, Tenant, new MicrosoftCloudRoute("microsoft-power-platform", 0),
            EnvironmentUrl: DataverseUrl);

    private static MicrosoftCloudInputOptions Activity(bool startSubscription = false, int maxRecordsPerPoll = 1_000) =>
        new("pp-activity", MicrosoftCloudKinds.PowerPlatformActivity, Tenant, new MicrosoftCloudRoute("microsoft-power-platform", 1),
            MaxRecordsPerPoll: maxRecordsPerPoll, StartSubscription: startSubscription);

    private static MicrosoftCloudSource Source(
        FakeApi api,
        IMicrosoftCloudSink sink,
        ISourceCursorStore cursors,
        MicrosoftCloudInputOptions input)
    {
        FakeClock clock = new(Now);
        MicrosoftCloudHttp http = new(new HttpClient(api), new MicrosoftCloudSourceTests.FakeTokens(), clock, () => 0.0);
        return new MicrosoftCloudSource(MicrosoftCloudSourceTests.Configuration(input), sink, cursors, http, clock);
    }

    private static string Id(string record)
    {
        using JsonDocument document = JsonDocument.Parse(record);
        return document.RootElement.GetProperty("id").GetString()!;
    }

    private sealed record CapturedRequest(HttpMethod Method, Uri Uri, string? PreferHeader);

    private sealed class FakeApi : HttpMessageHandler
    {
        private readonly List<Rule> rules = [];

        public ConcurrentQueue<CapturedRequest> RequestLog { get; } = new();

        public List<CapturedRequest> Requests => [.. RequestLog];

        public void Respond(
            Func<HttpRequestMessage, bool> match,
            string body,
            HttpStatusCode status = HttpStatusCode.OK,
            string? nextPageUri = null)
        {
            lock (rules)
            {
                rules.Insert(0, new Rule(match, body, status, nextPageUri));
            }
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            string? prefer = request.Headers.TryGetValues("Prefer", out IEnumerable<string>? values)
                ? values.FirstOrDefault()
                : null;
            RequestLog.Enqueue(new CapturedRequest(request.Method, request.RequestUri!, prefer));
            Rule rule;
            lock (rules)
            {
                rule = rules.FirstOrDefault(item => item.Match(request))
                    ?? throw new InvalidOperationException($"No fake response for {request.Method} {request.RequestUri}");
            }

            HttpResponseMessage response = new(rule.Status)
            {
                Content = new StringContent(rule.Body, Encoding.UTF8, "application/json")
            };
            if (rule.NextPageUri is not null)
            {
                response.Headers.TryAddWithoutValidation("NextPageUri", rule.NextPageUri);
            }

            return Task.FromResult(response);
        }

        private sealed record Rule(Func<HttpRequestMessage, bool> Match, string Body, HttpStatusCode Status, string? NextPageUri);
    }
}
