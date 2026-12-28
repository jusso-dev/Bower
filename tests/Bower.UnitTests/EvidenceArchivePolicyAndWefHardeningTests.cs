using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Azure.Core;
using Bower.Abstractions;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

public sealed class EvidenceArchivePolicyAndWefHardeningTests
{
    [Fact]
    public async Task LogAnalyticsQueryClient_PreservesHttpStatusOnStalledErrorBodyAndRejectsControlCharErrorCode()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        using HttpClient stalledForbidden = new(new StalledStatusHandler(HttpStatusCode.Forbidden))
        {
            Timeout = TimeSpan.FromMilliseconds(150)
        };
        LogAnalyticsQueryClient forbiddenClient = new(stalledForbidden, new StaticTokenCredential());
        QueryRows forbiddenRows = await forbiddenClient.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellation);
        Assert.Equal("http-403", forbiddenRows.Error);
        Assert.Empty(forbiddenRows.Rows);

        using HttpClient badCodeHttp = new(new StaticStatusHandler(
            HttpStatusCode.BadRequest,
            """{"error":{"code":"Invalid\r\nQuery"}}"""));
        LogAnalyticsQueryClient badCodeClient = new(badCodeHttp, new StaticTokenCredential());
        QueryRows badCodeRows = await badCodeClient.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellation);
        Assert.Equal("http-400", badCodeRows.Error);
    }

    [Fact]
    public async Task HttpCanarySender_AndEvidenceRunner_PreserveNon2xxStatusOnStalledErrorBodyAndParseBom()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        using HttpClient stalledUnauthorized = new(new StalledStatusHandler(HttpStatusCode.Unauthorized))
        {
            Timeout = TimeSpan.FromMilliseconds(150)
        };
        HttpCanarySender sender = new(stalledUnauthorized);
        (int status, JsonObject? body) = await sender.SendAsync(
            new Uri("https://collector.example.test/"),
            "valid-token",
            "{}",
            cancellation);
        Assert.Equal(401, status);
        Assert.Null(body);

        EvidenceRunner runner = new(sender, query: null, arm: null, new FakeClock(TestEvents.Now));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            ApplicationName = "app\r\nname"
        }, cancellation));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            Environment = "prod\0env"
        }, cancellation));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            WorkspaceId = "ws\n1"
        }, cancellation));

        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        EvidenceBundle simulated = new(
            EvidenceBundle.CurrentSchema,
            EvidenceModes.Simulated,
            TestEvents.Now,
            "bower",
            new CanaryRecord("ev-1", TestEvents.Now, "collector.example.test", 202, "Accept", "BWR-POL-1"),
            new ArrivalRecord(false, null, "BowerSecurity_CL", null, 0, null, null, null, null, null),
            null,
            null,
            [],
            ["SIMULATED"]);
        SignedEvidence signed = EvidenceRunner.Sign(simulated, privatePem);
        string signedJson = JsonSerializer.Serialize(signed);
        SignedEvidence parsedFromBom = EvidenceRunner.Parse("\uFEFF" + signedJson);
        Assert.True(EvidenceRunner.Verify(parsedFromBom, [publicPem]));
        Assert.Equal(EvidenceModes.Simulated, EvidenceRunner.ModeOf(parsedFromBom));
    }

    [Fact]
    public void AirGappedBundle_RejectsControlCharsInManifestIdentity()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, _, _) = DetachedSigner.GenerateKeyPair();
        AirGappedBundleManifest badBundleId = new(
            AirGappedBundleManifest.CurrentKind, "bad\r\nid", "site-1", "host-1", "env",
            "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
            1, 1, "sha256:h", 1, 0, 0, string.Empty, false, "2026-12-27T00:00:00Z");

        Assert.Throws<ArgumentException>(() => AirGappedBundle.Create(
            Path.Combine(directory.Path, "bad.bowerbundle"),
            badBundleId,
            ["""{"eventId":"e1"}"""],
            privatePem));

        Assert.Throws<ArgumentException>(() => AirGappedBundle.ReadEncryptionKeyFile("key\r\n.bin"));
        Assert.Throws<ArgumentException>(() => AirGappedBundle.ReadEncryptionKeyFile("key\0.bin"));
        Assert.Throws<ArgumentException>(() => AirGappedBundle.ReadEncryptionKeyFile("key\uD800.bin"));
    }

    [Fact]
    public async Task EvidenceClientsAndRunner_PropagateCallerCancellationOnTransportErrors()
    {
        using CancellationTokenSource cts = new();
        using HttpClient queryHttp = new(new CancelAndThrowBodyHandler(HttpStatusCode.InternalServerError, cts));
        LogAnalyticsQueryClient queryClient = new(queryHttp, new StaticTokenCredential());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            queryClient.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cts.Token));

        using CancellationTokenSource armCts = new();
        using HttpClient armHttp = new(new CancelAndThrowBodyHandler(HttpStatusCode.ServiceUnavailable, armCts));
        ArmReader armReader = new(armHttp, new StaticTokenCredential());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            armReader.GetAsync("/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws", "2023-09-01", armCts.Token));

        using CancellationTokenSource canaryCts = new();
        using HttpClient canaryHttp = new(new CancelAndThrowBodyHandler(HttpStatusCode.Unauthorized, canaryCts));
        HttpCanarySender canarySender = new(canaryHttp);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            canarySender.SendAsync(new Uri("https://collector.example.test/"), "valid-token", "{}", canaryCts.Token));

        using CancellationTokenSource runnerCts = new();
        runnerCts.Cancel();
        EvidenceRunner statusRunner = new(
            new CancellingParserSender(throwOnStatus: true),
            query: null,
            arm: null,
            new FakeClock(TestEvents.Now));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            statusRunner.RunAsync(new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test/") }, runnerCts.Token));

        EvidenceRunner pollRunner = new(
            new CancellingParserSender(throwOnStatus: false),
            new ThrowingQueryClient(),
            arm: null,
            new FakeClock(TestEvents.Now));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            pollRunner.RunAsync(new EvidenceOptions
            {
                CollectorUrl = new Uri("https://collector.example.test/"),
                WorkspaceId = "ws-1",
                Timeout = TimeSpan.Zero
            }, runnerCts.Token));

        EvidenceRunner retentionRunner = new(
            new CancellingParserSender(throwOnStatus: false),
            query: null,
            arm: new ThrowingArmReader(),
            new FakeClock(TestEvents.Now));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            retentionRunner.RunAsync(new EvidenceOptions
            {
                CollectorUrl = new Uri("https://collector.example.test/"),
                WorkspaceResourceId = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws"
            }, runnerCts.Token));
    }

    [Fact]
    public async Task QueueArchive_CreatesOwnerOnlySegmentsAndRejectsControlCharacters()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();

        Assert.Throws<ArgumentException>(() => new QueueArchive(directory.Path, "collector\r\n1"));

        string dbPath = Path.Combine(directory.Path, "queue.db");
        string archiveDir = Path.Combine(directory.Path, "archive");
        SqliteEventStore store = new(dbPath, 10 * 1024 * 1024, new FakeClock(TestEvents.Now));
        await store.InitializeAsync(cancellation);
        await store.EnqueueAsync(new QueuedEvent("evt-1", "sha256:evt-1", """{"eventId":"evt-1"}""", TestEvents.Now), cancellation);

        QueueArchive archive = new(archiveDir, "collector-1", new FakeClock(TestEvents.Now));
        ArchiveRunResult run = await archive.ArchiveAsync(store, cancellation);
        Assert.Equal(1, run.Segments);
        Assert.Equal(1, run.Events);

        string segmentPath = Assert.Single(Directory.GetFiles(archiveDir, "*.jsonl.gz"));
        string manifestPath = Assert.Single(Directory.GetFiles(archiveDir, "*.manifest.json"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(segmentPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(manifestPath));
        }

        string tampered = (await File.ReadAllTextAsync(manifestPath, cancellation))
            .Replace(".jsonl.gz", "\\u0007.jsonl.gz", StringComparison.Ordinal);
        await File.WriteAllTextAsync(manifestPath, tampered, cancellation);
        ArchiveVerification verification = await archive.VerifyAsync(cancellationToken: cancellation);
        Assert.False(verification.Intact);
        Assert.Equal("manifest-invalid", verification.BreakReason);
    }

    [Fact]
    public void PolicyLoader_RejectsControlCharsAndOversizedMetadataIdentifiers()
    {
        const string baseYaml = """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: {0}
              version: {1}
            match:
              eventTypes:
                - {2}
              eventCategories:
                - {3}
              eventActions:
                - {4}
            requirements:
              requiredFields:
                - {5}
            decision:
              action: accept
              minimumValueScore: 50
            """;

        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            string.Format(CultureInfo.InvariantCulture, baseYaml, "\"BWR\\r\\nID\"", "1.0.0", "authentication_failure", "authentication", "login", "eventType"),
            "bad-id.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            string.Format(CultureInfo.InvariantCulture, baseYaml, new string('A', 257), "1.0.0", "authentication_failure", "authentication", "login", "eventType"),
            "long-id.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            string.Format(CultureInfo.InvariantCulture, baseYaml, "BWR-POL-1", "\"1.0\\u0000\"", "authentication_failure", "authentication", "login", "eventType"),
            "bad-version.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            string.Format(CultureInfo.InvariantCulture, baseYaml, "BWR-POL-1", "1.0.0", "\"auth\\nfail\"", "authentication", "login", "eventType"),
            "bad-type.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            string.Format(CultureInfo.InvariantCulture, baseYaml, "BWR-POL-1", "1.0.0", "authentication_failure", "\"auth\\tcat\"", "login", "eventType"),
            "bad-cat.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            string.Format(CultureInfo.InvariantCulture, baseYaml, "BWR-POL-1", "1.0.0", "authentication_failure", "authentication", "\"log\\rin\"", "eventType"),
            "bad-action.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            string.Format(CultureInfo.InvariantCulture, baseYaml, "BWR-POL-1", "1.0.0", "authentication_failure", "authentication", "login", "\"event\\u0007Type\""),
            "bad-field.yaml"));
    }

    [Fact]
    public async Task WefSubscriptionEndpointHandler_ReturnsSoap503OnStorageErrorAndKeepsLastSeenMonotonic()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        WindowsEventLogSourceConfiguration config = new(
            ApiVersion: "bower.security/v1",
            Kind: "WindowsEventLogSource",
            Subscriptions:
            [
                new WindowsEventSubscriptionOptions(
                    Id: "security-logon",
                    Channel: "ForwardedEvents",
                    EventIds: [4625],
                    Pack: "windows-security-logon",
                    Parser: 0)
            ]);

        ThrowingCursorStore failingStore = new(throwOnRead: true, throwOnAdvance: true);
        WefSubscriptionEndpointHandler failingHandler = new(config, new AcceptingSink(), failingStore, new FakeClock(TestEvents.Now));

        byte[] enumerateSoap = BuildSoap(WefSoapEnvelopeParser.ActionEnumerate, subscriptionId: null, body: null);
        WefEndpointResponse enumFault = await failingHandler.HandleAsync(enumerateSoap, "dc01.corp.local", cancellation);
        Assert.Equal(503, enumFault.StatusCode);
        Assert.Equal(WefEndpointFailures.SubmitFailed, enumFault.FailureCode);

        byte[] eventsSoap = BuildEventsSoap("bower-security-logon", """<BookmarkList><Bookmark Channel="Security" RecordId="10" IsCurrent="true"/></BookmarkList>""");
        WefEndpointResponse readFault = await failingHandler.HandleAsync(eventsSoap, "dc01.corp.local", cancellation);
        Assert.Equal(503, readFault.StatusCode);
        Assert.Equal(WefEndpointFailures.SubmitFailed, readFault.FailureCode);

        ThrowingCursorStore advanceFailingStore = new(throwOnRead: false, throwOnAdvance: true);
        WefSubscriptionEndpointHandler advanceHandler = new(config, new AcceptingSink(), advanceFailingStore, new FakeClock(TestEvents.Now));
        WefEndpointResponse advanceFault = await advanceHandler.HandleAsync(eventsSoap, "dc01.corp.local", cancellation);
        Assert.Equal(503, advanceFault.StatusCode);
        Assert.Equal(WefEndpointFailures.SubmitFailed, advanceFault.FailureCode);

        // Monotonic LastSeenAt even when a clock drifts backward between heartbeats.
        MutableClock clock = new(TestEvents.Now.AddMinutes(5));
        WefSubscriptionEndpointHandler monotonicHandler = new(config, new AcceptingSink(), new InMemoryCursorStore(), clock);
        byte[] heartbeat = BuildSoap(WefSoapEnvelopeParser.ActionHeartbeat, "bower-security-logon", body: null);
        WefEndpointResponse first = await monotonicHandler.HandleAsync(heartbeat, "dc01.corp.local", cancellation);
        Assert.Equal(200, first.StatusCode);

        clock.Now = TestEvents.Now;
        WefEndpointResponse second = await monotonicHandler.HandleAsync(heartbeat, "dc01.corp.local", cancellation);
        Assert.Equal(200, second.StatusCode);

        WefClientStatus status = Assert.Single(monotonicHandler.Snapshot());
        Assert.Equal(2, status.Heartbeats);
        Assert.Equal(TestEvents.Now.AddMinutes(5), status.LastSeenAt);
    }

    [Fact]
    public async Task WefSubscriptionEndpointHandler_PersistsBookmarksForLongMachineFqdnsInSqliteCursorStore()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        string dbPath = Path.Combine(directory.Path, "wef-long-fqdn.db");
        EfSourceCursorStore cursors = new(dbPath);
        await cursors.InitializeAsync(cancellation);

        const string subscriptionId = "windows-security-logon-domain-controllers-production";
        string longFqdn = "win-dc-01." + new string('a', 60) + "." + new string('b', 60) + ".corp.example.test";
        Assert.True($"wef:{subscriptionId}:{longFqdn}".Length > 128);

        string cursorKey = WefSubscriptionEndpointHandler.CursorKey(subscriptionId, longFqdn);
        Assert.True(cursorKey.Length <= 128);
        Assert.StartsWith("wef#sha256:", cursorKey, StringComparison.Ordinal);
        Assert.Equal(cursorKey, WefSubscriptionEndpointHandler.CursorKey(subscriptionId, longFqdn.ToUpperInvariant()));
        Assert.Equal("wef:short:dc01.corp.local", WefSubscriptionEndpointHandler.CursorKey("short", "DC01.CORP.LOCAL"));

        WindowsEventLogSourceConfiguration config = new(
            ApiVersion: "bower.security/v1",
            Kind: "WindowsEventLogSource",
            Subscriptions:
            [
                new WindowsEventSubscriptionOptions(
                    Id: subscriptionId,
                    Channel: "ForwardedEvents",
                    EventIds: [4625],
                    Pack: "windows-security-logon",
                    Parser: 0)
            ]);
        WefSubscriptionEndpointHandler handler = new(config, new AcceptingSink(), cursors, new FakeClock(TestEvents.Now));

        byte[] enumerateSoap = BuildSoap(WefSoapEnvelopeParser.ActionEnumerate, subscriptionId: null, body: null);
        WefEndpointResponse initialEnum = await handler.HandleAsync(enumerateSoap, longFqdn, cancellation);
        Assert.Equal(200, initialEnum.StatusCode);

        const string bookmark = """<BookmarkList><Bookmark Channel="Security" RecordId="99" IsCurrent="true"/></BookmarkList>""";
        byte[] eventsSoap = BuildEventsSoap("bower-" + subscriptionId, bookmark);
        WefEndpointResponse eventsAck = await handler.HandleAsync(eventsSoap, longFqdn, cancellation);
        Assert.Equal(200, eventsAck.StatusCode);

        SourceCursorSnapshot? stored = await cursors.ReadAsync(cursorKey, cancellation);
        Assert.NotNull(stored);
        Assert.Equal(bookmark, stored.Value);

        WefEndpointResponse resumedEnum = await handler.HandleAsync(enumerateSoap, longFqdn, cancellation);
        Assert.Equal(200, resumedEnum.StatusCode);
        XDocument enumDoc = XDocument.Parse(resumedEnum.SoapXml);
        Assert.Equal(bookmark, Assert.Single(enumDoc.Descendants((XNamespace)WefSoapEnvelopeParser.WsManNamespace + "Bookmark")).Value);
    }

    private static byte[] BuildSoap(string action, string? subscriptionId, XElement? body)
    {
        XNamespace s = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace a = WefSoapEnvelopeParser.AddressingNamespace;
        XNamespace e = WefSoapEnvelopeParser.WsEventingNamespace;
        List<object> headers =
        [
            new XElement(a + "Action", action),
            new XElement(a + "MessageID", "uuid:msg-1")
        ];
        if (subscriptionId is not null)
        {
            headers.Add(new XElement(e + "Identifier", subscriptionId));
        }

        XDocument doc = new(
            new XElement(
                s + "Envelope",
                new XElement(s + "Header", headers),
                body is null ? new XElement(s + "Body") : new XElement(s + "Body", body)));
        return Encoding.UTF8.GetBytes(doc.ToString(SaveOptions.DisableFormatting));
    }

    private static byte[] BuildEventsSoap(string subscriptionId, string bookmarkXml)
    {
        XNamespace s = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace a = WefSoapEnvelopeParser.AddressingNamespace;
        XNamespace w = WefSoapEnvelopeParser.WsManNamespace;
        XNamespace e = WefSoapEnvelopeParser.WsEventingNamespace;
        XNamespace wl = WefSoapEnvelopeParser.WindowsEventLogNamespace;
        XDocument doc = new(
            new XElement(
                s + "Envelope",
                new XElement(
                    s + "Header",
                    new XElement(a + "Action", WefSoapEnvelopeParser.ActionEvents),
                    new XElement(a + "MessageID", "uuid:msg-events"),
                    new XElement(e + "Identifier", subscriptionId),
                    new XElement(w + "Bookmark", bookmarkXml)),
                new XElement(s + "Body", new XElement(wl + "Events"))));
        return Encoding.UTF8.GetBytes(doc.ToString(SaveOptions.DisableFormatting));
    }

    private sealed class StaticTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new AccessToken("synthetic-token", DateTimeOffset.UtcNow.AddHours(1)));
    }

    private sealed class StaticStatusHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
    }

    private sealed class StalledStatusHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StreamContent(new HangingStream())
            });

        private sealed class HangingStream : Stream
        {
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return 0;
            }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }

    private sealed class AcceptingSink : IWindowsEventSink
    {
        public ValueTask<WindowsEventSubmitOutcome> SubmitAsync(WindowsEventSubscriptionOptions subscription, string record, CancellationToken cancellationToken) =>
            ValueTask.FromResult(WindowsEventSubmitOutcome.Queued);
    }

    private sealed class ThrowingCursorStore(bool throwOnRead, bool throwOnAdvance) : ISourceCursorStore
    {
        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken = default) =>
            throwOnRead ? Task.FromException<SourceCursorSnapshot?>(new IOException("storage unavailable")) : Task.FromResult<SourceCursorSnapshot?>(null);

        public Task<bool> TryAdvanceAsync(string sourceId, long expectedVersion, string value, DateTimeOffset updatedAt, CancellationToken cancellationToken = default) =>
            throwOnAdvance ? Task.FromException<bool>(new IOException("storage unavailable")) : Task.FromResult(true);
    }

    private sealed class InMemoryCursorStore : ISourceCursorStore
    {
        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken = default) =>
            Task.FromResult<SourceCursorSnapshot?>(null);

        public Task<bool> TryAdvanceAsync(string sourceId, long expectedVersion, string value, DateTimeOffset updatedAt, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }

    private sealed class MutableClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class CancelAndThrowBodyHandler(HttpStatusCode status, CancellationTokenSource cts) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StreamContent(new CancelAndThrowStream(cts))
            });

        private sealed class CancelAndThrowStream(CancellationTokenSource cts) : Stream
        {
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                cts.Cancel();
                throw new IOException("socket reset on shutdown");
            }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }

    private sealed class CancellingParserSender(bool throwOnStatus) : ICanarySender, IParserProbeSender
    {
        public Task<(int Status, JsonObject? Body)> SendAsync(Uri collectorUrl, string? token, string eventJson, CancellationToken cancellationToken) =>
            Task.FromResult<(int Status, JsonObject? Body)>((202, JsonNode.Parse("""{"decision":"accept"}""") as JsonObject));

        public Task<(int Status, JsonObject? Body)> GetStatusAsync(Uri collectorUrl, string? token, CancellationToken cancellationToken) =>
            throwOnStatus
                ? Task.FromException<(int Status, JsonObject? Body)>(new HttpRequestException("aborted on shutdown"))
                : Task.FromResult<(int Status, JsonObject? Body)>((200, JsonNode.Parse("""{}""") as JsonObject));

        public Task<(int Status, JsonObject? Body)> SendRecordAsync(Uri collectorUrl, string? token, string packId, int parserIndex, string recordJson, CancellationToken cancellationToken) =>
            Task.FromResult<(int Status, JsonObject? Body)>((202, null));
    }

    private sealed class ThrowingQueryClient : ILogAnalyticsQuery
    {
        public Task<QueryRows> QueryAsync(string workspaceId, string kql, TimeSpan timespan, CancellationToken cancellationToken) =>
            Task.FromException<QueryRows>(new HttpRequestException("aborted on shutdown"));
    }

    private sealed class ThrowingArmReader : IArmReader
    {
        public Task<JsonObject?> GetAsync(string resourceId, string apiVersion, CancellationToken cancellationToken) =>
            Task.FromException<JsonObject?>(new HttpRequestException("aborted on shutdown"));
    }
}
