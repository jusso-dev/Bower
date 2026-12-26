using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Monitor.Ingestion;
using Bower.Abstractions;
using Bower.Core;
using Bower.Output.AzureLogsIngestion;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

public sealed class StressAndBackpressureTests
{
    [Fact]
    public async Task QueueStore_ConcurrentBatchEnqueueAndLeaseSettlement_PreservesEveryEventAndLedgerIntegrity()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        string dbPath = Path.Combine(directory.Path, "stress-queue.db");
        SqliteEventStore store = new(dbPath, 64L * 1024 * 1024);
        await store.InitializeAsync(cancellation);

        const int producers = 4;
        const int batchesPerProducer = 4;
        const int uniquePerBatch = 40;
        const int totalUnique = producers * batchesPerProducer * uniquePerBatch;
        ConcurrentDictionary<string, int> delivered = new(StringComparer.Ordinal);
        int duplicatesObserved = 0;

        Task[] producerTasks = Enumerable.Range(0, producers).Select(producer => Task.Run(async () =>
        {
            for (int b = 0; b < batchesPerProducer; b++)
            {
                await using QueueEnqueueBatch batch = await store.BeginEnqueueBatchAsync(cancellation);
                batch.Join();
                for (int i = 0; i < uniquePerBatch; i++)
                {
                    string id = $"p{producer}-b{b}-e{i}";
                    QueuedEvent item = new(id, $"fp-{id}", $$"""{"eventId":"{{id}}","eventType":"authentication_failure"}""", TestEvents.Now.AddSeconds(i));
                    EnqueueResult first = await store.EnqueueAsync(item, cancellation);
                    Assert.True(first.Enqueued);

                    // Inject a duplicate every 10th event inside the same group-commit batch.
                    if (i % 10 == 0)
                    {
                        EnqueueResult dup = await store.EnqueueAsync(item, cancellation);
                        Assert.True(dup.Duplicate);
                        Interlocked.Increment(ref duplicatesObserved);
                    }
                }

                Assert.True(await batch.CommitAsync(cancellation));
            }
        }, cancellation)).ToArray();

        int producerDone = 0;
        Task consumerTask = Task.Run(async () =>
        {
            int retryInjected = 0;
            while (Volatile.Read(ref producerDone) == 0 || delivered.Count < totalUnique)
            {
                IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(64, TimeSpan.FromMinutes(2), cancellation);
                if (leased.Count == 0)
                {
                    await Task.Delay(10, cancellation);
                    continue;
                }

                if (retryInjected < 2 && leased.Count > 1)
                {
                    retryInjected++;
                    QueuedEvent retried = leased[0];
                    await store.MarkRetryingAsync(
                        retried.EventId,
                        "transient-429",
                        DateTimeOffset.UtcNow.AddMilliseconds(-1),
                        retried.LeaseToken,
                        cancellation);
                    leased = leased.Skip(1).ToArray();
                }

                foreach (QueuedEvent item in leased)
                {
                    delivered.AddOrUpdate(item.EventId, 1, (_, existing) => existing + 1);
                }

                await store.MarkDeliveredBatchAsync(
                    leased.Select(item => item.EventId).ToArray(),
                    "stress-sink",
                    leased.ToDictionary(item => item.EventId, item => item.LeaseToken!),
                    cancellation);
            }
        }, cancellation);

        await Task.WhenAll(producerTasks);
        Volatile.Write(ref producerDone, 1);
        await consumerTask.WaitAsync(TimeSpan.FromSeconds(30), cancellation);

        Assert.Equal(totalUnique, delivered.Count);
        Assert.All(delivered.Values, count => Assert.Equal(1, count));
        Assert.Equal(totalUnique / 10, duplicatesObserved);

        QueueSnapshot snapshot = await store.GetSnapshotAsync(cancellation);
        Assert.Equal(0, snapshot.Queued);
        Assert.Equal(0, snapshot.Uploading);
        Assert.Equal(totalUnique, snapshot.Delivered);
        Assert.True((await store.VerifyLedgerAsync(cancellation)).Intact);
    }

    [Fact]
    public async Task QueueStore_StrictCapacityUnderConcurrentBurst_EnforcesBackpressureAndRecoversAfterDrain()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        string dbPath = Path.Combine(directory.Path, "cap-queue.db");
        SqliteEventStore store = new(dbPath, 1_048_576);
        await store.InitializeAsync(cancellation);

        string payload = "{\"eventId\":\"cap\",\"pad\":\"" + new string('x', 64 * 1024) + "\"}";
        int enqueued = 0;
        int capacityRefused = 0;

        Task[] burst = Enumerable.Range(0, 4).Select(worker => Task.Run(async () =>
        {
            for (int i = 0; i < 8; i++)
            {
                string id = $"cap-{worker}-{i}";
                try
                {
                    EnqueueResult result = await store.EnqueueAsync(
                        new QueuedEvent(id, $"fp-{id}", payload, TestEvents.Now),
                        cancellation);
                    if (result.Enqueued)
                    {
                        Interlocked.Increment(ref enqueued);
                    }
                }
                catch (QueueCapacityExceededException)
                {
                    Interlocked.Increment(ref capacityRefused);
                }
            }
        }, cancellation)).ToArray();

        await Task.WhenAll(burst);
        Assert.True(enqueued > 0);
        Assert.True(capacityRefused > 0);

        // Drain the queued items and confirm new writes recover cleanly.
        IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(100, TimeSpan.FromMinutes(1), cancellation);
        Assert.Equal(enqueued, leased.Count);
        await store.MarkDeliveredBatchAsync(
            leased.Select(item => item.EventId).ToArray(),
            "drain",
            leased.ToDictionary(item => item.EventId, item => item.LeaseToken!),
            cancellation);

        EnqueueResult recovered = await store.EnqueueAsync(
            new QueuedEvent("post-drain-1", "fp-post-drain-1", payload, TestEvents.Now),
            cancellation);
        Assert.True(recovered.Enqueued);
        Assert.True((await store.VerifyLedgerAsync(cancellation)).Intact);
    }

    [Fact]
    public async Task WefEndpointHandler_ConcurrentClientsAndAtomicGroupCommit_PreservesPerMachineBookmarks()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        string dbPath = Path.Combine(directory.Path, "wef-stress.db");
        SqliteEventStore store = new(dbPath, 32L * 1024 * 1024);
        await store.InitializeAsync(cancellation);
        EfSourceCursorStore cursors = new(dbPath);
        await cursors.InitializeAsync(cancellation);

        WindowsEventLogSourceConfiguration config = new(
            "bower.security/v1",
            "WindowsEventLogSource",
            [
                new WindowsEventSubscriptionOptions(
                    "security-logon",
                    "Security",
                    [4625],
                    "windows-security-logon",
                    0,
                    ["Microsoft-Windows-Security-Auditing"])
            ]);
        SqliteAtomicWefSink sink = new(store);
        WefSubscriptionEndpointHandler handler = new(config, sink, cursors, new FakeClock(TestEvents.Now));

        const int clients = 4;
        const int roundsPerClient = 5;
        const int eventsPerRound = 8;

        Task[] tasks = Enumerable.Range(0, clients).Select(clientIndex => Task.Run(async () =>
        {
            string host = $"dc0{clientIndex + 1}.corp.local";
            for (int round = 0; round < roundsPerClient; round++)
            {
                long startRecord = round * eventsPerRound + 1;
                long endRecord = startRecord + eventsPerRound - 1;
                List<string> events = [];
                for (long rec = startRecord; rec <= endRecord; rec++)
                {
                    events.Add(BuildWindowsEventXml(host, 4625, rec));
                    // Mix in a non-allowlisted 4624 event that must never be queued.
                    events.Add(BuildWindowsEventXml(host, 4624, rec + 10_000));
                }

                string bookmark = $"<BookmarkList><Bookmark Channel=\"Security\" RecordId=\"{endRecord}\" IsCurrent=\"true\"/></BookmarkList>";
                byte[] soap = Encoding.UTF8.GetBytes(BuildWefSoap("bower-security-logon", host, $"uuid:{host}-{round}", bookmark, events));
                WefEndpointResponse response = await handler.HandleAsync(soap, host, cancellation);
                Assert.Equal(200, response.StatusCode);
            }
        }, cancellation)).ToArray();

        await Task.WhenAll(tasks);

        int expectedQueued = clients * roundsPerClient * eventsPerRound;
        QueueSnapshot snapshot = await store.GetSnapshotAsync(cancellation);
        Assert.Equal(expectedQueued, snapshot.Queued);
        Assert.True((await store.VerifyLedgerAsync(cancellation)).Intact);

        IReadOnlyList<WefClientStatus> statuses = handler.Snapshot();
        Assert.Equal(clients, statuses.Count);
        foreach (WefClientStatus status in statuses)
        {
            Assert.Equal(roundsPerClient * eventsPerRound, status.EventsQueued);
            Assert.Equal(roundsPerClient * eventsPerRound, status.EventsFilteredOut);
            Assert.True(status.HasBookmark);
            SourceCursorSnapshot? storedCursor = await cursors.ReadAsync(
                WefSubscriptionEndpointHandler.CursorKey("security-logon", status.MachineId),
                cancellation);
            Assert.NotNull(storedCursor);
            Assert.Contains($"RecordId=\"{roundsPerClient * eventsPerRound}\"", storedCursor!.Value, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task EndToEndPipeline_RedactsQueuesAndBisects413AcrossDirtyEventBurst()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        string dbPath = Path.Combine(directory.Path, "pipeline-stress.db");
        SqliteEventStore store = new(dbPath, 32L * 1024 * 1024);
        await store.InitializeAsync(cancellation);

        DeterministicPolicyEvaluator policies = new(PolicyLoader.LoadDirectory(Path.Combine(AppContext.BaseDirectory, "policies", "default")));
        JsonEventRedactor redactor = new();
        SecurityEventProcessor processor = new(redactor, policies, store, TimeProvider.System);
        CollectorIdentity identity = new("stress-collector", "1.0.0", "stress", "sha256:stress");

        const int totalEvents = 64;
        const string canaryAwsKey = "AKIAIOSFODNN7EXAMPLE";
        const string canarySecret = "super-secret-password-canary";
        for (int i = 0; i < totalEvents; i++)
        {
            string raw = $$"""
                {
                  "schemaVersion": "1.0.0",
                  "eventId": "pipe-{{i}}",
                  "timeGenerated": "2026-10-08T00:00:00Z",
                  "eventCategory": "authentication",
                  "eventType": "authentication_failure",
                  "eventAction": "authentication.attempt",
                  "eventResult": "failure",
                  "eventOutcomeReason": "Failed with {{canaryAwsKey}}",
                  "application": { "name": "StressPortal", "environment": "lab" },
                  "actor": { "username": "alice@example.test" },
                  "source": { "ipAddress": "192.0.2.10" },
                  "request": { "correlationId": "corr-{{i}}" },
                  "attributes": { "dbPassword": "{{canarySecret}}" }
                }
                """;
            ProcessingResult processed = await processor.ProcessAsync(raw, identity, cancellation);
            Assert.True(processed.Queued);
        }

        // Mock Azure Logs Ingestion rejecting batches > 16 events with HTTP 413 to exercise bisection.
        BisectingIngestionHandler handler = new(maxEventsPerPost: 16);
        AzureLogsIngestionOutput output = new(
            new AzureLogsIngestionOptions
            {
                Id = "stress-dcr",
                Endpoint = new Uri("https://stress.ingest.monitor.azure.com"),
                DcrImmutableId = "dcr-00000000000000000000000000000000",
                StreamName = "Custom-BowerSecurity"
            },
            new StaticStressCredential(),
            new LogsIngestionClientOptions
            {
                Transport = new HttpClientTransport(new HttpClient(handler)),
                Retry = { MaxRetries = 0 }
            });

        IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(totalEvents, TimeSpan.FromMinutes(2), cancellation);
        Assert.Equal(totalEvents, leased.Count);
        DeliveryResult delivery = await output.DeliverAsync(leased, cancellation);
        Assert.Empty(delivery.Failures);
        Assert.Equal(totalEvents, delivery.AcknowledgedEventIds.Count);

        await store.MarkDeliveredBatchAsync(
            delivery.AcknowledgedEventIds,
            delivery.DestinationAcknowledgement ?? "azure-logs-ingestion",
            leased.ToDictionary(item => item.EventId, item => item.LeaseToken!),
            cancellation);

        Assert.True(handler.PayloadTooLargeResponses >= 1);
        Assert.Equal(totalEvents, handler.ReceivedEventIds.Count);
        Assert.DoesNotContain(canaryAwsKey, handler.AllUploadedText, StringComparison.Ordinal);
        Assert.DoesNotContain(canarySecret, handler.AllUploadedText, StringComparison.Ordinal);
        Assert.True((await store.VerifyLedgerAsync(cancellation)).Intact);
    }

    private static string BuildWefSoap(string subscriptionId, string machineId, string messageId, string bookmarkXml, IEnumerable<string> events)
    {
        XNamespace s = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace a = WefSoapEnvelopeParser.AddressingNamespace;
        XNamespace w = WefSoapEnvelopeParser.WsManNamespace;
        XNamespace e = WefSoapEnvelopeParser.WsEventingNamespace;
        XNamespace m = WefSoapEnvelopeParser.MachineIdNamespace;
        XNamespace wl = WefSoapEnvelopeParser.WindowsEventLogNamespace;

        XElement envelope = new(
            s + "Envelope",
            new XAttribute(XNamespace.Xmlns + "s", s.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "a", a.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "w", w.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "e", e.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "m", m.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "wl", wl.NamespaceName),
            new XElement(
                s + "Header",
                new XElement(a + "Action", WefSoapEnvelopeParser.ActionEvents),
                new XElement(a + "MessageID", messageId),
                new XElement(e + "Identifier", subscriptionId),
                new XElement(m + "MachineID", machineId),
                new XElement(w + "Bookmark", XElement.Parse(bookmarkXml))),
            new XElement(
                s + "Body",
                new XElement(wl + "Events", events.Select(xml => new XElement(wl + "Event", xml)))));
        return envelope.ToString(SaveOptions.DisableFormatting);
    }

    private static string BuildWindowsEventXml(string host, int eventId, long recordId) =>
        $$"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing" />
            <EventID>{{eventId}}</EventID>
            <TimeCreated SystemTime="2026-10-08T00:00:00.0000000Z" />
            <EventRecordID>{{recordId}}</EventRecordID>
            <Channel>Security</Channel>
            <Computer>{{host}}</Computer>
          </System>
          <EventData>
            <Data Name="TargetUserName">alice</Data>
            <Data Name="IpAddress">192.0.2.10</Data>
          </EventData>
        </Event>
        """;

    private sealed class SqliteAtomicWefSink(SqliteEventStore store) : IWindowsEventSink, IWindowsEventBatchSink
    {
        public async ValueTask<IWindowsEventBatch> BeginBatchAsync(CancellationToken cancellationToken) =>
            new AtomicBatch(await store.BeginEnqueueBatchAsync(cancellationToken));

        public async ValueTask<WindowsEventSubmitOutcome> SubmitAsync(
            WindowsEventSubscriptionOptions subscription,
            string record,
            CancellationToken cancellationToken)
        {
            using JsonDocument doc = JsonDocument.Parse(record);
            string id = doc.RootElement.GetProperty("id").GetString()!;
            try
            {
                EnqueueResult result = await store.EnqueueAsync(
                    new QueuedEvent(id, $"fp:{id}", record, TestEvents.Now),
                    cancellationToken);
                return result.Duplicate
                    ? WindowsEventSubmitOutcome.Duplicate
                    : WindowsEventSubmitOutcome.Queued;
            }
            catch (QueueCapacityExceededException)
            {
                return WindowsEventSubmitOutcome.Unavailable;
            }
        }

        private sealed class AtomicBatch(QueueEnqueueBatch batch) : IWindowsEventAtomicBatch
        {
            public void Join() => batch.Join();

            public Task<bool> CommitAsync(CancellationToken cancellationToken) => batch.CommitAsync(cancellationToken);

            public bool CanAdvanceCursor(ISourceCursorStore cursors) => batch.CanAdvanceCursor(cursors);

            public void BeginRecord() => batch.BeginRecord();

            public void EndRecord(bool handled) => batch.EndRecord(handled);

            public async Task<WindowsEventAtomicCommit> CommitWithCursorAsync(
                ISourceCursorStore cursors,
                string sourceId,
                long expectedVersion,
                string value,
                DateTimeOffset updatedAt,
                CancellationToken cancellationToken) =>
                await batch.CommitWithCursorAsync(cursors, sourceId, expectedVersion, value, updatedAt, cancellationToken) switch
                {
                    QueueBatchCursorResult.Committed => WindowsEventAtomicCommit.Committed,
                    QueueBatchCursorResult.Refused => WindowsEventAtomicCommit.Refused,
                    QueueBatchCursorResult.Conflict => WindowsEventAtomicCommit.Conflict,
                    _ => throw new InvalidOperationException("Unexpected queue batch result.")
                };

            public ValueTask DisposeAsync() => batch.DisposeAsync();
        }
    }

    private sealed class BisectingIngestionHandler(int maxEventsPerPost) : HttpMessageHandler
    {
        private readonly StringBuilder uploaded = new();
        private readonly Lock gate = new();

        public int PayloadTooLargeResponses { get; private set; }

        public HashSet<string> ReceivedEventIds { get; } = new(StringComparer.Ordinal);

        public string AllUploadedText
        {
            get
            {
                lock (gate)
                {
                    return uploaded.ToString();
                }
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            byte[] rawBytes = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            string json = request.Content.Headers.ContentEncoding.Contains("gzip", StringComparer.OrdinalIgnoreCase)
                ? DecompressGzip(rawBytes)
                : Encoding.UTF8.GetString(rawBytes);

            using JsonDocument doc = JsonDocument.Parse(json);
            int count = doc.RootElement.GetArrayLength();
            if (count > maxEventsPerPost)
            {
                lock (gate)
                {
                    PayloadTooLargeResponses++;
                }

                return new HttpResponseMessage(HttpStatusCode.RequestEntityTooLarge);
            }

            lock (gate)
            {
                uploaded.Append(json);
                foreach (JsonElement item in doc.RootElement.EnumerateArray())
                {
                    if (item.TryGetProperty("eventId", out JsonElement id) && id.ValueKind == JsonValueKind.String)
                    {
                        ReceivedEventIds.Add(id.GetString()!);
                    }
                }
            }

            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }

        private static string DecompressGzip(byte[] data)
        {
            using MemoryStream input = new(data);
            using GZipStream gzip = new(input, CompressionMode.Decompress);
            using StreamReader reader = new(gzip, Encoding.UTF8);
            return reader.ReadToEnd();
        }
    }

    private sealed class StaticStressCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-stress-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new AccessToken("synthetic-stress-token", DateTimeOffset.UtcNow.AddHours(1)));
    }
}
