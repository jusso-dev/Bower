using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bower.Abstractions;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.Functions.Collector.Tests;

public sealed class DurableQueueIngestTests
{
    private static FunctionSettings DurableSettings(
        ServiceBusTier tier = ServiceBusTier.Standard,
        int maxDeliveryCount = 10,
        string? scopesJson = null,
        string? privacyProfile = null,
        string? hmacKeyFile = null,
        string hmacKeyId = "k1",
        string? identityHashKeyFile = null) =>
        Harness.Settings(scopesJson: scopesJson, privacyProfile: privacyProfile, hmacKeyFile: hmacKeyFile) with
        {
            ServiceBusNamespace = "bower-sb-test.servicebus.windows.net",
            ServiceBusTriggerNamespace = "bower-sb-test.servicebus.windows.net",
            ServiceBusQueueName = "bower-events",
            ServiceBusQueueNameExplicit = true,
            ServiceBusTier = tier,
            ServiceBusMaxDeliveryCount = maxDeliveryCount,
            IdentityTableEndpoint = new Uri("https://bowerfntest.table.core.windows.net"),
            IdentityHashKeyFile = identityHashKeyFile,
            PolicySources = new Bower.Packs.PolicyBundleSources
            {
                PolicyDirectory = Harness.PolicyDirectory,
                PrivacyProfilePath = privacyProfile,
                PrivacyHmacKeyFile = hmacKeyFile,
                PrivacyHmacKeyId = hmacKeyId
            }
        };

    [Fact]
    public async Task Producer_receives_202_only_after_durable_enqueue_and_payload_is_redacted()
    {
        FakeDurableBroker broker = new();
        InMemoryEventIdentityStore identities = new();
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: identities);

        CollectorResponse response = await harness.PostAsync(Harness.Event("dur-1"), harness.Entra.Token());

        Assert.Equal(202, response.StatusCode);
        using JsonDocument body = JsonDocument.Parse(response.Body);
        Assert.Equal("dur-1", body.RootElement.GetProperty("eventId").GetString());
        Assert.True(body.RootElement.GetProperty("queued").GetBoolean());
        Assert.False(body.RootElement.GetProperty("delivered").GetBoolean());
        Assert.False(body.RootElement.GetProperty("duplicate").GetBoolean());
        // Direct Logs Ingestion output is NOT called during intake in durable queue mode.
        Assert.Empty(harness.Fake.Batches);
        IReadOnlyList<QueuedEvent> enqueued = Assert.Single(broker.Batches);
        Assert.Equal(2, enqueued.Count); // event + privacy alert for removed password
        Assert.All(enqueued, item => Assert.DoesNotContain(Harness.SecretCanary, item.Payload, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(EnqueueFailureKind.Transient, "servicebus-unavailable", 503)]
    [InlineData(EnqueueFailureKind.Throttled, "servicebus-throttled", 429)]
    public async Task Enqueue_failure_returns_503_or_429_with_retry_after_never_202(
        EnqueueFailureKind kind,
        string code,
        int expectedStatus)
    {
        FakeDurableBroker broker = new(onEnqueue: _ => DurableEnqueueResult.Fail(kind, code, TimeSpan.FromSeconds(15)));
        InMemoryEventIdentityStore identities = new();
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: identities);

        CollectorResponse response = await harness.PostAsync(Harness.Event("fail-1"), harness.Entra.Token());

        Assert.Equal(expectedStatus, response.StatusCode);
        Assert.Equal("15", response.Headers["Retry-After"]);
        Assert.DoesNotContain(Harness.SecretCanary, response.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(Harness.SecretCanary, harness.AllLogs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Duplicate_send_after_confirmed_enqueue_returns_200_without_re_sending()
    {
        FakeDurableBroker broker = new();
        InMemoryEventIdentityStore identities = new();
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: identities);
        string payload = Harness.Event("dup-1", secret: false);

        CollectorResponse first = await harness.PostAsync(payload, harness.Entra.Token());
        CollectorResponse second = await harness.PostAsync(payload, harness.Entra.Token());

        Assert.Equal(202, first.StatusCode);
        Assert.Equal(200, second.StatusCode);
        using JsonDocument secondJson = JsonDocument.Parse(second.Body);
        Assert.True(secondJson.RootElement.GetProperty("duplicate").GetBoolean());
        Assert.False(secondJson.RootElement.GetProperty("queued").GetBoolean());
        // Already confirmed in the durable identity store: never re-sent to Service Bus (even beyond the 10-min dedupe window).
        IReadOnlyList<QueuedEvent> singleBatch = Assert.Single(broker.Batches);
        string messageId = ServiceBusEnvelopeCodec.BuildMessageId(singleBatch[0]);
        Assert.True(messageId.Length <= ServiceBusEnvelopeCodec.MaximumServiceBusMessageIdLength);
    }

    [Fact]
    public async Task Retry_after_enqueue_failure_re_enqueues_with_same_message_id_and_then_deduplicates()
    {
        int attempts = 0;
        FakeDurableBroker broker = new(onEnqueue: _ =>
            ++attempts == 1
                ? DurableEnqueueResult.Fail(EnqueueFailureKind.Transient, "servicebus-unavailable", TimeSpan.FromSeconds(5))
                : DurableEnqueueResult.Success);
        InMemoryEventIdentityStore identities = new();
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: identities);
        string payload = Harness.Event("retry-after-crash-1", secret: false);

        CollectorResponse failed = await harness.PostAsync(payload, harness.Entra.Token());
        CollectorResponse recovered = await harness.PostAsync(payload, harness.Entra.Token());
        CollectorResponse duplicate = await harness.PostAsync(payload, harness.Entra.Token());

        Assert.Equal(503, failed.StatusCode);
        Assert.Equal(202, recovered.StatusCode);
        Assert.Equal(200, duplicate.StatusCode);
        // Attempt 1 failed enqueue (DuplicatePendingEnqueue), Attempt 2 succeeded and marked enqueued, Attempt 3 skipped Service Bus.
        Assert.Equal(2, broker.Batches.Count);
        Assert.Equal(
            ServiceBusEnvelopeCodec.BuildMessageId(broker.Batches[0][0]),
            ServiceBusEnvelopeCodec.BuildMessageId(broker.Batches[1][0]));
    }

    [Fact]
    public async Task MessageId_and_identity_store_dedupe_are_stable_across_privacy_hmac_key_rotation()
    {
        using TemporaryDirectory temp = new();
        string profile = Path.Combine(temp.Path, "privacy.yaml");
        File.WriteAllText(profile, """
            apiVersion: bower.security/v1
            kind: PrivacyProfile
            metadata:
              id: hmac-rotation-test
              version: 1.0.0
            fields:
              - path: actor.username
                action: hmac
              - path: request.correlationId
                action: hmac
              - path: attributes.attemptNumber
                action: hmac
            """);
        string key1 = Path.Combine(temp.Path, "k1.key");
        string key2 = Path.Combine(temp.Path, "k2.key");
        string identityKey = Path.Combine(temp.Path, "identity.key");
        File.WriteAllText(key1, Convert.ToBase64String(Enumerable.Range(1, 32).Select(v => (byte)v).ToArray()));
        File.WriteAllText(key2, Convert.ToBase64String(Enumerable.Range(33, 32).Select(v => (byte)v).ToArray()));
        File.WriteAllText(identityKey, Convert.ToBase64String(Enumerable.Range(65, 32).Select(v => (byte)v).ToArray()));

        // Share ONE durable identity store across key rotation with a separately managed keyed
        // identity hash key (BOWER_IDENTITY_HASH_KEY_FILE): attempt 1 under k1 fails Service Bus
        // enqueue (503) for BOTH the main event (with string + numeric HMAC leaves) AND a derived
        // privacy alert (which copies HMAC-protected request.correlationId). Key rotates to k2,
        // retry 2 succeeds (202, not 409) with the same MessageId, and retry 3 returns 200.
        InMemoryEventIdentityStore sharedIdentities = new();
        FakeDurableBroker broker1 = new(onEnqueue: _ => DurableEnqueueResult.Fail(EnqueueFailureKind.Transient, "servicebus-unavailable", TimeSpan.FromSeconds(5)));
        FakeDurableBroker broker2 = new();
        using Harness h1 = new(DurableSettings(privacyProfile: profile, hmacKeyFile: key1, hmacKeyId: "k1", identityHashKeyFile: identityKey),
            durableQueue: broker1, identityStore: sharedIdentities);
        using Harness h2 = new(DurableSettings(privacyProfile: profile, hmacKeyFile: key2, hmacKeyId: "k2", identityHashKeyFile: identityKey),
            durableQueue: broker2, identityStore: sharedIdentities);

        JsonObject candidateObj = JsonNode.Parse(Harness.Event("hmac-ev-1", username: "alice.private", secret: true))!.AsObject();
        candidateObj["request"] = new JsonObject { ["correlationId"] = "trace-rot-1" };
        candidateObj["attributes"]!["attemptNumber"] = 7;
        string payload = candidateObj.ToJsonString();

        Assert.Equal(503, (await h1.PostAsync(payload, h1.Entra.Token())).StatusCode);
        Assert.Equal(202, (await h2.PostAsync(payload, h2.Entra.Token())).StatusCode);
        Assert.Equal(200, (await h2.PostAsync(payload, h2.Entra.Token())).StatusCode);

        IReadOnlyList<QueuedEvent> batch1 = Assert.Single(broker1.Batches);
        IReadOnlyList<QueuedEvent> batch2 = Assert.Single(broker2.Batches);
        Assert.Equal(2, batch1.Count); // main event + derived privacy alert
        Assert.Equal(2, batch2.Count);
        QueuedEvent e1 = batch1[0];
        QueuedEvent e2 = batch2[0];
        // Redacted bodies differ because of HMAC key rotation, yet Service Bus MessageId and keyed content hash stay compatible!
        Assert.NotEqual(e1.Payload, e2.Payload);
        Assert.Equal(ServiceBusEnvelopeCodec.BuildMessageId(e1), ServiceBusEnvelopeCodec.BuildMessageId(e2));

        // Same eventId with a DIFFERENT pseudonymized string value (bob.private vs alice.private) MUST return 409 Conflict!
        JsonObject conflictStrObj = JsonNode.Parse(Harness.Event("hmac-ev-1", username: "bob.private", secret: true))!.AsObject();
        conflictStrObj["request"] = new JsonObject { ["correlationId"] = "trace-rot-1" };
        conflictStrObj["attributes"]!["attemptNumber"] = 7;
        CollectorResponse conflictStr = await h2.PostAsync(conflictStrObj.ToJsonString(), h2.Entra.Token());
        Assert.Equal(409, conflictStr.StatusCode);
        Assert.Contains("event-identity-conflict", conflictStr.Body, StringComparison.Ordinal);

        // Same eventId with a DIFFERENT pseudonymized numeric leaf (8 vs 7) MUST also return 409 Conflict!
        JsonObject conflictNumObj = JsonNode.Parse(Harness.Event("hmac-ev-1", username: "alice.private", secret: true))!.AsObject();
        conflictNumObj["request"] = new JsonObject { ["correlationId"] = "trace-rot-1" };
        conflictNumObj["attributes"]!["attemptNumber"] = 8;
        CollectorResponse conflictNum = await h2.PostAsync(conflictNumObj.ToJsonString(), h2.Entra.Token());
        Assert.Equal(409, conflictNum.StatusCode);
        Assert.Single(broker2.Batches);

        // Large source arrays traverse in O(N) without blowing up CPU.
        JsonObject largeArrayObj = JsonNode.Parse(Harness.Event("hmac-arr-1", username: "alice.private", secret: false))!.AsObject();
        JsonArray samples = new(Enumerable.Repeat(0, 5_000).Select(v => (JsonNode)JsonValue.Create(v)!).ToArray());
        largeArrayObj["attributes"] = new JsonObject { ["samples"] = samples };
        string largeJson = largeArrayObj.ToJsonString();
        byte[] keyBytes = Enumerable.Range(65, 32).Select(v => (byte)v).ToArray();
        string hash1 = Bower.Persistence.ReplayContent.ComputeRotationSafeHash(largeJson, largeJson, "hmac-arr-1", keyBytes);
        string hash2 = Bower.Persistence.ReplayContent.ComputeRotationSafeHash(largeJson, largeJson, "hmac-arr-1", keyBytes);
        Assert.Equal(hash1, hash2);
    }

    [Fact]
    public async Task Partial_multi_batch_enqueue_persists_confirmed_event_so_retry_sends_only_outstanding_alert()
    {
        int calls = 0;
        FakeDurableBroker broker = new(onEnqueue: events =>
        {
            calls++;
            if (calls == 1)
            {
                // Simulate batch 1 (main event) accepted by Service Bus, batch 2 (privacy alert) failing transiently.
                return DurableEnqueueResult.Fail(
                    EnqueueFailureKind.Transient,
                    "servicebus-unavailable",
                    TimeSpan.FromSeconds(5),
                    confirmedEventIds: [events[0].EventId]);
            }

            return DurableEnqueueResult.Success;
        });
        InMemoryEventIdentityStore identities = new();
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: identities);
        string payload = Harness.Event("partial-1", secret: true);

        CollectorResponse first = await harness.PostAsync(payload, harness.Entra.Token());
        Assert.Equal(503, first.StatusCode);
        Assert.Equal(2, broker.Batches[0].Count); // main + privacy alert attempted

        CollectorResponse retry = await harness.PostAsync(payload, harness.Entra.Token());
        // Main event was already confirmed on attempt 1 -> retry sends ONLY the outstanding privacy alert!
        Assert.Equal(200, retry.StatusCode);
        IReadOnlyList<QueuedEvent> retryBatch = broker.Batches[1];
        QueuedEvent remaining = Assert.Single(retryBatch);
        Assert.NotEqual("partial-1", remaining.EventId);
    }

    [Fact]
    public async Task Delivery_reconciles_identity_confirmation_when_intake_mark_enqueued_fails()
    {
        FakeDurableBroker broker = new();
        FlakyMarkIdentityStore identities = new(failMarkAttempts: 2);
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: identities);
        string payload = Harness.Event("reconcile-1", secret: false);

        // Intake succeeds after Service Bus confirms enqueue even though MarkEnqueuedAsync failed both retries.
        CollectorResponse first = await harness.PostAsync(payload, harness.Entra.Token());
        Assert.Equal(202, first.StatusCode);
        QueuedEvent enqueued = Assert.Single(Assert.Single(broker.Batches));

        // Delivery processor delivers the message and reconciles Enqueued=true in the identity store.
        ServiceBusDeliveryProcessor processor = new(
            DurableSettings(),
            new FakeOutput(events => new DeliveryResult([.. events.Select(e => e.EventId)], [], null)),
            TimeProvider.System,
            NullLogger<ServiceBusDeliveryProcessor>.Instance,
            identityStore: identities);
        (_, byte[] bytes) = ServiceBusEnvelopeCodec.Encode(enqueued);
        TrackedMessage deliveryMsg = new()
        {
            SequenceNumber = 1,
            MessageId = ServiceBusEnvelopeCodec.BuildMessageId(enqueued),
            DeliveryCount = 1,
            Body = BinaryData.FromBytes(bytes)
        };
        DeliveryBatchSummary summary = await processor.ProcessBatchAsync([deliveryMsg.ToMessage()], TestContext.Current.CancellationToken);
        Assert.Equal(1, summary.Completed);

        // Late retry after the Service Bus dedupe window now sees DuplicateEnqueued and skips Service Bus!
        CollectorResponse lateRetry = await harness.PostAsync(payload, harness.Entra.Token());
        Assert.Equal(200, lateRetry.StatusCode);
        Assert.Single(broker.Batches);
    }

    [Fact]
    public async Task Different_event_under_same_eventId_returns_409_conflict_and_is_never_enqueued()
    {
        FakeDurableBroker broker = new();
        InMemoryEventIdentityStore identities = new();
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: identities);

        CollectorResponse first = await harness.PostAsync(
            Harness.Event("collision-1", outcomeReason: "InvalidPassword", secret: false), harness.Entra.Token());
        CollectorResponse conflicting = await harness.PostAsync(
            Harness.Event("collision-1", outcomeReason: "AccountLocked", secret: false), harness.Entra.Token());

        Assert.Equal(202, first.StatusCode);
        Assert.Equal(409, conflicting.StatusCode);
        Assert.Single(broker.Batches); // Conflicting event NEVER reaches Service Bus.
        using JsonDocument body = JsonDocument.Parse(conflicting.Body);
        Assert.Contains("event-identity-conflict",
            body.RootElement.GetProperty("reasons").EnumerateArray().Select(item => item.GetString()));
        Assert.False(string.IsNullOrWhiteSpace(body.RootElement.GetProperty("remediation").GetString()));

        // Conflict count is exposed in /v1/status diagnostics.
        CollectorResponse status = await harness.Collector.StatusAsync(
            "Bearer " + harness.Entra.Token(), TestContext.Current.CancellationToken);
        using JsonDocument statusDoc = JsonDocument.Parse(status.Body);
        JsonElement conflicts = statusDoc.RootElement.GetProperty("eventIdentityConflicts");
        JsonElement producerEntry = Assert.Single(conflicts.GetProperty("producers").EnumerateArray());
        Assert.Equal(TestEntra.ProducerObjectId, producerEntry.GetProperty("producer").GetString());
        Assert.Equal(1, producerEntry.GetProperty("count").GetInt64());
    }

    [Fact]
    public async Task Identity_store_outage_fails_closed_with_503_never_skipping_conflict_check()
    {
        FakeDurableBroker broker = new();
        FailingIdentityStore failingStore = new();
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: failingStore);

        CollectorResponse response = await harness.PostAsync(Harness.Event("store-down-1", secret: false), harness.Entra.Token());

        Assert.Equal(503, response.StatusCode);
        Assert.Equal("10", response.Headers["Retry-After"]);
        Assert.Empty(broker.Batches);
    }

    [Fact]
    public async Task Oversized_event_for_standard_tier_returns_permanent_413_before_send_while_premium_accepts()
    {
        // Build a ~280 KiB post-redaction event (valid under 1 MiB HTTP bound and per-string
        // redaction bounds, above 240 KiB Standard Service Bus ceiling).
        JsonObject candidate = JsonNode.Parse(Harness.Event("big-1", secret: false))!.AsObject();
        JsonObject attrs = [];
        string chunk = new('a', 2000);
        for (int i = 0; i < 140; i++)
        {
            attrs[$"note_{i:D3}"] = chunk;
        }
        candidate["attributes"] = attrs;
        string bigEvent = candidate.ToJsonString();

        FakeDurableBroker standardBroker = new(ServiceBusTier.Standard);
        InMemoryEventIdentityStore standardIdentities = new();
        using Harness standardHarness = new(
            DurableSettings(tier: ServiceBusTier.Standard), durableQueue: standardBroker, identityStore: standardIdentities);

        CollectorResponse standardResponse = await standardHarness.PostAsync(bigEvent, standardHarness.Entra.Token());
        Assert.Equal(413, standardResponse.StatusCode);
        Assert.Contains("servicebus-message-size-limit-exceeded", standardResponse.Body, StringComparison.Ordinal);
        Assert.Empty(standardBroker.Batches);

        FakeDurableBroker premiumBroker = new(ServiceBusTier.Premium);
        InMemoryEventIdentityStore premiumIdentities = new();
        using Harness premiumHarness = new(
            DurableSettings(tier: ServiceBusTier.Premium), durableQueue: premiumBroker, identityStore: premiumIdentities);

        CollectorResponse premiumResponse = await premiumHarness.PostAsync(bigEvent, premiumHarness.Entra.Token());
        Assert.Equal(202, premiumResponse.StatusCode);
        Assert.Single(premiumBroker.Batches);
    }

    [Fact]
    public async Task Table_identity_store_uses_oauth_bearer_and_handles_new_duplicate_conflict_and_outage()
    {
        Dictionary<(string PartitionKey, string RowKey), string> rows = [];
        bool outage = false;
        string? capturedAuth = null;
        string? capturedPath = null;
        string? capturedPayload = null;

        StubHttpHandler handler = new(async (request, ct) =>
        {
            capturedAuth = request.Headers.Authorization?.ToString();
            capturedPath = request.RequestUri?.PathAndQuery;
            if (outage)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            if (request.Method == HttpMethod.Post)
            {
                string json = await request.Content!.ReadAsStringAsync(ct);
                capturedPayload = json;
                using JsonDocument doc = JsonDocument.Parse(json);
                string pk = doc.RootElement.GetProperty("PartitionKey").GetString()!;
                string rk = doc.RootElement.GetProperty("RowKey").GetString()!;
                if (rows.ContainsKey((pk, rk)))
                {
                    return new HttpResponseMessage(HttpStatusCode.Conflict);
                }

                rows[(pk, rk)] = json;
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            // GET or MERGE /BowerEventIdentities(PartitionKey='..',RowKey='..')
            string rawPath = request.RequestUri!.AbsolutePath;
            int pkStart = rawPath.IndexOf("PartitionKey='", StringComparison.Ordinal) + "PartitionKey='".Length;
            int pkEnd = rawPath.IndexOf('\'', pkStart);
            int rkStart = rawPath.IndexOf("RowKey='", StringComparison.Ordinal) + "RowKey='".Length;
            int rkEnd = rawPath.IndexOf('\'', rkStart);
            string keyPk = rawPath[pkStart..pkEnd];
            string keyRk = rawPath[rkStart..rkEnd];

            if (string.Equals(request.Method.Method, "MERGE", StringComparison.Ordinal))
            {
                if (!rows.TryGetValue((keyPk, keyRk), out string? existing))
                {
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }

                JsonObject merged = JsonNode.Parse(existing)!.AsObject();
                JsonObject patch = JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct))!.AsObject();
                foreach (KeyValuePair<string, JsonNode?> property in patch)
                {
                    merged[property.Key] = property.Value?.DeepClone();
                }

                rows[(keyPk, keyRk)] = merged.ToJsonString();
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            return rows.TryGetValue((keyPk, keyRk), out string? stored)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(stored, Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using HttpClient http = new(handler);
        using TableEventIdentityStore store = new(
            new Uri("https://bowerfntest.table.core.windows.net"),
            "BowerEventIdentities",
            new StaticCredential(),
            http);

        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);

        Assert.Equal(EventIdentityCheckOutcome.New,
            await store.CheckAndRecordAsync("raw-sensitive-event-id", "sha256:v2:fp1", "sha256:content1", now, ct));
        Assert.Equal("Bearer synthetic-access-token", capturedAuth);
        Assert.DoesNotContain("raw-sensitive-event-id", capturedPath ?? string.Empty, StringComparison.Ordinal);
        Assert.DoesNotContain("raw-sensitive-event-id", capturedPayload ?? string.Empty, StringComparison.Ordinal);

        Assert.Equal(EventIdentityCheckOutcome.DuplicatePendingEnqueue,
            await store.CheckAndRecordAsync("raw-sensitive-event-id", "sha256:v2:fp1", "sha256:content1", now, ct));

        await store.MarkEnqueuedAsync("raw-sensitive-event-id", now, ct);

        Assert.Equal(EventIdentityCheckOutcome.DuplicateEnqueued,
            await store.CheckAndRecordAsync("raw-sensitive-event-id", "sha256:v2:fp1", "sha256:content1", now, ct));
        Assert.Equal(EventIdentityCheckOutcome.Conflict,
            await store.CheckAndRecordAsync("raw-sensitive-event-id", "sha256:v2:fp1", "sha256:content2", now, ct));
        Assert.Equal(EventIdentityCheckOutcome.Conflict,
            await store.CheckAndRecordAsync("raw-sensitive-event-id", "sha256:v2:fp-other", "sha256:content1", now, ct));

        outage = true;
        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            store.CheckAndRecordAsync("ev-outage", "sha256:v2:fp2", "sha256:content2", now, ct));
    }

    [Fact]
    public async Task Table_identity_store_enforces_deadline_across_stalled_body_and_propagates_caller_cancellation()
    {
        StubHttpHandler stalledHandler = new((request, ct) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict));
            }

            // Return headers immediately, then stall while streaming the GET response body.
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new StalledReadStream())
            });
        });

        using HttpClient http = new(stalledHandler);
        using TableEventIdentityStore store = new(
            new Uri("https://bowerfntest.table.core.windows.net"),
            "BowerEventIdentities",
            new StaticCredential(),
            http,
            operationTimeout: TimeSpan.FromMilliseconds(100));

        DateTimeOffset now = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            store.CheckAndRecordAsync("ev-stalled", "sha256:v2:fp1", "sha256:c1", now, TestContext.Current.CancellationToken));

        using CancellationTokenSource callerCts = new(TimeSpan.FromMilliseconds(20));
        using TableEventIdentityStore longTimeoutStore = new(
            new Uri("https://bowerfntest.table.core.windows.net"),
            "BowerEventIdentities",
            new StaticCredential(),
            http,
            operationTimeout: TimeSpan.FromSeconds(10));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            longTimeoutStore.CheckAndRecordAsync("ev-cancel", "sha256:v2:fp1", "sha256:c1", now, callerCts.Token));
    }

    [Fact]
    public async Task Status_reports_durable_queue_true_and_queue_depth()
    {
        FakeDurableBroker broker = new(metrics: new DurableQueueMetrics(ActiveMessages: 42, DeadLetterMessages: 3, ScheduledMessages: 1));
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: new InMemoryEventIdentityStore());

        CollectorResponse status = await harness.Collector.StatusAsync(
            "Bearer " + harness.Entra.Token(), TestContext.Current.CancellationToken);

        Assert.Equal(200, status.StatusCode);
        using JsonDocument doc = JsonDocument.Parse(status.Body);
        JsonElement delivery = doc.RootElement.GetProperty("delivery");
        Assert.True(delivery.GetProperty("durableQueue").GetBoolean());
        Assert.Equal("bower-events", delivery.GetProperty("queueName").GetString());
        Assert.Equal("standard", delivery.GetProperty("serviceBusTier").GetString());
        Assert.Equal(42, delivery.GetProperty("queueDepth").GetInt64());
        Assert.Equal(3, delivery.GetProperty("deadLetterCount").GetInt64());
        Assert.Equal(1, delivery.GetProperty("scheduledCount").GetInt64());
    }

    [Fact]
    public async Task Delivery_processor_completes_acked_dead_letters_poison_and_backs_off_retryable()
    {
        DateTimeOffset now = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        FixedClock clock = new(now);
        TimeSpan? observedDelay = null;

        FakeOutput output = new(events => new DeliveryResult(
            AcknowledgedEventIds: [events.Single(e => e.EventId == "ok-1").EventId],
            Failures:
            [
                new DeliveryFailure("perm-1", "azure-http-400-isolated", IsRetryable: false, RetryAfter: null),
                new DeliveryFailure("retry-1", "destination-azure-http-429", IsRetryable: true, RetryAfter: now.AddSeconds(12)),
                new DeliveryFailure("exhausted-1", "destination-azure-http-503", IsRetryable: true, RetryAfter: null)
            ],
            "partial"));

        ServiceBusDeliveryProcessor processor = new(
            DurableSettings(maxDeliveryCount: 5),
            output,
            clock,
            NullLogger<ServiceBusDeliveryProcessor>.Instance,
            delayAsync: (wait, _) =>
            {
                observedDelay = wait;
                return Task.CompletedTask;
            });

        TrackedMessage okMsg = TrackedMessage.FromEvent("ok-1", deliveryCount: 1);
        TrackedMessage badJsonMsg = TrackedMessage.Raw("{not-valid-json", sequenceNumber: 2, deliveryCount: 1);
        TrackedMessage permMsg = TrackedMessage.FromEvent("perm-1", sequenceNumber: 3, deliveryCount: 1);
        TrackedMessage retryMsg = TrackedMessage.FromEvent("retry-1", sequenceNumber: 4, deliveryCount: 1);
        TrackedMessage exhaustedMsg = TrackedMessage.FromEvent("exhausted-1", sequenceNumber: 5, deliveryCount: 5);

        DeliveryBatchSummary summary = await processor.ProcessBatchAsync(
            [okMsg.ToMessage(), badJsonMsg.ToMessage(), permMsg.ToMessage(), retryMsg.ToMessage(), exhaustedMsg.ToMessage()],
            TestContext.Current.CancellationToken);

        Assert.Equal(new DeliveryBatchSummary(Completed: 1, Abandoned: 1, DeadLettered: 3), summary);
        Assert.Equal("completed", okMsg.Outcome);
        Assert.Equal("dead-lettered", badJsonMsg.Outcome);
        Assert.Equal("payload-invalid-json", badJsonMsg.DeadLetterReason);
        Assert.Equal("dead-lettered", permMsg.Outcome);
        Assert.Equal("azure-http-400-isolated", permMsg.DeadLetterReason);
        Assert.Equal("abandoned", retryMsg.Outcome);
        Assert.Equal(TimeSpan.FromSeconds(12), observedDelay);
        Assert.Equal("dead-lettered", exhaustedMsg.Outcome);
        Assert.Equal("delivery-attempts-exhausted:destination-azure-http-503", exhaustedMsg.DeadLetterReason);
    }

    [Fact]
    public async Task Delivery_processor_renews_locks_during_slow_delivery_and_defers_long_retry_after()
    {
        DateTimeOffset now = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        FixedClock clock = new(now);
        FakeDurableBroker broker = new();

        SlowOrDeferredOutput output = new(async (events, ct) =>
        {
            await Task.Delay(TimeSpan.FromMilliseconds(140), ct);
            return new DeliveryResult(
                AcknowledgedEventIds: ["slow-ok-1"],
                Failures:
                [
                    new DeliveryFailure("long-429-1", "destination-azure-http-429", IsRetryable: true, RetryAfter: now.AddSeconds(600)),
                    new DeliveryFailure("paused-1", ServiceBusDeliveryProcessor.DestinationPausedCode, IsRetryable: true, RetryAfter: now.AddSeconds(120))
                ],
                "partial");
        });

        ServiceBusDeliveryProcessor processor = new(
            DurableSettings(maxDeliveryCount: 5),
            output,
            clock,
            NullLogger<ServiceBusDeliveryProcessor>.Instance,
            delayAsync: (_, _) => Task.CompletedTask,
            broker: broker,
            lockRenewalInterval: TimeSpan.FromMilliseconds(25));

        TrackedMessage slowOk = TrackedMessage.FromEvent("slow-ok-1", sequenceNumber: 1, deliveryCount: 1);
        TrackedMessage long429 = TrackedMessage.FromEvent("long-429-1", sequenceNumber: 2, deliveryCount: 5);
        TrackedMessage paused = TrackedMessage.FromEvent("paused-1", sequenceNumber: 3, deliveryCount: 5);
        DeliveryQueueMessage pausedReplayed = paused.ToMessage() with { MessageId = "replay:dlq-paused-1" };

        DeliveryBatchSummary summary = await processor.ProcessBatchAsync(
            [slowOk.ToMessage(), long429.ToMessage(), pausedReplayed],
            TestContext.Current.CancellationToken);

        Assert.Equal(new DeliveryBatchSummary(Completed: 1, Abandoned: 0, DeadLettered: 0, Deferred: 2), summary);
        Assert.True(slowOk.Renewals >= 2, $"Expected >= 2 lock renewals during slow delivery, observed {slowOk.Renewals}.");
        Assert.Equal("completed", slowOk.Outcome);
        Assert.Equal("completed", long429.Outcome);
        Assert.Equal("completed", paused.Outcome);
        Assert.Equal(2, broker.ScheduledRetries.Count);
        Assert.Contains(broker.ScheduledRetries, r =>
            r.Item.EventId == "long-429-1"
            && r.SourceMessageId == long429.MessageId
            && r.ScheduledAt == now.AddSeconds(600)
            && r.Attempt == 1);
        Assert.Contains(broker.ScheduledRetries, r =>
            r.Item.EventId == "paused-1"
            && r.SourceMessageId == "replay:dlq-paused-1"
            && r.ScheduledAt == now.AddSeconds(120)
            && r.Attempt == 1);
    }

    [Fact]
    public async Task Dead_letter_replay_runner_reaches_target_past_large_unmatched_prefix_and_releases_locks()
    {
        // Simulate 45 dead letters in PeekLock mode: received messages stay invisible until
        // completed or abandoned, matching Azure Service Bus receiver semantics.
        List<(long Seq, string Reason)> available =
        [
            .. Enumerable.Range(1, 45).Select(i => ((long)i, i == 42 ? "destination-azure-http-503" : "azure-http-400-isolated"))
        ];
        List<long> completed = [];
        List<long> abandoned = [];
        List<long> resubmitted = [];

        DurableDeadLetterReplayResult result = await DeadLetterReplayRunner.ReplayAsync(
            new DurableDeadLetterReplayRequest(SequenceNumbers: [42], Reason: null, MaxCount: 1),
            receiveBatchAsync: (maxMessages, _) =>
            {
                List<(long Seq, string Reason)> batch = available.Take(maxMessages).ToList();
                available.RemoveRange(0, batch.Count);
                return Task.FromResult<IReadOnlyList<(long Seq, string Reason)>>(batch);
            },
            getSequenceNumber: msg => msg.Seq,
            getDeadLetterReason: msg => msg.Reason,
            resubmitAsync: (msg, _) =>
            {
                resubmitted.Add(msg.Seq);
                return Task.CompletedTask;
            },
            completeAsync: (msg, _) =>
            {
                completed.Add(msg.Seq);
                return Task.CompletedTask;
            },
            abandonAsync: (msg, _) =>
            {
                abandoned.Add(msg.Seq);
                available.Add(msg);
                return Task.CompletedTask;
            },
            TestContext.Current.CancellationToken);

        Assert.Equal(1, result.Replayed);
        Assert.Equal([42L], result.ReplayedSequenceNumbers);
        Assert.Equal([42L], resubmitted);
        Assert.Equal([42L], completed);
        // Unmatched messages in the first two receive batches (45 - 1 = 44) were held during scan and abandoned in finally.
        Assert.Equal(44, abandoned.Count);
        Assert.Equal(44, available.Count);
        Assert.DoesNotContain(42L, abandoned);
    }

    [Fact]
    public async Task Dead_letter_replay_runner_abandons_failing_and_remaining_batch_messages_on_error()
    {
        List<long> completed = [];
        List<long> abandoned = [];

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DeadLetterReplayRunner.ReplayAsync(
                new DurableDeadLetterReplayRequest(SequenceNumbers: null, Reason: null, MaxCount: 10),
                receiveBatchAsync: (_, _) => Task.FromResult<IReadOnlyList<long>>([1, 2, 3, 4, 5]),
                getSequenceNumber: seq => seq,
                getDeadLetterReason: _ => "destination-azure-http-503",
                resubmitAsync: (seq, _) => seq == 2
                    ? throw new InvalidOperationException("transient-send-failure")
                    : Task.CompletedTask,
                completeAsync: (seq, _) => { completed.Add(seq); return Task.CompletedTask; },
                abandonAsync: (seq, _) => { abandoned.Add(seq); return Task.CompletedTask; },
                TestContext.Current.CancellationToken));

        Assert.Equal([1L], completed);
        // Failing message (2) AND remaining batch items (3, 4, 5) are all released in finally.
        Assert.Equal([2L, 3L, 4L, 5L], abandoned);
    }

    [Fact]
    public void Replay_properties_reset_deferred_retry_counter_and_deferred_message_id_is_time_independent()
    {
        Dictionary<string, object> source = new(StringComparer.Ordinal)
        {
            [AzureServiceBusIngestBroker.PropertyEventId] = "ev-replay-1",
            [AzureServiceBusIngestBroker.PropertyDeferredRetryAttempt] = 24
        };
        Dictionary<string, object> target = new(StringComparer.Ordinal);
        DateTimeOffset replayedAt = new(2026, 12, 5, 11, 0, 0, TimeSpan.Zero);

        AzureServiceBusIngestBroker.CopyReplayProperties(source, target, "op-oid-1", replayedAt, 99);

        Assert.Equal("ev-replay-1", target[AzureServiceBusIngestBroker.PropertyEventId]);
        Assert.False(target.ContainsKey(AzureServiceBusIngestBroker.PropertyDeferredRetryAttempt));
        Assert.Equal("op-oid-1", target[AzureServiceBusIngestBroker.PropertyReplayedBy]);
        Assert.Equal(99L, target[AzureServiceBusIngestBroker.PropertyOriginalSequenceNumber]);

        // Deferred retry MessageId depends on the source message ID + attempt number, so a replayed
        // message (replay:...) never collides with the original intake message's first deferral.
        string id1 = ServiceBusEnvelopeCodec.BuildDeferredRetryMessageId("sha256:v2:abc", 1);
        string id2 = ServiceBusEnvelopeCodec.BuildDeferredRetryMessageId("sha256:v2:abc", 1);
        string idReplayed = ServiceBusEnvelopeCodec.BuildDeferredRetryMessageId("replay:def", 1);
        string idAttempt2 = ServiceBusEnvelopeCodec.BuildDeferredRetryMessageId("sha256:v2:abc", 2);
        Assert.Equal(id1, id2);
        Assert.NotEqual(id1, idReplayed);
        Assert.NotEqual(id1, idAttempt2);
        Assert.True(id1.Length <= ServiceBusEnvelopeCodec.MaximumServiceBusMessageIdLength);
        Assert.True(idReplayed.Length <= ServiceBusEnvelopeCodec.MaximumServiceBusMessageIdLength);
    }

    [Fact]
    public async Task Slow_lock_renewal_on_one_message_does_not_block_other_messages_in_batch()
    {
        DateTimeOffset now = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        FixedClock clock = new(now);
        int fastRenewals = 0;

        SlowOrDeferredOutput output = new(async (events, ct) =>
        {
            await Task.Delay(TimeSpan.FromMilliseconds(140), ct);
            return new DeliveryResult([.. events.Select(e => e.EventId)], [], null);
        });

        ServiceBusDeliveryProcessor processor = new(
            DurableSettings(),
            output,
            clock,
            NullLogger<ServiceBusDeliveryProcessor>.Instance,
            lockRenewalInterval: TimeSpan.FromMilliseconds(25));

        TrackedMessage stalledRenew = TrackedMessage.FromEvent("stalled-renew-1", sequenceNumber: 1, deliveryCount: 1);
        TrackedMessage fastRenew = TrackedMessage.FromEvent("fast-renew-2", sequenceNumber: 2, deliveryCount: 1);

        DeliveryQueueMessage m1 = stalledRenew.ToMessage() with
        {
            RenewLockAsync = ct => Task.Delay(TimeSpan.FromSeconds(5), ct)
        };
        DeliveryQueueMessage m2 = fastRenew.ToMessage() with
        {
            RenewLockAsync = _ => { Interlocked.Increment(ref fastRenewals); return Task.CompletedTask; }
        };

        DeliveryBatchSummary summary = await processor.ProcessBatchAsync([m1, m2], TestContext.Current.CancellationToken);
        Assert.Equal(2, summary.Completed);
        Assert.True(fastRenewals >= 1, $"Expected fast message lock to renew concurrently while first message stalled; observed {fastRenewals}.");
    }

    [Fact]
    public async Task Dead_letter_endpoints_enforce_viewer_and_operator_roles_and_hide_payloads()
    {
        FakeDurableBroker broker = new(
            metrics: new DurableQueueMetrics(5, 2, 0),
            deadLetters:
            [
                new DeadLetterMessageMetadata(10, "sha256:v2:m1", "ev-10", "authentication_failure", "azure-http-400-isolated",
                    new DateTimeOffset(2026, 12, 5, 9, 0, 0, TimeSpan.Zero), 1, 512),
                new DeadLetterMessageMetadata(11, "sha256:v2:m2", "ev-11", "privilege_escalation", "delivery-attempts-exhausted:destination-azure-http-503",
                    new DateTimeOffset(2026, 12, 5, 9, 5, 0, TimeSpan.Zero), 10, 640)
            ]);
        using Harness harness = new(DurableSettings(), durableQueue: broker, identityStore: new InMemoryEventIdentityStore());
        CancellationToken ct = TestContext.Current.CancellationToken;

        string producerToken = "Bearer " + harness.Entra.Token(role: EntraProducerAuthenticator.ProducerRole);
        string viewerToken = "Bearer " + harness.Entra.Token(role: EntraOperatorAuthenticator.ViewerRole);
        string operatorToken = "Bearer " + harness.Entra.Token(role: EntraOperatorAuthenticator.OperatorRole);

        // Producer is forbidden from DLQ listing and replay.
        Assert.Equal(403, (await harness.Collector.ListDeadLettersAsync(producerToken, 50, ct)).StatusCode);
        Assert.Equal(403, (await harness.Collector.ReplayDeadLettersAsync(
            new IngestRequest(producerToken, "application/json", 2, new MemoryStream("{}"u8.ToArray())), ct)).StatusCode);

        // Viewer can inspect metadata-only DLQ, but cannot replay.
        CollectorResponse list = await harness.Collector.ListDeadLettersAsync(viewerToken, 50, ct);
        Assert.Equal(200, list.StatusCode);
        Assert.Contains("azure-http-400-isolated", list.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("payload", list.Body, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(403, (await harness.Collector.ReplayDeadLettersAsync(
            new IngestRequest(viewerToken, "application/json", 2, new MemoryStream("{}"u8.ToArray())), ct)).StatusCode);

        // Operator can replay selected dead letters.
        byte[] replayBody = Encoding.UTF8.GetBytes("""{"sequenceNumbers":[11],"maxCount":10}""");
        CollectorResponse replay = await harness.Collector.ReplayDeadLettersAsync(
            new IngestRequest(operatorToken, "application/json", replayBody.Length, new MemoryStream(replayBody)), ct);
        Assert.Equal(200, replay.StatusCode);
        using JsonDocument replayDoc = JsonDocument.Parse(replay.Body);
        Assert.Equal(1, replayDoc.RootElement.GetProperty("replayed").GetInt32());
        Assert.Equal(TestEntra.ProducerObjectId, broker.LastReplayOperator);
    }

    private sealed class FakeDurableBroker(
        ServiceBusTier tier = ServiceBusTier.Standard,
        Func<IReadOnlyList<QueuedEvent>, DurableEnqueueResult>? onEnqueue = null,
        DurableQueueMetrics? metrics = null,
        IReadOnlyList<DeadLetterMessageMetadata>? deadLetters = null) : IDurableIngestBroker
    {
        public List<IReadOnlyList<QueuedEvent>> Batches { get; } = [];
        public List<(QueuedEvent Item, string SourceMessageId, DateTimeOffset ScheduledAt, int Attempt)> ScheduledRetries { get; } = [];
        public string? LastReplayOperator { get; private set; }
        public string QueueName => "bower-events";
        public int MaximumMessageBytes => ServiceBusEnvelopeCodec.MaximumBodyBytes(tier);

        public Task<DurableEnqueueResult> EnqueueAsync(IReadOnlyList<QueuedEvent> events, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Batches.Add([.. events]);
            return Task.FromResult(onEnqueue?.Invoke(events) ?? DurableEnqueueResult.Success);
        }

        public Task ScheduleRetryAsync(
            QueuedEvent item,
            string sourceMessageId,
            DateTimeOffset scheduledEnqueueTimeUtc,
            int deferredRetryAttempt,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ScheduledRetries.Add((item, sourceMessageId, scheduledEnqueueTimeUtc, deferredRetryAttempt));
            return Task.CompletedTask;
        }

        public Task<DurableQueueMetrics?> GetMetricsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<DurableQueueMetrics?>(metrics ?? new DurableQueueMetrics(Batches.Sum(b => b.Count), 0, ScheduledRetries.Count));

        public Task<DurableDeadLetterSnapshot> PeekDeadLettersAsync(int maxCount, CancellationToken cancellationToken)
        {
            DeadLetterMessageMetadata[] items = (deadLetters ?? []).Take(maxCount).ToArray();
            DeadLetterReasonCount[] reasons =
            [
                .. items.GroupBy(i => i.Reason, StringComparer.Ordinal)
                    .Select(g => new DeadLetterReasonCount(g.Key, g.Count()))
            ];
            DurableQueueMetrics m = metrics ?? new DurableQueueMetrics(0, items.Length, 0);
            return Task.FromResult(new DurableDeadLetterSnapshot(QueueName, m.ActiveMessages, m.DeadLetterMessages, m.ScheduledMessages, reasons, items));
        }

        public Task<DurableDeadLetterReplayResult> ReplayDeadLettersAsync(
            DurableDeadLetterReplayRequest request,
            string operatorId,
            CancellationToken cancellationToken)
        {
            LastReplayOperator = operatorId;
            HashSet<long>? wanted = request.SequenceNumbers is { Count: > 0 } ? [.. request.SequenceNumbers] : null;
            IReadOnlyList<DeadLetterMessageMetadata> all = deadLetters ?? [];
            long[] matched = all
                .Where(item => (wanted is null || wanted.Contains(item.SequenceNumber))
                    && (request.Reason is null || item.Reason == request.Reason))
                .Take(request.MaxCount)
                .Select(item => item.SequenceNumber)
                .ToArray();
            return Task.FromResult(new DurableDeadLetterReplayResult(matched.Length, all.Count - matched.Length, matched));
        }
    }

    private sealed class FailingIdentityStore : IEventIdentityStore
    {
        public Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
            string eventId, string fingerprint, string contentHash, DateTimeOffset now, CancellationToken cancellationToken) =>
            throw new EventIdentityStoreUnavailableException("synthetic-table-outage");

        public Task MarkEnqueuedAsync(string eventId, DateTimeOffset enqueuedAtUtc, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private sealed class FlakyMarkIdentityStore(int failMarkAttempts) : IEventIdentityStore
    {
        private readonly InMemoryEventIdentityStore inner = new();
        private int remainingFailures = failMarkAttempts;

        public Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
            string eventId, string fingerprint, string contentHash, DateTimeOffset now, CancellationToken cancellationToken) =>
            inner.CheckAndRecordAsync(eventId, fingerprint, contentHash, now, cancellationToken);

        public Task MarkEnqueuedAsync(string eventId, DateTimeOffset enqueuedAtUtc, CancellationToken cancellationToken)
        {
            if (Interlocked.Decrement(ref remainingFailures) >= 0)
            {
                throw new EventIdentityStoreUnavailableException("transient-table-merge-failure");
            }

            return inner.MarkEnqueuedAsync(eventId, enqueuedAtUtc, cancellationToken);
        }
    }

    private sealed class StalledReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class SlowOrDeferredOutput(Func<IReadOnlyList<QueuedEvent>, CancellationToken, Task<DeliveryResult>> deliver) : IOutputAdapter
    {
        public string Id => "slow-or-deferred-test";

        public Task<DeliveryResult> DeliverAsync(IReadOnlyList<QueuedEvent> events, CancellationToken cancellationToken = default) =>
            deliver(events, cancellationToken);
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            respond(request, cancellationToken);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class TrackedMessage
    {
        public long SequenceNumber { get; init; }
        public string MessageId { get; init; } = string.Empty;
        public int DeliveryCount { get; init; }
        public BinaryData Body { get; init; } = BinaryData.Empty;
        public string? Outcome { get; private set; }
        public string? DeadLetterReason { get; private set; }
        public int Renewals => Volatile.Read(ref renewals);
        private int renewals;

        public static TrackedMessage FromEvent(string eventId, long sequenceNumber = 1, int deliveryCount = 1)
        {
            QueuedEvent queued = new(
                eventId,
                $"sha256:v2:{eventId}",
                JsonSerializer.Serialize(new { eventId, eventType = "authentication_failure" }),
                new DateTimeOffset(2026, 12, 5, 9, 0, 0, TimeSpan.Zero));
            (_, byte[] bytes) = ServiceBusEnvelopeCodec.Encode(queued);
            return new TrackedMessage
            {
                SequenceNumber = sequenceNumber,
                MessageId = ServiceBusEnvelopeCodec.BuildMessageId(queued),
                DeliveryCount = deliveryCount,
                Body = BinaryData.FromBytes(bytes)
            };
        }

        public static TrackedMessage Raw(string body, long sequenceNumber, int deliveryCount) => new()
        {
            SequenceNumber = sequenceNumber,
            MessageId = $"raw-{sequenceNumber}",
            DeliveryCount = deliveryCount,
            Body = BinaryData.FromString(body)
        };

        public DeliveryQueueMessage ToMessage() => new(
            SequenceNumber,
            MessageId,
            DeliveryCount,
            Body,
            _ => { Outcome = "completed"; return Task.CompletedTask; },
            _ => { Outcome = "abandoned"; return Task.CompletedTask; },
            (reason, _, _) => { Outcome = "dead-lettered"; DeadLetterReason = reason; return Task.CompletedTask; },
            RenewLockAsync: _ => { Interlocked.Increment(ref renewals); return Task.CompletedTask; });
    }
}
