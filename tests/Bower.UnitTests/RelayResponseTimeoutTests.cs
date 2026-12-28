using System.Net;
using Bower.Abstractions;
using Bower.Forwarding;

namespace Bower.UnitTests;

public sealed class RelayResponseTimeoutTests
{
    [Fact]
    public async Task StalledResponseBodyHoldsEveryBatchForRetryWithoutAcknowledgement()
    {
        using CancellationTokenSource safety = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        safety.CancelAfter(TimeSpan.FromSeconds(5));
        using StalledResponseHandler handler = new();
        using HttpClient client = new(handler)
        {
            BaseAddress = new Uri("https://relay.example.test"),
            Timeout = TimeSpan.FromMilliseconds(100)
        };
        RelayOutput output = new(client, "edge-01");
        QueuedEvent[] events = [.. Enumerable.Range(0, RelayProtocol.MaximumBatchEvents + 1)
            .Select(index => new QueuedEvent($"e{index}", $"f{index}", "{}", DateTimeOffset.UtcNow))];

        DeliveryResult result = await output.DeliverAsync(events, safety.Token);

        Assert.Equal(1, handler.Requests);
        Assert.True(handler.BodyReadStarted.Task.IsCompletedSuccessfully);
        Assert.Empty(result.AcknowledgedEventIds);
        Assert.Null(result.DestinationAcknowledgement);
        Assert.Equal(events.Length, result.Failures.Count);
        Assert.All(result.Failures, failure =>
        {
            Assert.Equal("destination-relay-unavailable", failure.Code);
            Assert.True(failure.IsRetryable);
            Assert.True(failure.IsDestinationFailure);
        });
    }

    [Fact]
    public async Task CallerCancellationDuringResponseBodyPropagates()
    {
        using CancellationTokenSource cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using StalledResponseHandler handler = new();
        using HttpClient client = new(handler) { BaseAddress = new Uri("https://relay.example.test") };
        RelayOutput output = new(client, "edge-01");
        Task<DeliveryResult> delivery = output.DeliverAsync(
            [new QueuedEvent("e1", "f1", "{}", DateTimeOffset.UtcNow)], cancellation.Token);
        await handler.BodyReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => delivery);
    }

    [Fact]
    public void Constructor_ValidatesClientBaseAddressAndCollectorId()
    {
        Assert.Throws<ArgumentNullException>(() => new RelayOutput(null!, "edge-01"));
        using HttpClient noBase = new();
        Assert.Throws<ArgumentException>(() => new RelayOutput(noBase, "edge-01"));
        using HttpClient withBase = new() { BaseAddress = new Uri("https://relay.example.test") };
        Assert.ThrowsAny<ArgumentException>(() => new RelayOutput(withBase, "   "));
    }

    [Fact]
    public async Task CallerCancellationAfterFirstBatchPreservesAcknowledgements()
    {
        using CancellationTokenSource cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        int call = 0;
        using HttpClient client = new(new LambdaHandler((request, ct) =>
        {
            call++;
            if (call == 1)
            {
                string results = string.Join(',', Enumerable.Range(0, RelayProtocol.MaximumBatchEvents)
                    .Select(i => $$"""{"eventId":"e{{i}}","status":"accepted"}"""));
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        $$"""{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":1,"hash":"h"},"results":[{{results}}]}""")
                });
            }

            cancellation.Cancel();
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }))
        { BaseAddress = new Uri("https://relay.example.test") };
        RelayOutput output = new(client, "edge-01");
        QueuedEvent[] events = [.. Enumerable.Range(0, RelayProtocol.MaximumBatchEvents + 1)
            .Select(index => new QueuedEvent($"e{index}", $"f{index}", "{}", DateTimeOffset.UtcNow))];

        DeliveryResult result = await output.DeliverAsync(events, cancellation.Token);

        Assert.Equal(RelayProtocol.MaximumBatchEvents, result.AcknowledgedEventIds.Count);
        DeliveryFailure remaining = Assert.Single(result.Failures);
        Assert.Equal($"e{RelayProtocol.MaximumBatchEvents}", remaining.EventId);
        Assert.Equal("destination-relay-cancelled", remaining.Code);
        Assert.True(remaining.IsRetryable);
    }

    [Fact]
    public async Task Batch413_BisectsAndDeliversHealthyEvents()
    {
        int requests = 0;
        using HttpClient client = new(new LambdaHandler(async (request, ct) =>
        {
            requests++;
            string body = await request.Content!.ReadAsStringAsync(ct);
            if (body.Contains("\"bad\"", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.RequestEntityTooLarge)
                {
                    Content = new StringContent("{\"error\":\"too large\"}")
                };
            }

            using System.Text.Json.JsonDocument doc = System.Text.Json.JsonDocument.Parse(body);
            string[] ids = [.. doc.RootElement.GetProperty("events").EnumerateArray().Select(e => e.GetProperty("eventId").GetString()!)];
            string results = string.Join(',', ids.Select(id => $$"""{"eventId":"{{id}}","status":"accepted"}"""));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":1,"hash":"h"},"results":[{{results}}]}""")
            };
        }))
        { BaseAddress = new Uri("https://relay.example.test") };
        RelayOutput output = new(client, "edge-01");
        QueuedEvent[] events =
        [
            new("good-1", "f1", "{}", DateTimeOffset.UtcNow),
            new("bad", "f2", "{}", DateTimeOffset.UtcNow),
            new("good-2", "f3", "{}", DateTimeOffset.UtcNow)
        ];

        DeliveryResult result = await output.DeliverAsync(events, TestContext.Current.CancellationToken);

        Assert.Equal(["good-1", "good-2"], result.AcknowledgedEventIds);
        DeliveryFailure failure = Assert.Single(result.Failures);
        Assert.Equal("bad", failure.EventId);
        Assert.Equal("relay-http-413", failure.Code);
        Assert.True(requests >= 3);
    }

    [Fact]
    public async Task Stalled429ErrorBodyPreservesStatusCodeAndRetryAfter_AndLoneSurrogateDeadLetters()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        FakeClock clock = new(new DateTimeOffset(2026, 12, 27, 0, 0, 0, TimeSpan.Zero));
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using HttpClient client = new(new LambdaHandler((_, _) =>
        {
            HttpResponseMessage message = new(HttpStatusCode.TooManyRequests)
            {
                Content = new StreamContent(new StalledBody(started))
            };
            message.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(45));
            return Task.FromResult(message);
        }))
        {
            BaseAddress = new Uri("https://relay.example.test"),
            Timeout = TimeSpan.FromMilliseconds(100)
        };

        RelayOutput output = new(client, "edge-01", clock);
        QueuedEvent[] events =
        [
            new("bad-surrogate", "f0", "{\"a\":\"\uD800\"}", clock.UtcNow),
            new("e1", "f1", "{}", clock.UtcNow)
        ];

        DeliveryResult result = await output.DeliverAsync(events, ct);

        Assert.Empty(result.AcknowledgedEventIds);
        DeliveryFailure poison = Assert.Single(result.Failures, item => item.EventId == "bad-surrogate");
        Assert.Equal("payload-invalid-json", poison.Code);
        Assert.False(poison.IsRetryable);

        DeliveryFailure rateLimited = Assert.Single(result.Failures, item => item.EventId == "e1");
        Assert.Equal("destination-relay-http-429", rateLimited.Code);
        Assert.True(rateLimited.IsRetryable);
        Assert.Equal(clock.UtcNow.AddSeconds(45), rateLimited.RetryAfter);
    }

    [Fact]
    public async Task RelayOutput_DeadLettersDuplicateKeysEscapedSurrogateAndDeepJsonWithoutSending()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        FakeClock clock = new(new DateTimeOffset(2026, 12, 28, 0, 0, 0, TimeSpan.Zero));
        int requests = 0;
        using HttpClient client = new(new LambdaHandler((_, _) =>
        {
            requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }))
        {
            BaseAddress = new Uri("https://relay.example.test")
        };

        string deepJson = string.Concat(Enumerable.Repeat("{\"a\":", 40)) + "1" + new string('}', 40);
        RelayOutput output = new(client, "edge-01", clock);
        QueuedEvent[] events =
        [
            new("dup-key", "f1", """{"eventId":"1","eventId":"2"}""", clock.UtcNow),
            new("escaped-surrogate", "f2", """{"eventId":"bad\uD800"}""", clock.UtcNow),
            new("too-deep", "f3", deepJson, clock.UtcNow)
        ];

        DeliveryResult result = await output.DeliverAsync(events, ct);

        Assert.Equal(0, requests);
        Assert.Empty(result.AcknowledgedEventIds);
        Assert.Equal(3, result.Failures.Count);
        Assert.All(result.Failures, failure =>
        {
            Assert.Equal("payload-invalid-json", failure.Code);
            Assert.False(failure.IsRetryable);
        });

        CollectorClient collectorClient = new(client, ingestToken: null, clock);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            collectorClient.SendAsync("{}", new string('a', OriginHeader.MaximumHeaderLength + 1), ct));
    }

    [Fact]
    public async Task RelayOutput_RejectsDuplicateKeysInRelayResponseAndPreservesCancellationOnTransportAbort()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Duplicate JSON keys in the relay response must fail closed as invalid instead of silently acknowledging.
        using (HttpClient dupClient = new(new LambdaHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":1,"hash":"h"},"results":[{"eventId":"e1","status":"rejected","status":"accepted"}]}""")
            })))
        { BaseAddress = new Uri("https://relay.example.test") })
        {
            RelayOutput dupOutput = new(dupClient, "edge-01");
            DeliveryResult dupResult = await dupOutput.DeliverAsync([new QueuedEvent("e1", "f1", "{}", DateTimeOffset.UtcNow)], ct);

            Assert.Empty(dupResult.AcknowledgedEventIds);
            DeliveryFailure failure = Assert.Single(dupResult.Failures);
            Assert.Equal("destination-relay-response-invalid", failure.Code);
            Assert.True(failure.IsRetryable);
        }

        // Transport abort after caller cancellation preserves prior acknowledgements and reports cancelled.
        using CancellationTokenSource cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        int call = 0;
        using (HttpClient abortClient = new(new LambdaHandler((_, _) =>
        {
            call++;
            if (call == 1)
            {
                string results = string.Join(',', Enumerable.Range(0, RelayProtocol.MaximumBatchEvents)
                    .Select(i => $$"""{"eventId":"e{{i}}","status":"accepted"}"""));
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        $$"""{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":1,"hash":"h"},"results":[{{results}}]}""")
                });
            }

            cancellation.Cancel();
            throw new HttpRequestException("socket aborted on shutdown");
        }))
        { BaseAddress = new Uri("https://relay.example.test") })
        {
            RelayOutput abortOutput = new(abortClient, "edge-01");
            QueuedEvent[] events = [.. Enumerable.Range(0, RelayProtocol.MaximumBatchEvents + 1)
                .Select(index => new QueuedEvent($"e{index}", $"f{index}", "{}", DateTimeOffset.UtcNow))];

            DeliveryResult result = await abortOutput.DeliverAsync(events, cancellation.Token);

            Assert.Equal(RelayProtocol.MaximumBatchEvents, result.AcknowledgedEventIds.Count);
            DeliveryFailure remaining = Assert.Single(result.Failures);
            Assert.Equal("destination-relay-cancelled", remaining.Code);
        }

        // CollectorClient propagates OperationCanceledException when a transport exception occurs after caller cancellation.
        using CancellationTokenSource clientCancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using HttpClient abortedCollector = new(new LambdaHandler((_, _) =>
        {
            clientCancel.Cancel();
            throw new IOException("stream aborted on cancellation");
        }))
        { BaseAddress = new Uri("https://collector.example.test/") };
        CollectorClient cancelledClient = new(abortedCollector, ingestToken: null);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelledClient.SendAsync("""{"eventId":"e1"}""", clientCancel.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelledClient.IsReachableAsync(clientCancel.Token));
    }

    [Fact]
    public async Task RelayOutput_RejectsNullEventEntriesAndInvalidLedgerHashResponses()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using (HttpClient unused = new(new LambdaHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))))
        { BaseAddress = new Uri("https://relay.example.test") })
        {
            RelayOutput output = new(unused, "edge-01");
            await Assert.ThrowsAsync<ArgumentNullException>(() => output.DeliverAsync([null!], ct));
        }

        foreach (string badLedger in new[]
        {
            """{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":1,"hash":""},"results":[{"eventId":"e1","status":"accepted"}]}""",
            """{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":1,"hash":"bad\nhash"},"results":[{"eventId":"e1","status":"accepted"}]}"""
        })
        {
            using HttpClient client = new(new LambdaHandler((_, _) => Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(badLedger)
                })))
            { BaseAddress = new Uri("https://relay.example.test") };
            RelayOutput output = new(client, "edge-01");
            DeliveryResult result = await output.DeliverAsync([new QueuedEvent("e1", "f1", "{}", DateTimeOffset.UtcNow)], ct);

            Assert.Empty(result.AcknowledgedEventIds);
            DeliveryFailure failure = Assert.Single(result.Failures);
            Assert.Equal("destination-relay-response-invalid", failure.Code);
            Assert.True(failure.IsRetryable);
        }
    }

    private sealed class LambdaHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }

    private sealed class StalledResponseHandler : HttpMessageHandler
    {
        public int Requests { get; private set; }
        public TaskCompletionSource BodyReadStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new StalledBody(BodyReadStarted))
            });
        }
    }

    private sealed class StalledBody(TaskCompletionSource started) : MemoryStream
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }
    }
}
