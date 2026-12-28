using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Azure.Core;

namespace Bower.Functions.Collector.Tests;

public sealed class FunctionsHardeningTests
{
    [Fact]
    public async Task Entra_metadata_http_client_disables_redirects_and_bounds_buffer()
    {
        using SocketsHttpHandler metadataHandler = EntraJwtValidator.CreateMetadataHttpHandler();
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, metadataHandler.SslOptions.EnabledSslProtocols);

        using SocketsHttpHandler tableHandler = TableEventIdentityStore.CreateHttpHandler();
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, tableHandler.SslOptions.EnabledSslProtocols);

        using HttpClient client = EntraJwtValidator.CreateMetadataHttpClient();
        Assert.Equal(TimeSpan.FromSeconds(15), client.Timeout);
        Assert.Equal(1_048_576, client.MaxResponseContentBufferSize);

        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient accepted = await listener.AcceptTcpClientAsync(cancellation);
            using NetworkStream stream = accepted.GetStream();
            byte[] buffer = new byte[1024];
            _ = await stream.ReadAsync(buffer, cancellation);
            byte[] response = Encoding.ASCII.GetBytes(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/never\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(response, cancellation);
        }, cancellation);

        using HttpResponseMessage reply = await client.GetAsync($"http://127.0.0.1:{port}/openid", cancellation);
        await serverTask;
        Assert.Equal(HttpStatusCode.Found, reply.StatusCode);
    }

    [Fact]
    public void LoadIdentityHashKey_handles_utf8_bom_and_rejects_oversized_or_short_keys()
    {
        using TemporaryDirectory directory = new();
        byte[] keyBytes = Enumerable.Range(0, 32).Select(index => (byte)index).ToArray();
        string bomKeyPath = Path.Combine(directory.Path, "bom.key");
        byte[] bomPayload = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("  " + Convert.ToBase64String(keyBytes) + "\r\n")];
        File.WriteAllBytes(bomKeyPath, bomPayload);

        byte[]? loaded = FunctionCollectorServices.LoadIdentityHashKey(bomKeyPath);
        Assert.NotNull(loaded);
        Assert.Equal(keyBytes, loaded);

        string oversizedPath = Path.Combine(directory.Path, "oversized.key");
        File.WriteAllText(oversizedPath, new string('A', 4097));
        Assert.Throws<InvalidOperationException>(() => FunctionCollectorServices.LoadIdentityHashKey(oversizedPath));

        string shortPath = Path.Combine(directory.Path, "short.key");
        string shortSecret = Convert.ToBase64String(new byte[16]);
        File.WriteAllText(shortPath, shortSecret);
        InvalidOperationException shortError = Assert.Throws<InvalidOperationException>(
            () => FunctionCollectorServices.LoadIdentityHashKey(shortPath));
        Assert.DoesNotContain(shortSecret, shortError.Message, StringComparison.Ordinal);

        Assert.Throws<InvalidOperationException>(
            () => FunctionCollectorServices.LoadIdentityHashKey(Path.Combine(directory.Path, "missing.key")));
    }

    [Fact]
    public void TableEventIdentityStore_rejects_url_fragment()
    {
        Assert.Throws<ArgumentException>(() => new TableEventIdentityStore(
            new Uri("https://example.table.core.windows.net/#frag"),
            "BowerEventIdentities",
            new StaticCredential()));
    }

    [Fact]
    public async Task TableEventIdentityStore_drains_non_body_responses_for_connection_reuse()
    {
        List<TrackingContent> contents = [];
        using HttpClient client = new(new StubTableHandler(contents));
        using TableEventIdentityStore store = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            client);

        CancellationToken cancellation = TestContext.Current.CancellationToken;
        EventIdentityCheckOutcome outcome = await store.CheckAndRecordAsync(
            "evt-1", "fp-1", "sha256:abc", DateTimeOffset.UtcNow, cancellation);
        Assert.Equal(EventIdentityCheckOutcome.New, outcome);

        await store.MarkEnqueuedAsync("evt-1", DateTimeOffset.UtcNow, cancellation, "fp-1");

        Assert.Equal(4, contents.Count);
        Assert.All(contents, item => Assert.True(item.Drained));
    }

    [Fact]
    public void FunctionSettings_rejects_undefined_enums_and_invalid_collector_id()
    {
        FunctionSettings valid = Harness.Settings();
        valid.Validate();

        Assert.Throws<InvalidOperationException>(() => (valid with { AzureCredential = (FunctionCredentialMode)99 }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { ServiceBusTier = (ServiceBusTier)99 }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { CollectorId = new string('a', 129) }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { CollectorId = "bad\nid" }).Validate());
    }

    [Fact]
    public async Task Duplicate_authorization_headers_fail_closed()
    {
        Assert.Null(CollectorFunctions.ReadSingleAuthorizationHeader(null));
        Assert.Null(CollectorFunctions.ReadSingleAuthorizationHeader([]));
        Assert.Equal("Bearer single", CollectorFunctions.ReadSingleAuthorizationHeader(["Bearer single"]));

        string? duplicate = CollectorFunctions.ReadSingleAuthorizationHeader(["Bearer first", "Bearer second"]);
        Assert.Equal("Invalid", duplicate);

        using TestEntra entra = new();
        AuthenticationOutcome outcome = await entra.Authenticator()
            .AuthenticateAsync(duplicate, TestContext.Current.CancellationToken);
        Assert.Equal(AuthenticationFailure.Invalid, outcome.Failure);
        Assert.Null(outcome.Caller);
    }

    [Fact]
    public void TableEventIdentityStore_validates_table_name_timeout_and_hardens_http_handler()
    {
        Assert.Throws<ArgumentException>(() => new TableEventIdentityStore(
            new Uri("https://example.table.core.windows.net/"),
            "Bad'Table",
            new StaticCredential()));
        Assert.Throws<ArgumentException>(() => new TableEventIdentityStore(
            new Uri("https://example.table.core.windows.net/"),
            "1StartsWithDigit",
            new StaticCredential()));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TableEventIdentityStore(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            operationTimeout: TimeSpan.Zero));

        using SocketsHttpHandler handler = TableEventIdentityStore.CreateHttpHandler();
        Assert.True(handler.UseProxy);
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.Equal(DecompressionMethods.None, handler.AutomaticDecompression);
        Assert.Equal(TimeSpan.FromMinutes(10), handler.PooledConnectionLifetime);
        Assert.Equal(TimeSpan.FromSeconds(10), handler.ConnectTimeout);

        using SocketsHttpHandler remoteHandler = TableEventIdentityStore.CreateHttpHandler(new Uri("https://example.table.core.windows.net/"));
        Assert.True(remoteHandler.UseProxy);

        using SocketsHttpHandler loopbackHandler = TableEventIdentityStore.CreateHttpHandler(new Uri("https://127.0.0.1:10002/"));
        Assert.False(loopbackHandler.UseProxy);

        using SocketsHttpHandler cleartextHandler = TableEventIdentityStore.CreateHttpHandler(new Uri("http://example.table.core.windows.net/"));
        Assert.False(cleartextHandler.UseProxy);
    }

    [Fact]
    public async Task ReplayDeadLettersAsync_accepts_utf8_bom_prefixed_request_body()
    {
        using Harness harness = new(
            durableQueue: new NoOpDurableBroker(),
            operatorAuthenticator: new DevelopmentOperatorAuthenticator());
        byte[] bomBody = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("""{"maxCount":5}""")];
        using MemoryStream body = new(bomBody);
        CollectorResponse response = await harness.Collector.ReplayDeadLettersAsync(
            new IngestRequest(null, "application/json", body.Length, body),
            TestContext.Current.CancellationToken);

        Assert.Equal(200, response.StatusCode);
    }

    [Fact]
    public async Task Control_chars_non_object_ingest_and_metadata_sanitization_are_hardened()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        FunctionSettings valid = Harness.Settings();
        Assert.Throws<InvalidOperationException>(() => (valid with { EntraAudience = "aud\0bad" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { OperatorAudience = "op\0bad" }).Validate());
        Assert.Throws<InvalidOperationException>(() =>
            (valid with { PolicySources = valid.PolicySources with { PrivacyHmacKeyId = "k1\nbad" } }).Validate());
        Assert.Throws<InvalidOperationException>(() =>
            (valid with { PolicySources = valid.PolicySources with { PrivacyHmacKeyId = "k1:bad" } }).Validate());

        using Harness harness = new(
            durableQueue: new NoOpDurableBroker(),
            operatorAuthenticator: new DevelopmentOperatorAuthenticator());

        // Non-object JSON body is denied at authorization before revealing schema details.
        CollectorResponse arrayResp = await harness.PostAsync("[]", harness.Entra.Token());
        Assert.Equal(403, arrayResp.StatusCode);

        // Control characters in replay reason filter return 400.
        using MemoryStream badReplayBody = new(Encoding.UTF8.GetBytes("""{"reason":"bad\nreason","maxCount":5}"""));
        CollectorResponse badReplay = await harness.Collector.ReplayDeadLettersAsync(
            new IngestRequest(null, "application/json", badReplayBody.Length, badReplayBody), ct);
        Assert.Equal(400, badReplay.StatusCode);

        // Control characters and embedded whitespace in bearer token fail closed immediately as Invalid.
        using TestEntra entra = new();
        AuthenticationOutcome badToken = await entra.Authenticator().AuthenticateAsync("Bearer tok\0en", ct);
        Assert.Equal(AuthenticationFailure.Invalid, badToken.Failure);
        AuthenticationOutcome spacedToken = await entra.Authenticator().AuthenticateAsync("Bearer part1 part2", ct);
        Assert.Equal(AuthenticationFailure.Invalid, spacedToken.Failure);

        // ServiceBus metadata sanitization strips control chars and bounds length.
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(null, 1024, out _));
        Assert.Equal("line1 line2", AzureServiceBusIngestBroker.SanitizeMetadataText("line1\r\nline2", 64, "unknown"));
        Assert.Equal("unknown", AzureServiceBusIngestBroker.SanitizeMetadataText("\r\n\t", 64, "unknown"));
        Assert.Equal(10, AzureServiceBusIngestBroker.SanitizeMetadataText(new string('x', 50), 10, "unknown").Length);
    }

    [Fact]
    public async Task IngestAsync_table_lookup_and_envelope_decode_handle_utf8_bom()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using Harness harness = new();
        byte[] bomEvent = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(Harness.Event())];
        using MemoryStream stream = new(bomEvent);
        CollectorResponse response = await harness.Collector.IngestAsync(
            new IngestRequest($"Bearer {harness.Entra.Token()}", "application/json", stream.Length, stream),
            ct);
        Assert.Equal(202, response.StatusCode);

        using HttpClient tableClient = new(new BomConflictTableHandler());
        using TableEventIdentityStore store = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            tableClient);
        EventIdentityCheckOutcome duplicate = await store.CheckAndRecordAsync(
            "evt-bom-1", "fp-bom-1", "sha256:same", DateTimeOffset.UtcNow, ct);
        Assert.Equal(EventIdentityCheckOutcome.DuplicateEnqueued, duplicate);

        (_, byte[] encoded) = ServiceBusEnvelopeCodec.Encode(
            new Bower.Abstractions.QueuedEvent("evt-1", "fp-1", """{"eventType":"auth.failure"}""", DateTimeOffset.UtcNow));
        byte[] bomEncoded = [0xEF, 0xBB, 0xBF, .. encoded];
        Assert.True(ServiceBusEnvelopeCodec.TryDecode(BinaryData.FromBytes(bomEncoded), ServiceBusEnvelopeCodec.StandardMaxBodyBytes, out ServiceBusQueuedEnvelope? decoded));
        Assert.NotNull(decoded);
        Assert.Equal("evt-1", decoded.EventId);
    }

    [Fact]
    public void Relative_endpoints_and_unsafe_service_bus_broker_arguments_fail_closed()
    {
        FunctionSettings valid = Harness.Settings();
        InvalidOperationException dceError = Assert.Throws<InvalidOperationException>(
            () => (valid with { LogsIngestionEndpoint = new Uri("/ingest", UriKind.Relative) }).Validate());
        Assert.Contains("BOWER_DCE_ENDPOINT", dceError.Message, StringComparison.Ordinal);

        InvalidOperationException tableError = Assert.Throws<InvalidOperationException>(
            () => (valid with { IdentityTableEndpoint = new Uri("/tables", UriKind.Relative) }).Validate());
        Assert.Contains("BOWER_IDENTITY_TABLE_ENDPOINT", tableError.Message, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => new TableEventIdentityStore(
            new Uri("/tables", UriKind.Relative),
            "BowerEventIdentities",
            new StaticCredential()));

        Assert.Throws<ArgumentOutOfRangeException>(() => new AzureServiceBusIngestBroker(
            "bower-test.servicebus.windows.net",
            "bower-events",
            (ServiceBusTier)99,
            new StaticCredential()));

        Assert.Throws<ArgumentException>(() => new AzureServiceBusIngestBroker(
            "Endpoint=sb://bower-test.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=synthetic",
            "bower-events",
            ServiceBusTier.Standard,
            new StaticCredential()));

        Assert.Throws<ArgumentException>(() => new AzureServiceBusIngestBroker(
            "https://bower-test.servicebus.windows.net/",
            "bower-events",
            ServiceBusTier.Standard,
            new StaticCredential()));

        Assert.Throws<ArgumentException>(() => new AzureServiceBusIngestBroker(
            "bower-test.servicebus.windows.net",
            "bad/queue",
            ServiceBusTier.Standard,
            new StaticCredential()));

        Assert.Throws<ArgumentException>(() => new AzureServiceBusIngestBroker(
            "bower-test.servicebus.windows.net",
            "bad..queue",
            ServiceBusTier.Standard,
            new StaticCredential()));
    }

    [Fact]
    public async Task TableStore_ServiceBusBroker_AndDeadLetterRunner_HardenTokensDisposedStateAndTrimmedReasons()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Whitespace in Table Storage bearer token fails closed as EventIdentityStoreUnavailableException (never raw FormatException).
        using HttpClient client = new(new StubTableHandler([]));
        using TableEventIdentityStore badTokenStore = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new LiteralCredential("bad token\r\n"),
            client);
        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            badTokenStore.CheckAndRecordAsync("evt-1", "fp-1", "sha256:abc", DateTimeOffset.UtcNow, ct));

        // Disposed TableEventIdentityStore fails fast with ObjectDisposedException and allows repeat Dispose.
        TableEventIdentityStore disposedStore = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            client);
        disposedStore.Dispose();
        disposedStore.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            disposedStore.CheckAndRecordAsync("evt-1", "fp-1", "sha256:abc", DateTimeOffset.UtcNow, ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            disposedStore.MarkEnqueuedAsync("evt-1", DateTimeOffset.UtcNow, ct));

        // Disposed AzureServiceBusIngestBroker fails fast with ObjectDisposedException across operations.
        AzureServiceBusIngestBroker broker = new(
            "bower-test.servicebus.windows.net",
            "bower-events",
            ServiceBusTier.Standard,
            new StaticCredential());
        await broker.DisposeAsync();
        Bower.Abstractions.QueuedEvent sample = new("evt-1", "fp-1", """{"eventType":"auth.failure"}""", DateTimeOffset.UtcNow);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => broker.EnqueueAsync([sample], ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => broker.ScheduleRetryAsync(sample, "m1", DateTimeOffset.UtcNow.AddMinutes(1), 1, ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => broker.GetMetricsAsync(ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => broker.PeekDeadLettersAsync(10, ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => broker.ReplayDeadLettersAsync(new DurableDeadLetterReplayRequest(), "op-1", ct));

        // DeadLetterReplayRunner trims stored dead-letter reasons to match PeekDeadLettersAsync display.
        bool delivered = false;
        List<long> completed = [];
        DurableDeadLetterReplayResult replay = await DeadLetterReplayRunner.ReplayAsync(
            new DurableDeadLetterReplayRequest(Reason: "payload-invalid-json", MaxCount: 5),
            receiveBatchAsync: (_, _) =>
            {
                if (delivered)
                {
                    return Task.FromResult<IReadOnlyList<(long Seq, string? Reason)>>([]);
                }

                delivered = true;
                return Task.FromResult<IReadOnlyList<(long Seq, string? Reason)>>([(42L, "  payload-invalid-json \r\n")]);
            },
            getSequenceNumber: item => item.Seq,
            getDeadLetterReason: item => item.Reason,
            resubmitAsync: (_, _) => Task.CompletedTask,
            completeAsync: (item, _) => { completed.Add(item.Seq); return Task.CompletedTask; },
            abandonAsync: (_, _) => Task.CompletedTask,
            ct);
        Assert.Equal(1, replay.Replayed);
        Assert.Equal([42L], completed);
    }

    [Fact]
    public async Task Duplicate_json_keys_non_ascii_tokens_and_unpaired_surrogates_fail_closed()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Non-ASCII bearer token fails closed immediately as Invalid before JWT parsing.
        using TestEntra entra = new();
        AuthenticationOutcome nonAsciiToken = await entra.Authenticator().AuthenticateAsync("Bearer tok\u00E9n", ct);
        Assert.Equal(AuthenticationFailure.Invalid, nonAsciiToken.Failure);

        // ReplayDeadLettersAsync rejects duplicate JSON keys and non-object JSON with 400.
        using Harness harness = new(
            durableQueue: new NoOpDurableBroker(),
            operatorAuthenticator: new DevelopmentOperatorAuthenticator());
        foreach (string badBody in new[] { """{"maxCount":1,"maxCount":200}""", "[]" })
        {
            using MemoryStream body = new(Encoding.UTF8.GetBytes(badBody));
            CollectorResponse response = await harness.Collector.ReplayDeadLettersAsync(
                new IngestRequest(null, "application/json", body.Length, body), ct);
            Assert.Equal(400, response.StatusCode);
        }

        // ServiceBusEnvelopeCodec rejects duplicate JSON keys on decode and handles unpaired surrogates on encode.
        byte[] dupEnvelopeBytes = Encoding.UTF8.GetBytes(
            """{"eventId":"e1","eventId":"e2","fingerprint":"fp","payload":"{}","enqueuedAtUtc":"2026-12-27T00:00:00Z"}""");
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(
            BinaryData.FromBytes(dupEnvelopeBytes), ServiceBusEnvelopeCodec.StandardMaxBodyBytes, out _));

        (ServiceBusQueuedEnvelope encodedEnv, _) = ServiceBusEnvelopeCodec.Encode(
            new Bower.Abstractions.QueuedEvent("evt-surr", "fp-surr", "{\"eventType\":\"\uD800\"}", DateTimeOffset.UtcNow));
        Assert.Null(encodedEnv.EventType);

        // TableEventIdentityStore rejects duplicate JSON keys from Table Storage GET responses,
        // as well as non-ASCII or oversized (>16 KiB) bearer tokens.
        using HttpClient dupTableClient = new(new DuplicateJsonTableHandler());
        using TableEventIdentityStore dupTableStore = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            dupTableClient);
        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            dupTableStore.CheckAndRecordAsync("evt-dup-1", "fp-dup-1", "sha256:abc", DateTimeOffset.UtcNow, ct));

        using HttpClient stubClient = new(new StubTableHandler([]));
        foreach (string badToken in new[] { "tok\u00E9n", new string('a', EntraProducerAuthenticator.MaximumTokenLength + 1) })
        {
            using TableEventIdentityStore badTokenStore = new(
                new Uri("https://example.table.core.windows.net/"),
                "BowerEventIdentities",
                new LiteralCredential(badToken),
                stubClient);
            await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
                badTokenStore.CheckAndRecordAsync("evt-1", "fp-1", "sha256:abc", DateTimeOffset.UtcNow, ct));
        }
    }

    [Fact]
    public async Task Case_insensitive_duplicates_string_numbers_strict_key_utf8_and_surrogate_bounds_fail_closed()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Control characters in configured endpoint URLs fail closed before Uri.TryCreate strips them.
        Dictionary<string, string?> baseValues = new(StringComparer.OrdinalIgnoreCase)
        {
            ["AZURE_FUNCTIONS_ENVIRONMENT"] = "Development",
            ["BOWER_DEVELOPMENT_AUTH"] = "true",
            ["BOWER_DCE_ENDPOINT"] = "https://dce.example.test",
            ["BOWER_DCR_ID"] = "dcr-12345678",
            ["BOWER_STREAM_NAME"] = "Custom-BowerSecurity"
        };
        Dictionary<string, string?> badDce = new(baseValues)
        {
            ["BOWER_DCE_ENDPOINT"] = "https://dce.ex\r\nample.test"
        };
        Assert.Throws<InvalidOperationException>(() => FunctionSettings.FromEnvironment(key => badDce.GetValueOrDefault(key)));

        Dictionary<string, string?> badTable = new(baseValues)
        {
            ["BOWER_IDENTITY_TABLE_ENDPOINT"] = "https://acct.table\t.core.windows.net/"
        };
        Assert.Throws<InvalidOperationException>(() => FunctionSettings.FromEnvironment(key => badTable.GetValueOrDefault(key)));

        // Unpaired UTF-16 surrogates in settings fail closed.
        FunctionSettings valid = Harness.Settings();
        Assert.Throws<InvalidOperationException>(() => (valid with { CollectorId = "col-\uD800" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { StreamName = "Custom-\uD800" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { EntraAudience = "aud-\uD800" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { OperatorAudience = "op-\uDC00" }).Validate());
        Assert.Throws<InvalidOperationException>(() =>
            (valid with { PolicySources = valid.PolicySources with { PrivacyHmacKeyId = "key-\uD800" } }).Validate());

        // Invalid UTF-8 bytes in identity hash key file fail closed instead of silently decoding replacement chars.
        using TemporaryDirectory directory = new();
        string badUtf8Key = Path.Combine(directory.Path, "bad-utf8.key");
        File.WriteAllBytes(badUtf8Key, [0xFF, 0xFE, 0xFD, 0xFC]);
        Assert.Throws<InvalidOperationException>(() => FunctionCollectorServices.LoadIdentityHashKey(badUtf8Key));

        // ReplayDeadLettersAsync rejects case-insensitive duplicate keys, stringified numbers, and unpaired surrogates.
        using Harness harness = new(
            durableQueue: new NoOpDurableBroker(),
            operatorAuthenticator: new DevelopmentOperatorAuthenticator());
        foreach (string badBody in new[]
        {
            """{"maxCount":1,"MaxCount":200}""",
            """{"maxCount":"5"}""",
            """{"reason":"bad\uD800reason","maxCount":5}"""
        })
        {
            using MemoryStream body = new(Encoding.UTF8.GetBytes(badBody));
            CollectorResponse response = await harness.Collector.ReplayDeadLettersAsync(
                new IngestRequest(null, "application/json", body.Length, body), ct);
            Assert.Equal(400, response.StatusCode);
        }

        // ServiceBusEnvelopeCodec rejects case-insensitive duplicate keys and unpaired surrogates.
        byte[] ciDupEnvelope = Encoding.UTF8.GetBytes(
            """{"eventId":"e1","EventId":"e2","fingerprint":"fp","payload":"{}","enqueuedAtUtc":"2026-12-27T00:00:00Z"}""");
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(
            BinaryData.FromBytes(ciDupEnvelope), ServiceBusEnvelopeCodec.StandardMaxBodyBytes, out _));

        byte[] surrogateEnvelope = Encoding.UTF8.GetBytes(
            """{"eventId":"e\uD8001","fingerprint":"fp","payload":"{}","enqueuedAtUtc":"2026-12-27T00:00:00Z"}""");
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(
            BinaryData.FromBytes(surrogateEnvelope), ServiceBusEnvelopeCodec.StandardMaxBodyBytes, out _));

        // SanitizeMetadataText strips lone surrogates and never splits valid surrogate pairs when truncating.
        string sanitizedLone = AzureServiceBusIngestBroker.SanitizeMetadataText("ok\uD800end", 32, "unknown");
        Assert.False(FunctionSettings.HasUnpairedSurrogate(sanitizedLone));
        string sanitizedPair = AzureServiceBusIngestBroker.SanitizeMetadataText("abc\U0001F600xyz", 4, "unknown");
        Assert.Equal("abc", sanitizedPair);
        Assert.False(FunctionSettings.HasUnpairedSurrogate(sanitizedPair));

        // TableEventIdentityStore rejects out-of-range timeouts and case-insensitive duplicate response properties.
        Assert.Throws<ArgumentOutOfRangeException>(() => new TableEventIdentityStore(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            operationTimeout: TimeSpan.FromDays(30)));

        using HttpClient ciDupTableClient = new(new CaseInsensitiveDuplicateJsonTableHandler());
        using TableEventIdentityStore ciDupTableStore = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            ciDupTableClient);
        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            ciDupTableStore.CheckAndRecordAsync("evt-cidup-1", "fp-cidup-1", "sha256:abc", DateTimeOffset.UtcNow, ct));

        // ServiceBusDeliveryProcessor clamps huge renewal timers so PeriodicTimer / CancelAfter never throws.
        ServiceBusDeliveryProcessor processor = new(
            valid,
            new StubOutputAdapter(),
            TimeProvider.System,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ServiceBusDeliveryProcessor>.Instance,
            lockRenewalInterval: TimeSpan.FromDays(30),
            lockRenewalCallTimeout: TimeSpan.FromDays(30));
        (_, byte[] encoded) = ServiceBusEnvelopeCodec.Encode(
            new Bower.Abstractions.QueuedEvent("evt-clamp-1", "fp-clamp-1", """{"eventType":"auth.failure"}""", DateTimeOffset.UtcNow));
        bool completed = false;
        DeliveryQueueMessage message = new(
            1,
            "fp-clamp-1",
            1,
            BinaryData.FromBytes(encoded),
            _ => { completed = true; return Task.CompletedTask; },
            _ => Task.CompletedTask,
            (_, _, _) => Task.CompletedTask,
            _ => Task.CompletedTask);
        DeliveryBatchSummary summary = await processor.ProcessBatchAsync([message], ct);
        Assert.Equal(1, summary.Completed);
        Assert.True(completed);
    }

    [Fact]
    public async Task Post_bom_size_bounds_and_service_bus_namespace_surrogates_are_enforced()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string highSurrogate = ((char)0xD800).ToString();
        string lowSurrogate = ((char)0xDC00).ToString();

        Assert.Throws<ArgumentException>(() => new AzureServiceBusIngestBroker(
            $"bower-{highSurrogate}.servicebus.windows.net",
            "bower-events",
            ServiceBusTier.Standard,
            new StaticCredential()));

        FunctionSettings settings = Harness.Settings() with
        {
            Environment = FunctionSettings.DevelopmentEnvironment,
            ServiceBusNamespace = $"bower-{lowSurrogate}.servicebus.windows.net"
        };
        Assert.Throws<InvalidOperationException>(() => settings.Validate());

        // Configured file/directory paths and inline producer scopes reject control characters and unpaired surrogates.
        FunctionSettings baseSettings = Harness.Settings();
        Assert.Throws<InvalidOperationException>(() => (baseSettings with
        {
            PolicySources = baseSettings.PolicySources with { PolicyDirectory = "policies\nbad" }
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with
        {
            PolicySources = baseSettings.PolicySources with { PrivacyProfilePath = $"privacy{highSurrogate}.yaml" }
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with
        {
            PolicySources = baseSettings.PolicySources with { PrivacyHmacKeyFile = "key\0.bin" }
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with
        {
            ProducerScopesFile = "scopes\r.json",
            ProducerScopesJson = null
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with
        {
            ProducerScopesFile = null,
            ProducerScopesJson = $"[{{\"producer\":\"p{highSurrogate}\"}}]"
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with
        {
            IdentityHashKeyFile = $"idkey{lowSurrogate}.txt"
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => FunctionCollectorServices.LoadIdentityHashKey("bad\nkey.txt"));
        Assert.Throws<InvalidOperationException>(() => FunctionCollectorServices.LoadIdentityHashKey($"bad{highSurrogate}key.txt"));

        // BOM-prefixed ingest event within the 1 MiB wire limit succeeds; 1 byte past wire limit returns 413.
        using Harness harness = new(
            durableQueue: new NoOpDurableBroker(),
            operatorAuthenticator: new DevelopmentOperatorAuthenticator());
        string producerToken = harness.Entra.Token();
        byte[] eventJson = Encoding.UTF8.GetBytes(Harness.Event(eventId: "evt-bom-ingest-1", secret: false));
        byte[] exactBomEvent = [0xEF, 0xBB, 0xBF, .. eventJson, .. Enumerable.Repeat((byte)' ', FunctionCollector.MaximumPayloadBytes - 3 - eventJson.Length)];
        CollectorResponse exactIngest = await harness.PostAsync(exactBomEvent, producerToken, cancellationToken: ct);
        Assert.Equal(202, exactIngest.StatusCode);

        byte[] overBomEvent = [.. exactBomEvent, (byte)' '];
        CollectorResponse overIngest = await harness.PostAsync(overBomEvent, producerToken, cancellationToken: ct);
        Assert.Equal(413, overIngest.StatusCode);

        // Exact-limit BOM-prefixed replay request succeeds (200); one byte past post-BOM cap returns 413.
        byte[] replayJson = Encoding.UTF8.GetBytes("""{"maxCount":1}""");
        byte[] exactBomReplay = [0xEF, 0xBB, 0xBF, .. replayJson, .. Enumerable.Repeat((byte)' ', FunctionCollector.MaximumReplayRequestBytes - replayJson.Length)];
        using (MemoryStream exactStream = new(exactBomReplay))
        {
            CollectorResponse ok = await harness.Collector.ReplayDeadLettersAsync(
                new IngestRequest(null, "application/json", exactStream.Length, exactStream), ct);
            Assert.Equal(200, ok.StatusCode);
        }

        byte[] overBomReplay = [.. exactBomReplay, (byte)' '];
        using (MemoryStream overStream = new(overBomReplay))
        {
            CollectorResponse tooLarge = await harness.Collector.ReplayDeadLettersAsync(
                new IngestRequest(null, "application/json", overStream.Length, overStream), ct);
            Assert.Equal(413, tooLarge.StatusCode);
        }

        // Exact-limit BOM-prefixed Table Storage lookup response (16 KiB post-BOM) succeeds; 1 byte past fails closed.
        byte[] entityJson = Encoding.UTF8.GetBytes("""{"Fingerprint":"fp-1","ContentHash":"sha256:abc","Enqueued":true}""");
        byte[] exactBomEntity = [0xEF, 0xBB, 0xBF, .. entityJson, .. Enumerable.Repeat((byte)' ', (16 * 1024) - entityJson.Length)];
        byte[] overBomEntity = [.. exactBomEntity, (byte)' '];
        int getCount = 0;
        using HttpClient bomClient = new(new LambdaTableHandler(request =>
        {
            if (request.Method == HttpMethod.Post)
            {
                return new HttpResponseMessage(HttpStatusCode.Conflict)
                {
                    Content = new StringContent("""{"odata.error":{"code":"EntityAlreadyExists"}}""", Encoding.UTF8, "application/json")
                };
            }

            getCount++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(getCount == 1 ? exactBomEntity : overBomEntity)
            };
        }));
        using TableEventIdentityStore bomStore = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            bomClient);

        EventIdentityCheckOutcome duplicate = await bomStore.CheckAndRecordAsync("evt-bom-1", "fp-1", "sha256:abc", DateTimeOffset.UtcNow, ct);
        Assert.Equal(EventIdentityCheckOutcome.DuplicateEnqueued, duplicate);

        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            bomStore.CheckAndRecordAsync("evt-bom-1", "fp-1", "sha256:abc", DateTimeOffset.UtcNow, ct));
    }

    private sealed class LambdaTableHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private sealed class StubOutputAdapter : Bower.Abstractions.IOutputAdapter
    {
        public string Id => "stub";

        public Task<Bower.Abstractions.DeliveryResult> DeliverAsync(
            IReadOnlyList<Bower.Abstractions.QueuedEvent> batch,
            CancellationToken cancellationToken) =>
            Task.FromResult(new Bower.Abstractions.DeliveryResult(
                [.. batch.Select(item => item.EventId)],
                [],
                null));
    }

    private sealed class CaseInsensitiveDuplicateJsonTableHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
                {
                    Content = new StringContent("""{"odata.error":{"code":"EntityAlreadyExists"}}""", Encoding.UTF8, "application/json")
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"Fingerprint":"fp-1","fingerprint":"fp-2","ContentHash":"sha256:abc","Enqueued":true}""",
                    Encoding.UTF8,
                    "application/json")
            });
        }
    }

    private sealed class DuplicateJsonTableHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
                {
                    Content = new StringContent("""{"odata.error":{"code":"EntityAlreadyExists"}}""", Encoding.UTF8, "application/json")
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"Fingerprint":"fp-1","Fingerprint":"fp-2","ContentHash":"sha256:abc","Enqueued":true}""",
                    Encoding.UTF8,
                    "application/json")
            });
        }
    }

    private sealed class LiteralCredential(string token) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.UtcNow.AddMinutes(5));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class NoOpDurableBroker : IDurableIngestBroker
    {
        public string QueueName => "bower-events";

        public int MaximumMessageBytes => 240 * 1024;

        public Task<DurableEnqueueResult> EnqueueAsync(IReadOnlyList<Bower.Abstractions.QueuedEvent> events, CancellationToken cancellationToken) =>
            Task.FromResult(DurableEnqueueResult.Success);

        public Task<DurableQueueMetrics?> GetMetricsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<DurableQueueMetrics?>(new DurableQueueMetrics(0, 0, 0));

        public Task<DurableDeadLetterSnapshot> PeekDeadLettersAsync(int maxCount, CancellationToken cancellationToken) =>
            Task.FromResult(new DurableDeadLetterSnapshot("bower-events", 0, 0, 0, [], []));

        public Task<DurableDeadLetterReplayResult> ReplayDeadLettersAsync(
            DurableDeadLetterReplayRequest request,
            string operatorId,
            CancellationToken cancellationToken) =>
            Task.FromResult(new DurableDeadLetterReplayResult(0, 0, []));

        public Task ScheduleRetryAsync(
            Bower.Abstractions.QueuedEvent item,
            string sourceMessageId,
            DateTimeOffset scheduledEnqueueTimeUtc,
            int deferredRetryAttempt,
            CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private sealed class StaticCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-storage-token", DateTimeOffset.UtcNow.AddMinutes(5));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    [Fact]
    public async Task Escaped_lone_surrogates_and_exact_limit_bom_key_files_are_handled_safely()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();

        // 1. ReplayDeadLettersAsync rejects escaped lone surrogates in keys or values with 400 (never 500).
        using Harness harness = new(
            durableQueue: new NoOpDurableBroker(),
            operatorAuthenticator: new DevelopmentOperatorAuthenticator());
        foreach (string badJson in new[]
        {
            """{"reason":"\uD800","maxCount":5}""",
            """{"\uD800":1,"maxCount":5}"""
        })
        {
            using MemoryStream body = new(Encoding.UTF8.GetBytes(badJson));
            CollectorResponse response = await harness.Collector.ReplayDeadLettersAsync(
                new IngestRequest(null, "application/json", body.Length, body),
                ct);
            Assert.Equal(400, response.StatusCode);
        }

        // 2. ServiceBusEnvelopeCodec returns false / null cleanly on escaped lone surrogates.
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(
            BinaryData.FromString("""{"eventId":"\uD800","fingerprint":"fp","payload":"{}"}"""),
            ServiceBusEnvelopeCodec.StandardMaxBodyBytes,
            out _));
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(
            BinaryData.FromString("""{"\uD800":"x","eventId":"e","fingerprint":"fp","payload":"{}"}"""),
            ServiceBusEnvelopeCodec.StandardMaxBodyBytes,
            out _));
        Assert.Null(ServiceBusEnvelopeCodec.ExtractEventType("""{"eventType":"\uD800"}"""));

        // 3. TableEventIdentityStore maps escaped lone surrogate lookup bodies to EventIdentityStoreUnavailableException.
        using HttpClient surrogateTableClient = new(new SurrogateConflictTableHandler());
        using TableEventIdentityStore store = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            surrogateTableClient);
        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            store.CheckAndRecordAsync("evt-surrogate-1", "fp-1", "sha256:same", DateTimeOffset.UtcNow, ct));

        // 4. LoadIdentityHashKey accepts an exact 4096-byte payload with a 3-byte UTF-8 BOM and rejects 4097 bytes.
        byte[] rawKey = Enumerable.Range(0, 32).Select(index => (byte)(index + 1)).ToArray();
        string base64 = Convert.ToBase64String(rawKey);
        string paddedBase64 = base64 + new string(' ', 4096 - base64.Length);
        Assert.Equal(4096, Encoding.ASCII.GetByteCount(paddedBase64));

        string exactBomPath = Path.Combine(directory.Path, "exact-bom.key");
        File.WriteAllBytes(exactBomPath, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(paddedBase64)]);
        byte[]? loaded = FunctionCollectorServices.LoadIdentityHashKey(exactBomPath);
        Assert.NotNull(loaded);
        Assert.Equal(rawKey, loaded);

        string overLimitNoBomPath = Path.Combine(directory.Path, "over-limit.key");
        File.WriteAllBytes(overLimitNoBomPath, Encoding.ASCII.GetBytes(paddedBase64 + " "));
        Assert.Throws<InvalidOperationException>(() => FunctionCollectorServices.LoadIdentityHashKey(overLimitNoBomPath));
    }

    [Fact]
    public async Task Programmatic_surrogate_endpoints_post_bom_servicebus_decode_and_table_clock_timeout_are_hardened()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string highSurrogate = ((char)0xD800).ToString();

        // Programmatically constructed FunctionSettings and TableEventIdentityStore reject control/surrogate URIs.
        FunctionSettings valid = Harness.Settings();
        Assert.Throws<InvalidOperationException>(() => (valid with
        {
            LogsIngestionEndpoint = new Uri("https://dce.example.test/\t")
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with
        {
            IdentityTableEndpoint = new Uri($"https://example.table.core.windows.net/{highSurrogate}")
        }).Validate());
        Assert.Throws<ArgumentException>(() => new TableEventIdentityStore(
            new Uri($"https://example.table.core.windows.net/{highSurrogate}"),
            "BowerEventIdentities",
            new StaticCredential()));

        // ServiceBusEnvelopeCodec accepts exact-limit post-BOM envelopes, rejects 1 byte over and BOM-only, and rejects surrogate eventType.
        (_, byte[] encoded) = ServiceBusEnvelopeCodec.Encode(
            new Bower.Abstractions.QueuedEvent("evt-sb-bom", "fp-sb-bom", """{"eventType":"auth.failure"}""", DateTimeOffset.UtcNow));
        const int customMax = 512;
        byte[] exactPayload = [.. encoded, .. Enumerable.Repeat((byte)' ', customMax - encoded.Length)];
        byte[] bomExact = [0xEF, 0xBB, 0xBF, .. exactPayload];
        Assert.True(ServiceBusEnvelopeCodec.TryDecode(BinaryData.FromBytes(bomExact), customMax, out ServiceBusQueuedEnvelope? decoded));
        Assert.Equal("evt-sb-bom", decoded?.EventId);
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(BinaryData.FromBytes([.. bomExact, (byte)' ']), customMax, out _));
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(BinaryData.FromBytes([0xEF, 0xBB, 0xBF]), customMax, out _));
        Assert.False(ServiceBusEnvelopeCodec.TryDecode(
            BinaryData.FromString("""{"eventId":"e1","fingerprint":"fp","payload":"{}","enqueuedAtUtc":"2026-12-27T00:00:00Z","eventType":"\uD800"}"""),
            ServiceBusEnvelopeCodec.StandardMaxBodyBytes,
            out _));

        // TableEventIdentityStore drives operationTimeout from the injected TimeProvider.
        ManualClock clock = new(DateTimeOffset.UtcNow);
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using HttpClient hangingClient = new(new HangingTableHandler(entered));
        using TableEventIdentityStore timedStore = new(
            new Uri("https://example.table.core.windows.net/"),
            "BowerEventIdentities",
            new StaticCredential(),
            hangingClient,
            operationTimeout: TimeSpan.FromSeconds(12),
            clock: clock);

        Task<EventIdentityCheckOutcome> pending = timedStore.CheckAndRecordAsync(
            "evt-clock-1", "fp-clock-1", "sha256:abc", clock.GetUtcNow(), ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        clock.Advance(TimeSpan.FromSeconds(11));
        await Task.Delay(20, ct);
        Assert.False(pending.IsCompleted);

        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<EventIdentityStoreUnavailableException>(() =>
            pending.WaitAsync(TimeSpan.FromSeconds(5), ct));
    }

    [Fact]
    public async Task Duplicate_framing_headers_negative_content_length_and_invalid_audiences_fail_closed()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string highSurrogate = ((char)0xD800).ToString();

        // Single-value header helpers reject duplicate Content-Type, receipt and Content-Length headers.
        Assert.Null(CollectorFunctions.ReadSingleHeader(null));
        Assert.Null(CollectorFunctions.ReadSingleHeader([]));
        Assert.Equal("application/json", CollectorFunctions.ReadSingleHeader(["application/json"]));
        Assert.Null(CollectorFunctions.ReadSingleHeader(["application/json", "text/plain"]));

        Assert.Null(CollectorFunctions.ReadSingleContentLength(null));
        Assert.Null(CollectorFunctions.ReadSingleContentLength([]));
        Assert.Equal(42L, CollectorFunctions.ReadSingleContentLength([" 42 "]));
        Assert.Equal(-1L, CollectorFunctions.ReadSingleContentLength(["10", "20"]));
        Assert.Equal(-1L, CollectorFunctions.ReadSingleContentLength(["10", "10"]));
        Assert.Equal(-1L, CollectorFunctions.ReadSingleContentLength(["-5"]));
        Assert.Equal(-1L, CollectorFunctions.ReadSingleContentLength(["not-a-number"]));
        Assert.Equal(-1L, CollectorFunctions.ReadSingleContentLength(["99999999999999999999999999"]));

        // IngestAsync and ReplayDeadLettersAsync fail closed on invalid Content-Length and surrogate Content-Type,
        // while keeping unauthenticated requests at 401 before inspecting headers.
        using Harness harness = new(
            durableQueue: new NoOpDurableBroker(),
            operatorAuthenticator: new DevelopmentOperatorAuthenticator());
        string producerToken = $"Bearer {harness.Entra.Token()}";
        byte[] sampleEvent = Encoding.UTF8.GetBytes(Harness.Event(eventId: "evt-hdr-1", secret: false));

        using (MemoryStream unauthBody = new(sampleEvent))
        {
            CollectorResponse unauth = await harness.Collector.IngestAsync(
                new IngestRequest(null, "application/json", -1, unauthBody), ct);
            Assert.Equal(401, unauth.StatusCode);
        }

        using (MemoryStream badLengthBody = new(sampleEvent))
        {
            CollectorResponse badLength = await harness.Collector.IngestAsync(
                new IngestRequest(producerToken, "application/json", -1, badLengthBody), ct);
            Assert.Equal(400, badLength.StatusCode);
        }

        using (MemoryStream badTypeBody = new(sampleEvent))
        {
            CollectorResponse badType = await harness.Collector.IngestAsync(
                new IngestRequest(producerToken, $"application/json; charset=\"{highSurrogate}\"", badTypeBody.Length, badTypeBody), ct);
            Assert.Equal(415, badType.StatusCode);
        }

        using (MemoryStream badReplayLengthBody = new(Encoding.UTF8.GetBytes("""{"maxCount":1}""")))
        {
            CollectorResponse badReplayLength = await harness.Collector.ReplayDeadLettersAsync(
                new IngestRequest(null, "application/json", -1, badReplayLengthBody), ct);
            Assert.Equal(400, badReplayLength.StatusCode);
        }

        // Direct authenticator constructors enforce the same audience guards as FunctionSettings.Validate.
        const string tenant = "11111111-1111-1111-1111-111111111111";
        foreach (string badAudience in new[]
        {
            "api://bower-*",
            "api://bower bad",
            "api://bower\nbad",
            $"api://bower-{highSurrogate}",
            new string('a', 257)
        })
        {
            Assert.Throws<ArgumentException>(() => new EntraProducerAuthenticator(tenant, badAudience, "oid"));
            Assert.Throws<ArgumentException>(() => new EntraOperatorAuthenticator(tenant, badAudience));
        }
    }

    [Fact]
    public void ServiceBusExtractEventType_RejectsDuplicateJsonProperties()
    {
        Assert.Equal("authentication_failure", ServiceBusEnvelopeCodec.ExtractEventType("""{"eventType":"authentication_failure"}"""));
        Assert.Null(ServiceBusEnvelopeCodec.ExtractEventType("""{"eventType":"benign","eventType":"authentication_failure"}"""));
    }

    [Fact]
    public async Task ServiceBusDeliveryProcessor_PropagatesCancellationWhenTransportThrowsAfterShutdown()
    {
        using CancellationTokenSource shutdown = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        bool deadLettered = false;
        bool abandoned = false;
        (_, byte[] body) = ServiceBusEnvelopeCodec.Encode(
            new Bower.Abstractions.QueuedEvent("evt-cancel-1", "fp-cancel-1", """{"eventType":"auth.failure"}""", DateTimeOffset.UtcNow));

        DeliveryQueueMessage message = new(
            SequenceNumber: 1,
            MessageId: "fp-cancel-1",
            DeliveryCount: Harness.Settings().ServiceBusMaxDeliveryCount,
            Body: BinaryData.FromBytes(body),
            CompleteAsync: _ => Task.CompletedTask,
            AbandonAsync: _ => { abandoned = true; return Task.CompletedTask; },
            DeadLetterAsync: (_, _, _) => { deadLettered = true; return Task.CompletedTask; });

        ServiceBusDeliveryProcessor processor = new(
            Harness.Settings(),
            new CancellingTransportOutput(shutdown),
            TimeProvider.System,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ServiceBusDeliveryProcessor>.Instance);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            processor.ProcessBatchAsync([message], shutdown.Token));
        Assert.False(deadLettered);
        Assert.False(abandoned);
    }

    private sealed class CancellingTransportOutput(CancellationTokenSource shutdown) : Bower.Abstractions.IOutputAdapter
    {
        public string Id => "cancelling-transport";

        public Task<Bower.Abstractions.DeliveryResult> DeliverAsync(
            IReadOnlyList<Bower.Abstractions.QueuedEvent> events,
            CancellationToken cancellationToken = default)
        {
            shutdown.Cancel();
            throw new HttpRequestException("aborted during shutdown");
        }
    }

    private sealed class HangingTableHandler(TaskCompletionSource entered) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        }
    }

    private sealed class ManualClock(DateTimeOffset start) : TimeProvider
    {
        private readonly Lock gate = new();
        private readonly List<Entry> timers = [];
        private DateTimeOffset now = start;

        public override DateTimeOffset GetUtcNow()
        {
            lock (gate)
            {
                return now;
            }
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Entry entry = new(this, callback, state);
            entry.Change(dueTime, period);
            return entry;
        }

        public void Advance(TimeSpan delta)
        {
            DateTimeOffset target;
            lock (gate)
            {
                target = now + delta;
            }

            while (true)
            {
                Entry? next;
                lock (gate)
                {
                    next = timers.Where(item => item.Due <= target).MinBy(item => item.Due);
                    if (next is null)
                    {
                        now = target;
                        return;
                    }

                    now = next.Due!.Value > now ? next.Due.Value : now;
                    next.Due = next.Period > TimeSpan.Zero ? now + next.Period : null;
                }

                next.Callback(next.State);
            }
        }

        private sealed class Entry(ManualClock owner, TimerCallback callback, object? state) : ITimer
        {
            public TimerCallback Callback { get; } = callback;
            public object? State { get; } = state;
            public DateTimeOffset? Due { get; set; }
            public TimeSpan Period { get; private set; }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (owner.gate)
                {
                    Due = dueTime == Timeout.InfiniteTimeSpan ? null : owner.now + dueTime;
                    Period = period == Timeout.InfiniteTimeSpan ? TimeSpan.Zero : period;
                    if (!owner.timers.Contains(this))
                    {
                        owner.timers.Add(this);
                    }
                }

                return true;
            }

            public void Dispose()
            {
                lock (owner.gate)
                {
                    owner.timers.Remove(this);
                }
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class SurrogateConflictTableHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
                {
                    Content = new StringContent("""{"odata.error":{"code":"EntityAlreadyExists"}}""", Encoding.UTF8, "application/json")
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"Fingerprint":"\uD800","ContentHash":"sha256:same","Enqueued":true}""", Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class BomConflictTableHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
                {
                    Content = new StringContent("""{"odata.error":{"code":"EntityAlreadyExists"}}""", Encoding.UTF8, "application/json")
                });
            }

            byte[] bomEntity = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("""{"Fingerprint":"fp-bom-1","ContentHash":"sha256:same","Enqueued":true}""")];
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(bomEntity)
            });
        }
    }

    private sealed class StubTableHandler(List<TrackingContent> contents) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpStatusCode status = request.Method == HttpMethod.Post
                ? HttpStatusCode.Created
                : HttpStatusCode.NoContent;
            TrackingContent content = new("""{"odata.metadata":"ok"}""");
            contents.Add(content);
            return Task.FromResult(new HttpResponseMessage(status) { Content = content });
        }
    }

    private sealed class TrackingContent(string body) : HttpContent
    {
        private readonly byte[] bytes = Encoding.UTF8.GetBytes(body);

        public bool Drained { get; private set; }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(bytes, 0, bytes.Length);

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new TrackingStream(bytes, () => Drained = true));

        protected override bool TryComputeLength(out long length)
        {
            length = bytes.Length;
            return true;
        }
    }

    private sealed class TrackingStream(byte[] bytes, Action onDrained) : MemoryStream(bytes)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await base.ReadAsync(buffer, cancellationToken);
            if (read == 0 || Position >= Length)
            {
                onDrained();
            }

            return read;
        }
    }

    [Fact]
    public async Task FunctionCollector_And_EventIdentityStore_PropagateCallerCancellationOnTransportErrors()
    {
        // 1. TableEventIdentityStore propagates caller cancellation on transport errors during insert and merge.
        using (CancellationTokenSource cts = new())
        {
            using HttpClient cancellingClient = new(new CancelThenThrowHttpHandler(cts));
            using TableEventIdentityStore store = new(
                new Uri("https://example.table.core.windows.net/"),
                "BowerEventIdentities",
                new StaticCredential(),
                cancellingClient);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                store.CheckAndRecordAsync("evt-c1", "fp-c1", "sha256:abc", DateTimeOffset.UtcNow, cts.Token));
        }

        using (CancellationTokenSource cts = new())
        {
            using HttpClient cancellingClient = new(new CancelThenThrowHttpHandler(cts));
            using TableEventIdentityStore store = new(
                new Uri("https://example.table.core.windows.net/"),
                "BowerEventIdentities",
                new StaticCredential(),
                cancellingClient);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                store.MarkEnqueuedAsync("evt-c2", DateTimeOffset.UtcNow, cts.Token));
        }

        // 2. FunctionCollector propagates caller cancellation on non-OCE errors from durable queue metrics, DLQ peek, DLQ replay, and enqueue.
        using (CancellationTokenSource cts = new())
        {
            using Harness harness = new(
                durableQueue: new CancelThenThrowBroker(cts),
                operatorAuthenticator: new DevelopmentOperatorAuthenticator());
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                harness.Collector.StatusAsync($"Bearer {harness.Entra.Token()}", cts.Token));
        }

        using (CancellationTokenSource cts = new())
        {
            using Harness harness = new(
                durableQueue: new CancelThenThrowBroker(cts),
                operatorAuthenticator: new DevelopmentOperatorAuthenticator());
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                harness.Collector.ListDeadLettersAsync(null, 10, cts.Token));
        }

        using (CancellationTokenSource cts = new())
        {
            using Harness harness = new(
                durableQueue: new CancelThenThrowBroker(cts),
                operatorAuthenticator: new DevelopmentOperatorAuthenticator());
            using MemoryStream body = new("{}"u8.ToArray());
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                harness.Collector.ReplayDeadLettersAsync(new IngestRequest(null, "application/json", body.Length, body), cts.Token));
        }

        using (CancellationTokenSource cts = new())
        {
            using Harness harness = new(durableQueue: new CancelThenThrowBroker(cts));
            byte[] payload = Encoding.UTF8.GetBytes(Harness.Event());
            using MemoryStream body = new(payload);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                harness.Collector.IngestAsync(new IngestRequest($"Bearer {harness.Entra.Token()}", "application/json", body.Length, body), cts.Token));
        }
    }

    private sealed class CancelThenThrowHttpHandler(CancellationTokenSource cts) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new HttpRequestException("Simulated transport failure on shutdown.");
        }
    }

    private sealed class CancelThenThrowBroker(CancellationTokenSource cts) : IDurableIngestBroker
    {
        public string QueueName => "bower-events";

        public int MaximumMessageBytes => 240 * 1024;

        public Task<DurableEnqueueResult> EnqueueAsync(IReadOnlyList<Bower.Abstractions.QueuedEvent> events, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated broker failure on shutdown.");
        }

        public Task ScheduleRetryAsync(
            Bower.Abstractions.QueuedEvent item,
            string sourceMessageId,
            DateTimeOffset scheduledEnqueueTimeUtc,
            int deferredRetryAttempt,
            CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated broker failure on shutdown.");
        }

        public Task<DurableQueueMetrics?> GetMetricsAsync(CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated broker failure on shutdown.");
        }

        public Task<DurableDeadLetterSnapshot> PeekDeadLettersAsync(int maxCount, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated broker failure on shutdown.");
        }

        public Task<DurableDeadLetterReplayResult> ReplayDeadLettersAsync(
            DurableDeadLetterReplayRequest request,
            string operatorSubjectId,
            CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated broker failure on shutdown.");
        }
    }
}
