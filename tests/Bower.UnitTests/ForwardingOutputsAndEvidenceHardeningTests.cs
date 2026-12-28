using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Abstractions;
using Bower.Core;
using Bower.Evidence;
using Bower.Forwarding;
using Bower.Integrity;
using Bower.Jobs;
using Bower.Output.AmaSpool;
using Bower.Output.AmaSyslog;
using Bower.Output.AzureLogsIngestion;
using Bower.Output.Http;
using Bower.Output.S3;
using Bower.Packs;
using Bower.Persistence;
using Bower.Redaction.Privacy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Bower.UnitTests;

public sealed class ForwardingOutputsAndEvidenceHardeningTests
{
    [Fact]
    public async Task OriginHeader_AndCollectorClient_RejectControlNonAsciiSurrogatesAndDuplicateSentEventId()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        string[] trusted = ["cloud-forwarder"];

        // Raw CR/LF around delimiters must not be silently stripped by TrimEntries.
        Assert.Null(OriginHeader.Read("cloudwatch-logs\r\n; logGroup=a; logStream=b", "cloud-forwarder", trusted));
        Assert.Null(OriginHeader.Read("cloudwatch-logs; logGroup=a\t; logStream=b", "cloud-forwarder", trusted));
        // Unpaired UTF-16 surrogates in decoded values fail closed.
        Assert.Null(OriginHeader.Read("cloudwatch-logs; logGroup=grp\uD800; logStream=b", "cloud-forwarder", trusted));

        using StubHandler handler = new(_ => new HttpResponseMessage(HttpStatusCode.Accepted)
        {
            Content = new StringContent(
                """{"eventId":"evt-2","decision":"accept"}""",
                Encoding.UTF8,
                "application/json")
        });
        using HttpClient http = new(handler) { BaseAddress = new Uri("https://collector.example.test/") };
        CollectorClient client = new(http, "valid-token");

        // Non-ASCII origin header fails fast instead of retrying forever on HttpRequestException.
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.SendAsync("""{"eventId":"evt-1"}""", "cloudwatch-logs; logGroup=caf\u00e9; logStream=s", cancellationToken));

        // Duplicate eventId in sent JSON returns InvalidReceipt instead of trusting ambiguous receipt.
        SendOutcome dupOutcome = await client.SendAsync(
            """{"eventId":"evt-1","eventId":"evt-2"}""",
            cancellationToken);
        Assert.Equal(SendOutcome.InvalidReceipt, dupOutcome);
    }

    [Fact]
    public async Task RelayOutput_RejectsSurrogateCollectorIdAndDeadLettersNullPayload()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using HttpClient badClient = new() { BaseAddress = new Uri("https://relay.example.test/") };
        Assert.Throws<ArgumentException>(() => new RelayOutput(badClient, "collector-\uD800"));

        using StubHandler handler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"schemaVersion":1,"relayId":"relay-1","ledger":{"sequence":1,"hash":"sha256:00"},"results":[]}""", Encoding.UTF8, "application/json")
        });
        using HttpClient okClient = new(handler) { BaseAddress = new Uri("https://relay.example.test/") };
        using RelayOutput output = new(okClient, "edge-01");

        DeliveryResult result = await output.DeliverAsync(
            [new QueuedEvent("null-payload", "sha256:null", null!, TestEvents.Now)],
            cancellationToken);
        DeliveryFailure failure = Assert.Single(result.Failures);
        Assert.Equal("null-payload", failure.EventId);
        Assert.Equal("payload-invalid-json", failure.Code);
        Assert.False(failure.IsRetryable);
    }

    [Fact]
    public async Task Outputs_RejectControlEndpointsSurrogatesAndNullPayloads()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        // HttpOutputOptions rejects control characters in Endpoint.OriginalString and surrogate Id.
        Assert.False(HttpOutputOptions.IsValidEndpoint(new Uri("https://splunk.example.test:8088/\tservices/collector"), allowInsecureLoopback: false));
        Assert.Throws<ArgumentException>(() => new HttpOutputOptions
        {
            Id = "http-\uD800",
            Endpoint = new Uri("https://splunk.example.test:8088/services/collector"),
            HecHost = "collector-01"
        }.Validate());

        // S3ObjectLayout.Plan dead-letters null payload without throwing ArgumentNullException.
        (IReadOnlyList<S3PlannedObject> objects, IReadOnlyList<DeliveryFailure> rejected) = S3ObjectLayout.Plan(
            [new QueuedEvent("s3-null", "sha256:null", null!, TestEvents.Now)],
            "bower",
            "collector-01",
            S3OutputOptions.DefaultMaximumObjectBytes,
            S3OutputOptions.DefaultMaximumObjectEvents,
            gzip: true);
        Assert.Empty(objects);
        Assert.Equal(S3ObjectLayout.InvalidJsonCode, Assert.Single(rejected).Code);

        // AmaSpoolOptions rejects unpaired surrogates.
        using TemporaryDirectory temp = new();
        Assert.Throws<ArgumentException>(() => new AmaSpoolOutput(new AmaSpoolOptions
        {
            Id = "ama-\uD800",
            CollectorId = "collector-01",
            StreamName = "Custom-BowerSecurity",
            ActiveDirectory = Path.Combine(temp.Path, "active"),
            ReadyDirectory = Path.Combine(temp.Path, "ready")
        }));

        // AmaSyslogOutput rejects surrogate Id and dead-letters null payload.
        Assert.Throws<ArgumentException>(() => new AmaSyslogOutput(new AmaSyslogOutputOptions
        {
            Id = "syslog-\uD800",
            SocketPath = "/tmp/nonexistent-bower.sock"
        }));

        using AmaSyslogOutput syslog = new(new AmaSyslogOutputOptions
        {
            Id = "ama-syslog",
            SocketPath = "/tmp/nonexistent-bower.sock"
        });
        DeliveryResult syslogResult = await syslog.DeliverAsync(
            [new QueuedEvent("syslog-null", "sha256:null", null!, TestEvents.Now)],
            cancellationToken);
        DeliveryFailure syslogFailure = Assert.Single(syslogResult.Failures);
        Assert.Equal(AmaSyslogOutput.InvalidPayloadCode, syslogFailure.Code);
        Assert.False(syslogFailure.IsRetryable);
    }

    [Fact]
    public async Task Evidence_RejectsControlCollectorUrlBlankOrSurrogateOptionsAndValidatesQueryInputs()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        EvidenceRunner runner = new(new StubCanarySender(), query: null, arm: null);

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test/\tpath") },
            cancellationToken));

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test"), ApplicationName = "   " },
            cancellationToken));

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test"), Environment = "prod-\uD800" },
            cancellationToken));

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test"), WorkspaceId = "ws-\uD800" },
            cancellationToken));

        using HttpClient http = new(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        StaticTokenCredential credential = new();
        LogAnalyticsQueryClient queryClient = new(http, credential);
        await Assert.ThrowsAsync<ArgumentException>(() => queryClient.QueryAsync("ws-\uD800", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => queryClient.QueryAsync("ws-1", "BowerSecurity_CL | where x == '\uD800'", TimeSpan.FromMinutes(5), cancellationToken));

        ArmReader arm = new(http, credential);
        await Assert.ThrowsAsync<ArgumentException>(() => arm.GetAsync("/subscriptions/sub-1/resourceGroups/rg-\uD800", "2025-07-01", cancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => arm.GetAsync("/subscriptions/sub-1/resourceGroups/rg", "2025-\uD800", cancellationToken));
    }

    [Fact]
    public async Task Outputs_ForwardingClock_EvidenceSurrogateCode_AndStrictUtf8Loaders_EnforceBounds()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory temp = new();

        // 1. AzureLogsIngestionOptions rejects non-HTTPS, relative, and surrogate endpoints.
        Assert.Throws<ArgumentException>(() => new AzureLogsIngestionOutput(
            new AzureLogsIngestionOptions
            {
                Id = "sentinel",
                Endpoint = new Uri("https://ingest.example.test/\uD800"),
                DcrImmutableId = "dcr-00000000000000000000000000000000",
                StreamName = "Custom-BowerSecurity_CL"
            },
            new StaticTokenCredential()));
        Assert.Throws<ArgumentException>(() => new AzureLogsIngestionOutput(
            new AzureLogsIngestionOptions
            {
                Id = "sentinel",
                Endpoint = new Uri("/ingest", UriKind.Relative),
                DcrImmutableId = "dcr-00000000000000000000000000000000",
                StreamName = "Custom-BowerSecurity_CL"
            },
            new StaticTokenCredential()));

        // 2. HttpOutputOptions rejects unpaired surrogates in Endpoint.OriginalString, and S3OutputOptions rejects surrogate Id.
        Assert.False(HttpOutputOptions.IsValidEndpoint(new Uri("https://splunk.example.test:8088/\uD800"), allowInsecureLoopback: false));
        Assert.Throws<ArgumentException>(() => new S3OutputOptions
        {
            Id = "s3-\uD800",
            Bucket = "bower-audit-logs",
            Region = "ap-southeast-2",
            CollectorId = "collector-01"
        }.Validate());

        // 3. LogAnalyticsQueryClient ignores escaped lone-surrogate error codes and falls back to http-400.
        using HttpClient badCodeHttp = new(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":{"code":"Bad\uD800Code"}}""", Encoding.UTF8, "application/json")
        }));
        LogAnalyticsQueryClient queryClient = new(badCodeHttp, new StaticTokenCredential());
        QueryRows badCodeRows = await queryClient.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellationToken);
        Assert.Equal("http-400", badCodeRows.Error);

        // 4. CollectorClient drives both SendAsync and IsReachableAsync deadlines from injected TimeProvider.
        ManualTimeProvider clock = new(TestEvents.Now);
        HangingRequestHandler hanging = new();
        using HttpClient hangingHttp = new(hanging)
        {
            BaseAddress = new Uri("https://collector.example.test/"),
            Timeout = TimeSpan.FromSeconds(10)
        };
        CollectorClient client = new(hangingHttp, "synthetic-token", clock);

        Task<SendOutcome> sendTask = client.SendAsync("""{"eventId":"evt-1"}""", cancellationToken);
        await hanging.WaitForRequestAsync(1, cancellationToken);
        clock.Advance(TimeSpan.FromSeconds(11));
        Assert.Equal(SendOutcome.RetryLater, await sendTask.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken));

        Task<bool> reachTask = client.IsReachableAsync(cancellationToken);
        await hanging.WaitForRequestAsync(2, cancellationToken);
        clock.Advance(TimeSpan.FromSeconds(11));
        Assert.False(await reachTask.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken));

        // 5. ProducerAuthorization file loader rejects invalid UTF-8 and accepts exact MaximumScopesBytes + 3-byte BOM.
        string badScopesPath = Path.Combine(temp.Path, "bad-utf8-scopes.json");
        await File.WriteAllBytesAsync(badScopesPath, [0x5B, 0xFF, 0x5D], cancellationToken);
        Assert.Throws<FormatException>(() => new ProducerAuthorization(badScopesPath));

        string exactScopesPath = Path.Combine(temp.Path, "exact-bom-scopes.json");
        const string validScopeJson = """[{"producer":"p1","application":{"name":"app","environment":"prod"}}]""";
        byte[] exactBomScopes =
        [
            0xEF, 0xBB, 0xBF,
            .. Encoding.UTF8.GetBytes(validScopeJson),
            .. Enumerable.Repeat((byte)' ', ProducerAuthorization.MaximumScopesBytes - Encoding.UTF8.GetByteCount(validScopeJson))
        ];
        await File.WriteAllBytesAsync(exactScopesPath, exactBomScopes, cancellationToken);
        Assert.Equal(1, new ProducerAuthorization(exactScopesPath).ScopeCount);

        // 6. PolicyBundle.Load rejects invalid UTF-8 privacy profiles and accepts exact 256 KiB + 3-byte BOM.
        string policyDir = Path.Combine(AppContext.BaseDirectory, "policies", "default");
        string badPrivacyPath = Path.Combine(temp.Path, "bad-privacy.yaml");
        await File.WriteAllBytesAsync(
            badPrivacyPath,
            [.. Encoding.UTF8.GetBytes("apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: p1\n  version: 1.0.0\n  description: bad-"), 0xFF],
            cancellationToken);
        Assert.Throws<InvalidDataException>(() => PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = policyDir,
            PrivacyProfilePath = badPrivacyPath
        }));

        string exactPrivacyPath = Path.Combine(temp.Path, "exact-bom-privacy.yaml");
        const string privacyBase = "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: p-exact\n  version: 1.0.0\n#";
        byte[] exactBomPrivacy =
        [
            0xEF, 0xBB, 0xBF,
            .. Encoding.UTF8.GetBytes(privacyBase),
            .. Enumerable.Repeat((byte)'a', 262_144 - Encoding.UTF8.GetByteCount(privacyBase))
        ];
        await File.WriteAllBytesAsync(exactPrivacyPath, exactBomPrivacy, cancellationToken);
        PolicyBundle exactBundle = PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = policyDir,
            PrivacyProfilePath = exactPrivacyPath
        });
        Assert.Equal("p-exact", exactBundle.PrivacyProfile);

        // 7. PackArchive.Build fails closed on invalid UTF-8 in pack.yaml.
        string badPackDir = Path.Combine(temp.Path, "bad-pack");
        Directory.CreateDirectory(badPackDir);
        await File.WriteAllBytesAsync(
            Path.Combine(badPackDir, "pack.yaml"),
            [.. Encoding.UTF8.GetBytes("apiVersion: bower.security/v1\nkind: Pack\nmetadata:\n  id: bad-pack\n  version: 1.0.0\n  name: bad-"), 0xFF],
            cancellationToken);
        (string privatePem, _, _) = DetachedSigner.GenerateKeyPair();
        Assert.Throws<InvalidDataException>(() => PackArchive.Build(badPackDir, privatePem, Path.Combine(temp.Path, "out")));
    }

    [Fact]
    public async Task OutputsRelayJobsArchiveAndRedaction_PropagateCallerCancellationAndRejectInvalidKeyPaths()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        // 1. PrivacyProfileLoader.ReadKeyFile rejects control characters and unpaired surrogates.
        foreach (string badPath in new[] { "hmac\r\n.key", "hmac\0.key", "hmac\uD800.key" })
        {
            Assert.Throws<ArgumentException>(() => PrivacyProfileLoader.ReadKeyFile(badPath));
        }

        // 2. HttpOutput preserves batch 1 acknowledgements with destination-http-cancelled when batch 2 aborts on caller cancellation,
        //    and propagates OperationCanceledException on batch 1 error-body IOException during caller cancellation.
        {
            using CancellationTokenSource cts = new();
            int sendCount = 0;
            using HttpOutput output = new(
                new HttpOutputOptions
                {
                    Endpoint = new Uri("https://splunk.example.test:8088/services/collector/event"),
                    HecHost = "collector-01",
                    MaximumBatchEvents = 1
                },
                "synthetic-hec-token",
                new CallbackHandler(_ =>
                {
                    if (Interlocked.Increment(ref sendCount) == 1)
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent("""{"text":"Success","code":0}""", Encoding.UTF8, "application/json")
                        };
                    }

                    cts.Cancel();
                    throw new HttpRequestException("socket reset on shutdown");
                }));

            DeliveryResult result = await output.DeliverAsync(
                [
                    new QueuedEvent("evt-http-1", "sha256:1", """{"eventId":"evt-http-1","timeGenerated":"2026-11-05T01:02:03Z"}""", TestEvents.Now),
                    new QueuedEvent("evt-http-2", "sha256:2", """{"eventId":"evt-http-2","timeGenerated":"2026-11-05T01:02:04Z"}""", TestEvents.Now)
                ],
                cts.Token);

            Assert.Equal(["evt-http-1"], result.AcknowledgedEventIds);
            DeliveryFailure failure = Assert.Single(result.Failures);
            Assert.Equal("evt-http-2", failure.EventId);
            Assert.Equal("destination-http-cancelled", failure.Code);
        }

        {
            using CancellationTokenSource cts = new();
            using HttpOutput output = new(
                new HttpOutputOptions
                {
                    Format = HttpOutputFormat.Ndjson,
                    Endpoint = new Uri("https://ndjson.example.test/events"),
                    HecHost = "collector-01",
                    MaximumBatchEvents = 1
                },
                "synthetic-ndjson-token",
                new CallbackHandler(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                {
                    Content = new StreamContent(new CancelAndThrowIoStream(cts))
                }));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => output.DeliverAsync(
                [new QueuedEvent("evt-ndjson-1", "sha256:1", """{"eventId":"evt-ndjson-1"}""", TestEvents.Now)],
                cts.Token));
        }

        // 3. RelayOutput propagates caller cancellation when non-200 error body drain throws IOException.
        {
            using CancellationTokenSource cts = new();
            using HttpClient relayClient = new(new CallbackHandler(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            {
                Content = new StreamContent(new CancelAndThrowIoStream(cts))
            }))
            {
                BaseAddress = new Uri("https://relay.example.test/")
            };
            using RelayOutput relayOutput = new(relayClient, "edge-01");
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => relayOutput.DeliverAsync(
                [new QueuedEvent("evt-relay-1", "sha256:1", """{"eventId":"evt-relay-1"}""", TestEvents.Now)],
                cts.Token));
        }

        // 4. RecurringJobScheduler treats transport errors during host shutdown as cancellation without logging warnings or retrying.
        {
            FakeClock clock = new(TestEvents.Now);
            RecurringJobRegistry registry = new(clock);
            int attempts = 0;
            TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
            registry.AddOrUpdate<IServiceProvider>(
                "shutdown-cancel-job",
                async (_, token) =>
                {
                    Interlocked.Increment(ref attempts);
                    started.TrySetResult();
                    try
                    {
                        await Task.Delay(Timeout.InfiniteTimeSpan, token);
                    }
                    catch (OperationCanceledException)
                    {
                        throw new HttpRequestException("aborted on host shutdown");
                    }
                },
                "* * * * *",
                retryAttempts: 3);
            registry.Trigger("shutdown-cancel-job");

            CapturingLogger<RecurringJobScheduler> logger = new();
            using ServiceProvider provider = new ServiceCollection().BuildServiceProvider();
            using RecurringJobScheduler scheduler = new(
                registry,
                new BackgroundJobOptions("test-host", 1) { PollingInterval = TimeSpan.FromMilliseconds(20) },
                provider.GetRequiredService<IServiceScopeFactory>(),
                logger,
                clock);

            await scheduler.StartAsync(cancellationToken);
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
            await scheduler.StopAsync(cancellationToken);
            Assert.Equal(1, attempts);
            Assert.Empty(logger.Warnings);
            Assert.Equal(BackgroundJobStates.Scheduled, Assert.Single(registry.List()).LastState);
        }

        // 5. QueueArchive verification methods propagate caller cancellation instead of reporting corrupt/unreadable segments.
        {
            using SqliteTemporaryDirectory temp = new();
            FakeClock clock = new(TestEvents.Now);
            SqliteEventStore store = new(Path.Combine(temp.Path, "queue.db"), 32L * 1024 * 1024, clock);
            await store.InitializeAsync(cancellationToken);
            await store.EnqueueAsync(
                new QueuedEvent("arch-1", "sha256:arch-1", """{"eventId":"arch-1"}""", TestEvents.Now),
                cancellationToken);
            QueueArchive archive = new(Path.Combine(temp.Path, "archive"), "collector-01", clock);
            await archive.ArchiveAsync(store, cancellationToken);
            ArchiveCoverage coverage = await archive.VerifyCoverageAsync(store, cancellationToken);
            Assert.True(coverage.Verified);

            using CancellationTokenSource cancelled = new();
            cancelled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => archive.VerifyAsync(cancellationToken: cancelled.Token));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => archive.VerifyCoverageAsync(store, cancelled.Token));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => archive.VerifySegmentsForPurgeAsync([1L], cancelled.Token));
        }

        // 6. Persistence and air-gapped bundle APIs reject control characters and unpaired UTF-16 surrogates in paths.
        {
            string badPath = $"bad{(char)0xD800}path";
            string badControlPath = "bad\0path";

            Assert.Throws<ArgumentException>(() => new SqliteEventStore(badPath, 1_048_576));
            Assert.Throws<ArgumentException>(() => new SqliteEventStore(badControlPath, 1_048_576));
            Assert.Throws<ArgumentException>(() => new EfSourceCursorStore(badPath));
            Assert.Throws<ArgumentException>(() => new QueueArchive(badPath, "collector-01"));
            await Assert.ThrowsAsync<ArgumentException>(() => QueueBackup.CreateAsync(badPath, "/tmp/out.db", "collector-01", cancellationToken: cancellationToken));
            await Assert.ThrowsAsync<ArgumentException>(() => QueueBackup.CreateAsync("/tmp/in.db", badControlPath, "collector-01", cancellationToken: cancellationToken));
            await Assert.ThrowsAsync<ArgumentException>(() => QueueBackup.RestoreAsync(badPath, "/tmp/out.db", cancellationToken: cancellationToken));
            await Assert.ThrowsAsync<ArgumentException>(() => QueueBackup.RestoreAsync("/tmp/bak.db", badControlPath, cancellationToken: cancellationToken));

            (string privatePem, string publicPem, _) = Bower.Integrity.DetachedSigner.GenerateKeyPair();
            AirGappedBundleManifest manifest = new(
                AirGappedBundleManifest.CurrentKind,
                "bundle-path-check",
                "collector-01",
                "host-01",
                "air-gapped",
                "1.0.0",
                "sha256:p",
                "default",
                1,
                AirGappedBundleManifest.GenesisBundleHash,
                0,
                0,
                "sha256:h",
                0,
                0,
                0,
                string.Empty,
                false,
                TestEvents.Now.ToString("O"));
            Assert.Throws<ArgumentException>(() => AirGappedBundle.Create(badPath, manifest, [], privatePem));
            Assert.Throws<ArgumentException>(() => AirGappedBundle.Verify(badControlPath, [publicPem]));
        }
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<string> Warnings { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel >= LogLevel.Warning)
            {
                Warnings.Add(formatter(state, exception));
            }
        }
    }

    private sealed class CallbackHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private sealed class CancelAndThrowIoStream(CancellationTokenSource cts) : Stream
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

    private sealed class HangingRequestHandler : HttpMessageHandler
    {
        private readonly Lock gate = new();
        private readonly List<TaskCompletionSource> waiters = [];
        private int count;

        public Task WaitForRequestAsync(int expected, CancellationToken cancellationToken)
        {
            lock (gate)
            {
                if (count >= expected)
                {
                    return Task.CompletedTask;
                }

                TaskCompletionSource tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
                waiters.Add(tcs);
                return tcs.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (gate)
            {
                count++;
                foreach (TaskCompletionSource waiter in waiters)
                {
                    waiter.TrySetResult();
                }

                waiters.Clear();
            }

            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private sealed class StubCanarySender : ICanarySender
    {
        public Task<(int Status, JsonObject? Body)> SendAsync(Uri collector, string? token, string json, CancellationToken cancellationToken) =>
            Task.FromResult<(int, JsonObject?)>((202, null));
    }

    private sealed class StaticTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}
