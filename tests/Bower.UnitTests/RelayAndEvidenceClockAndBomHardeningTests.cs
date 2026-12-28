using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Collector.Jobs;
using Bower.Collector.Relay;
using Bower.Contracts;
using Bower.Core;
using Bower.Evidence;
using Bower.Forwarding;
using Bower.Integrity;
using Bower.Jobs;
using Bower.Packs;
using Bower.Persistence;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.UnitTests;

public sealed class RelayAndEvidenceClockAndBomHardeningTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RelayListener_SpliceAsync_HonoursClockDrivenIdleAndLifetimeTimeouts()
    {
        // Idle timeout (10 s) driven by the injected clock.
        MonotonicManualTimeProvider idleClock = new(TestEvents.Now);
        await using (HangingStream first = new())
        await using (HangingStream second = new())
        {
            Task splice = RelayListener.SpliceAsync(
                first,
                second,
                idle: TimeSpan.FromSeconds(10),
                lifetime: TimeSpan.FromSeconds(60),
                Cancellation,
                idleClock);

            await Polling.UntilAsync(() => idleClock.ActiveTimers >= 2, Cancellation);
            idleClock.Advance(TimeSpan.FromSeconds(9));
            await Task.Delay(20, Cancellation);
            Assert.False(splice.IsCompleted);

            idleClock.Advance(TimeSpan.FromSeconds(2));
            await splice.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        }

        // Lifetime timeout (15 s) driven by the injected clock.
        MonotonicManualTimeProvider lifetimeClock = new(TestEvents.Now);
        await using (HangingStream first = new())
        await using (HangingStream second = new())
        {
            Task splice = RelayListener.SpliceAsync(
                first,
                second,
                idle: TimeSpan.FromSeconds(120),
                lifetime: TimeSpan.FromSeconds(15),
                Cancellation,
                lifetimeClock);

            await Polling.UntilAsync(() => lifetimeClock.ActiveTimers >= 2, Cancellation);
            lifetimeClock.Advance(TimeSpan.FromSeconds(14));
            await Task.Delay(20, Cancellation);
            Assert.False(splice.IsCompleted);

            lifetimeClock.Advance(TimeSpan.FromSeconds(1));
            await splice.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        }
    }

    [Fact]
    public async Task RelayHttp_OpenTunnel_UsesInjectedTimeProviderForHandshakeTimeout()
    {
        using TemporaryDirectory directory = new();
        RelayPki pki = new(directory.Path);
        (string clientCert, string clientKey, _) = pki.CreateClient("edge-tunnel-timeout");
        using System.Net.Sockets.TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task<System.Net.Sockets.Socket> acceptTask = listener.AcceptSocketAsync(Cancellation).AsTask();

        MonotonicManualTimeProvider clock = new(TestEvents.Now);
        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = directory.Path,
            CollectorId = "edge-tunnel-timeout",
            OutputType = "relay",
            RelayUrl = new Uri($"https://127.0.0.1:{port}/"),
            RelayClientCertificateFile = clientCert,
            RelayClientKeyFile = clientKey,
            RelayCaBundle = pki.CaBundle
        };

        using RelayHttp relayHttp = new(settings, clock);
        Task<Stream> openTask = relayHttp.OpenTunnelAsync(Cancellation).AsTask();
        using System.Net.Sockets.Socket accepted = await acceptTask.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        await Polling.UntilAsync(() => clock.ActiveTimers >= 1, Cancellation);

        clock.Advance(TimeSpan.FromSeconds(16));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask.WaitAsync(TimeSpan.FromSeconds(5), Cancellation));
    }

    [Fact]
    public void RelayHttp_IsAcceptedTunnelUpgradeResponse_ValidatesStatusConnectionAndProtocol()
    {
        Assert.True(RelayHttp.IsAcceptedTunnelUpgradeResponse(
            $"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {RelayProtocol.TunnelUpgrade}\r\n\r\n"));
        Assert.True(RelayHttp.IsAcceptedTunnelUpgradeResponse(
            $"HTTP/1.1 101\r\nconnection: keep-alive, upgrade\r\nupgrade: {RelayProtocol.TunnelUpgrade.ToUpperInvariant()}\r\n\r\n"));

        Assert.False(RelayHttp.IsAcceptedTunnelUpgradeResponse(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
        Assert.False(RelayHttp.IsAcceptedTunnelUpgradeResponse(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n"));
        Assert.False(RelayHttp.IsAcceptedTunnelUpgradeResponse(
            $"HTTP/1.1 101 Switching Protocols\r\nUpgrade: {RelayProtocol.TunnelUpgrade}\r\n\r\n"));
        Assert.False(RelayHttp.IsAcceptedTunnelUpgradeResponse(
            $"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: {RelayProtocol.TunnelUpgrade}\r\n\r\n"));
        Assert.False(RelayHttp.IsAcceptedTunnelUpgradeResponse(
            $"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {RelayProtocol.TunnelUpgrade}\0\r\n\r\n"));
    }

    [Fact]
    public async Task RelayIntake_AcceptsExactLimitBomBatchAndRejectsOneByteOver()
    {
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        SqliteEventStore store = new(Path.Combine(directory.Path, "relay.db"), 32L * 1024 * 1024, clock);
        await store.InitializeAsync(Cancellation);
        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "relay.db"),
            PolicyDirectory = directory.Path,
            CollectorId = "relay-01"
        };
        RelayIntake intake = new(store, settings, new RelayTelemetry(["edge-01"]), clock);

        SecurityEventEnvelope envelope = TestEvents.AuthenticationFailure(TestEvents.Now, "relay-bom-1") with
        {
            Collector = new CollectorContext
            {
                Id = "edge-01",
                Version = "1.0.0",
                SourceAdapter = "http",
                ConfigurationHash = "sha256:test",
                ReceivedAt = TestEvents.Now
            },
            Security = new SecurityDecisionContext
            {
                Decision = DecisionAction.Accept,
                PolicyId = "BWR-POL-AUTH-FAILURE",
                PolicyVersion = "1.0.0",
                PolicyHash = "sha256:test",
                ValueScore = 90,
                ClassificationReasons = ["policy-match"]
            }
        };
        string payload = JsonSerializer.Serialize(envelope, BowerJson.Envelope);
        string fingerprint = EventIdentity.Create(envelope);
        string baseBatch = $$"""{"schemaVersion":1,"collectorId":"edge-01","events":[{"eventId":"relay-bom-1","fingerprint":"{{fingerprint}}","payload":{{payload}}}]}""";
        byte[] baseBytes = Encoding.UTF8.GetBytes(baseBatch);
        int padding = RelayProtocol.MaximumRequestBytes - baseBytes.Length;
        Assert.True(padding > 0);

        byte[] exactPayload = new byte[RelayProtocol.MaximumRequestBytes];
        baseBytes.CopyTo(exactPayload, 0);
        Array.Fill(exactPayload, (byte)' ', baseBytes.Length, padding);

        byte[] bomExact = new byte[exactPayload.Length + 3];
        bomExact[0] = 0xEF;
        bomExact[1] = 0xBB;
        bomExact[2] = 0xBF;
        exactPayload.CopyTo(bomExact, 3);

        RelayIntakeOutcome ok = await intake.AcceptAsync("edge-01", bomExact, Cancellation);
        Assert.Equal(200, ok.StatusCode);
        Assert.Equal(RelayEventStatuses.Accepted, Assert.Single(ok.Response!.Results).Status);

        byte[] bomOver = new byte[bomExact.Length + 1];
        bomExact.CopyTo(bomOver, 0);
        bomOver[^1] = (byte)' ';
        RelayIntakeOutcome overBom = await intake.AcceptAsync("edge-01", bomOver, Cancellation);
        Assert.Equal(413, overBom.StatusCode);

        byte[] plainOver = new byte[exactPayload.Length + 1];
        exactPayload.CopyTo(plainOver, 0);
        plainOver[^1] = (byte)' ';
        RelayIntakeOutcome overPlain = await intake.AcceptAsync("edge-01", plainOver, Cancellation);
        Assert.Equal(413, overPlain.StatusCode);
    }

    [Fact]
    public async Task EvidenceRunnerAndClients_RejectSurrogateCollectorUrlAndUseClockTimeouts()
    {
        // EvidenceRunner rejects unpaired UTF-16 surrogates in CollectorUrl.
        EvidenceRunner runner = new(new StubCanarySender(), query: null, arm: null, new FakeClock(TestEvents.Now));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri($"https://collector.example.test/{(char)0xD800}")
        }, Cancellation));

        // HttpCanarySender, LogAnalyticsQueryClient and ArmReader all honour the injected clock timeout.
        await AssertClockTimeoutAsync((client, clock) =>
            new HttpCanarySender(client, clock).SendAsync(
                new Uri("https://collector.example.test/"),
                "synthetic-token",
                "{}",
                Cancellation));

        await AssertClockTimeoutAsync((client, clock) =>
            new LogAnalyticsQueryClient(client, new StaticCredential("synthetic-token"), clock).QueryAsync(
                "00000000-0000-0000-0000-000000000001",
                "BowerSecurity_CL | take 1",
                TimeSpan.FromHours(1),
                Cancellation));

        await AssertClockTimeoutAsync((client, clock) =>
            new ArmReader(client, new StaticCredential("synthetic-token"), clock).GetAsync(
                "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws",
                "2025-07-01",
                Cancellation));
    }

    [Fact]
    public async Task EvidenceClients_BoundHangingTokenAcquisition_AndRunnerClassifiesBaseOperationCanceledException()
    {
        await AssertHangingTokenTimeoutAsync((client, credential, clock) =>
            new LogAnalyticsQueryClient(client, credential, clock).QueryAsync(
                "00000000-0000-0000-0000-000000000001",
                "BowerSecurity_CL | take 1",
                TimeSpan.FromHours(1),
                Cancellation));

        await AssertHangingTokenTimeoutAsync((client, credential, clock) =>
            new ArmReader(client, credential, clock).GetAsync(
                "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws",
                "2025-07-01",
                Cancellation));

        EvidenceRunner runner = new(
            new StubCanarySender(),
            new CancellingQueryClient(),
            arm: null,
            new FakeClock(TestEvents.Now));
        EvidenceBundle bundle = await runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            WorkspaceId = "00000000-0000-0000-0000-000000000001",
            Timeout = TimeSpan.Zero,
            PollInterval = TimeSpan.FromSeconds(1)
        }, Cancellation);
        Assert.False(bundle.Arrival.Found);
        Assert.Equal(ProbeOutcomes.QueryTimeoutCode, bundle.Arrival.QueryError);
    }

    [Fact]
    public async Task CollectorManagementJobsAndEnrolment_BoundTokenAndSendTimeouts_AndValidateIssuedCredential()
    {
        using TemporaryDirectory directory = new();
        (_, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string trustedKeyFile = Path.Combine(directory.Path, "trusted.pub.pem");
        await File.WriteAllTextAsync(trustedKeyFile, publicPem, Cancellation);
        string tokenFile = Path.Combine(directory.Path, "enrolment-token");
        await File.WriteAllTextAsync(tokenFile, "bwe1.synthetic-enrolment-token", Cancellation);

        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = Path.Combine(AppContext.BaseDirectory, "policies", "default"),
            CollectorId = "edge-timeout-01",
            Environment = "production",
            ManagementEndpoint = new Uri("https://management.example.test/"),
            ManagementScope = "api://bower-management/.default",
            ManagementAuthentication = ManagementAuthenticationModes.Enrolment,
            ManagementEnrolmentTokenFile = tokenFile,
            ManagementCommandTrustedKeyFiles = [trustedKeyFile],
            PrivacyProfileSource = PrivacyProfileSources.Management,
            ManagedPrivacyTrustedKeyFiles = [trustedKeyFile],
            ManagedPrivacyDirectory = Path.Combine(directory.Path, "managed-privacy")
        };
        PolicyBundle bundle = PolicyBundle.Load(settings.PolicySources());
        SqliteEventStore store = new(settings.QueuePath, settings.MaximumQueueBytes, new FakeClock(TestEvents.Now));
        await store.InitializeAsync(Cancellation);

        // 1. ManagementHeartbeatJob bounds hanging token acquisition via clock.
        {
            ManualTimeProvider clock = new(TestEvents.Now);
            TaskCompletionSource tokenEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
            ManagementHeartbeatJob job = new(
                new SingleFactory(new HangingHandler(new TaskCompletionSource())),
                new HangingCredential(tokenEntered),
                store,
                new BackgroundJobCatalog(new RecurringJobRegistry(clock)),
                settings,
                bundle,
                NullLogger<ManagementHeartbeatJob>.Instance,
                exchangeTimeout: TimeSpan.FromSeconds(10),
                clock: clock);

            Task run = job.RunAsync(Cancellation);
            await tokenEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);
            clock.Advance(TimeSpan.FromSeconds(9));
            await Task.Delay(20, Cancellation);
            Assert.False(run.IsCompleted);
            clock.Advance(TimeSpan.FromSeconds(1));
            await run.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        }

        // 2. ManagedPrivacyProfileJob bounds both hanging token acquisition and hanging HTTP send via clock.
        {
            ManualTimeProvider clock = new(TestEvents.Now);
            TaskCompletionSource tokenEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
            ManagedPrivacyProfileJob job = new(
                new SingleFactory(new HangingHandler(new TaskCompletionSource())),
                new HangingCredential(tokenEntered),
                settings,
                bundle,
                new ManagedPrivacyProfileState(null, allowDefault: false),
                new NoopLifetime(),
                NullLogger<ManagedPrivacyProfileJob>.Instance,
                clock: clock);

            Task run = job.RunAsync(Cancellation);
            await tokenEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);
            clock.Advance(TimeSpan.FromSeconds(15));
            await Assert.ThrowsAsync<TimeoutException>(() => run.WaitAsync(TimeSpan.FromSeconds(5), Cancellation));
        }
        {
            ManualTimeProvider clock = new(TestEvents.Now);
            TaskCompletionSource sendEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
            ManagedPrivacyProfileJob job = new(
                new SingleFactory(new HangingHandler(sendEntered)),
                new StaticCredential("synthetic-token"),
                settings,
                bundle,
                new ManagedPrivacyProfileState(null, allowDefault: false),
                new NoopLifetime(),
                NullLogger<ManagedPrivacyProfileJob>.Instance,
                clock: clock);

            Task run = job.RunAsync(Cancellation);
            await sendEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);
            clock.Advance(TimeSpan.FromSeconds(15));
            await Assert.ThrowsAsync<TaskCanceledException>(() => run.WaitAsync(TimeSpan.FromSeconds(5), Cancellation));
        }

        // 3. ManagedEndpointControlSyncJob bounds hanging token acquisition and hanging HTTP sends via clock.
        {
            ManualTimeProvider clock = new(TestEvents.Now);
            TaskCompletionSource tokenEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
            ManagedEndpointControlSyncJob job = new(
                new SingleFactory(new HangingHandler(new TaskCompletionSource())),
                new HangingCredential(tokenEntered),
                settings,
                new ProducerAuthorizationHolder(ProducerAuthorization.FromJson(null), clock),
                new CollectorIntakeGate(clock),
                clock,
                NullLogger<ManagedEndpointControlSyncJob>.Instance);

            Task run = job.RunAsync(Cancellation);
            await tokenEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);
            clock.Advance(TimeSpan.FromSeconds(15));
            await run.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        }
        {
            ManualTimeProvider clock = new(TestEvents.Now);
            int sends = 0;
            TaskCompletionSource firstSend = new(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource secondSend = new(TaskCreationOptions.RunContinuationsAsynchronously);
            ManagedEndpointControlSyncJob job = new(
                new SingleFactory(new SequenceHangingHandler(() =>
                    Interlocked.Increment(ref sends) == 1 ? firstSend : secondSend)),
                new StaticCredential("synthetic-token"),
                settings,
                new ProducerAuthorizationHolder(ProducerAuthorization.FromJson(null), clock),
                new CollectorIntakeGate(clock),
                clock,
                NullLogger<ManagedEndpointControlSyncJob>.Instance);

            Task run = job.RunAsync(Cancellation);
            await firstSend.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);
            clock.Advance(TimeSpan.FromSeconds(15));
            await secondSend.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);
            clock.Advance(TimeSpan.FromSeconds(15));
            await run.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            Assert.Equal(2, sends);
        }

        // 4. ManagementEnrolment bounds hanging enrol/rotate calls and rejects invalid issued credentials.
        {
            ManualTimeProvider clock = new(TestEvents.Now);
            TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
            using ManagementEnrolment enrolment = new(
                new SingleFactory(new HangingHandler(entered)),
                settings,
                bundle,
                clock,
                NullLogger<ManagementEnrolment>.Instance);

            Task enrol = enrolment.EnsureEnrolledAsync(Cancellation);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
            await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);
            clock.Advance(TimeSpan.FromSeconds(15));
            await Assert.ThrowsAsync<TimeoutException>(() => enrol.WaitAsync(TimeSpan.FromSeconds(5), Cancellation));
        }

        // Reject wrong collectorId, already-expired ExpiresAt and control characters in Status.
        foreach ((string collectorId, DateTimeOffset expiresAt, string status) in new[]
        {
            ("other-collector", TestEvents.Now.AddDays(30), "Pending"),
            (settings.CollectorId, TestEvents.Now.AddSeconds(-1), "Pending"),
            (settings.CollectorId, TestEvents.Now.AddDays(30), "Pending\r\nForged")
        })
        {
            using TemporaryDirectory invalidDir = new();
            string invalidTokenFile = Path.Combine(invalidDir.Path, "token");
            await File.WriteAllTextAsync(invalidTokenFile, "bwe1.synthetic-enrolment-token", Cancellation);
            CollectorSettings isolated = settings with
            {
                QueuePath = Path.Combine(invalidDir.Path, "queue.db"),
                ManagementEnrolmentTokenFile = invalidTokenFile
            };
            using ManagementEnrolment enrolment = new(
                new SingleFactory(new RespondingHandler(async request =>
                {
                    JsonNode body = (await JsonNode.ParseAsync(await request.Content!.ReadAsStreamAsync(Cancellation), cancellationToken: Cancellation))!;
                    string keyId = DetachedSigner.KeyIdFromPublicKeyPem(body["publicKey"]!.GetValue<string>());
                    return new HttpResponseMessage(HttpStatusCode.Accepted)
                    {
                        Content = JsonContent.Create(new
                        {
                            collectorId,
                            credentialId = keyId,
                            status,
                            issuedAt = TestEvents.Now,
                            expiresAt
                        })
                    };
                })),
                isolated,
                bundle,
                new FakeClock(TestEvents.Now),
                NullLogger<ManagementEnrolment>.Instance);

            await Assert.ThrowsAsync<InvalidDataException>(() => enrolment.EnsureEnrolledAsync(Cancellation));
            Assert.False(enrolment.Enrolled);
        }

        // RotateAsync classifies base OperationCanceledException (not TaskCanceledException) as RotationFailed.
        {
            using TemporaryDirectory rotateDir = new();
            string rotateTokenFile = Path.Combine(rotateDir.Path, "token");
            await File.WriteAllTextAsync(rotateTokenFile, "bwe1.synthetic-enrolment-token", Cancellation);
            CollectorSettings isolated = settings with
            {
                QueuePath = Path.Combine(rotateDir.Path, "queue.db"),
                ManagementEnrolmentTokenFile = rotateTokenFile
            };
            bool enrolled = false;
            using ManagementEnrolment enrolment = new(
                new SingleFactory(new RespondingHandler(async request =>
                {
                    if (!enrolled)
                    {
                        enrolled = true;
                        JsonNode body = (await JsonNode.ParseAsync(await request.Content!.ReadAsStreamAsync(Cancellation), cancellationToken: Cancellation))!;
                        string keyId = DetachedSigner.KeyIdFromPublicKeyPem(body["publicKey"]!.GetValue<string>());
                        return new HttpResponseMessage(HttpStatusCode.Accepted)
                        {
                            Content = JsonContent.Create(new
                            {
                                collectorId = isolated.CollectorId,
                                credentialId = keyId,
                                status = "Pending",
                                issuedAt = TestEvents.Now,
                                expiresAt = TestEvents.Now.AddDays(30)
                            })
                        };
                    }

                    throw new OperationCanceledException("synthetic non-task cancellation");
                })),
                isolated,
                bundle,
                new FakeClock(TestEvents.Now),
                NullLogger<ManagementEnrolment>.Instance);

            await enrolment.EnsureEnrolledAsync(Cancellation);
            Assert.True(enrolment.Enrolled);
            (string status, string code) = await enrolment.RotateAsync(Cancellation);
            Assert.Equal(ManagementCommandResults.Failed, status);
            Assert.Equal(ManagementEnrolment.RotationFailed, code);
        }
    }

    [Fact]
    public async Task CollectorSettingsPaths_AndManagementJobs_ValidatePathsAndPropagateCallerCancellation()
    {
        using SqliteTemporaryDirectory directory = new();
        (_, string trustedPublicPem, _) = DetachedSigner.GenerateKeyPair();
        string trustedKeyFile = Path.Combine(directory.Path, "trusted.pem");
        await File.WriteAllTextAsync(trustedKeyFile, trustedPublicPem, Cancellation);

        // 1. Secret/certificate file readers reject control characters and unpaired surrogates with clean InvalidOperationException.
        foreach (string badPath in new[] { "secret\r\n.txt", "secret\0.txt", "secret\uD800.txt" })
        {
            Assert.Throws<ArgumentException>(() => CollectorSettings.ReadBoundedFileStrictUtf8(badPath, 4096));

            InvalidOperationException tokenError = Assert.Throws<InvalidOperationException>(() =>
                CollectorSettings.FromEnvironment(name => name == "BOWER_INGEST_TOKEN_FILE" ? badPath : null));
            Assert.Contains("BOWER_INGEST_TOKEN_FILE", tokenError.Message, StringComparison.Ordinal);

            CollectorSettings proxySettings = new()
            {
                ListenUrl = "http://127.0.0.1:4319",
                QueuePath = Path.Combine(directory.Path, "queue.db"),
                PolicyDirectory = directory.Path,
                CollectorId = "edge-bad-path",
                ManagementProxy = new Uri("http://127.0.0.1:8888"),
                ManagementProxyUsername = "proxy-user",
                ManagementProxyPasswordFile = badPath
            };
            InvalidOperationException proxyError = Assert.Throws<InvalidOperationException>(() =>
                ManagementHttp.CreateHandler(proxySettings));
            Assert.Contains("BOWER_MANAGEMENT_PROXY_PASSWORD_FILE", proxyError.Message, StringComparison.Ordinal);

            InvalidOperationException certError = Assert.Throws<InvalidOperationException>(() =>
                RelayCertificates.Load(badPath, badPath, "BOWER_RELAY_CERTIFICATE_FILE/KEY"));
            Assert.Contains("BOWER_RELAY_CERTIFICATE_FILE/KEY", certError.Message, StringComparison.Ordinal);
        }

        string tokenFile = Path.Combine(directory.Path, "enrol.token");
        await File.WriteAllTextAsync(tokenFile, "bwe1.synthetic-enrolment-token", Cancellation);
        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = directory.Path,
            CollectorId = "edge-cancel-test",
            ManagementEndpoint = new Uri("https://management.example.test/"),
            ManagementScope = "api://bower-management/.default",
            ManagementEnrolmentTokenFile = tokenFile,
            ManagementCommandTrustedKeyFiles = [trustedKeyFile],
            PrivacyProfileSource = PrivacyProfileSources.Management,
            ManagedPrivacyTrustedKeyFiles = [trustedKeyFile]
        };
        PolicyBundle bundle = PolicyBundle.Load(settings.PolicySources());

        // 2. ManagementEnrolment.RotateAsync and ManagementCommandWorker propagate caller cancellation on transport errors
        //    and leave the command started (interrupted on restart) rather than failed.
        {
            bool enrolled = false;
            using CancellationTokenSource rotateCts = new();
            using ManagementEnrolment enrolment = new(
                new SingleFactory(new RespondingHandler(async request =>
                {
                    if (!enrolled)
                    {
                        enrolled = true;
                        JsonNode body = (await JsonNode.ParseAsync(await request.Content!.ReadAsStreamAsync(Cancellation), cancellationToken: Cancellation))!;
                        string keyId = DetachedSigner.KeyIdFromPublicKeyPem(body["publicKey"]!.GetValue<string>());
                        return new HttpResponseMessage(HttpStatusCode.Accepted)
                        {
                            Content = JsonContent.Create(new
                            {
                                collectorId = settings.CollectorId,
                                credentialId = keyId,
                                status = "Pending",
                                issuedAt = TestEvents.Now,
                                expiresAt = TestEvents.Now.AddDays(30)
                            })
                        };
                    }

                    rotateCts.Cancel();
                    throw new HttpRequestException("connection reset on shutdown");
                })),
                settings,
                bundle,
                new FakeClock(TestEvents.Now),
                NullLogger<ManagementEnrolment>.Instance);

            await enrolment.EnsureEnrolledAsync(Cancellation);
            Assert.True(enrolment.Enrolled);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => enrolment.RotateAsync(rotateCts.Token));

            // Now verify ManagementCommandWorker propagates cancellation without marking the ledger entry ExecutionFailed.
            using CancellationTokenSource workerCts = new();
            using ManagementEnrolment workerEnrolment = new(
                new SingleFactory(new RespondingHandler(_ =>
                {
                    workerCts.Cancel();
                    throw new HttpRequestException("connection reset during command");
                })),
                settings,
                bundle,
                new FakeClock(TestEvents.Now),
                NullLogger<ManagementEnrolment>.Instance);
            ManagementCommandLedger ledger = new(settings.ManagementCommandDirectory, new FakeClock(TestEvents.Now));
            VerifiedManagementCommand command = new(
                "0123456789abcdef0123456789abcdef",
                ManagementCommandTypes.RotateCredential,
                "nonce-1",
                TestEvents.Now,
                TestEvents.Now.AddMinutes(10));
            Assert.Equal(CommandAdmission.Accepted, ledger.Admit(command));

            SqliteEventStore store = new(settings.QueuePath, settings.MaximumQueueBytes);
            await store.InitializeAsync(Cancellation);
            SecurityEventProcessor processor = new(
                new Bower.Redaction.JsonEventRedactor(),
                new Bower.PolicyEngine.DeterministicPolicyEvaluator(bundle.Policies),
                store,
                new FakeClock(TestEvents.Now));
            using ManagementCommandWorker worker = new(
                new ManagementCommandInbox(),
                ledger,
                new RecurringJobRegistry(new FakeClock(TestEvents.Now)),
                processor,
                new CollectorIdentity(settings.CollectorId, settings.Version, "local-http", settings.ConfigurationHash()),
                settings,
                new FakeClock(TestEvents.Now),
                new NoopLifetime(),
                NullLogger<ManagementCommandWorker>.Instance,
                enrolment: workerEnrolment);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                worker.ExecuteOneAsync(command, workerCts.Token));
            Assert.Empty(ledger.PendingResults());
        }

        // 3. ManagementHeartbeatJob, ManagedPrivacyProfileJob and ManagedEndpointControlSyncJob propagate caller cancellation.
        {
            SqliteEventStore store = new(settings.QueuePath, settings.MaximumQueueBytes);
            await store.InitializeAsync(Cancellation);
            using CancellationTokenSource hbCts = new();
            ManagementHeartbeatJob heartbeat = new(
                new SingleFactory(new RespondingHandler(_ =>
                {
                    hbCts.Cancel();
                    throw new HttpRequestException("shutdown abort");
                })),
                new StaticCredential(),
                store,
                new BackgroundJobCatalog(new RecurringJobRegistry(new FakeClock(TestEvents.Now))),
                settings,
                bundle,
                NullLogger<ManagementHeartbeatJob>.Instance,
                clock: new FakeClock(TestEvents.Now));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => heartbeat.RunAsync(hbCts.Token));

            using CancellationTokenSource ppCts = new();
            ManagedPrivacyProfileJob privacyJob = new(
                new SingleFactory(new RespondingHandler(_ =>
                {
                    ppCts.Cancel();
                    throw new HttpRequestException("shutdown abort");
                })),
                new StaticCredential(),
                settings,
                bundle,
                ManagedPrivacyProfileState.Local,
                new NoopLifetime(),
                NullLogger<ManagedPrivacyProfileJob>.Instance,
                clock: new FakeClock(TestEvents.Now));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => privacyJob.RunAsync(ppCts.Token));

            using CancellationTokenSource epCts = new();
            ManagedEndpointControlSyncJob endpointJob = new(
                new SingleFactory(new RespondingHandler(_ =>
                {
                    epCts.Cancel();
                    throw new HttpRequestException("shutdown abort");
                })),
                new StaticCredential(),
                settings,
                new ProducerAuthorizationHolder(new ProducerAuthorization(null, singleTrustDomain: true)),
                new CollectorIntakeGate(),
                new FakeClock(TestEvents.Now),
                NullLogger<ManagedEndpointControlSyncJob>.Instance);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => endpointJob.RunAsync(epCts.Token));
        }
    }

    private static async Task AssertHangingTokenTimeoutAsync(Func<HttpClient, TokenCredential, TimeProvider, Task> invoke)
    {
        ManualTimeProvider clock = new(TestEvents.Now);
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using HttpClient client = new(new HangingHandler(new TaskCompletionSource()))
        {
            Timeout = TimeSpan.FromSeconds(20)
        };

        Task pending = invoke(client, new HangingCredential(entered), clock);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);

        clock.Advance(TimeSpan.FromSeconds(19));
        await Task.Delay(20, Cancellation);
        Assert.False(pending.IsCompleted);

        clock.Advance(TimeSpan.FromSeconds(1));
        TaskCanceledException timeout = await Assert.ThrowsAsync<TaskCanceledException>(() =>
            pending.WaitAsync(TimeSpan.FromSeconds(5), Cancellation));
        Assert.IsType<TimeoutException>(timeout.InnerException);
    }

    private static async Task AssertClockTimeoutAsync(Func<HttpClient, TimeProvider, Task> invoke)
    {
        ManualTimeProvider clock = new(TestEvents.Now);
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using HttpClient client = new(new HangingHandler(entered))
        {
            Timeout = TimeSpan.FromSeconds(20)
        };

        Task pending = invoke(client, clock);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);

        clock.Advance(TimeSpan.FromSeconds(19));
        await Task.Delay(20, Cancellation);
        Assert.False(pending.IsCompleted);

        clock.Advance(TimeSpan.FromSeconds(1));
        TaskCanceledException timeout = await Assert.ThrowsAsync<TaskCanceledException>(() =>
            pending.WaitAsync(TimeSpan.FromSeconds(5), Cancellation));
        Assert.IsType<TimeoutException>(timeout.InnerException);
    }

    private sealed class StubCanarySender : ICanarySender
    {
        public Task<(int Status, JsonObject? Body)> SendAsync(
            Uri collector,
            string? token,
            string json,
            CancellationToken cancellationToken) =>
            Task.FromResult<(int, JsonObject?)>((202, null));
    }

    private sealed class HangingHandler(TaskCompletionSource entered) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        }
    }

    private sealed class SequenceHangingHandler(Func<TaskCompletionSource> next) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            next().TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        }
    }

    private sealed class RespondingHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            respond(request);
    }

    private sealed class SingleFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            new(handler, disposeHandler: false)
            {
                BaseAddress = new Uri("https://management.example.test/"),
                Timeout = Timeout.InfiniteTimeSpan
            };
    }

    private sealed class HangingCredential(TaskCompletionSource entered) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public override async ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        }
    }

    private sealed class CancellingQueryClient : ILogAnalyticsQuery
    {
        public Task<QueryRows> QueryAsync(string workspaceId, string kql, TimeSpan timespan, CancellationToken cancellationToken) =>
            throw new OperationCanceledException("synthetic query cancellation");
    }

    private sealed class NoopLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() { }
    }

    private sealed class HangingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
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
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    private sealed class MonotonicManualTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private readonly ManualTimeProvider inner = new(start);

        public int ActiveTimers => inner.ActiveTimers;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => inner.GetUtcNow().UtcTicks;

        public override DateTimeOffset GetUtcNow() => inner.GetUtcNow();

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            inner.CreateTimer(callback, state, dueTime, period);

        public void Advance(TimeSpan duration) => inner.Advance(duration);
    }

    [Fact]
    public async Task CollectorSettingsFile_RelayDownstreams_AndQueueDeliveryWorker_ValidatePathsAndPropagateShutdownCancellation()
    {
        const string loneHigh = "\uD800";

        // 1. CollectorSettingsFile rejects NUL/surrogate paths and unpaired surrogates in content with InvalidOperationException.
        Assert.Throws<InvalidOperationException>(() => CollectorSettingsFile.Load("/tmp/settings\0.env"));
        Assert.Throws<InvalidOperationException>(() => CollectorSettingsFile.Load($"/tmp/settings-{loneHigh}.env"));
        Assert.Throws<InvalidOperationException>(() => CollectorSettingsFile.Parse($"BOWER_COLLECTOR_ID=edge-{loneHigh}\n"));

        // 2. RelayDownstreams.Load fails closed with InvalidOperationException on control/surrogate paths.
        Assert.Throws<InvalidOperationException>(() => RelayDownstreams.Load("/tmp/downstreams\0.json"));
        Assert.Throws<InvalidOperationException>(() => RelayDownstreams.Load($"/tmp/downstreams-{loneHigh}.json"));

        // 3. QueueDeliveryWorker.DeliverOnceAsync propagates caller cancellation on non-OCE transport error without recording a retry failure.
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        SqliteEventStore store = await QueueArchiveTests.CreateStoreAsync(directory, clock, Cancellation);
        await store.EnqueueAsync(
            new QueuedEvent("evt-qdw-cancel", "fp-qdw-cancel", """{"eventId":"evt-qdw-cancel"}""", TestEvents.Now),
            Cancellation);

        using CancellationTokenSource cts = new();
        using QueueDeliveryWorker worker = new(
            store,
            new CancelThenThrowOutputAdapter(cts),
            clock,
            new QueueDeliveryOptions(),
            NullLogger<QueueDeliveryWorker>.Instance);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => worker.DeliverOnceAsync(cts.Token));
        QueueSnapshot snapshot = await store.GetSnapshotAsync(Cancellation);
        Assert.Equal(0, snapshot.DeadLettered);
        Assert.Equal(0, snapshot.Retrying);
        Assert.Equal(1, snapshot.Uploading);
    }

    private sealed class CancelThenThrowOutputAdapter(CancellationTokenSource cts) : IOutputAdapter
    {
        public string Id => "cancel-output";

        public Task<DeliveryResult> DeliverAsync(IReadOnlyList<QueuedEvent> events, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new HttpRequestException("Simulated transport abort during shutdown.");
        }
    }
}
