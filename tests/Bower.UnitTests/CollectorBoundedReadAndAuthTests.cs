using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
using Bower.Forwarding;
using Bower.Integrity;
using Bower.Jobs;
using Bower.Output.AzureLogsIngestion;
using Bower.Output.Http;
using Bower.Output.S3;
using Bower.Packs;
using Bower.Persistence;
using Bower.Redaction.Privacy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;

namespace Bower.UnitTests;

public sealed class CollectorBoundedReadAndAuthTests
{
    [Fact]
    public void HttpGuardHelpers_ReadBoundedFile_EnforcesExactLimitAndStripsUtf8Bom()
    {
        using TemporaryDirectory directory = new();
        string exact = Path.Combine(directory.Path, "exact.txt");
        File.WriteAllBytes(exact, [0xEF, 0xBB, 0xBF, (byte)'a', (byte)'b', (byte)'c']);

        Assert.Equal("abc", HttpGuardHelpers.ReadBoundedFileUtf8(exact, 6, clearBuffer: true));
        Assert.Null(HttpGuardHelpers.ReadBoundedFileUtf8(exact, 5, clearBuffer: true));
        Assert.Equal(6, HttpGuardHelpers.ReadBoundedFileBytes(exact, 6)?.Length);
        Assert.Null(HttpGuardHelpers.ReadBoundedFileBytes(exact, 5));
    }

    [Fact]
    public void ManagementHttp_DisablesRedirectsAndRejectsOversizedProxyPasswordFile()
    {
        using TemporaryDirectory directory = new();
        string goodPassword = Path.Combine(directory.Path, "good.pw");
        File.WriteAllText(goodPassword, "synthetic-proxy-pass\n");

        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01",
            ManagementEndpoint = new Uri("https://management.example.test/"),
            ManagementScope = "api://bower/.default",
            ManagementProxy = new Uri("http://127.0.0.1:3128"),
            ManagementProxyUsername = "bower",
            ManagementProxyPasswordFile = goodPassword
        };

        using SocketsHttpHandler handler = ManagementHttp.CreateHandler(settings);
        Assert.False(handler.AllowAutoRedirect);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, handler.SslOptions.EnabledSslProtocols);

        string controlCharPassword = Path.Combine(directory.Path, "control.pw");
        File.WriteAllText(controlCharPassword, "synthetic-\0-pass\n");
        Assert.Throws<InvalidOperationException>(
            () => ManagementHttp.CreateHandler(settings with { ManagementProxyPasswordFile = controlCharPassword }));

        string oversizedPassword = Path.Combine(directory.Path, "oversized.pw");
        string secretCanary = "proxy-secret-canary-" + new string('X', ManagementHttp.MaximumProxyPasswordBytes + 10);
        File.WriteAllText(oversizedPassword, secretCanary);
        InvalidOperationException error = Assert.Throws<InvalidOperationException>(
            () => ManagementHttp.CreateHandler(settings with { ManagementProxyPasswordFile = oversizedPassword }));
        Assert.DoesNotContain("proxy-secret-canary", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void IngestAuthentication_RejectsDuplicateAuthorizationHeadersAndOversizedTokensFile()
    {
        const string validToken = "synthetic-ingest-token-12345678901234567890";
        IngestAuthentication auth = new(validToken);

        DefaultHttpContext single = new();
        single.Request.Headers.Authorization = "Bearer " + validToken;
        Assert.Equal("default", auth.Authenticate(single.Request));

        DefaultHttpContext duplicate = new();
        duplicate.Request.Headers.Authorization = new StringValues(["Bearer " + validToken, "Bearer other-token"]);
        Assert.Null(auth.Authenticate(duplicate.Request));

        using TemporaryDirectory directory = new();
        string bomTokensFile = Path.Combine(directory.Path, "bom.tokens");
        string line = IngestAuthentication.TokensFileLine("producer-a", validToken);
        File.WriteAllBytes(bomTokensFile, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(line + "\n")]);
        IngestAuthentication fileAuth = new(null, bomTokensFile);
        Assert.Equal("producer-a", fileAuth.Authenticate(single.Request));

        string hugeTokensFile = Path.Combine(directory.Path, "huge.tokens");
        File.WriteAllBytes(hugeTokensFile, new byte[IngestAuthentication.MaximumTokensFileBytes + 1]);
        Assert.Throws<FormatException>(() => new IngestAuthentication(null, hugeTokensFile));

        IEnumerable<string> tooManyLines = Enumerable.Range(0, IngestAuthentication.MaximumTokenEntries + 1)
            .Select(index => IngestAuthentication.TokensFileLine($"p{index}", validToken));
        Assert.Throws<FormatException>(() => IngestAuthentication.Parse(tooManyLines));

        DefaultHttpContext controlCharRequest = new();
        controlCharRequest.Request.Headers.Authorization = "Bearer " + validToken + "\u0007";
        Assert.Null(auth.Authenticate(controlCharRequest.Request));

        Assert.Throws<FormatException>(() => IngestAuthentication.Parse(
            [IngestAuthentication.TokensFileLine("bad\tproducer", validToken)]));
    }

    [Fact]
    public void CommandLedger_AndCredentialStore_FailClosedWhenFilesExceedSizeBounds()
    {
        using TemporaryDirectory directory = new();

        string ledgerDir = Path.Combine(directory.Path, "commands");
        Directory.CreateDirectory(ledgerDir);
        File.WriteAllBytes(
            Path.Combine(ledgerDir, ManagementCommandLedger.FileName),
            new byte[ManagementCommandLedger.MaximumLedgerBytes + 1]);
        ManagementCommandLedger ledger = new(ledgerDir, TimeProvider.System);
        Assert.False(ledger.Available);

        string credDir = Path.Combine(directory.Path, "creds");
        Directory.CreateDirectory(credDir);
        File.WriteAllBytes(
            Path.Combine(credDir, ManagementCredentialStore.FileName),
            new byte[ManagementCredentialStore.MaximumCredentialFileBytes + 1]);
        ManagementCredentialStore store = new(credDir);
        Assert.Null(store.Load());
    }

    [Fact]
    public void ManagedPrivacyProfileCache_RejectsOversizedCacheAndInvalidTrustedKey()
    {
        using TemporaryDirectory directory = new();
        string badKey = Path.Combine(directory.Path, "bad-key.pem");
        File.WriteAllText(badKey, "not-a-valid-pem");

        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01",
            ManagedPrivacyTrustedKeyFiles = [badKey]
        };
        Directory.CreateDirectory(settings.ManagedPrivacyCacheDirectory);

        Assert.Throws<ManagedPrivacyProfileException>(() => ManagedPrivacyProfileCache.ReadTrustedKeys(settings));

        File.WriteAllBytes(
            ManagedPrivacyProfileCache.CachePath(settings),
            new byte[ManagedPrivacyProfileCache.MaximumDocumentBytes + 1]);
        Assert.Throws<ManagedPrivacyProfileException>(() => ManagedPrivacyProfileCache.LoadVerified(settings, null));
    }

    [Fact]
    public void CollectorIdentityFile_HandlesUtf8BomAndRejectsOversizedFile()
    {
        using TemporaryDirectory directory = new();
        string queuePath = Path.Combine(directory.Path, "bower.db");
        string idPath = Path.Combine(directory.Path, CollectorIdentityFile.FileName);
        File.WriteAllBytes(idPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("edge-bom-01\r\n")]);

        (string id, CollectorIdSource source) = CollectorIdentityFile.Resolve(null, queuePath, () => "fallback", persist: false);
        Assert.Equal("edge-bom-01", id);
        Assert.Equal(CollectorIdSource.Persisted, source);

        File.WriteAllBytes(idPath, new byte[CollectorIdentityFile.MaximumLength + 64]);
        Assert.Throws<InvalidOperationException>(() => CollectorIdentityFile.Resolve(null, queuePath, () => "fallback", persist: false));
    }

    [Fact]
    public void RelayCertificates_AndCredentialStore_HandleUtf8BomAndRejectOversizedPem()
    {
        using TemporaryDirectory directory = new();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=relay.example.test", key, HashAlgorithmName.SHA256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 generated = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(7));

        string certPath = Path.Combine(directory.Path, "relay.crt");
        string keyPath = Path.Combine(directory.Path, "relay.key");
        File.WriteAllBytes(certPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(generated.ExportCertificatePem())]);
        File.WriteAllBytes(keyPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem())]);

        using X509Certificate2 loaded = RelayCertificates.Load(certPath, keyPath, "BOWER_RELAY_CERT/KEY");
        Assert.True(loaded.HasPrivateKey);
        Assert.Equal(RelayCertificates.Pin(generated), RelayCertificates.Pin(loaded));

        string hugeKey = Path.Combine(directory.Path, "huge.key");
        File.WriteAllBytes(hugeKey, new byte[1_048_577]);
        Assert.Throws<InvalidOperationException>(() => RelayCertificates.Load(certPath, hugeKey, "BOWER_RELAY_CERT/KEY"));

        // ManagementCredentialStore loads BOM-prefixed JSON cleanly.
        string credDir = Path.Combine(directory.Path, "cred-bom");
        ManagementCredentialStore store = new(credDir);
        ManagementCredentialState saved = new(
            ManagementCredentialState.CurrentSchemaVersion,
            "edge-bom-cred",
            "0123456789abcdef",
            key.ExportPkcs8PrivateKeyPem(),
            "2027-01-01T00:00:00.0000000Z",
            null,
            null,
            null);
        store.Save(saved);
        string credFile = Path.Combine(credDir, ManagementCredentialStore.FileName);
        File.WriteAllBytes(credFile, [0xEF, 0xBB, 0xBF, .. File.ReadAllBytes(credFile)]);
        ManagementCredentialState? reloaded = store.Load();
        Assert.NotNull(reloaded);
        Assert.Equal("edge-bom-cred", reloaded.CollectorId);
        Assert.Equal("0123456789abcdef", reloaded.CredentialId);
    }

    [Fact]
    public void ManagedEndpointControlVerifier_BoundsSizeDepthAndHandlesUtf8Bom()
    {
        using ECDsa signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string publicPem = signingKey.ExportSubjectPublicKeyInfoPem();
        DateTimeOffset now = new(2026, 12, 27, 0, 0, 0, TimeSpan.Zero);

        byte[] oversized = new byte[ManagedEndpointControlVerifier.MaximumDocumentBytes + 1];
        Assert.Null(ManagedEndpointControlVerifier.VerifyProducerScopes(oversized, "edge-01", [publicPem], now));
        Assert.Null(ManagedEndpointControlVerifier.VerifyEndpointConfig(oversized, "edge-01", [publicPem], now));

        string deepJson = new string('[', 70) + new string(']', 70);
        byte[] deepBytes = Encoding.UTF8.GetBytes(deepJson);
        Assert.Null(ManagedEndpointControlVerifier.VerifyProducerScopes(deepBytes, "edge-01", [publicPem], now));
        Assert.Null(ManagedEndpointControlVerifier.VerifyEndpointConfig(deepBytes, "edge-01", [publicPem], now));

        JsonObject payload = new()
        {
            ["kind"] = ManagedEndpointControlVerifier.EndpointConfigKind,
            ["collectorId"] = "edge-01",
            ["environment"] = "prod",
            ["configId"] = "cfg-1",
            ["configHash"] = "sha256:abc",
            ["outputMode"] = "ama-spool",
            ["amaSyslogFacility"] = null,
            ["amaSyslogMaxBytes"] = null,
            ["amaSpoolPath"] = null,
            ["ingestRatePerMinute"] = null,
            ["intakePaused"] = false,
            ["heartbeatIntervalSeconds"] = null,
            ["issuedAt"] = now.AddMinutes(-1).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", System.Globalization.CultureInfo.InvariantCulture),
            ["expiresAt"] = now.AddMinutes(30).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", System.Globalization.CultureInfo.InvariantCulture)
        };
        DetachedSignature signature = DetachedSigner.Sign(CanonicalJson.Bytes(payload), signingKey.ExportPkcs8PrivateKeyPem());
        payload["signature"] = new JsonObject
        {
            ["algorithm"] = signature.Algorithm,
            ["keyId"] = signature.KeyId,
            ["value"] = signature.Value
        };
        byte[] bomSigned = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(payload.ToJsonString())];
        VerifiedEndpointConfig? verified = ManagedEndpointControlVerifier.VerifyEndpointConfig(
            bomSigned, "edge-01", [publicPem], now);
        Assert.NotNull(verified);
        Assert.Equal("cfg-1", verified.ConfigId);
    }

    [Fact]
    public void CollectorAndOutputSettings_RejectControlCharsAndTrailingNewlineRegexBypass()
    {
        using TemporaryDirectory directory = new();
        CollectorSettings valid = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01"
        };

        Assert.Throws<InvalidOperationException>(() => (valid with { TapProducers = ["prod\t1"] }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { OriginProducers = ["prod\n1"] }).Validate());

        Assert.Throws<InvalidOperationException>(() => CollectorSettingsFile.Parse(
            """{"BOWER_COLLECTOR_ID\n":"edge-01"}"""));

        string badTokenFile = Path.Combine(directory.Path, "http.token");
        File.WriteAllText(badTokenFile, "synthetic\u0007token\n");
        HttpOutputSettings httpSettings = new()
        {
            Endpoint = new Uri("https://hec.example.test/services/collector/event"),
            TokenFile = badTokenFile
        };
        Assert.Throws<InvalidOperationException>(() => httpSettings.ReadToken());

        // S3OutputOptions regex anchors use \z (not $), rejecting trailing newlines.
        S3OutputOptions validS3 = new()
        {
            Bucket = "bower-telemetry-bucket",
            Region = "ap-southeast-2",
            ExpectedBucketOwner = "123456789012",
            Prefix = "bower/prod",
            CollectorId = "edge-01"
        };
        validS3.Validate();
        Assert.Throws<InvalidOperationException>(() => (validS3 with { Bucket = "bower-telemetry-bucket\n" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validS3 with { Region = "ap-southeast-2\n" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validS3 with { Region = null! }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validS3 with { ExpectedBucketOwner = "123456789012\n" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validS3 with { Prefix = "bower/prod\n" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validS3 with { CollectorId = "edge-01\n" }).Validate());

        // AzureLogsIngestionOptions rejects control characters in identifiers and enforces TLS 1.2/1.3.
        AzureLogsIngestionOptions validAzure = new()
        {
            Id = "azure-logs-ingestion",
            Endpoint = new Uri("https://example.ingest.monitor.azure.com"),
            DcrImmutableId = "dcr-0123456789abcdef0123456789abcdef",
            StreamName = "Custom-BowerSecurityEvents_CL"
        };
        validAzure.Validate();
        Assert.Throws<ArgumentException>(() => (validAzure with { Id = "azure\n" }).Validate());
        Assert.Throws<ArgumentException>(() => (validAzure with { DcrImmutableId = "dcr-123\r" }).Validate());
        Assert.Throws<ArgumentException>(() => (validAzure with { StreamName = "Custom-Events\t" }).Validate());

        using SocketsHttpHandler azureHandler = AzureLogsIngestionOutput.CreateHttpHandler();
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, azureHandler.SslOptions.EnabledSslProtocols);

        using SocketsHttpHandler httpHandler = HttpOutput.CreateHandler(new HttpOutputOptions
        {
            Endpoint = new Uri("https://hec.example.test/services/collector/event"),
            HecHost = "edge-01"
        });
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, httpHandler.SslOptions.EnabledSslProtocols);

        // PackRecordIntake.Parser handles negative parser indices without throwing even when the pack is loaded.
        PackManifest manifest = new(
            "bower/v1",
            PackManifest.CurrentKind,
            "test-pack",
            "1.0.0",
            "Test pack",
            null,
            "security-team",
            DateTimeOffset.UnixEpoch,
            [],
            [],
            "sha256:empty");
        LoadedPack loadedPack = new(manifest, "key-1", [], null, [], [], [], null);
        PolicyBundle bundleWithPack = new([], [manifest], PrivacyPolicy.CreateDefault(), null, "sha256:empty")
        {
            LoadedPacks = [loadedPack]
        };
        Assert.Null(PackRecordIntake.Parser(bundleWithPack, "test-pack", -1));
    }

    [Fact]
    public async Task HttpOutput_Ndjson_Preserves429AndRetryAfterWhenErrorBodyStalls()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 0, 0, 0, TimeSpan.Zero);
        using HttpOutput output = new(
            new HttpOutputOptions
            {
                Endpoint = new Uri("https://ndjson.example.test/events"),
                Format = HttpOutputFormat.Ndjson,
                HecHost = "edge-01",
                Timeout = TimeSpan.FromSeconds(5)
            },
            "synthetic-http-token-1234567890",
            handler: new Stalling429BodyHandler(),
            clock: new FakeClock(now));

        DeliveryResult result = await output.DeliverAsync(
            [new QueuedEvent("evt-1", "sha256:1", """{"eventId":"evt-1","timeGenerated":"2026-12-27T00:00:00Z"}""", now)],
            cancellationToken);

        DeliveryFailure failure = Assert.Single(result.Failures);
        Assert.Equal("evt-1", failure.EventId);
        Assert.Equal("destination-http-429", failure.Code);
        Assert.True(failure.IsRetryable);
        Assert.Equal(now.AddSeconds(12), failure.RetryAfter);
    }

    [Fact]
    public void RelayHttp_FormatHostHeader_PreservesIpv6BracketsAndPorts()
    {
        Assert.Equal("[::1]:8443", RelayHttp.FormatHostHeader(new Uri("https://[::1]:8443/")));
        Assert.Equal("[::1]", RelayHttp.FormatHostHeader(new Uri("https://[::1]/")));
        Assert.Equal("relay.example.test:8443", RelayHttp.FormatHostHeader(new Uri("https://relay.example.test:8443/")));
        Assert.Equal("relay.example.test", RelayHttp.FormatHostHeader(new Uri("https://relay.example.test/")));
    }

    [Fact]
    public void CollectorSettings_HttpOutputSettings_AndSettingsFile_ValidateEdgeCasesAndBom()
    {
        using TemporaryDirectory directory = new();
        CollectorSettings valid = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01"
        };
        valid.Validate();

        Assert.False((valid with { ListenUrl = "not-a-uri" }).IsLoopbackListener);
        Assert.Throws<InvalidOperationException>(() => (valid with { ListenUrl = "http://127.0.0.1:4319?debug=1" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { ListenUrl = "http://127.0.0.1:4319#frag" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { ListenUrl = "http://user:pass@127.0.0.1:4319" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { CollectorId = "edge\r\n01" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { Environment = "prod\0" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { StreamName = "Custom-Bower\t" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { IngestToken = new string('a', 20) + " " + new string('b', 20) }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { AzureCredential = (AzureCredentialMode)999 }).Validate());

        HttpOutputSettings relativeHttp = new()
        {
            Endpoint = new Uri("/services/collector/event", UriKind.Relative)
        };
        relativeHttp.WithEnvironmentToken("synthetic-http-token-0123456789");
        Assert.Throws<InvalidOperationException>(() => HttpOutputSettings.Validate("http", relativeHttp, "edge-01"));
        Assert.Contains("http-url:", relativeHttp.HashMaterial(), StringComparison.Ordinal);

        // CollectorSettingsFile.Parse accepts UTF-8 BOM and rejects control characters without echoing values.
        Dictionary<string, string> bomParsed = CollectorSettingsFile.Parse("\uFEFFBOWER_OUTPUT=none\n");
        Assert.Equal("none", bomParsed["BOWER_OUTPUT"]);
        InvalidOperationException controlError = Assert.Throws<InvalidOperationException>(
            () => CollectorSettingsFile.Parse("BOWER_INGEST_TOKEN=secret\0canary\n"));
        Assert.DoesNotContain("canary", controlError.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CommandLedger_AndManagedPrivacyProfileCache_HandleUtf8Bom()
    {
        using TemporaryDirectory directory = new();
        string ledgerDir = Path.Combine(directory.Path, "ledger");
        Directory.CreateDirectory(ledgerDir);
        string ledgerFile = Path.Combine(ledgerDir, ManagementCommandLedger.FileName);
        File.WriteAllBytes(
            ledgerFile,
            [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("""{"schemaVersion":1,"entries":[],"lastCanary":null,"lastReloadAt":null}""")]);
        ManagementCommandLedger ledger = new(ledgerDir, TimeProvider.System);
        Assert.True(ledger.Available);

        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        byte[] signedPayload = ManagedPrivacyProfileCache.SignedBytes(
            "edge-01",
            1,
            VerifiedManagedPrivacyProfile.Cleared,
            null,
            null,
            null,
            null,
            null,
            "2026-12-27T00:00:00.0000000Z");
        DetachedSignature signature = DetachedSigner.Sign(signedPayload, privatePem);
        JsonObject doc = new()
        {
            ["collectorId"] = "edge-01",
            ["assignmentRevision"] = 1,
            ["action"] = VerifiedManagedPrivacyProfile.Cleared,
            ["issuedAt"] = "2026-12-27T00:00:00.0000000Z",
            ["signature"] = new JsonObject
            {
                ["algorithm"] = signature.Algorithm,
                ["keyId"] = signature.KeyId,
                ["value"] = signature.Value
            }
        };
        byte[] bomDoc = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(doc.ToJsonString())];
        VerifiedManagedPrivacyProfile verified = ManagedPrivacyProfileCache.Verify(bomDoc, "edge-01", [publicPem], null, "k1");
        Assert.True(verified.IsCleared);
        Assert.Equal(1, verified.AssignmentRevision);
    }

    [Fact]
    public async Task ManagementJobs_RejectInvalidTokens_AndBoundRegistrationTimeout()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01",
            ManagementEndpoint = new Uri("https://management.example.test/"),
            ManagementScope = "api://bower/.default"
        };
        PolicyBundle bundle = new([], [], PrivacyPolicy.CreateDefault(), null, "sha256:empty");

        // ManagedPrivacyProfileJob fails closed when credential returns a token with control characters.
        using HttpClient unusedClient = new(new HangingHttpHandler()) { BaseAddress = settings.ManagementEndpoint };
        ManagedPrivacyProfileJob profileJob = new(
            new StaticHttpClientFactory(unusedClient),
            new StaticTokenCredential("bad\r\ntoken"),
            settings,
            bundle,
            ManagedPrivacyProfileState.Local,
            new DummyApplicationLifetime(),
            NullLogger<ManagedPrivacyProfileJob>.Instance);
        await Assert.ThrowsAsync<InvalidOperationException>(() => profileJob.RunAsync(ct));

        // ManagementHeartbeatJob bounds stalled registration by ExchangeTimeout instead of waiting 100s.
        Bower.Persistence.SqliteEventStore store = new(settings.QueuePath, 10_000_000, TimeProvider.System);
        await store.InitializeAsync(ct);
        HangingHttpHandler hanging = new();
        using HttpClient hangingClient = new(hanging) { BaseAddress = settings.ManagementEndpoint };
        ManagementHeartbeatJob heartbeatJob = new(
            new StaticHttpClientFactory(hangingClient),
            new StaticTokenCredential("synthetic-mgmt-token"),
            store,
            new BackgroundJobCatalog(new RecurringJobRegistry()),
            settings,
            bundle,
            NullLogger<ManagementHeartbeatJob>.Instance,
            exchangeTimeout: TimeSpan.FromMilliseconds(100));
        await heartbeatJob.RunAsync(ct).WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(1, hanging.RequestCount);
    }

    [Fact]
    public void IngestAuthentication_RejectsOversizedOrWhitespaceTokens_AndReloadsSameSecondLengthChange()
    {
        const string validToken = "synthetic-ingest-token-12345678901234567890";
        const string secondToken = "synthetic-second-token-09876543210987654321";
        IngestAuthentication auth = new(validToken);

        DefaultHttpContext oversized = new();
        oversized.Request.Headers.Authorization = "Bearer " + new string('a', IngestAuthentication.MaximumPresentedTokenLength + 1);
        Assert.Null(auth.Authenticate(oversized.Request));

        DefaultHttpContext whitespace = new();
        whitespace.Request.Headers.Authorization = "Bearer part1 part2";
        Assert.Null(auth.Authenticate(whitespace.Request));

        Assert.Throws<FormatException>(() => IngestAuthentication.Parse(
            [IngestAuthentication.TokensFileLine("bad\u00A0producer", validToken)]));

        using TemporaryDirectory directory = new();
        string tokensFile = Path.Combine(directory.Path, "tokens.txt");
        DateTime fixedStamp = new(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc);
        File.WriteAllLines(tokensFile,
        [
            IngestAuthentication.TokensFileLine("producer-a", validToken),
            IngestAuthentication.TokensFileLine("producer-b", secondToken)
        ]);
        File.SetLastWriteTimeUtc(tokensFile, fixedStamp);

        ManualTimeProvider clock = new(new DateTimeOffset(fixedStamp));
        IngestAuthentication fileAuth = new(null, tokensFile, clock);

        DefaultHttpContext requestB = new();
        requestB.Request.Headers.Authorization = "Bearer " + secondToken;
        Assert.Equal("producer-b", fileAuth.Authenticate(requestB.Request));

        // Revoke producer-b within the exact same timestamp second (file length changes, mtime unchanged).
        File.WriteAllLines(tokensFile, [IngestAuthentication.TokensFileLine("producer-a", validToken)]);
        File.SetLastWriteTimeUtc(tokensFile, fixedStamp);

        clock.Advance(TimeSpan.FromSeconds(3));
        Assert.Null(fileAuth.Authenticate(requestB.Request));
    }

    [Fact]
    public async Task ManagedEndpointControls_RejectDuplicateKeysInvertedWindowAndBadTokens()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

        // Duplicate JSON keys fail closed instead of silently overwriting or throwing ArgumentException.
        byte[] dupScopes = Encoding.UTF8.GetBytes("""{"kind":"bower.producer-scopes/v1","kind":"bower.producer-scopes/v1"}""");
        byte[] dupConfig = Encoding.UTF8.GetBytes("""{"kind":"bower.collector-endpoint-config/v1","kind":"bower.collector-endpoint-config/v1"}""");
        Assert.Null(ManagedEndpointControlVerifier.VerifyProducerScopes(dupScopes, "edge-01", [publicPem], now));
        Assert.Null(ManagedEndpointControlVerifier.VerifyEndpointConfig(dupConfig, "edge-01", [publicPem], now));

        // Inverted validity window (expiresAt <= issuedAt inside clock skew) fails closed.
        string issued = ManagementCommandVerifier.FormatTimestamp(now.AddMinutes(2));
        string expires = ManagementCommandVerifier.FormatTimestamp(now.AddMinutes(1));
        JsonObject invertedConfig = new()
        {
            ["kind"] = ManagedEndpointControlVerifier.EndpointConfigKind,
            ["collectorId"] = "edge-01",
            ["environment"] = "prod",
            ["configId"] = "cfg-inv",
            ["configHash"] = "sha256:inv",
            ["outputMode"] = "ama-spool",
            ["amaSyslogFacility"] = null,
            ["amaSyslogMaxBytes"] = null,
            ["amaSpoolPath"] = null,
            ["ingestRatePerMinute"] = null,
            ["intakePaused"] = false,
            ["heartbeatIntervalSeconds"] = null,
            ["issuedAt"] = issued,
            ["expiresAt"] = expires
        };
        DetachedSignature invertedSig = DetachedSigner.Sign(CanonicalJson.Bytes(invertedConfig), privatePem);
        invertedConfig["signature"] = new JsonObject
        {
            ["algorithm"] = invertedSig.Algorithm,
            ["keyId"] = invertedSig.KeyId,
            ["value"] = invertedSig.Value
        };
        Assert.Null(ManagedEndpointControlVerifier.VerifyEndpointConfig(
            Encoding.UTF8.GetBytes(invertedConfig.ToJsonString()), "edge-01", [publicPem], now));

        // ManagedEndpointControlSyncJob rejects invalid bearer tokens before constructing headers and handles HTTP 500 cleanly.
        string keyPath = Path.Combine(directory.Path, "trusted.pem");
        File.WriteAllText(keyPath, publicPem);
        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01",
            ManagementEndpoint = new Uri("https://management.example.test/"),
            ManagementScope = "api://bower/.default",
            ManagementCommandTrustedKeyFiles = [keyPath]
        };

        CountingStatusHandler handler = new(HttpStatusCode.InternalServerError);
        using HttpClient client = new(handler) { BaseAddress = settings.ManagementEndpoint };
        ManagedEndpointControlSyncJob badTokenJob = new(
            new StaticHttpClientFactory(client),
            new StaticTokenCredential("bad token\r\n"),
            settings,
            new ProducerAuthorizationHolder(ProducerAuthorization.FromJson(null), TimeProvider.System),
            new CollectorIntakeGate(TimeProvider.System),
            TimeProvider.System,
            NullLogger<ManagedEndpointControlSyncJob>.Instance);
        await badTokenJob.RunAsync(ct);
        Assert.Equal(0, handler.RequestCount);

        ManagedEndpointControlSyncJob errorStatusJob = new(
            new StaticHttpClientFactory(client),
            new StaticTokenCredential("synthetic-valid-token"),
            settings,
            new ProducerAuthorizationHolder(ProducerAuthorization.FromJson(null), TimeProvider.System),
            new CollectorIntakeGate(TimeProvider.System),
            TimeProvider.System,
            NullLogger<ManagedEndpointControlSyncJob>.Instance);
        await errorStatusJob.RunAsync(ct);
        Assert.Equal(2, handler.RequestCount);
    }

    [Fact]
    public async Task CommandLedger_RelayIntake_DisposedServices_ArchiveReplayAndEventTap_HandleEdgeCases()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

        // ManagementCommandLedger fails closed on null entries instead of throwing NullReferenceException.
        string ledgerDir = Path.Combine(directory.Path, "corrupt-ledger");
        Directory.CreateDirectory(ledgerDir);
        File.WriteAllText(
            Path.Combine(ledgerDir, ManagementCommandLedger.FileName),
            """{"schemaVersion":1,"entries":[null],"lastCanary":null,"lastReloadAt":null}""");
        ManagementCommandLedger corruptLedger = new(ledgerDir, TimeProvider.System);
        Assert.False(corruptLedger.Available);

        // RelayIntake accepts UTF-8 BOM-prefixed batches consistently with /v1/events.
        SqliteEventStore store = new(Path.Combine(directory.Path, "relay.db"), 10 * 1024 * 1024, new FakeClock(now));
        await store.InitializeAsync(ct);
        CollectorSettings relaySettings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "relay.db"),
            PolicyDirectory = "policies",
            CollectorId = "relay-01"
        };
        SecurityEventEnvelope envelope = new()
        {
            SchemaVersion = SecurityEventEnvelope.CurrentSchemaVersion,
            EventId = "evt-bom-relay-1",
            TimeGenerated = now,
            EventCategory = SecurityEventCategories.Authentication,
            EventType = "auth_login_failure",
            EventAction = "auth.login",
            EventResult = EventResult.Failure,
            EventSeverity = EventSeverity.Medium,
            Application = new ApplicationContext { Name = "portal", Environment = "prod" },
            Security = new SecurityDecisionContext
            {
                PolicyId = "BWR-POL-AUTH-001",
                PolicyVersion = "1.0.0",
                PolicyHash = "sha256:test",
                ValueScore = 80,
                Decision = DecisionAction.Accept,
                ClassificationReasons = ["approved"]
            },
            Collector = new CollectorContext
            {
                Id = "downstream-01",
                Version = "1.0.0",
                SourceAdapter = "http",
                ConfigurationHash = "sha256:cfg",
                ReceivedAt = now
            }
        };
        string envelopeJson = JsonSerializer.Serialize(envelope, BowerJson.Envelope);
        string fingerprint = EventIdentity.Create(envelope);
        string batchJson = $$"""{"schemaVersion":{{RelayProtocol.SchemaVersion}},"collectorId":"downstream-01","events":[{"eventId":"evt-bom-relay-1","fingerprint":"{{fingerprint}}","payload":{{envelopeJson}}}]}""";
        byte[] bomBatch = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(batchJson)];
        RelayIntake intake = new(store, relaySettings, new RelayTelemetry(["downstream-01"]), new FakeClock(now));
        RelayIntakeOutcome outcome = await intake.AcceptAsync("downstream-01", bomBatch, ct);
        Assert.Equal(StatusCodes.Status200OK, outcome.StatusCode);
        Assert.NotNull(outcome.Response);
        Assert.Equal(RelayEventStatuses.Accepted, Assert.Single(outcome.Response.Results).Status);

        // ManagementEnrolment and PolicyBundleHolder fail fast with ObjectDisposedException after Dispose.
        PolicyBundle bundle = new([], [], PrivacyPolicy.CreateDefault(), null, "sha256:empty");
        using HttpClient dummyClient = new(new CountingStatusHandler(HttpStatusCode.OK))
        {
            BaseAddress = new Uri("https://management.example.test/")
        };
        ManagementEnrolment enrolment = new(
            new StaticHttpClientFactory(dummyClient),
            relaySettings,
            bundle,
            new FakeClock(now),
            NullLogger<ManagementEnrolment>.Instance);
        enrolment.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => enrolment.EnsureEnrolledAsync(ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => enrolment.RotateAsync(ct));

        PolicyBundleHolder holder = new(bundle, relaySettings, store, new FakeClock(now), NullLogger<PolicyBundleHolder>.Instance);
        holder.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => holder.ReloadAsync("http", ct));

        // SecurityEventProcessor.ArchiveReplayOrigin strips optional UTF-8 BOM so replay checks cannot be bypassed.
        string bomArchiveReplay = "\uFEFF" + """{"labels":{"bowerReplay":"archive","bowerReplayCollectorId":"origin-edge-01"}}""";
        Assert.Equal("origin-edge-01", SecurityEventProcessor.ArchiveReplayOrigin(bomArchiveReplay));

        // EventTapRecord.Bounded never splits a UTF-16 surrogate pair, and disposed sessions never inflate FramesDropped.
        string surrogateEventType = new string('a', EventTap.MaximumMetadataLength - 1) + "\U0001F512";
        SecurityEventEnvelope surrogateSubject = envelope with { EventType = surrogateEventType };
        ProcessingResult result = new(DecisionAction.Accept, envelope.EventId, true, false, [], null, null, ProcessingStage.Policy);
        EventTapRecord record = EventTapRecord.Create(result, surrogateSubject, envelopeJson, 16_384, now);
        Assert.Equal(EventTap.MaximumMetadataLength - 1, record.EventType?.Length);
        Assert.False(char.IsHighSurrogate(record.EventType![^1]));

        EventTap tap = new(new EventTapOptions(), new FakeClock(now));
        EventTapSession? session = tap.TryOpen(new EventTapRequest("default", TapPoint.Redacted, null, null, 10, TimeSpan.FromSeconds(10), 1));
        Assert.NotNull(session);
        session.Dispose();
        session.Offer(record);
        Assert.Equal(0, session.Dropped);
        Assert.Equal(0, tap.Snapshot().FramesDropped);
    }

    [Fact]
    public async Task CollectorJobsAndCaches_EnforceExactPostBomLimits_AndDriveBodyTimeoutsFromClock()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 14, 0, 0, TimeSpan.Zero);
        using TemporaryDirectory directory = new();

        // 1. CollectorSettingsFile.Load accepts exact MaximumBytes with 3-byte UTF-8 BOM.
        string envDir = Path.Combine(directory.Path, "env-bom");
        Directory.CreateDirectory(envDir);
        string envPath = Path.Combine(envDir, "bower.env");
        string envPrefix = "BOWER_OUTPUT=none\n#";
        byte[] exactBomEnv = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(envPrefix + new string('a', (int)CollectorSettingsFile.MaximumBytes - envPrefix.Length))];
        File.WriteAllBytes(envPath, exactBomEnv);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(envDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.SetUnixFileMode(envPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        Dictionary<string, string>? parsedEnv = CollectorSettingsFile.Load(envPath);
        Assert.NotNull(parsedEnv);
        Assert.Equal("none", parsedEnv["BOWER_OUTPUT"]);
        File.WriteAllBytes(envPath, [.. exactBomEnv, (byte)'x']);
        Assert.Throws<InvalidOperationException>(() => CollectorSettingsFile.Load(envPath));

        // 2. ManagementCredentialStore.Load accepts exact MaximumCredentialFileBytes with 3-byte BOM.
        string credDir = Path.Combine(directory.Path, "cred-exact");
        Directory.CreateDirectory(credDir);
        string credJson = """{"schemaVersion":1,"collectorId":"edge-exact","credentialId":null,"privateKeyPem":null,"expiresAt":null,"pendingPrivateKeyPem":null,"consumedTokenSha256":null,"refusedTokenSha256":null}""";
        byte[] exactBomCred = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(credJson + new string(' ', ManagementCredentialStore.MaximumCredentialFileBytes - credJson.Length))];
        string credFile = Path.Combine(credDir, ManagementCredentialStore.FileName);
        File.WriteAllBytes(credFile, exactBomCred);
        ManagementCredentialStore credStore = new(credDir);
        Assert.Equal("edge-exact", credStore.Load()?.CollectorId);
        File.WriteAllBytes(credFile, [.. exactBomCred, (byte)' ']);
        Assert.Null(credStore.Load());

        // 3. ManagedPrivacyProfileCache.LoadVerified accepts exact MaximumDocumentBytes with 3-byte BOM.
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string keyPath = Path.Combine(directory.Path, "privacy-pub.pem");
        File.WriteAllText(keyPath, publicPem);
        byte[] signedPayload = ManagedPrivacyProfileCache.SignedBytes(
            "edge-01", 1, VerifiedManagedPrivacyProfile.Cleared, null, null, null, null, null, "2026-12-27T00:00:00.0000000Z");
        DetachedSignature sig = DetachedSigner.Sign(signedPayload, privatePem);
        JsonObject doc = new()
        {
            ["collectorId"] = "edge-01",
            ["assignmentRevision"] = 1,
            ["action"] = VerifiedManagedPrivacyProfile.Cleared,
            ["issuedAt"] = "2026-12-27T00:00:00.0000000Z",
            ["signature"] = new JsonObject { ["algorithm"] = sig.Algorithm, ["keyId"] = sig.KeyId, ["value"] = sig.Value }
        };
        string docText = doc.ToJsonString();
        byte[] exactBomProfile = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(docText + new string(' ', ManagedPrivacyProfileCache.MaximumDocumentBytes - Encoding.UTF8.GetByteCount(docText)))];
        CollectorSettings cacheSettings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01",
            ManagementEndpoint = new Uri("https://management.example.test/"),
            ManagementScope = "api://bower/.default",
            ManagedPrivacyTrustedKeyFiles = [keyPath],
            ManagementCommandTrustedKeyFiles = [keyPath]
        };
        Directory.CreateDirectory(cacheSettings.ManagedPrivacyCacheDirectory);
        File.WriteAllBytes(ManagedPrivacyProfileCache.CachePath(cacheSettings), exactBomProfile);
        VerifiedManagedPrivacyProfile? loadedProfile = ManagedPrivacyProfileCache.LoadVerified(cacheSettings, null);
        Assert.NotNull(loadedProfile);
        Assert.True(loadedProfile.IsCleared);

        // 4. ManagedPrivacyProfileJob accepts exact MaximumDocumentBytes with 3-byte BOM and drives body timeout from TimeProvider.
        using HttpClient profileOkClient = new(new StaticBytesOkHandler(exactBomProfile)) { BaseAddress = cacheSettings.ManagementEndpoint };
        PolicyBundle bundle = new([], [], PrivacyPolicy.CreateDefault(), null, "sha256:empty");
        ManagedPrivacyProfileJob okProfileJob = new(
            new StaticHttpClientFactory(profileOkClient),
            new StaticTokenCredential("synthetic-valid-token"),
            cacheSettings,
            bundle,
            ManagedPrivacyProfileState.Local,
            new DummyApplicationLifetime(),
            NullLogger<ManagedPrivacyProfileJob>.Instance,
            clock: new FakeClock(now));
        await okProfileJob.RunAsync(ct);

        ManualTimeProvider profileClock = new(now);
        StallingBodyOkHandler profileStall = new();
        using HttpClient profileStallClient = new(profileStall) { BaseAddress = cacheSettings.ManagementEndpoint };
        ManagedPrivacyProfileJob stallProfileJob = new(
            new StaticHttpClientFactory(profileStallClient),
            new StaticTokenCredential("synthetic-valid-token"),
            cacheSettings,
            bundle,
            ManagedPrivacyProfileState.Local,
            new DummyApplicationLifetime(),
            NullLogger<ManagedPrivacyProfileJob>.Instance,
            clock: profileClock);
        Task stallProfileTask = stallProfileJob.RunAsync(ct);
        await profileStall.WaitForReadStartAsync(1, ct);
        profileClock.Advance(TimeSpan.FromSeconds(16));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stallProfileTask.WaitAsync(TimeSpan.FromSeconds(5), ct));

        // 5. ManagementCommandProcessor handles BOM-only and exact-limit BOM-prefixed heartbeat responses.
        ManagementCommandLedger ledger = new(Path.Combine(directory.Path, "cmd-ledger"), new FakeClock(now));
        ManagementCommandProcessor processor = new(
            cacheSettings, ledger, new ManagementCommandInbox(), new FakeClock(now), NullLogger<ManagementCommandProcessor>.Instance);
        await processor.HandleResponseAsync(new ByteArrayContent([0xEF, 0xBB, 0xBF]), [], ct);
        string hbJson = """{"schemaVersion":2,"collectorId":"edge-01","status":"Active","commands":[],"acknowledgedResults":[]}""";
        byte[] exactBomHb = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(hbJson + new string(' ', ManagementCommandProcessor.MaximumResponseBytes - hbJson.Length))];
        await processor.HandleResponseAsync(new ByteArrayContent(exactBomHb), [], ct);

        // 6. ManagedEndpointControlSyncJob drives 15s response-body timeout from injected TimeProvider.
        ManualTimeProvider manualClock = new(now);
        StallingBodyOkHandler stalling = new();
        using HttpClient stallingClient = new(stalling) { BaseAddress = cacheSettings.ManagementEndpoint };
        ManagedEndpointControlSyncJob syncJob = new(
            new StaticHttpClientFactory(stallingClient),
            new StaticTokenCredential("synthetic-valid-token"),
            cacheSettings,
            new ProducerAuthorizationHolder(ProducerAuthorization.FromJson(null), manualClock),
            new CollectorIntakeGate(manualClock),
            manualClock,
            NullLogger<ManagedEndpointControlSyncJob>.Instance);
        Task syncTask = syncJob.RunAsync(ct);
        await stalling.WaitForReadStartAsync(1, ct);
        manualClock.Advance(TimeSpan.FromSeconds(16));
        await stalling.WaitForReadStartAsync(2, ct);
        manualClock.Advance(TimeSpan.FromSeconds(16));
        await syncTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(2, stalling.ReadCount);

        // 7. ManagementHeartbeatJob drives exchange timeout from injected TimeProvider.
        SqliteEventStore hbStore = new(cacheSettings.QueuePath, 10_000_000, new FakeClock(now));
        await hbStore.InitializeAsync(ct);
        ManualTimeProvider hbClock = new(now);
        StallingBodyOkHandler hbStall = new();
        using HttpClient hbStallClient = new(hbStall) { BaseAddress = cacheSettings.ManagementEndpoint };
        ManagementHeartbeatJob hbJob = new(
            new StaticHttpClientFactory(hbStallClient),
            new StaticTokenCredential("synthetic-valid-token"),
            hbStore,
            new BackgroundJobCatalog(new RecurringJobRegistry()),
            cacheSettings,
            bundle,
            NullLogger<ManagementHeartbeatJob>.Instance,
            exchangeTimeout: TimeSpan.FromSeconds(15),
            clock: hbClock);
        Task hbTask = hbJob.RunAsync(ct);
        await hbStall.WaitForReadStartAsync(1, ct);
        hbClock.Advance(TimeSpan.FromSeconds(16));
        await hbStall.WaitForReadStartAsync(2, ct);
        hbClock.Advance(TimeSpan.FromSeconds(16));
        await hbTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(2, hbStall.ReadCount);
    }

    private sealed class StaticBytesOkHandler(byte[] body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(body)
            });
    }

    private sealed class StallingBodyOkHandler : HttpMessageHandler
    {
        private readonly Lock gate = new();
        private readonly List<TaskCompletionSource> waiters = [];
        private int readCount;

        public int ReadCount => Volatile.Read(ref readCount);

        public Task WaitForReadStartAsync(int expectedCount, CancellationToken cancellationToken)
        {
            lock (gate)
            {
                if (readCount >= expectedCount)
                {
                    return Task.CompletedTask;
                }

                TaskCompletionSource tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
                waiters.Add(tcs);
                return tcs.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
            }
        }

        internal void NotifyReadStarted()
        {
            lock (gate)
            {
                readCount++;
                foreach (TaskCompletionSource tcs in waiters)
                {
                    tcs.TrySetResult();
                }

                waiters.Clear();
            }
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new HangingReadStream(this))
            });

        private sealed class HangingReadStream(StallingBodyOkHandler owner) : Stream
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
                owner.NotifyReadStarted();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return 0;
            }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }

    private sealed class CountingStatusHandler(HttpStatusCode statusCode) : HttpMessageHandler
    {
        public int RequestCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestCount++;
            return Task.FromResult(new HttpResponseMessage(statusCode)
            {
                Content = new StringContent("error-details")
            });
        }
    }

    private sealed class StaticHttpClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private sealed class StaticTokenCredential(string token) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.UtcNow.AddMinutes(5));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class HangingHttpHandler : HttpMessageHandler
    {
        public int RequestCount { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestCount++;
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private sealed class DummyApplicationLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() { }
    }

    private sealed class Stalling429BodyHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = new(HttpStatusCode.TooManyRequests)
            {
                Content = new StreamContent(new ThrowingReadStream())
            };
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(12));
            return Task.FromResult(response);
        }

        private sealed class ThrowingReadStream : Stream
        {
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => throw new IOException("simulated stalled body");
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
                ValueTask.FromException<int>(new IOException("simulated stalled body"));
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }
}
