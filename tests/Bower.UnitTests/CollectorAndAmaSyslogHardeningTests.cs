using System.Text;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Collector.Relay;
using Bower.Output.AmaSyslog;

namespace Bower.UnitTests;

public sealed class CollectorAndAmaSyslogHardeningTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 27, 14, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ManagedEndpointControlVerifier_EscapedLoneSurrogateJson_ReturnsNull()
    {
        byte[] scopes = Encoding.UTF8.GetBytes("""{"kind":"\uD800","collectorId":"c1"}""");
        byte[] config = Encoding.UTF8.GetBytes("""{"kind":"bower.collector-endpoint-config/v1","collectorId":"\uD800"}""");

        Assert.Null(ManagedEndpointControlVerifier.VerifyProducerScopes(scopes, "c1", ["fake-key"], Now));
        Assert.Null(ManagedEndpointControlVerifier.VerifyEndpointConfig(config, "c1", ["fake-key"], Now));
    }

    [Fact]
    public void ManagedPrivacyProfileVerifier_EscapedLoneSurrogateJson_ThrowsManagedPrivacyProfileException()
    {
        byte[] json = Encoding.UTF8.GetBytes("""{"collectorId":"\uD800","assignmentRevision":1,"action":"assigned"}""");

        Assert.Throws<ManagedPrivacyProfileException>(
            () => ManagedPrivacyProfileCache.Verify(json, "c1", ["fake-key"], hmacKey: null, hmacKeyId: string.Empty));
    }

    [Fact]
    public void ManagementCredentialStoreAndCommandLedger_EscapedLoneSurrogateOnDisk_FailClosedCleanly()
    {
        using TemporaryDirectory directory = new();

        File.WriteAllText(
            Path.Combine(directory.Path, ManagementCredentialStore.FileName),
            """{"schemaVersion":1,"collectorId":"\uD800"}""",
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        ManagementCredentialStore credStore = new(directory.Path);
        Assert.Null(credStore.Load());

        string ledgerPath = Path.Combine(directory.Path, ManagementCommandLedger.FileName);
        File.WriteAllText(
            ledgerPath,
            """{"schemaVersion":1,"entries":[{"commandId":"\uD800","nonce":"n","command":"c","status":"done"}]}""",
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        ManagementCommandLedger ledger = new(directory.Path, new FakeClock(Now));
        Assert.False(ledger.Available);
    }

    [Fact]
    public void RelayDownstreams_EscapedLoneSurrogateThrowsSanitisedErrorAndExactBomFileLoads()
    {
        byte[] surrogate = Encoding.UTF8.GetBytes("""{"downstreams":[{"collectorId":"\uD800","certificateSha256":"00"}]}""");
        InvalidOperationException ex = Assert.Throws<InvalidOperationException>(() => RelayDownstreams.Parse(surrogate));
        Assert.Contains("BOWER_RELAY_DOWNSTREAMS_FILE", ex.Message, StringComparison.Ordinal);

        using TemporaryDirectory directory = new();
        string pin = new('a', 64);
        string validJson = $$"""{"downstreams":[{"collectorId":"edge-01","certificateSha256":"{{pin}}"}]}""";
        string padded = validJson + new string(' ', (int)RelayDownstreams.MaximumFileBytes - Encoding.UTF8.GetByteCount(validJson));
        string file = Path.Combine(directory.Path, "downstreams-bom.json");
        File.WriteAllBytes(file, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(padded)]);

        RelayDownstreams loaded = RelayDownstreams.Load(file);
        Assert.Equal(["edge-01"], loaded.CollectorIds);
    }

    [Fact]
    public void CollectorAndHttpSettings_ControlCharactersInUrlsRejectedAndBomLimitAccepted()
    {
        using TemporaryDirectory directory = new();
        string bomFile = Path.Combine(directory.Path, "token-bom.txt");
        string exact = new('t', 32);
        File.WriteAllBytes(bomFile, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(exact)]);
        Assert.Equal(exact, CollectorSettings.ReadBoundedFileStrictUtf8(bomFile, 32));
        Assert.Null(CollectorSettings.ReadBoundedFileStrictUtf8(bomFile, 31));

        Assert.Throws<InvalidOperationException>(() => CollectorSettings.FromEnvironment(name => name switch
        {
            "BOWER_LISTEN_URL" => "http://127.0.0.1:4319/\tbad",
            _ => null
        }));

        Assert.Throws<InvalidOperationException>(() => CollectorSettings.FromEnvironment(name => name switch
        {
            "BOWER_MANAGEMENT_PROXY" => "https://proxy.example.test:8443/\r\n",
            _ => null
        }));

        Assert.Throws<InvalidOperationException>(() => CollectorSettings.FromEnvironment(name => name switch
        {
            "BOWER_MANAGEMENT_ENDPOINT" => "https://mgmt.example.test/\t",
            _ => null
        }));

        Assert.Throws<InvalidOperationException>(() => HttpOutputSettings.FromEnvironment(name => name switch
        {
            "BOWER_HTTP_URL" => "https://hec.example.test:8088/\tservices/collector",
            _ => null
        }));
    }

    [Fact]
    public async Task AmaSyslogOutput_EscapedLoneSurrogateEventId_DeadLettersInsteadOfThrowing()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() || OperatingSystem.IsMacOS(), "Unix syslog socket paths apply on Linux and macOS only.");
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AmaSyslogOutput output = new(
            new AmaSyslogOutputOptions { Id = "ama-syslog", SocketPath = "/tmp/bower-unused-surrogate.sock" },
            new FakeClock(Now));

        const string payload = """{"eventId":"\uD800","timeGenerated":"2026-12-27T14:00:00Z"}""";
        DeliveryResult result = await output.DeliverAsync(
            [new QueuedEvent("evt-1", "sha256:one", payload, Now)],
            cancellationToken);

        Assert.Empty(result.AcknowledgedEventIds);
        DeliveryFailure failure = Assert.Single(result.Failures);
        Assert.Equal("evt-1", failure.EventId);
        Assert.Equal(AmaSyslogOutput.InvalidPayloadCode, failure.Code);
        Assert.False(failure.IsRetryable);
    }

    [Fact]
    public async Task AmaSyslogOutput_DuplicateJsonProperties_DeadLettersInsteadOfThrowingArgumentException()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() || OperatingSystem.IsMacOS(), "Unix syslog socket paths apply on Linux and macOS only.");
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AmaSyslogOutput output = new(
            new AmaSyslogOutputOptions { Id = "ama-syslog", SocketPath = "/tmp/bower-unused-dup.sock" },
            new FakeClock(Now));

        const string payload = """{"eventId":"evt-dup","eventId":"evt-other","timeGenerated":"2026-12-27T14:00:00Z"}""";
        DeliveryResult result = await output.DeliverAsync(
            [new QueuedEvent("evt-dup", "sha256:dup", payload, Now)],
            cancellationToken);

        Assert.Empty(result.AcknowledgedEventIds);
        DeliveryFailure failure = Assert.Single(result.Failures);
        Assert.Equal("evt-dup", failure.EventId);
        Assert.Equal(AmaSyslogOutput.InvalidPayloadCode, failure.Code);
        Assert.False(failure.IsRetryable);
    }

    [Fact]
    public void HttpOutputOptions_Validate_RejectsInvalidCaBundlePath()
    {
        string[] invalidPaths =
        [
            "",
            "   ",
            "/etc/bower/ca.pem\n",
            $"/etc/bower/ca-{'\uD800'}.pem"
        ];
        foreach (string caBundlePath in invalidPaths)
        {
            Bower.Output.Http.HttpOutputOptions options = new()
            {
                Endpoint = new Uri("https://hec.example.test:8088/services/collector/event"),
                HecHost = "edge-01",
                CaBundlePath = caBundlePath
            };

            Assert.Throws<InvalidOperationException>(options.Validate);
        }
    }
}
