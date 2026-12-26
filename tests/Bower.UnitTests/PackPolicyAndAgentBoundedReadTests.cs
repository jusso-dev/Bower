using System.IO.Compression;
using System.Text;
using Bower.Agent.Cloud;
using Bower.Agent.Docker;
using Bower.Integrity;
using Bower.Packs;
using Bower.PolicyEngine;

namespace Bower.UnitTests;

public sealed class PackPolicyAndAgentBoundedReadTests
{
    [Fact]
    public void PackArchive_MalformedJsonInManifestOrSignature_ThrowsPackVerificationException()
    {
        using TemporaryDirectory directory = new();
        (_, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string brokenArchive = Path.Combine(directory.Path, "broken.bowerpack");
        using (ZipArchive zip = ZipFile.Open(brokenArchive, ZipArchiveMode.Create))
        {
            using (StreamWriter manifest = new(zip.CreateEntry(PackArchive.ManifestEntry).Open()))
            {
                manifest.Write("{not valid json");
            }

            using (StreamWriter sig = new(zip.CreateEntry(PackArchive.SignatureEntry).Open()))
            {
                sig.Write("{also invalid");
            }
        }

        Assert.Throws<PackVerificationException>(() => PackArchive.Load(brokenArchive, [publicPem]));
    }

    [Fact]
    public void PolicyBundle_RejectsInvalidTrustedKeyAndOversizedPrivacyProfile()
    {
        using TemporaryDirectory directory = new();
        string policies = Path.Combine(AppContext.BaseDirectory, "policies", "default");
        string badKey = Path.Combine(directory.Path, "bad-key.pem");
        File.WriteAllText(badKey, "not-a-valid-pem");

        Assert.Throws<PackVerificationException>(() => PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = policies,
            PackTrustedKeyFiles = [badKey]
        }));

        string hugeProfile = Path.Combine(directory.Path, "huge-profile.yaml");
        File.WriteAllBytes(hugeProfile, new byte[262_145]);
        Assert.Throws<InvalidDataException>(() => PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = policies,
            PrivacyProfilePath = hugeProfile
        }));
    }

    [Fact]
    public void PolicyLoader_HandlesUtf8BomAndRejectsOversizedPolicy()
    {
        using TemporaryDirectory directory = new();
        string sourcePolicy = Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "policies", "default"), "*.yaml")[0];
        string bomPolicy = Path.Combine(directory.Path, "bom-policy.yaml");
        File.WriteAllBytes(bomPolicy, [0xEF, 0xBB, 0xBF, .. File.ReadAllBytes(sourcePolicy)]);

        LoadedPolicy loaded = PolicyLoader.LoadFile(bomPolicy);
        Assert.False(string.IsNullOrWhiteSpace(loaded.Policy.Metadata.Id));

        string hugePolicy = Path.Combine(directory.Path, "huge.yaml");
        File.WriteAllBytes(hugePolicy, new byte[1_048_577]);
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadFile(hugePolicy));
    }

    [Fact]
    public void CloudAndSidecarHealth_RejectOversizedHeartbeatFiles()
    {
        using TemporaryDirectory directory = new();

        CloudAgentSettings cloudSettings = new()
        {
            AgentId = "cloud-agent-test",
            CollectorUrl = new Uri("http://127.0.0.1:4319/"),
            IngestToken = "synthetic-cloud-token-12345678901234567890",
            HeartbeatDirectory = directory.Path,
            Aws = new AwsQueueSettings
            {
                QueueUrl = new Uri("https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower"),
                Region = "ap-southeast-2",
                AccountId = "123456789012"
            }
        };
        File.WriteAllText(cloudSettings.HeartbeatPath("aws-sqs"), DateTimeOffset.UtcNow.ToString("O"));
        Assert.Equal(0, CloudHealth.Check(cloudSettings));

        File.WriteAllBytes(cloudSettings.HeartbeatPath("aws-sqs"), new byte[256]);
        Assert.Equal(1, CloudHealth.Check(cloudSettings));

        string sidecarHeartbeat = Path.Combine(directory.Path, "sidecar.heartbeat");
        SidecarSettings sidecarSettings = new()
        {
            SidecarId = "sidecar-test",
            CollectorUrl = new Uri("http://127.0.0.1:4319/"),
            IngestToken = "synthetic-sidecar-token-12345678901234567890",
            DockerRoot = directory.Path,
            StatePath = Path.Combine(directory.Path, "cursors.db"),
            HeartbeatPath = sidecarHeartbeat
        };
        File.WriteAllText(sidecarHeartbeat, DateTimeOffset.UtcNow.ToString("O"));
        Assert.Equal(0, SidecarHealth.Check(sidecarSettings));

        File.WriteAllBytes(sidecarHeartbeat, new byte[256]);
        Assert.Equal(1, SidecarHealth.Check(sidecarSettings));

        string bomToken = Path.Combine(directory.Path, "bom.token");
        File.WriteAllBytes(bomToken, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("synthetic-bom-token-12345678901234567890\n")]);
        SidecarSettings fromBom = SidecarSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "http://127.0.0.1:4319",
            "BOWER_INGEST_TOKEN_FILE" => bomToken,
            _ => null
        });
        Assert.Equal("synthetic-bom-token-12345678901234567890", fromBom.IngestToken);

        string hugeToken = Path.Combine(directory.Path, "huge.token");
        File.WriteAllBytes(hugeToken, new byte[4097]);
        Assert.Throws<InvalidOperationException>(() => SidecarSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "http://127.0.0.1:4319",
            "BOWER_INGEST_TOKEN_FILE" => hugeToken,
            _ => null
        }));
    }

    [Fact]
    public void CloudAndSidecarSettings_RejectCleartextTokenOverNonLoopbackIPv6_WhileAllowingLoopbackAndSingleLabelDns()
    {
        const string token = "synthetic-agent-token-12345678901234567890";

        // Non-loopback IPv6 literal has no dots in Host and must NOT bypass the HTTPS requirement.
        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "http://[2001:db8::1]:4319",
            "BOWER_INGEST_TOKEN" => token,
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower",
            _ => null
        }));
        Assert.Throws<InvalidOperationException>(() => SidecarSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "http://[2001:db8::1]:4319",
            "BOWER_INGEST_TOKEN" => token,
            _ => null
        }));

        // IPv6 loopback and single-label DNS service names remain permitted.
        foreach (string allowed in new[] { "http://[::1]:4319", "http://bower-collector:4319" })
        {
            CloudAgentSettings cloud = CloudAgentSettings.FromEnvironment(name => name switch
            {
                "BOWER_COLLECTOR_URL" => allowed,
                "BOWER_INGEST_TOKEN" => token,
                "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower",
                _ => null
            });
            SidecarSettings sidecar = SidecarSettings.FromEnvironment(name => name switch
            {
                "BOWER_COLLECTOR_URL" => allowed,
                "BOWER_INGEST_TOKEN" => token,
                _ => null
            });
            Assert.Equal(token, cloud.IngestToken);
            Assert.Equal(token, sidecar.IngestToken);
        }
    }
}
