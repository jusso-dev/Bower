using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Bower.Agent.Cloud;
using Bower.Agent.Docker;
using Bower.Detection;
using Bower.Integrity;
using Bower.Packs;
using Bower.PolicyEngine;
using Bower.Redaction.Privacy;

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
    public void PackArchive_InvalidParserDcrSigmaAndDuplicateSingletons_ThrowPackVerificationException()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        byte[] validPolicy = File.ReadAllBytes(
            Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "policies", "default"), "*.yaml")[0]);
        byte[] validPrivacy = Encoding.UTF8.GetBytes(
            "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: test-priv\n  version: 1.0.0\n");

        static string WriteSignedArchive(
            string path,
            string privateKeyPem,
            IReadOnlyList<(string Path, string Role, byte[] Content)> files)
        {
            PackFile[] packFiles = files
                .OrderBy(item => item.Path, StringComparer.Ordinal)
                .Select(item => new PackFile(item.Path, item.Role, Sha256Hex.Of(item.Content), item.Content.LongLength))
                .ToArray();
            string packHash = "sha256:" + Sha256Hex.Of(string.Join('\n', packFiles
                .Select(file => $"{file.Path}\u001f{file.Role}\u001f{file.Sha256}")));
            PackManifest manifest = new(
                "bower.security/v1",
                PackManifest.CurrentKind,
                "bad-content-pack",
                "1.0.0",
                "Bad Content Pack",
                "Synthetic invalid content archive",
                "Test Owner",
                TestEvents.Now,
                packFiles,
                [],
                packHash);
            byte[] manifestBytes = CanonicalJson.Bytes(JsonSerializer.SerializeToNode(manifest));
            DetachedSignature sig = DetachedSigner.Sign(manifestBytes, privateKeyPem);

            using FileStream fs = new(path, FileMode.Create, FileAccess.Write);
            using ZipArchive zip = new(fs, ZipArchiveMode.Create);
            using (Stream s = zip.CreateEntry(PackArchive.ManifestEntry).Open())
            {
                s.Write(manifestBytes);
            }

            using (Stream s = zip.CreateEntry(PackArchive.SignatureEntry).Open())
            {
                s.Write(JsonSerializer.SerializeToUtf8Bytes(sig));
            }

            foreach ((string rel, _, byte[] content) in files)
            {
                using Stream s = zip.CreateEntry("content/" + rel).Open();
                s.Write(content);
            }

            return path;
        }

        (string Name, (string Path, string Role, byte[] Content)[] Files)[] invalidCases =
        [
            ("bad-parser.bowerpack", [("policies/p.yaml", PackRoles.Policy, validPolicy), ("parsers/bad.json", PackRoles.Parser, Encoding.UTF8.GetBytes("{not json"))]),
            ("bad-dcr.bowerpack", [("policies/p.yaml", PackRoles.Policy, validPolicy), ("dcr/bad.json", PackRoles.Dcr, Encoding.UTF8.GetBytes("{not json"))]),
            ("dup-key-dcr.bowerpack", [("policies/p.yaml", PackRoles.Policy, validPolicy), ("dcr/dup.json", PackRoles.Dcr, Encoding.UTF8.GetBytes("""{"a":1,"a":2}"""))]),
            ("bad-sigma.bowerpack", [("policies/p.yaml", PackRoles.Policy, validPolicy), ("detections/bad.yml", PackRoles.Detection, Encoding.UTF8.GetBytes("title: [unterminated"))]),
            ("dup-dcr.bowerpack", [("policies/p.yaml", PackRoles.Policy, validPolicy), ("dcr/a.json", PackRoles.Dcr, Encoding.UTF8.GetBytes("{}")), ("dcr/b.json", PackRoles.Dcr, Encoding.UTF8.GetBytes("{}"))]),
            ("dup-privacy.bowerpack", [("policies/p.yaml", PackRoles.Policy, validPolicy), ("privacy/a.yaml", PackRoles.PrivacyProfile, validPrivacy), ("privacy/b.yaml", PackRoles.PrivacyProfile, validPrivacy)])
        ];

        foreach ((string name, var files) in invalidCases)
        {
            string archive = WriteSignedArchive(Path.Combine(directory.Path, name), privatePem, files);
            Assert.Throws<PackVerificationException>(() => PackArchive.Load(archive, [publicPem]));
        }

        // Direct SigmaRuleLoader and PackTester malformed syntax wrap parser errors into InvalidDataException.
        Assert.Throws<InvalidDataException>(() => SigmaRuleLoader.LoadYaml("title: [unterminated", "broken.yml"));

        LoadedPolicy loadedPolicy = PolicyLoader.LoadFile(
            Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "policies", "default"), "*.yaml")[0]);
        LoadedPack badSamplePack = new(
            new PackManifest("bower.security/v1", PackManifest.CurrentKind, "bad-sample", "1.0.0", "Bad", "", "Owner", TestEvents.Now, [], [], "sha256:0"),
            "key-1",
            [loadedPolicy],
            null,
            [],
            [],
            ["{invalid sample json"],
            null);
        Assert.Throws<InvalidDataException>(() => PackTester.Run(badSamplePack, PrivacyPolicy.CreateDefault()));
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
