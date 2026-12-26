using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Collector.Relay;
using Microsoft.AspNetCore.Http;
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
}
