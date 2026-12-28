using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Bower.Abstractions;
using Bower.Persistence;
using Bower.Source.File;
using Bower.Source.Syslog;

namespace Bower.UnitTests;

public sealed class PersistenceSyslogAndFileTailHardeningTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(0xD800)]
    [InlineData(0xDC00)]
    public void QueueArchive_RejectsUnpairedSurrogateCollectorId(int surrogate)
    {
        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => new QueueArchive(directory.Path, $"collector-{(char)surrogate}"));
    }

    [Fact]
    public async Task QueueArchive_VerifyAndReadFailClosedOnInvalidUtf8InsideGzipSegment()
    {
        using TemporaryDirectory directory = new();
        string segmentPath = Path.Combine(directory.Path, "segment-000000000001.jsonl.gz");
        using (FileStream file = File.Create(segmentPath))
        using (GZipStream gzip = new(file, CompressionLevel.Fastest))
        {
            // Valid JSON wrapper except for raw invalid UTF-8 bytes (0xFF, 0xFE) in payload.
            byte[] invalidLine =
            [
                .. Encoding.UTF8.GetBytes("""{"sequence":1,"eventId":"e1","receivedAt":"2026-12-01T00:00:00Z","chainHash":"abc","payload":"bad-"""),
                0xFF,
                0xFE,
                .. Encoding.UTF8.GetBytes("\"}\n")
            ];
            gzip.Write(invalidLine);
        }

        string sha = $"sha256:{Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(segmentPath)))}";
        File.WriteAllText(
            Path.Combine(directory.Path, "segment-000000000001.manifest.json"),
            $$"""{"apiVersion":"bower.security/v1","kind":"BowerArchiveSegment","collectorId":"c1","segmentFile":"segment-000000000001.jsonl.gz","segmentSha256":"{{sha}}","firstSequence":1,"lastSequence":1,"eventCount":1,"previousChainHash":"genesis","lastChainHash":"abc","createdAt":"2026-12-01T00:00:00Z"}""");

        QueueArchive archive = new(directory.Path, "c1");
        ArchiveVerification verification = await archive.VerifyAsync(cancellationToken: Cancellation);

        Assert.False(verification.Intact);
        Assert.Equal("segment-corrupt", verification.BreakReason);
        await Assert.ThrowsAsync<InvalidDataException>(async () =>
        {
            await foreach (ArchivedEvent _ in archive.ReadAllAsync(Cancellation))
            {
            }
        });
    }

    [Fact]
    public async Task QueueArchive_AcceptsExactLimitBomManifestAndRejectsInvalidUtf8OrSurrogateManifest()
    {
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 16L * 1024 * 1024, clock);
        await store.InitializeAsync(Cancellation);
        await store.EnqueueAsync(new QueuedEvent("event-1", "sha256:1", """{"eventId":"event-1"}""", clock.UtcNow), Cancellation);

        string archiveDir = Path.Combine(directory.Path, "archive");
        QueueArchive archive = new(archiveDir, "collector-1", clock);
        await archive.ArchiveAsync(store, Cancellation);

        string manifestPath = Path.Combine(archiveDir, "segment-000000000001.manifest.json");
        byte[] manifestBytes = File.ReadAllBytes(manifestPath);
        int paddingCount = 65_536 - manifestBytes.Length;
        Assert.True(paddingCount > 0);
        byte[] exactBomManifest = [0xEF, 0xBB, 0xBF, .. manifestBytes, .. Enumerable.Repeat((byte)' ', paddingCount)];
        File.WriteAllBytes(manifestPath, exactBomManifest);

        ArchiveVerification ok = await archive.VerifyAsync(cancellationToken: Cancellation);
        Assert.True(ok.Intact);

        // One byte over the 64 KiB post-BOM limit fails closed as manifest-invalid.
        File.WriteAllBytes(manifestPath, [.. exactBomManifest, (byte)' ']);
        ArchiveVerification oversized = await archive.VerifyAsync(cancellationToken: Cancellation);
        Assert.False(oversized.Intact);
        Assert.Equal("manifest-invalid", oversized.BreakReason);

        // Invalid UTF-8 bytes inside the manifest JSON fail closed instead of substituting U+FFFD.
        using TemporaryDirectory badUtf8Dir = new();
        File.WriteAllBytes(
            Path.Combine(badUtf8Dir.Path, "segment-000000000001.manifest.json"),
            [
                .. Encoding.UTF8.GetBytes("""{"apiVersion":"bower.security/v1","kind":"BowerArchiveSegment","collectorId":"bad-"""),
                0xFF,
                (byte)'"',
                .. Encoding.UTF8.GetBytes(""" ,"segmentFile":"segment-000000000001.jsonl.gz","segmentSha256":"sha256:00","firstSequence":1,"lastSequence":1,"eventCount":1,"previousChainHash":"genesis","lastChainHash":"abc","createdAt":"2026-12-01T00:00:00Z"}""")
            ]);
        ArchiveVerification badUtf8 = await new QueueArchive(badUtf8Dir.Path, "c1").VerifyAsync(cancellationToken: Cancellation);
        Assert.False(badUtf8.Intact);
        Assert.Equal("manifest-invalid", badUtf8.BreakReason);

        // Escaped unpaired surrogate in collectorId or segmentFile fails closed.
        using TemporaryDirectory badSurrogateDir = new();
        File.WriteAllText(
            Path.Combine(badSurrogateDir.Path, "segment-000000000001.manifest.json"),
            """{"apiVersion":"bower.security/v1","kind":"BowerArchiveSegment","collectorId":"c-\uD800","segmentFile":"segment-000000000001.jsonl.gz","segmentSha256":"sha256:00","firstSequence":1,"lastSequence":1,"eventCount":1,"previousChainHash":"genesis","lastChainHash":"abc","createdAt":"2026-12-01T00:00:00Z"}""");
        ArchiveVerification badSurrogate = await new QueueArchive(badSurrogateDir.Path, "c1").VerifyAsync(cancellationToken: Cancellation);
        Assert.False(badSurrogate.Intact);
        Assert.Equal("manifest-invalid", badSurrogate.BreakReason);
    }

    [Theory]
    [InlineData(0xD800)]
    [InlineData(0xDC00)]
    public async Task QueueBackup_CreateAsyncRejectsUnpairedSurrogateCollectorId(int surrogate)
    {
        using TemporaryDirectory directory = new();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            QueueBackup.CreateAsync(
                Path.Combine(directory.Path, "queue.db"),
                Path.Combine(directory.Path, "queue.bowerbackup"),
                $"collector-{(char)surrogate}",
                cancellationToken: Cancellation));
    }

    [Fact]
    public async Task QueueBackup_ReadManifestAsyncAcceptsExactLimitBomAndRejectsInvalidUtf8OrSurrogates()
    {
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        string live = Path.Combine(directory.Path, "queue.db");
        SqliteEventStore store = new(live, 16L * 1024 * 1024, clock);
        await store.InitializeAsync(Cancellation);
        await store.EnqueueAsync(new QueuedEvent("event-1", "sha256:1", """{"eventId":"event-1"}""", clock.UtcNow), Cancellation);
        string backup = Path.Combine(directory.Path, "queue.bowerbackup");
        await QueueBackup.CreateAsync(live, backup, "collector-1", clock, cancellationToken: Cancellation);

        string manifestPath = backup + QueueBackup.ManifestSuffix;
        byte[] raw = File.ReadAllBytes(manifestPath);
        int paddingCount = 65_536 - raw.Length;
        Assert.True(paddingCount > 0);
        byte[] exactBom = [0xEF, 0xBB, 0xBF, .. raw, .. Enumerable.Repeat((byte)' ', paddingCount)];
        File.WriteAllBytes(manifestPath, exactBom);

        QueueBackupManifest loaded = await QueueBackup.ReadManifestAsync(manifestPath, Cancellation);
        Assert.Equal("collector-1", loaded.CollectorId);

        // One byte over the 64 KiB post-BOM limit fails closed.
        File.WriteAllBytes(manifestPath, [.. exactBom, (byte)' ']);
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(manifestPath, Cancellation));

        // Invalid UTF-8 bytes fail closed.
        string badUtf8 = Path.Combine(directory.Path, "bad-utf8.manifest.json");
        string template = QueueBackup.ToJson(loaded);
        int marker = template.IndexOf("collector-1", StringComparison.Ordinal);
        File.WriteAllBytes(
            badUtf8,
            [.. Encoding.UTF8.GetBytes(template[..marker]), 0xFF, .. Encoding.UTF8.GetBytes(template[(marker + 1)..])]);
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(badUtf8, Cancellation));

        // Escaped unpaired surrogate in collectorId or databaseFile fails closed.
        string badCollector = Path.Combine(directory.Path, "bad-collector.manifest.json");
        File.WriteAllText(badCollector, template.Replace("collector-1", "collector-\\uD800", StringComparison.Ordinal));
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(badCollector, Cancellation));

        string badDbFile = Path.Combine(directory.Path, "bad-db.manifest.json");
        File.WriteAllText(badDbFile, template.Replace("queue.bowerbackup", "queue\\uDC00.bowerbackup", StringComparison.Ordinal));
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(badDbFile, Cancellation));
    }

    [Theory]
    [InlineData("cert", """/etc/certs/server\uD800.pem""")]
    [InlineData("key", """/etc/certs/key\uDC00.pem""")]
    [InlineData("ca", """/etc/certs/ca\uD800.pem""")]
    [InlineData("crl", """/etc/certs/crl\uDC00.pem""")]
    [InlineData("pack", """linux-syslog\uD800""")]
    public void SyslogConfiguration_RejectsUnpairedSurrogatesInTlsPathsAndRoutePack(string field, string value)
    {
        string cert = field == "cert" ? value : "/etc/certs/server.pem";
        string key = field == "key" ? value : "/etc/certs/server.key";
        string ca = field == "ca" ? value : "/etc/certs/ca.pem";
        string crl = field == "crl" ? value : "/etc/certs/crl.pem";
        string pack = field == "pack" ? value : "linux-syslog-security";

        string json = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "SyslogSource",
          "listeners": [
            {
              "id": "tls-in",
              "protocol": "tls",
              "address": "127.0.0.1",
              "port": 6514,
              "allowedSenders": ["127.0.0.1"],
              "tls": {
                "certificateFile": "{{cert}}",
                "privateKeyFile": "{{key}}",
                "clientCertificateAuthorityFile": "{{ca}}",
                "clientCertificateRevocationListFile": "{{crl}}"
              },
              "routes": [
                {
                  "pack": "{{pack}}",
                  "parser": 0
                }
              ]
            }
          ]
        }
        """;

        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(json));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void SyslogConfiguration_RejectsEmptyOrWhitespaceClientCertificateAuthorityFile(string caValue)
    {
        string json = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "SyslogSource",
          "listeners": [
            {
              "id": "tls-in",
              "protocol": "tls",
              "address": "127.0.0.1",
              "port": 6514,
              "allowedSenders": ["127.0.0.1"],
              "tls": {
                "certificateFile": "/etc/certs/server.pem",
                "privateKeyFile": "/etc/certs/server.key",
                "clientCertificateAuthorityFile": "{{caValue}}"
              },
              "routes": [
                {
                  "pack": "linux-syslog-security",
                  "parser": 0
                }
              ]
            }
          ]
        }
        """;

        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(json));
    }

    [Fact]
    public async Task SyslogUdpSource_GracefulDisposeDoesNotCountSocketDrainAsReceiveError()
    {
        string json = """
        {
          "apiVersion": "bower.security/v1",
          "kind": "SyslogSource",
          "listeners": [
            {
              "id": "udp-drain",
              "protocol": "udp",
              "address": "127.0.0.1",
              "port": 0,
              "allowedSenders": ["127.0.0.1"],
              "routes": [
                {
                  "pack": "linux-syslog-security",
                  "parser": 0
                }
              ]
            }
          ]
        }
        """;
        SyslogSourceConfiguration configuration = SyslogSourceConfigurationLoader.Parse(json);
        SyslogSource source = new(configuration, new SyslogSourceTests.FakeSink());
        await source.StartAsync(Cancellation);
        await source.DisposeAsync();

        SyslogListenerStatus status = Assert.Single(source.Snapshot());
        Assert.Equal(0, status.ReceiveErrors);
    }

    [Fact]
    public void FileTailLinkTarget_ReturnsNullSafelyForInaccessibleOrInvalidSymlinkTarget()
    {
        using TemporaryDirectory directory = new();
        FileTailInputOptions missing = new(
            "app-missing",
            Path.Combine(directory.Path, "missing.log"),
            new FileTailRoute("linux-authlog-ssh", 0),
            AllowSymlink: true);
        Assert.Null(FileTailSourceConfigurationLoader.LinkTarget(missing));

        FileTailInputOptions badChars = new(
            "app-bad",
            Path.Combine(directory.Path, "bad\0name.log"),
            new FileTailRoute("linux-authlog-ssh", 0),
            AllowSymlink: true);
        Assert.Null(FileTailSourceConfigurationLoader.LinkTarget(badChars));

        if (!OperatingSystem.IsWindows())
        {
            string lockedDir = Path.Combine(directory.Path, "locked");
            Directory.CreateDirectory(lockedDir);
            string targetFile = Path.Combine(directory.Path, "real.log");
            File.WriteAllText(targetFile, "line1\n");
            string linkPath = Path.Combine(lockedDir, "linked.log");
            File.CreateSymbolicLink(linkPath, targetFile);
            File.SetUnixFileMode(lockedDir, UnixFileMode.None);
            try
            {
                FileTailInputOptions lockedInput = new(
                    "app-locked",
                    linkPath,
                    new FileTailRoute("linux-authlog-ssh", 0),
                    AllowSymlink: true);
                // Must not throw UnauthorizedAccessException when another input inspects overlaps.
                string? resolved = FileTailSourceConfigurationLoader.LinkTarget(lockedInput);
                if (Environment.UserName != "root")
                {
                    Assert.Null(resolved);
                }
            }
            finally
            {
                File.SetUnixFileMode(lockedDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
    }

    [Fact]
    public void FileTailConfigurationAndPaths_RejectUnpairedSurrogatesAndAcceptValidPairs()
    {
        string rootPrefix = OperatingSystem.IsWindows() ? @"C:\logs" : "/var/log";
        string separator = Path.DirectorySeparatorChar.ToString();

        Assert.False(FileTailPaths.IsCanonical(rootPrefix + separator + "app\uD800.log"));
        Assert.False(FileTailPaths.IsCanonical(rootPrefix + separator + "app\uDC00.log"));
        Assert.True(FileTailPaths.IsCanonical(rootPrefix + separator + "app-\U0001F512.log"));

        string escapedRoot = rootPrefix.Replace("\\", "\\\\", StringComparison.Ordinal);
        string escapedSep = separator.Replace("\\", "\\\\", StringComparison.Ordinal);
        string badPackJson = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "FileTailSource",
          "allowedRoots": ["{{escapedRoot}}"],
          "inputs": [
            {
              "id": "app-auth",
              "path": "{{escapedRoot}}{{escapedSep}}auth.log",
              "route": { "pack": "linux-auth\uD800", "parser": 0 }
            }
          ]
        }
        """;
        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse(badPackJson));

        string badPathJson = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "FileTailSource",
          "allowedRoots": ["{{escapedRoot}}"],
          "inputs": [
            {
              "id": "app-auth",
              "path": "{{escapedRoot}}{{escapedSep}}auth\uDC00.log",
              "route": { "pack": "linux-authlog-ssh", "parser": 0 }
            }
          ]
        }
        """;
        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse(badPathJson));
    }
}
