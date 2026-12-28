using System.Text;
using Bower.Source.Docker;
using Bower.Source.File;
using Bower.Source.Syslog;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

/// <summary>
/// Bounded config loading (with UTF-8 BOM handling) for Syslog and Windows Event Log sources
/// and cursor/option boundary hardening for the Docker json-file log reader.
/// </summary>
public sealed class SyslogAndDockerHardeningTests
{
    [Fact]
    public void SyslogConfigLoader_HandlesUtf8BomAndRejectsOversizedFile()
    {
        using SqliteTemporaryDirectory temp = new();
        string validJson = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "fw-tcp",
                  "protocol": "tcp",
                  "address": "127.0.0.1",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1/32"],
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
        string bomPath = Path.Combine(temp.Path, "syslog-bom.json");
        File.WriteAllBytes(bomPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(validJson)]);
        SyslogSourceConfiguration loaded = SyslogSourceConfigurationLoader.LoadFile(bomPath);
        Assert.Single(loaded.Listeners);

        string oversizedPath = Path.Combine(temp.Path, "syslog-big.json");
        File.WriteAllText(oversizedPath, new string(' ', 300_000));
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.LoadFile(oversizedPath));
    }

    [Fact]
    public void WindowsEventLogConfigLoader_HandlesUtf8BomAndRejectsOversizedFile()
    {
        using SqliteTemporaryDirectory temp = new();
        string validJson = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                {
                  "id": "security-logon",
                  "channel": "Security",
                  "eventIds": [4625],
                  "providers": ["Microsoft-Windows-Security-Auditing"],
                  "pack": "windows-security-logon",
                  "parser": 0
                }
              ]
            }
            """;
        string bomPath = Path.Combine(temp.Path, "wel-bom.json");
        File.WriteAllBytes(bomPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(validJson)]);
        WindowsEventLogSourceConfiguration loaded = WindowsEventLogSourceConfigurationLoader.LoadFile(bomPath);
        Assert.Single(loaded.Subscriptions);

        string oversizedPath = Path.Combine(temp.Path, "wel-big.json");
        File.WriteAllText(oversizedPath, new string(' ', 300_000));
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.LoadFile(oversizedPath));
    }

    [Fact]
    public void DockerJsonLogReader_RejectsOversizedCursorAndInvalidOptions()
    {
        Assert.Null(DockerLogCursor.Deserialize(new string('x', 20_000)));
        Assert.Null(DockerLogCursor.Deserialize("   "));
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":1,"fingerprint":null,"offset":0}"""));

        DockerContainer shortIdContainer = new(
            "abc123",
            "web",
            "app:1.0",
            "/nonexistent",
            new Dictionary<string, string>(StringComparer.Ordinal));
        Assert.Equal("abc123", shortIdContainer.ShortId);

        Assert.Throws<ArgumentNullException>(() => new DockerLogEventMapper(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = "/nonexistent", MaximumContainers = 0 }));
        Assert.Throws<ArgumentException>(() =>
            DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = "/nonexistent", OptInLabel = "   " }));

        DockerContainer container = new(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "web",
            "app:1.0",
            "/nonexistent",
            new Dictionary<string, string>(StringComparer.Ordinal));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions { MaximumLineBytes = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions { MaximumRecordsPerBatch = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions { MaximumBytesPerBatch = -1 }));
    }

    [Fact]
    public void FileTailReaderAndConfig_RejectOversizedCursorsInvalidOptionsAndOversizedParse()
    {
        Assert.Null(FileTailCursor.Deserialize(new string('x', 20_000)));
        Assert.False(FileTailCursor.IsOtherSchema(new string('x', 20_000)));

        CancellationToken cancellation = TestContext.Current.CancellationToken;
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            FileTailReader.Read(null, null, null, new FileTailReaderOptions { MaxLineBytes = 0 }, cancellation));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            FileTailReader.Read(null, null, null, new FileTailReaderOptions { MaxLinesPerBatch = 0 }, cancellation));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            FileTailReader.Read(null, null, null, new FileTailReaderOptions { MaxBytesPerBatch = 0 }, cancellation));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            FileTailReader.Read(null, null, null, new FileTailReaderOptions { RotationGracePolls = -1 }, cancellation));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            FileTailReader.Read(null, null, null, new FileTailReaderOptions { RotationDrainMaxPolls = -1 }, cancellation));

        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse(new string(' ', 300_000)));

        string root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "bower-filetail-bom-root"));
        string file = Path.Combine(root, "auth.log");
        string bomJson = "\uFEFF" + $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "FileTailSource",
              "allowedRoots": [{{System.Text.Json.JsonSerializer.Serialize(root)}}],
              "inputs": [
                {
                  "id": "auth",
                  "path": {{System.Text.Json.JsonSerializer.Serialize(file)}},
                  "route": { "pack": "linux-authlog-ssh", "parser": 0 }
                }
              ]
            }
            """;
        FileTailSourceConfiguration parsed = FileTailSourceConfigurationLoader.Parse(bomJson);
        Assert.Single(parsed.Inputs);
    }

    [Fact]
    public void SyslogConfiguration_ParseHandlesBomRejectsOversizedAndControlChars()
    {
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(new string(' ', 300_000)));

        string bomJson = "\uFEFF" + """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "local-tcp",
                  "protocol": "tcp",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1"],
                  "routes": [{ "pack": "linux-syslog-security", "parser": 0 }]
                }
              ]
            }
            """;
        SyslogSourceConfiguration parsed = SyslogSourceConfigurationLoader.Parse(bomJson);
        Assert.Single(parsed.Listeners);

        string controlPackJson = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "local-tcp",
                  "protocol": "tcp",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1"],
                  "routes": [{ "pack": "linux\nsyslog", "parser": 0 }]
                }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(controlPackJson));
    }

    [Fact]
    public void DockerCatalogMapperAndRelp_HandleUtf8BomFallbackNamesControlLabelsAndMaxBound()
    {
        using SqliteTemporaryDirectory temp = new();
        const string containerId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        string containerDir = Path.Combine(temp.Path, containerId);
        Directory.CreateDirectory(containerDir);

        string configJson = """
            {
              "Name": "/",
              "Config": {
                "Image": "   ",
                "Labels": {
                  "bower.collect": "true",
                  "bower.application": "  payments-api  ",
                  "bower.environment": "prod\ninjected"
                }
              }
            }
            """;
        string hostConfigJson = """{"LogConfig":{"Type":"json-file"}}""";
        File.WriteAllBytes(Path.Combine(containerDir, "config.v2.json"), [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(configJson)]);
        File.WriteAllBytes(Path.Combine(containerDir, "hostconfig.json"), [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(hostConfigJson)]);

        DockerCatalogResult discovered = DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = temp.Path });
        DockerContainer container = Assert.Single(discovered.Containers);
        Assert.Equal(containerId[..12], container.Name);
        Assert.Equal("unknown", container.Image);

        DockerLogEventMapper mapper = new(new DockerMapperOptions { SidecarId = "sidecar-test", DefaultEnvironment = "staging" });
        string semanticLine = "\uFEFF{\"schemaVersion\":\"1.0\",\"eventId\":\"evt-1\",\"eventType\":\"authentication.failure\"}";
        DockerMappedEvent semantic = mapper.Map(
            container,
            new DockerLogRecord(semanticLine, "stdout", TestEvents.Now, "fp", 0, semanticLine.Length),
            TestEvents.Now);
        Assert.Equal(DockerMappingKind.SemanticEvent, semantic.Kind);
        Assert.NotNull(semantic.Json);

        DockerMappedEvent signal = mapper.Map(
            container,
            new DockerLogRecord("Invalid user alice from 203.0.113.10", "stderr", TestEvents.Now, "fp", 0, 36),
            TestEvents.Now);
        Assert.Equal(DockerMappingKind.RecognisedSignal, signal.Kind);
        Assert.Contains("\"name\":\"payments-api\"", signal.Json!, StringComparison.Ordinal);
        Assert.Contains("\"environment\":\"staging\"", signal.Json!, StringComparison.Ordinal);

        Assert.Throws<ArgumentOutOfRangeException>(() => new RelpFrameReader(Stream.Null, int.MaxValue));

        string missingPath = Path.Combine(temp.Path, "missing.log");
        (FileTailPathState state, _) = FileTailPaths.Resolve(missingPath, [temp.Path], allowSymlink: false);
        Assert.Equal(FileTailPathState.Missing, state);
    }

    [Fact]
    public void DockerJsonLogReader_RejectsDuplicateJsonPropertiesInLogEntries()
    {
        using SqliteTemporaryDirectory temp = new();
        const string containerId = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        string logPath = Path.Combine(temp.Path, $"{containerId}-json.log");
        string dupEntry = """{"log":"first\n","log":"second\n","stream":"stdout","time":"2026-12-27T00:00:00Z"}""";
        string validEntry = """{"log":"clean line\n","stream":"stdout","time":"2026-12-27T00:00:00Z"}""";
        File.WriteAllText(logPath, dupEntry + "\n" + validEntry + "\n");

        DockerContainer container = new(containerId, "app", "app:1", temp.Path, new Dictionary<string, string>());
        DockerLogBatch batch = DockerJsonLogReader.Read(
            container,
            cursor: null,
            new DockerLogReaderOptions { StartAtEnd = false });

        Assert.Equal(1, batch.Malformed);
        DockerLogRecord record = Assert.Single(batch.Records);
        Assert.Equal("clean line", record.Text);
    }

    [Fact]
    public void DockerMapperCatalogAndSyslog_RejectDuplicateJsonPreserveSurrogatesAndHandleMaxReceivedAt()
    {
        using SqliteTemporaryDirectory temp = new();
        const string containerId = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        string containerDir = Path.Combine(temp.Path, containerId);
        Directory.CreateDirectory(containerDir);

        string longNameWithSurrogate = new string('a', 127) + "\U0001F512";
        string longAppWithSurrogate = new string('b', 127) + "\U0001F512";
        string configJson = System.Text.Json.JsonSerializer.Serialize(new
        {
            Name = "/" + longNameWithSurrogate,
            Config = new
            {
                Image = "app:1",
                Labels = new Dictionary<string, string>
                {
                    ["bower.collect"] = "true",
                    ["bower.application"] = longAppWithSurrogate
                }
            }
        });
        File.WriteAllText(Path.Combine(containerDir, "config.v2.json"), configJson);
        File.WriteAllText(Path.Combine(containerDir, "hostconfig.json"), """{"LogConfig":{"Type":"json-file"}}""");

        DockerContainer container = Assert.Single(DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = temp.Path }).Containers);
        Assert.Equal(127, container.Name.Length);
        Assert.False(char.IsHighSurrogate(container.Name[^1]));

        DockerLogEventMapper mapper = new(new DockerMapperOptions { SidecarId = "sidecar-dup" });
        const string duplicateSemantic = """{"schemaVersion":"1.0.0","eventId":"evt-1","eventId":"evt-2","eventType":"authentication_failure"}""";
        DockerMappedEvent dupMapped = mapper.Map(
            container,
            new DockerLogRecord(duplicateSemantic, "stdout", TestEvents.Now, "fp", 0, duplicateSemantic.Length),
            TestEvents.Now);
        Assert.Equal(DockerMappingKind.Unrecognised, dupMapped.Kind);

        DockerMappedEvent signal = mapper.Map(
            container,
            new DockerLogRecord("Invalid user alice from 203.0.113.10", "stderr", TestEvents.Now, "fp", 0, 36),
            TestEvents.Now);
        Assert.Equal(DockerMappingKind.RecognisedSignal, signal.Kind);
        Assert.Contains($"\"name\":\"{new string('b', 127)}\"", signal.Json!, StringComparison.Ordinal);

        // RFC 3164 BSD timestamp parsing does not overflow when receivedAt is DateTimeOffset.MaxValue.
        byte[] bsdFrame = Encoding.UTF8.GetBytes("<34>Dec 31 23:59:59 host sshd[42]: Failed password for alice");
        Assert.True(SyslogParser.TryParse(bsdFrame, DateTimeOffset.MaxValue, out SyslogMessage? parsed, out string? failure));
        Assert.Null(failure);
        Assert.NotNull(parsed);
        Assert.Equal(9999, parsed!.Timestamp!.Value.Year);
    }

    [Fact]
    public void SyslogAndDocker_HardenStrictUtf8SurrogatesPathAndPackBoundsAndCursorDuplicates()
    {
        using SqliteTemporaryDirectory temp = new();
        string badUtf8 = Path.Combine(temp.Path, "syslog-bad-utf8.json");
        File.WriteAllBytes(badUtf8, [0xFF, 0xFE, 0xFD]);
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.LoadFile(badUtf8));
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse("{\"apiVersion\":\"\uD800\"}"));

        string longPackSyslog = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "fw-1",
                  "protocol": "tcp",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1"],
                  "routes": [{ "pack": "{{new string('p', 65)}}", "parser": 0 }]
                }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(longPackSyslog));

        string longTlsSyslog = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "fw-tls",
                  "protocol": "tls",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1"],
                  "tls": { "certificateFile": "{{new string('a', 1025)}}", "privateKeyFile": "/etc/bower/key.pem" },
                  "routes": [{ "pack": "linux-syslog-security", "parser": 0 }]
                }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(longTlsSyslog));

        // DockerLogCursor accepts UTF-8 BOM and rejects duplicate keys, quoted numbers, and unpaired surrogates.
        DockerLogCursor valid = new(DockerLogCursor.CurrentSchemaVersion, string.Empty, 0);
        Assert.NotNull(DockerLogCursor.Deserialize("\uFEFF" + valid.Serialize()));
        Assert.Null(DockerLogCursor.Deserialize("\uFEFF   "));
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":1,"schemaVersion":1,"fingerprint":"","offset":0}"""));
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":"1","fingerprint":"","offset":0}"""));
        Assert.Null(DockerLogCursor.Deserialize("{\"schemaVersion\":1,\"fingerprint\":\"\uD800\",\"offset\":0}"));
    }

    [Fact]
    public void DockerContainerCatalog_And_FileTailRecord_RejectDuplicateJsonProperties()
    {
        using SqliteTemporaryDirectory temp = new();

        // DockerContainerCatalog ignores containers whose config.v2.json or hostconfig.json carries duplicate keys.
        const string badConfigId = "1111111111111111111111111111111111111111111111111111111111111111";
        string badConfigDir = Path.Combine(temp.Path, badConfigId);
        Directory.CreateDirectory(badConfigDir);
        File.WriteAllText(
            Path.Combine(badConfigDir, "config.v2.json"),
            """{"Name":"/dup-config","Config":{"Image":"app:1","Labels":{"bower.collect":"false","bower.collect":"true"}}}""");
        File.WriteAllText(
            Path.Combine(badConfigDir, "hostconfig.json"),
            """{"LogConfig":{"Type":"json-file"}}""");

        const string badHostId = "2222222222222222222222222222222222222222222222222222222222222222";
        string badHostDir = Path.Combine(temp.Path, badHostId);
        Directory.CreateDirectory(badHostDir);
        File.WriteAllText(
            Path.Combine(badHostDir, "config.v2.json"),
            """{"Name":"/dup-host","Config":{"Image":"app:1","Labels":{"bower.collect":"true"}}}""");
        File.WriteAllText(
            Path.Combine(badHostDir, "hostconfig.json"),
            """{"LogConfig":{"Type":"syslog","Type":"json-file"}}""");

        Assert.Empty(DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = temp.Path }).Containers);

        // FileTailRecord preserves duplicate keys per the pinned shared vector so PackRuntime rejects them uniformly.
        FileTailInputOptions jsonInput = new(
            "app-json",
            Path.Combine(temp.Path, "app.jsonl"),
            new FileTailRoute("test-pack", 0),
            Format: FileTailFormats.JsonLines);
        byte[] dupJsonLine = """{"user":"guest","user":"admin","action":"login"}"""u8.ToArray();
        string? record = FileTailRecord.TryBuild(
            jsonInput,
            new FileTailLine(dupJsonLine, new string('a', 64), 0, dupJsonLine.Length),
            TestEvents.Now,
            out string? failure);
        Assert.NotNull(record);
        Assert.Null(failure);
        Assert.Contains("\"user\":\"guest\",\"user\":\"admin\"", record, StringComparison.Ordinal);
    }

    [Fact]
    public void SyslogSourceConfigurationLoader_RejectsBadPathsAndUnpairedSurrogates()
    {
        const string loneHigh = "\uD800";
        Assert.Throws<ArgumentException>(() => SyslogSourceConfigurationLoader.LoadFile("syslog\0.json"));
        Assert.Throws<ArgumentException>(() => SyslogSourceConfigurationLoader.LoadFile($"syslog-{loneHigh}.json"));
        Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(
            $"{{\"apiVersion\":\"bower.security/v1\",\"kind\":\"SyslogSource\",\"listeners\":[{{\"id\":\"a{loneHigh}\"}}]}}"));

        string longSender = new('9', 200);
        string listenerBadSenderJson = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "fw-bad",
                  "protocol": "tcp",
                  "port": 0,
                  "allowedSenders": ["10.0.0.1\r\nFAKE-{{longSender}}"],
                  "routes": [{ "pack": "linux-syslog-security", "parser": 0 }]
                }
              ]
            }
            """;
        InvalidDataException listenerError = Assert.Throws<InvalidDataException>(() =>
            SyslogSourceConfigurationLoader.Parse(listenerBadSenderJson));
        Assert.Contains("allowed sender '10.0.0.1??FAKE-", listenerError.Message, StringComparison.Ordinal);
        Assert.DoesNotContain('\r', listenerError.Message);
        Assert.DoesNotContain('\n', listenerError.Message);
        Assert.Contains("...", listenerError.Message, StringComparison.Ordinal);

        string routeBadSenderJson = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "fw-bad-route",
                  "protocol": "tcp",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1"],
                  "routes": [
                    {
                      "pack": "linux-syslog-security",
                      "parser": 0,
                      "allowedSenders": ["bad\nline\tctrl"]
                    }
                  ]
                }
              ]
            }
            """;
        InvalidDataException routeError = Assert.Throws<InvalidDataException>(() =>
            SyslogSourceConfigurationLoader.Parse(routeBadSenderJson));
        Assert.DoesNotContain('\n', routeError.Message);
        Assert.DoesNotContain('\t', routeError.Message);
        Assert.Contains("allowed sender 'bad?line?ctrl'", routeError.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void FileTailAndWindowsEventLogConfigLoaders_RejectBadPathsAndRawSurrogates()
    {
        const string loneHigh = "\uD800";
        const string loneLow = "\uDC00";

        Assert.Throws<ArgumentException>(() => FileTailSourceConfigurationLoader.LoadFile("file\0.json"));
        Assert.Throws<ArgumentException>(() => FileTailSourceConfigurationLoader.LoadFile($"file-{loneHigh}.json"));
        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse(
            $"{{\"apiVersion\":\"bower.security/v1\",\"kind\":\"FileTailSource\",\"allowedRoots\":[\"/var/log\"],\"inputs\":[{{\"id\":\"a{loneLow}\"}}]}}"));

        Assert.Throws<ArgumentException>(() => WindowsEventLogSourceConfigurationLoader.LoadFile("wel\0.json"));
        Assert.Throws<ArgumentException>(() => WindowsEventLogSourceConfigurationLoader.LoadFile($"wel-{loneLow}.json"));
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.Parse(
            $"{{\"apiVersion\":\"bower.security/v1\",\"kind\":\"WindowsEventLogSource\",\"subscriptions\":[{{\"id\":\"a{loneHigh}\"}}]}}"));
    }
}
