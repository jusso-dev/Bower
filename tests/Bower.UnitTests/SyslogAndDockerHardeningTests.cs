using System.Text;
using Bower.Source.Docker;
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
}
