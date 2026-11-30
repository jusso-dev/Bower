using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Contracts;
using Bower.Integrity;
using Bower.Packs;
using Bower.Source.Syslog;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Bower.UnitTests;

/// <summary>
/// End-to-end verification of the signed linux-syslog-security starter pack over real
/// RFC 5424 syslog and RELP framing into the durable queue.
/// </summary>
[Collection(SerialHostTests.Name)]
public sealed class LinuxSyslogSecurityPackTests
{
    private const string Token = "linux-syslog-pack-test-token-0123456789abcdef";

    private static string PackSource => Path.Combine(AppContext.BaseDirectory, "packs", "linux-syslog-security");

    private static string RepositoryRoot()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "VERSION")) && File.Exists(Path.Combine(directory.FullName, "Bower.sln")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException("Repository root not found.");
    }

    [Fact]
    public void LinuxSyslogSecurityPack_BuildsSignsAndPassesAllSamples()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string archive = PackArchive.Build(PackSource, privatePem, directory.Path);
        LoadedPack pack = PackArchive.Load(archive, [publicPem]);

        Assert.Equal("linux-syslog-security", pack.Manifest.Id);
        Assert.Equal(3, pack.Parsers.Count);
        Assert.Equal(3, pack.Policies.Count);
        Assert.Equal(3, pack.Detections.Count);

        IReadOnlyList<PackSampleResult> results = PackTester.Run(pack, PackArchive.TestPrivacyPolicy(pack.PrivacyProfileYaml));
        Assert.NotEmpty(results);
        Assert.All(results, result => Assert.True(result.Passed, $"{result.Name}: {string.Join(" ", result.Problems)}"));
    }

    [Theory]
    [InlineData("syslog-source-relp.json", "relp", 20514)]
    [InlineData("syslog-source-tls.json", "tls", 6514)]
    public void ShippedLinuxSyslogExamples_ParseWithAllSecurityRoutes(string fileName, string expectedProtocol, int expectedPort)
    {
        string path = Path.Combine(RepositoryRoot(), "examples", "linux-syslog", fileName);
        SyslogSourceConfiguration config = SyslogSourceConfigurationLoader.LoadFile(path);

        SyslogListenerOptions listener = Assert.Single(config.Listeners);
        Assert.Equal(expectedProtocol, listener.Protocol);
        Assert.Equal(expectedPort, listener.Port);
        Assert.NotNull(listener.Tls);
        Assert.NotNull(listener.Tls!.ClientCertificateAuthorityFile);
        Assert.Equal(9, listener.Routes.Count);
        Assert.All(listener.Routes, route => Assert.Equal("linux-syslog-security", route.Pack));
        Assert.Contains(listener.Routes, route => route.AppName == "sshd" && route.Parser == 0);
        Assert.Contains(listener.Routes, route => route.AppName == "sudo" && route.Parser == 1);
        Assert.Contains(listener.Routes, route => route.AppName == "usermod" && route.Parser == 2);
    }

    [Fact]
    public async Task Collector_TransformsRedactsAndDetectsLinuxSyslogOverRelp_AndDropsNoise()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        (string privateKey, string publicKey, _) = DetachedSigner.GenerateKeyPair();
        string archive = PackArchive.Build(PackSource, privateKey, directory.Path);
        string trust = Path.Combine(directory.Path, "trusted.pem");
        string hmac = Path.Combine(directory.Path, "hmac.key");
        File.WriteAllText(trust, publicKey);
        File.WriteAllText(hmac, Convert.ToBase64String(new byte[32]));

        string syslogConfig = Path.Combine(directory.Path, "syslog.json");
        File.WriteAllText(syslogConfig, """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "linux-relp",
                  "protocol": "relp",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1"],
                  "routes": [
                    {"appName": "sshd", "pack": "linux-syslog-security", "parser": 0},
                    {"appName": "sudo", "pack": "linux-syslog-security", "parser": 1},
                    {"appName": "usermod", "pack": "linux-syslog-security", "parser": 2}
                  ]
                }
              ]
            }
            """);

        await using WebApplication app = CollectorApplication.Build(new CollectorSettings
        {
            CollectorId = "linux-syslog-pack-test",
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = Path.Combine(directory.Path, "no-defaults"),
            Packs = [archive],
            PackTrustedKeyFiles = [trust],
            PrivacyHmacKeyFile = hmac,
            MaximumQueueBytes = 1_048_576,
            IngestToken = Token,
            SingleTrustDomain = true,
            SyslogConfigPath = syslogConfig
        }, builder => builder.WebHost.UseTestServer());

        await CollectorApplication.InitializeAsync(app, cancellation);
        await app.StartAsync(cancellation);

        SyslogSource source = app.Services.GetRequiredService<SyslogSource>();
        int port = source.Endpoints["linux-relp"].Port;
        string now = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", System.Globalization.CultureInfo.InvariantCulture);

        string[] frames =
        [
            $"<38>1 {now} app-web-01 sshd 4242 - - Failed password for invalid user deploy-admin from 203.0.113.5 port 52144 ssh2",
            $"<38>1 {now} app-web-01 sshd 4243 - - Connection closed by authenticating user root 203.0.113.5 port 52144 [preauth]",
            $"<85>1 {now} app-web-01 sudo 5103 - -  alex.ops : TTY=pts/0 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/local/bin/lookup --tfn 123456782",
            $"<86>1 {now} app-web-01 usermod 6102 - - add 'svc-deploy' to group 'sudo'",
            $"<78>1 {now} app-web-01 CRON 7001 - - (root) CMD (/usr/local/bin/backup.sh)"
        ];

        using (TcpClient client = new())
        {
            await client.ConnectAsync("127.0.0.1", port, cancellation);
            await using NetworkStream stream = client.GetStream();
            await SendRelpAsync(stream, 1, "open", "relp_version=0\nrelp_software=bower-test\ncommands=syslog", cancellation);
            (string openHeader, string openData) = await ReadRelpFrameAsync(stream, cancellation);
            Assert.StartsWith("1 rsp ", openHeader, StringComparison.Ordinal);
            Assert.Contains("200 OK", openData, StringComparison.Ordinal);

            int tx = 2;
            foreach (string frame in frames)
            {
                await SendRelpAsync(stream, tx, "syslog", frame, cancellation);
                (_, string rspData) = await ReadRelpFrameAsync(stream, cancellation);
                Assert.Contains("200 OK", rspData, StringComparison.Ordinal);
                tx++;
            }

            await SendRelpAsync(stream, tx, "close", string.Empty, cancellation);
            _ = await ReadRelpFrameAsync(stream, cancellation);
        }

        IDurableEventStore store = app.Services.GetRequiredService<IDurableEventStore>();
        IReadOnlyList<QueuedEvent> queued = await store.LeaseAsync(10, TimeSpan.FromMinutes(1), cancellation);

        // Expect 3 security events (sshd failure, sudo command, usermod privileged group) + 1 privacy alert for the TFN.
        // The sshd Connection closed line and CRON message must never enter the queue.
        List<SecurityEventEnvelope> envelopes =
            [.. queued.Select(item => JsonSerializer.Deserialize<SecurityEventEnvelope>(item.Payload, BowerJson.Envelope)!)];

        SecurityEventEnvelope ssh = Assert.Single(envelopes, item => item.EventType == "linux_ssh_authentication");
        Assert.Equal(EventResult.Failure, ssh.EventResult);
        Assert.Equal("203.0.113.5", ssh.Source!.IpAddress);
        Assert.Equal("app-web-01", ssh.Labels!["senderHost"]);
        Assert.Contains("bower-pack-linux-syslog-ssh-failure-001", JsonSerializer.Serialize(ssh, BowerJson.Envelope), StringComparison.Ordinal);

        SecurityEventEnvelope sudo = Assert.Single(envelopes, item => item.EventType == "linux_privilege_escalation");
        Assert.Equal("sudo.command", sudo.EventAction);
        Assert.Equal(EventResult.Success, sudo.EventResult);
        string sudoJson = JsonSerializer.Serialize(sudo, BowerJson.Envelope);
        Assert.DoesNotContain("123456782", sudoJson, StringComparison.Ordinal);
        Assert.DoesNotContain("alex.ops", sudoJson, StringComparison.Ordinal);

        SecurityEventEnvelope account = Assert.Single(envelopes, item => item.EventType == "linux_account_management");
        Assert.Equal("group.member_add", account.EventAction);
        Assert.Equal("sudo", account.Labels!["targetGroup"]);
        Assert.Contains("bower-pack-linux-syslog-priv-group-001", JsonSerializer.Serialize(account, BowerJson.Envelope), StringComparison.Ordinal);

        Assert.All(queued, item =>
        {
            Assert.DoesNotContain("deploy-admin", item.Payload, StringComparison.Ordinal);
            Assert.DoesNotContain("123456782", item.Payload, StringComparison.Ordinal);
            Assert.DoesNotContain("backup.sh", item.Payload, StringComparison.Ordinal);
            Assert.DoesNotContain("Connection closed", item.Payload, StringComparison.Ordinal);
        });
    }

    private static async Task SendRelpAsync(NetworkStream stream, int txnr, string command, string data, CancellationToken cancellation)
    {
        byte[] payload = Encoding.UTF8.GetBytes(data);
        string header = payload.Length == 0
            ? $"{txnr} {command} 0\n"
            : $"{txnr} {command} {payload.Length} ";
        byte[] headerBytes = Encoding.ASCII.GetBytes(header);
        await stream.WriteAsync(headerBytes, cancellation);
        if (payload.Length > 0)
        {
            await stream.WriteAsync(payload, cancellation);
            await stream.WriteAsync(new byte[] { (byte)'\n' }, cancellation);
        }

        await stream.FlushAsync(cancellation);
    }

    private static async Task<(string Header, string Data)> ReadRelpFrameAsync(NetworkStream stream, CancellationToken cancellation)
    {
        List<byte> headerBytes = [];
        int spaces = 0;
        byte[] one = new byte[1];
        while (await stream.ReadAsync(one, cancellation) == 1)
        {
            byte value = one[0];
            if (value == (byte)'\n')
            {
                return (Encoding.ASCII.GetString(headerBytes.ToArray()), string.Empty);
            }

            headerBytes.Add(value);
            if (value == (byte)' ' && ++spaces == 3)
            {
                break;
            }
        }

        string header = Encoding.ASCII.GetString(headerBytes.ToArray());
        string[] parts = header.TrimEnd().Split(' ');
        int length = int.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture);
        byte[] data = new byte[length];
        await stream.ReadExactlyAsync(data, cancellation);
        await stream.ReadExactlyAsync(one, cancellation); // trailing LF
        return (header, Encoding.UTF8.GetString(data));
    }
}
