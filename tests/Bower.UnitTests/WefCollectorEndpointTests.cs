using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Collector.Wef;
using Bower.Integrity;
using Bower.Packs;
using Bower.Source.WindowsEventLog;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Bower.UnitTests;

/// <summary>
/// Opt-in native Windows Event Forwarding mutual-TLS listener (#213): settings validation,
/// CA-backed client certificate identity extraction, and end-to-end HTTPS/mTLS Enumerate,
/// Events, Heartbeat, backpressure, and status exposure.
/// </summary>
[Collection(SerialHostTests.Name)]
public sealed class WefCollectorEndpointTests
{
    private const string IngestToken = "wef-collector-test-ingest-token-0123456789";
    private static string PackSource => Path.Combine(AppContext.BaseDirectory, "packs", "windows-security-logon");

    private static readonly CollectorSettings Base = new()
    {
        ListenUrl = "http://127.0.0.1:4319",
        QueuePath = "queue.db",
        PolicyDirectory = "policies",
        CollectorId = "wef-edge-01"
    };

    [Fact]
    public void Settings_ValidateWefListenerAndConfigurationHash()
    {
        CollectorSettings valid = Base with
        {
            WefListenUrl = new Uri("https://0.0.0.0:5986"),
            WefCertificateFile = "/etc/bower/wef.crt",
            WefKeyFile = "/etc/bower/wef.key",
            WefClientCaBundle = "/etc/bower/wef-ca.pem",
            WefConfigPath = "/etc/bower/wef.json"
        };
        valid.Validate();
        Assert.True(valid.HasWefListener);

        // Unset WEF settings leave existing configuration hashes unchanged.
        Assert.Equal(Base.ConfigurationHash(), (valid with
        {
            WefListenUrl = null,
            WefCertificateFile = null,
            WefKeyFile = null,
            WefClientCaBundle = null,
            WefConfigPath = null
        }).ConfigurationHash());
        Assert.NotEqual(Base.ConfigurationHash(), valid.ConfigurationHash());

        // Companion settings without BOWER_WEF_LISTEN_URL fail closed.
        Assert.Throws<InvalidOperationException>((Base with { WefConfigPath = "/etc/bower/wef.json" }).Validate);
        Assert.Throws<InvalidOperationException>((Base with { WefClientCaBundle = "/etc/bower/wef-ca.pem" }).Validate);

        // Missing any required companion fails closed.
        Assert.Throws<InvalidOperationException>((valid with { WefCertificateFile = null }).Validate);
        Assert.Throws<InvalidOperationException>((valid with { WefKeyFile = null }).Validate);
        Assert.Throws<InvalidOperationException>((valid with { WefClientCaBundle = null }).Validate);
        Assert.Throws<InvalidOperationException>((valid with { WefConfigPath = null }).Validate);

        // Non-HTTPS, default port, path, query, or embedded credentials fail closed without echoing secrets.
        Assert.Throws<InvalidOperationException>((valid with { WefListenUrl = new Uri("http://0.0.0.0:5986") }).Validate);
        Assert.Throws<InvalidOperationException>((valid with { WefListenUrl = new Uri("https://0.0.0.0") }).Validate);
        Assert.Throws<InvalidOperationException>((valid with { WefListenUrl = new Uri("https://0.0.0.0:5986/wsman") }).Validate);
        InvalidOperationException credFailure = Assert.Throws<InvalidOperationException>(
            (valid with { WefListenUrl = new Uri("https://user:secret-wef-pass@0.0.0.0:5986") }).Validate);
        Assert.DoesNotContain("secret-wef-pass", credFailure.Message, StringComparison.Ordinal);

        CollectorSettings fromEnv = CollectorSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_ID" => "wef-linux-01",
            "BOWER_WEF_LISTEN_URL" => "https://0.0.0.0:5986",
            "BOWER_WEF_CERTIFICATE_FILE" => "/etc/bower/wef.crt",
            "BOWER_WEF_KEY_FILE" => "/etc/bower/wef.key",
            "BOWER_WEF_CLIENT_CA_BUNDLE" => "/etc/bower/wef-ca.pem",
            "BOWER_WEF_CONFIG" => "/etc/bower/wef.json",
            _ => null
        });
        Assert.True(fromEnv.HasWefListener);
        Assert.Equal(5986, fromEnv.WefListenUrl!.Port);
        Assert.Equal("/etc/bower/wef-ca.pem", fromEnv.WefClientCaBundle);
        Assert.Equal("/etc/bower/wef.json", fromEnv.WefConfigPath);
    }

    [Fact]
    public void ClientCertificateAuthenticator_ValidatesChainUsageAndSafeIdentity()
    {
        using SqliteTemporaryDirectory directory = new();
        using WefTestPki pki = new(directory.Path);
        using WefTestPki roguePki = new(directory.Path, "Rogue CA");
        using WefClientCertificateAuthenticator auth = WefClientCertificateAuthenticator.Load(pki.CaBundlePath);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        using X509Certificate2 dnsSanClient = pki.CreateClientCertificate("win-app01.corp.test", addDnsSan: true, includePrivateKey: false);
        Assert.Equal("win-app01.corp.test", auth.ValidateAndIdentify(dnsSanClient, now));

        using X509Certificate2 cnOnlyClient = pki.CreateClientCertificate("WIN-LEGACY02", addDnsSan: false, includePrivateKey: false);
        Assert.Equal("WIN-LEGACY02", auth.ValidateAndIdentify(cnOnlyClient, now));

        using X509Certificate2 untrustedClient = roguePki.CreateClientCertificate("win-app01.corp.test", addDnsSan: true, includePrivateKey: false);
        Assert.Null(auth.ValidateAndIdentify(untrustedClient, now));

        using X509Certificate2 expiredClient = pki.CreateClientCertificate(
            "win-expired.corp.test",
            addDnsSan: true,
            notAfter: now.AddMinutes(-5),
            includePrivateKey: false);
        Assert.Null(auth.ValidateAndIdentify(expiredClient, now));

        using X509Certificate2 wrongEkuClient = pki.CreateClientCertificate(
            "win-server-only.corp.test",
            addDnsSan: true,
            ekuOid: "1.3.6.1.5.5.7.3.1",
            includePrivateKey: false);
        Assert.Null(auth.ValidateAndIdentify(wrongEkuClient, now));

        // Wildcard DNS SAN must fail closed and never fall back to a benign Subject CN or sibling DNS SAN.
        using X509Certificate2 wildcardSanClient = pki.CreateClientCertificate(
            "win-benign.corp.test",
            addDnsSan: true,
            dnsSanOverride: "*.corp.test",
            includePrivateKey: false);
        Assert.Null(auth.ValidateAndIdentify(wildcardSanClient, now));

        using X509Certificate2 dualWildcardSanClient = pki.CreateClientCertificate(
            "win-benign.corp.test",
            addDnsSan: true,
            dnsSanOverride: "*.corp.test",
            extraDnsSan: "win-benign.corp.test",
            includePrivateKey: false);
        Assert.Null(auth.ValidateAndIdentify(dualWildcardSanClient, now));

        // Consecutive dots in hostname fail closed.
        using X509Certificate2 doubleDotClient = pki.CreateClientCertificate("win..corp.test", addDnsSan: false, includePrivateKey: false);
        Assert.Null(auth.ValidateAndIdentify(doubleDotClient, now));

        // Delimiter or whitespace in CN is rejected so cursor keys cannot collide.
        using X509Certificate2 colonCnClient = pki.CreateClientCertificate("win:bad", addDnsSan: false, includePrivateKey: false);
        Assert.Null(auth.ValidateAndIdentify(colonCnClient, now));

        // CA certificate itself cannot impersonate a forwarder host.
        Assert.Null(auth.ValidateAndIdentify(pki.CaCertificate, now));

        // Leaf certificate whose KeyUsage omits DigitalSignature is rejected; DigitalSignature is accepted.
        using X509Certificate2 encipherOnlyClient = pki.CreateClientCertificate(
            "win-encipher.corp.test",
            addDnsSan: true,
            includePrivateKey: false,
            keyUsage: X509KeyUsageFlags.DataEncipherment);
        Assert.Null(auth.ValidateAndIdentify(encipherOnlyClient, now));

        using X509Certificate2 digitalSigClient = pki.CreateClientCertificate(
            "win-sig.corp.test",
            addDnsSan: true,
            includePrivateKey: false,
            keyUsage: X509KeyUsageFlags.DigitalSignature);
        Assert.Equal("win-sig.corp.test", auth.ValidateAndIdentify(digitalSigClient, now));

        // Subject without CN and without DNS SAN must never fall back to O/OU/Email via SimpleName.
        using X509Certificate2 orgOnlyClient = pki.CreateClientCertificateWithSubject(
            "O=Engineering, OU=Workstations",
            addDnsSan: false);
        Assert.Null(auth.ValidateAndIdentify(orgOnlyClient, now));

        // Multiple CN RDNs (including a wildcard paired with a benign CN) must fail closed.
        using X509Certificate2 dualCnClient = pki.CreateClientCertificateWithSubject(
            "CN=win-a.corp.test, CN=win-b.corp.test",
            addDnsSan: false);
        Assert.Null(auth.ValidateAndIdentify(dualCnClient, now));

        using X509Certificate2 wildcardAndBenignCnClient = pki.CreateClientCertificateWithSubject(
            "CN=win-ok.corp.test, CN=*.corp.test",
            addDnsSan: false);
        Assert.Null(auth.ValidateAndIdentify(wildcardAndBenignCnClient, now));

        // Single CN paired with non-CN subject attributes remains valid.
        using X509Certificate2 cnWithOrgClient = pki.CreateClientCertificateWithSubject(
            "CN=win-org.corp.test, O=Contoso",
            addDnsSan: false);
        Assert.Equal("win-org.corp.test", auth.ValidateAndIdentify(cnWithOrgClient, now));
    }

    [Fact]
    public async Task NativeWefMtlsListener_HandlesEnumeratePushBookmarksSecurityAndStatusEndToEnd()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        using WefTestPki pki = new(directory.Path);
        using WefTestPki untrustedPki = new(directory.Path, "Untrusted CA");
        await using WebApplication app = await StartWefCollectorAsync(directory.Path, pki, cancellation);

        WefListener listener = app.Services.GetRequiredService<WefListener>();
        Uri baseAddress = listener.Addresses[0];
        const string hostFqdn = "win-dc01.corp.test";

        using X509Certificate2 trustedClientCert = pki.CreateClientCertificate(hostFqdn, addDnsSan: true);
        using X509Certificate2 untrustedClientCert = untrustedPki.CreateClientCertificate(hostFqdn, addDnsSan: true);

        // 1. Untrusted client certificate is rejected during mutual-TLS handshake.
        using (HttpClient untrustedClient = CreateMtlsClient(baseAddress, pki.CaCertificate, untrustedClientCert))
        {
            await Assert.ThrowsAnyAsync<Exception>(() =>
                untrustedClient.PostAsync(
                    WefListener.SubscriptionManagerPath,
                    SoapContent(EnumerateEnvelope(hostFqdn, "uuid:enum-untrusted")),
                    cancellation));
        }

        using HttpClient client = CreateMtlsClient(baseAddress, pki.CaCertificate, trustedClientCert);

        // 2. Enumerate on /wsman/SubscriptionManager/WEC returns the allow-listed subscription.
        using (HttpResponseMessage enumerateResponse = await client.PostAsync(
            WefListener.SubscriptionManagerPath,
            SoapContent(EnumerateEnvelope(hostFqdn, "uuid:enum-1")),
            cancellation))
        {
            Assert.Equal(HttpStatusCode.OK, enumerateResponse.StatusCode);
            Assert.Equal("no-store", enumerateResponse.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(enumerateResponse.Headers.GetValues("X-Content-Type-Options")));
            string xml = await enumerateResponse.Content.ReadAsStringAsync(cancellation);
            Assert.Contains("bower-security-logon", xml, StringComparison.Ordinal);
            Assert.Contains("EventID=4625", xml, StringComparison.Ordinal);
            Assert.DoesNotContain("BookmarkList", xml, StringComparison.Ordinal);
        }

        // Unmatched paths on the WEF listener also carry no-store and nosniff headers.
        using (HttpResponseMessage missingResponse = await client.GetAsync("/not-found", cancellation))
        {
            Assert.Equal(HttpStatusCode.NotFound, missingResponse.StatusCode);
            Assert.Equal("no-store", missingResponse.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(missingResponse.Headers.GetValues("X-Content-Type-Options")));
        }

        // 3. Push Events batch on /wsman: 4625 accepted + redacted + queued, 4624 filtered out, bookmark persisted.
        string security4625 = WindowsEventFixtures.Read("security-4625.xml");
        string security4624 = WindowsEventFixtures.Event(
            184468,
            4624,
            provider: "Microsoft-Windows-Security-Auditing",
            channel: "Security",
            computer: hostFqdn,
            data: [("TargetUserName", "noisy-user")]);
        const string bookmarkXml = "<BookmarkList><Bookmark Channel='Security' RecordId='184468' IsCurrent='true'/></BookmarkList>";

        using (HttpResponseMessage eventsResponse = await client.PostAsync(
            WefListener.WsmanPath,
            SoapContent(EventsEnvelope(hostFqdn, "bower-security-logon", "uuid:events-1", bookmarkXml, security4625, security4624)),
            cancellation))
        {
            Assert.Equal(HttpStatusCode.OK, eventsResponse.StatusCode);
            string ackXml = await eventsResponse.Content.ReadAsStringAsync(cancellation);
            XDocument doc = XDocument.Parse(ackXml);
            Assert.Contains("Ack", doc.ToString(), StringComparison.Ordinal);
        }

        IDurableEventStore queue = app.Services.GetRequiredService<IDurableEventStore>();
        IReadOnlyList<QueuedEvent> queued = await queue.LeaseAsync(10, TimeSpan.FromMinutes(1), cancellation);
        Assert.Single(queued);
        Assert.Contains("windows-security", queued[0].Payload, StringComparison.Ordinal);

        // 4. Subsequent Enumerate returns the durable bookmark persisted for this authenticated client.
        using (HttpResponseMessage enumAfterPush = await client.PostAsync(
            WefListener.SubscriptionManagerPath,
            SoapContent(EnumerateEnvelope(hostFqdn, "uuid:enum-2")),
            cancellation))
        {
            Assert.Equal(HttpStatusCode.OK, enumAfterPush.StatusCode);
            string xml = await enumAfterPush.Content.ReadAsStringAsync(cancellation);
            XDocument enumDoc = XDocument.Parse(xml);
            string? returnedBookmark = enumDoc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Bookmark")?.Value;
            Assert.NotNull(returnedBookmark);
            Assert.Contains("RecordId=\"184468\"", returnedBookmark, StringComparison.Ordinal);
        }

        // 5. Spoofed SOAP MachineID mismatch is rejected with 403 SOAP Fault.
        using (HttpResponseMessage spoofedResponse = await client.PostAsync(
            WefListener.WsmanPath,
            SoapContent(EventsEnvelope("other-host.corp.test", "bower-security-logon", "uuid:spoof-1", bookmarkXml, security4625)),
            cancellation))
        {
            Assert.Equal(HttpStatusCode.Forbidden, spoofedResponse.StatusCode);
            string fault = await spoofedResponse.Content.ReadAsStringAsync(cancellation);
            Assert.Contains("s:Sender", fault, StringComparison.Ordinal);
            Assert.Contains(WefEndpointFailures.MachineIdentityMismatch, fault, StringComparison.Ordinal);
        }

        // 6. Heartbeat updates counters and /v1/status exposes metadata-only wefEndpoint counts.
        using (HttpResponseMessage heartbeatResponse = await client.PostAsync(
            WefListener.WsmanPath,
            SoapContent(HeartbeatEnvelope(hostFqdn, "bower-security-logon", "uuid:hb-1")),
            cancellation))
        {
            Assert.Equal(HttpStatusCode.OK, heartbeatResponse.StatusCode);
        }

        using HttpClient statusClient = app.GetTestClient();
        using HttpRequestMessage statusRequest = new(HttpMethod.Get, "/v1/status");
        statusRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", IngestToken);
        using (HttpResponseMessage statusResponse = await statusClient.SendAsync(statusRequest, cancellation))
        {
            Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);
            string statusJson = await statusResponse.Content.ReadAsStringAsync(cancellation);
            // Metadata only: never leak event fields or raw bookmarks into status.
            Assert.DoesNotContain("BookmarkList", statusJson, StringComparison.Ordinal);
            Assert.DoesNotContain("deploy-admin", statusJson, StringComparison.Ordinal);

            using JsonDocument doc = JsonDocument.Parse(statusJson);
            JsonElement wefEndpoint = doc.RootElement.GetProperty("wefEndpoint");
            Assert.Equal(1, wefEndpoint.GetArrayLength());
            JsonElement item = wefEndpoint[0];
            Assert.Equal("security-logon", item.GetProperty("subscriptionId").GetString());
            Assert.Equal(hostFqdn, item.GetProperty("machineId").GetString());
            Assert.Equal(1, item.GetProperty("eventsQueued").GetInt64());
            Assert.Equal(1, item.GetProperty("eventsFilteredOut").GetInt64());
            Assert.Equal(1, item.GetProperty("heartbeats").GetInt64());
            Assert.True(item.GetProperty("hasBookmark").GetBoolean());
        }

        // 7. Paused intake gate returns 503 with Retry-After and does not advance the bookmark.
        app.Services.GetRequiredService<CollectorIntakeGate>().Pause();
        const string pausedBookmark = "<BookmarkList><Bookmark Channel='Security' RecordId='999999' IsCurrent='true'/></BookmarkList>";
        using (HttpResponseMessage pausedResponse = await client.PostAsync(
            WefListener.WsmanPath,
            SoapContent(EventsEnvelope(hostFqdn, "bower-security-logon", "uuid:paused-1", pausedBookmark, security4625)),
            cancellation))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, pausedResponse.StatusCode);
            Assert.NotNull(pausedResponse.Headers.RetryAfter);
            string pausedFault = await pausedResponse.Content.ReadAsStringAsync(cancellation);
            Assert.Contains("s:Receiver", pausedFault, StringComparison.Ordinal);
        }

        app.Services.GetRequiredService<CollectorIntakeGate>().Resume();
        using (HttpResponseMessage enumAfterPause = await client.PostAsync(
            WefListener.SubscriptionManagerPath,
            SoapContent(EnumerateEnvelope(hostFqdn, "uuid:enum-3")),
            cancellation))
        {
            string xml = await enumAfterPause.Content.ReadAsStringAsync(cancellation);
            XDocument enumDoc = XDocument.Parse(xml);
            string? returnedBookmark = enumDoc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Bookmark")?.Value;
            Assert.NotNull(returnedBookmark);
            Assert.Contains("RecordId=\"184468\"", returnedBookmark, StringComparison.Ordinal);
            Assert.DoesNotContain("999999", returnedBookmark, StringComparison.Ordinal);
        }

        // 8. Oversized request body (> 2 MiB) is rejected with 413.
        // Use Expect: 100-continue (as WinHTTP does for large bodies) so Kestrel replies with
        // the 413 SOAP fault before the client writes >2 MiB into a closing TLS socket.
        byte[] oversized = new byte[WefSoapLimits.MaximumEnvelopeBytes + 1024];
        Array.Fill(oversized, (byte)'A');
        using HttpRequestMessage oversizedRequest = new(HttpMethod.Post, WefListener.WsmanPath)
        {
            Content = new ByteArrayContent(oversized)
        };
        oversizedRequest.Headers.ExpectContinue = true;
        oversizedRequest.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(WefSubscriptionEndpointHandler.SoapMediaType);
        using (HttpResponseMessage tooLarge = await client.SendAsync(oversizedRequest, cancellation))
        {
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooLarge.StatusCode);
            string faultXml = await tooLarge.Content.ReadAsStringAsync(cancellation);
            Assert.Contains(WefSoapFailures.EnvelopeTooLarge, faultXml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task NativeWefMtlsListener_HandlesConcurrentMultiClientPushesEnumerateAndInvalidContentType()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        using WefTestPki pki = new(directory.Path);
        await using WebApplication app = await StartWefCollectorAsync(directory.Path, pki, cancellation);

        WefListener listener = app.Services.GetRequiredService<WefListener>();
        Uri baseAddress = listener.Addresses[0];

        // Non-XML content type is rejected with 415 Unsupported Media Type.
        using (X509Certificate2 probeCert = pki.CreateClientCertificate("win-probe01.corp.test", addDnsSan: true))
        using (HttpClient probeClient = CreateMtlsClient(baseAddress, pki.CaCertificate, probeCert))
        using (StringContent jsonContent = new("""{"not":"soap"}""", Encoding.UTF8, "application/json"))
        using (HttpResponseMessage unsupported = await probeClient.PostAsync(WefListener.WsmanPath, jsonContent, cancellation))
        {
            Assert.Equal(HttpStatusCode.UnsupportedMediaType, unsupported.StatusCode);
            string faultXml = await unsupported.Content.ReadAsStringAsync(cancellation);
            Assert.Contains(WefSoapFailures.SoapInvalid, faultXml, StringComparison.Ordinal);
        }

        // 6 distinct mTLS clients push concurrent batches + heartbeats + enumerations.
        const int clientCount = 6;
        const int roundsPerClient = 2;
        Task[] workers = Enumerable.Range(1, clientCount).Select(index => Task.Run(async () =>
        {
            string host = $"win-node{index:D2}.corp.test";
            using X509Certificate2 cert = pki.CreateClientCertificate(host, addDnsSan: true);
            using HttpClient mtls = CreateMtlsClient(baseAddress, pki.CaCertificate, cert);

            for (int round = 1; round <= roundsPerClient; round++)
            {
                long recordId = (index * 100L) + round;
                string valid4625 = WindowsEventFixtures.Event(
                    recordId,
                    4625,
                    provider: "Microsoft-Windows-Security-Auditing",
                    channel: "Security",
                    computer: host,
                    data:
                    [
                        ("TargetUserName", $"user-{index}-{round}"),
                        ("LogonType", "3"),
                        ("IpAddress", "198.51.100.25"),
                        ("Status", "0xc000006d"),
                        ("SubStatus", "0xc000006a")
                    ]);
                string forgedChannel4625 = WindowsEventFixtures.Event(
                    recordId + 10_000,
                    4625,
                    provider: "Microsoft-Windows-Security-Auditing",
                    channel: "Application",
                    computer: host,
                    data: [("TargetUserName", "spoofed"), ("LogonType", "3"), ("IpAddress", "198.51.100.25")]);
                string bookmark = $"<BookmarkList><Bookmark Channel=\"Security\" RecordId=\"{recordId}\" IsCurrent=\"true\"/></BookmarkList>";

                using HttpResponseMessage push = await mtls.PostAsync(
                    WefListener.WsmanPath,
                    SoapContent(EventsEnvelope(host, "bower-security-logon", $"uuid:{host}-{round}", bookmark, valid4625, forgedChannel4625)),
                    cancellation);
                Assert.Equal(HttpStatusCode.OK, push.StatusCode);
            }

            using HttpResponseMessage hb = await mtls.PostAsync(
                WefListener.WsmanPath,
                SoapContent(HeartbeatEnvelope(host, "bower-security-logon", $"uuid:{host}-hb")),
                cancellation);
            Assert.Equal(HttpStatusCode.OK, hb.StatusCode);

            using HttpResponseMessage enumerate = await mtls.PostAsync(
                WefListener.SubscriptionManagerPath,
                SoapContent(EnumerateEnvelope(host, $"uuid:{host}-enum")),
                cancellation);
            Assert.Equal(HttpStatusCode.OK, enumerate.StatusCode);
            string xml = await enumerate.Content.ReadAsStringAsync(cancellation);
            long expectedRecord = (index * 100L) + roundsPerClient;
            Assert.Contains($"RecordId=\"{expectedRecord}\"", xml, StringComparison.Ordinal);
        }, cancellation)).ToArray();

        await Task.WhenAll(workers);

        IDurableEventStore queue = app.Services.GetRequiredService<IDurableEventStore>();
        IReadOnlyList<QueuedEvent> queued = await queue.LeaseAsync(50, TimeSpan.FromMinutes(1), cancellation);
        Assert.Equal(clientCount * roundsPerClient, queued.Count);

        using HttpClient statusClient = app.GetTestClient();
        using HttpRequestMessage statusRequest = new(HttpMethod.Get, "/v1/status");
        statusRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", IngestToken);
        using HttpResponseMessage statusResponse = await statusClient.SendAsync(statusRequest, cancellation);
        Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);
        string statusJson = await statusResponse.Content.ReadAsStringAsync(cancellation);
        Assert.DoesNotContain("BookmarkList", statusJson, StringComparison.Ordinal);
        using JsonDocument statusDoc = JsonDocument.Parse(statusJson);
        JsonElement wef = statusDoc.RootElement.GetProperty("wefEndpoint");
        Assert.Equal(clientCount, wef.GetArrayLength());
        foreach (JsonElement item in wef.EnumerateArray())
        {
            Assert.Equal(roundsPerClient, item.GetProperty("eventsQueued").GetInt64());
            Assert.Equal(roundsPerClient, item.GetProperty("eventsFilteredOut").GetInt64());
            Assert.Equal(1, item.GetProperty("heartbeats").GetInt64());
            Assert.True(item.GetProperty("hasBookmark").GetBoolean());
        }
    }

    private static async Task<WebApplication> StartWefCollectorAsync(
        string directory,
        WefTestPki pki,
        CancellationToken cancellation)
    {
        (string privateKey, string publicKey, _) = DetachedSigner.GenerateKeyPair();
        string archiveDir = Path.Combine(directory, "packs");
        Directory.CreateDirectory(archiveDir);
        string packPath = PackArchive.Build(PackSource, privateKey, archiveDir);
        string trustKeyPath = Path.Combine(directory, "pack-trust.pub");
        string hmacPath = Path.Combine(directory, "hmac.key");
        File.WriteAllText(trustKeyPath, publicKey);
        File.WriteAllText(hmacPath, Convert.ToBase64String(new byte[32]));

        string wefConfigPath = Path.Combine(directory, "wef.json");
        File.WriteAllText(wefConfigPath, """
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
            """);

        CollectorSettings settings = new()
        {
            CollectorId = "wef-native-test",
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory, "queue.db"),
            PolicyDirectory = Path.Combine(directory, "no-defaults"),
            Packs = [packPath],
            PackTrustedKeyFiles = [trustKeyPath],
            PrivacyHmacKeyFile = hmacPath,
            IngestToken = IngestToken,
            SingleTrustDomain = true,
            WefListenUrl = new Uri("https://127.0.0.1:0"),
            WefCertificateFile = pki.ServerCertificatePath,
            WefKeyFile = pki.ServerKeyPath,
            WefClientCaBundle = pki.CaBundlePath,
            WefConfigPath = wefConfigPath
        };

        WebApplication app = CollectorApplication.Build(settings, builder => builder.WebHost.UseTestServer());
        try
        {
            await CollectorApplication.InitializeAsync(app, cancellation);
            await app.StartAsync(cancellation);
            return app;
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    private static HttpClient CreateMtlsClient(
        Uri baseAddress,
        X509Certificate2 trustedServerCa,
        X509Certificate2 clientCertificate)
    {
        SocketsHttpHandler handler = new()
        {
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ClientCertificates = [clientCertificate],
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    if (certificate is null)
                    {
                        return false;
                    }

                    using X509Certificate2 serverCert = new(certificate);
                    using X509Chain chain = new();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(trustedServerCa);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return chain.Build(serverCert) && chain.ChainStatus.Length == 0;
                }
            }
        };
        return new HttpClient(handler, disposeHandler: true) { BaseAddress = baseAddress };
    }

    private static StringContent SoapContent(string soapXml) =>
        new(soapXml, Encoding.UTF8, "application/soap+xml");

    private static string EnumerateEnvelope(string machineId, string messageId) => $"""
        <?xml version="1.0" encoding="utf-8"?>
        <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                    xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                    xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
                    xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid">
          <s:Header>
            <a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>
            <a:MessageID>{messageId}</a:MessageID>
            <m:MachineID>{machineId}</m:MachineID>
          </s:Header>
          <s:Body><n:Enumerate/></s:Body>
        </s:Envelope>
        """;

    private static string EventsEnvelope(
        string machineId,
        string subscriptionId,
        string messageId,
        string bookmarkXml,
        params string[] eventXmls)
    {
        string events = string.Concat(eventXmls.Select(ev => $"<w:Event><![CDATA[{ev}]]></w:Event>"));
        return $"""
            <?xml version="1.0" encoding="utf-8"?>
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                        xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
                        xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid">
              <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/Events</a:Action>
                <a:MessageID>{messageId}</a:MessageID>
                <e:Identifier>{subscriptionId}</e:Identifier>
                <m:MachineID>{machineId}</m:MachineID>
                <w:Bookmark>{bookmarkXml}</w:Bookmark>
              </s:Header>
              <s:Body>
                <w:Events>{events}</w:Events>
              </s:Body>
            </s:Envelope>
            """;
    }

    private static string HeartbeatEnvelope(string machineId, string subscriptionId, string messageId) => $"""
        <?xml version="1.0" encoding="utf-8"?>
        <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                    xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                    xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                    xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid">
          <s:Header>
            <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/Heartbeat</a:Action>
            <a:MessageID>{messageId}</a:MessageID>
            <e:Identifier>{subscriptionId}</e:Identifier>
            <m:MachineID>{machineId}</m:MachineID>
          </s:Header>
          <s:Body/>
        </s:Envelope>
        """;

    private sealed class WefTestPki : IDisposable
    {
        private readonly ECDsa caKey;

        public WefTestPki(string directory, string caName = "Bower WEF Test CA")
        {
            caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            CertificateRequest caRequest = new($"CN={caName}", caKey, HashAlgorithmName.SHA256);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            CaCertificate = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(30));

            string slug = Guid.NewGuid().ToString("N");
            CaBundlePath = Path.Combine(directory, $"wef-ca-{slug}.pem");
            File.WriteAllText(CaBundlePath, CaCertificate.ExportCertificatePem());

            using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            CertificateRequest serverReq = new("CN=localhost", serverKey, HashAlgorithmName.SHA256);
            SubjectAlternativeNameBuilder san = new();
            san.AddDnsName("localhost");
            san.AddIpAddress(IPAddress.Loopback);
            san.AddIpAddress(IPAddress.IPv6Loopback);
            serverReq.CertificateExtensions.Add(san.Build());
            serverReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            serverReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            using X509Certificate2 serverCert = serverReq.Create(
                CaCertificate,
                DateTimeOffset.UtcNow.AddHours(-1),
                DateTimeOffset.UtcNow.AddDays(7),
                RandomNumberGenerator.GetBytes(8));

            ServerCertificatePath = Path.Combine(directory, $"wef-server-{slug}.crt.pem");
            ServerKeyPath = Path.Combine(directory, $"wef-server-{slug}.key.pem");
            File.WriteAllText(ServerCertificatePath, serverCert.ExportCertificatePem());
            File.WriteAllText(ServerKeyPath, serverKey.ExportPkcs8PrivateKeyPem());
        }

        public X509Certificate2 CaCertificate { get; }

        public string CaBundlePath { get; }

        public string ServerCertificatePath { get; }

        public string ServerKeyPath { get; }

        public X509Certificate2 CreateClientCertificate(
            string commonName,
            bool addDnsSan,
            string? dnsSanOverride = null,
            DateTimeOffset? notAfter = null,
            string ekuOid = "1.3.6.1.5.5.7.3.2",
            string? extraDnsSan = null,
            bool includePrivateKey = true,
            X509KeyUsageFlags? keyUsage = null)
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            CertificateRequest req = new($"CN={commonName}", key, HashAlgorithmName.SHA256);
            if (addDnsSan)
            {
                SubjectAlternativeNameBuilder san = new();
                san.AddDnsName(dnsSanOverride ?? commonName);
                if (extraDnsSan is not null)
                {
                    san.AddDnsName(extraDnsSan);
                }

                req.CertificateExtensions.Add(san.Build());
            }

            if (keyUsage is { } flags)
            {
                req.CertificateExtensions.Add(new X509KeyUsageExtension(flags, critical: true));
            }

            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(ekuOid)], false));
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            DateTimeOffset end = notAfter ?? DateTimeOffset.UtcNow.AddDays(7);
            DateTimeOffset start = end > DateTimeOffset.UtcNow ? DateTimeOffset.UtcNow.AddHours(-1) : end.AddDays(-2);
            using X509Certificate2 issued = req.Create(CaCertificate, start, end, RandomNumberGenerator.GetBytes(8));
            if (!includePrivateKey)
            {
                return X509CertificateLoader.LoadCertificate(issued.RawData);
            }

            using X509Certificate2 withKey = issued.CopyWithPrivateKey(key);
            return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
        }

        public X509Certificate2 CreateClientCertificateWithSubject(string subjectDistinguishedName, bool addDnsSan)
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            CertificateRequest req = new(new X500DistinguishedName(subjectDistinguishedName), key, HashAlgorithmName.SHA256);
            if (addDnsSan)
            {
                SubjectAlternativeNameBuilder san = new();
                san.AddDnsName("win-san.corp.test");
                req.CertificateExtensions.Add(san.Build());
            }

            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            using X509Certificate2 issued = req.Create(
                CaCertificate,
                DateTimeOffset.UtcNow.AddHours(-1),
                DateTimeOffset.UtcNow.AddDays(7),
                RandomNumberGenerator.GetBytes(8));
            return X509CertificateLoader.LoadCertificate(issued.RawData);
        }

        public void Dispose()
        {
            CaCertificate.Dispose();
            caKey.Dispose();
        }
    }
}
