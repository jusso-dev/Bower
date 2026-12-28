using System.Text;
using System.Xml.Linq;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Output.AmaSpool;
using Bower.Output.AmaSyslog;
using Bower.Output.S3;
using Bower.Source.Aws;
using Bower.Source.File;
using Bower.Source.Gcp;
using Bower.Source.MicrosoftCloud;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

public sealed class CloudAndWefEndpointHardeningTests
{
    [Fact]
    public void AwsMapper_AvoidsBatchByteOverflowHandlesBadCloudWatchTimestampsAndRejectsBareIntegerIp()
    {
        // 1 MiB * 3,000 exceeds Int32.MaxValue and previously overflowed negative.
        AwsSecurityEventMapper ctMapper = new(new AwsSourceOptions
        {
            SourceId = "aws-overflow",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            MaximumRecordBytes = 1_048_576,
            MaximumBatchEvents = 3_000
        });
        const string ctJson =
            """
            {
              "Records": [
                {
                  "eventID": "evt-1",
                  "eventName": "ConsoleLogin",
                  "eventSource": "signin.amazonaws.com",
                  "eventTime": "2026-10-01T00:00:00Z",
                  "sourceIPAddress": "12345"
                }
              ]
            }
            """;

        SecurityEventEnvelope ctEnvelope = Assert.Single(ctMapper.MapJsonDocument(ctJson, TestEvents.Now));
        Assert.Null(ctEnvelope.Source);

        AwsSecurityEventMapper cwMapper = new(new AwsSourceOptions
        {
            SourceId = "aws-cw",
            Kind = AwsTelemetrySourceKind.CloudWatchLogs
        });
        const string cwJson =
            """
            {
              "logEvents": [
                { "id": "1", "timestamp": 1710000000000.5, "message": "float timestamp" },
                { "id": "2", "timestamp": 9999999999999999, "message": "out-of-range timestamp" }
              ]
            }
            """;

        IReadOnlyList<SecurityEventEnvelope> cwEvents = cwMapper.MapJsonDocument(cwJson, TestEvents.Now);
        Assert.Equal(2, cwEvents.Count);
        Assert.All(cwEvents, ev => Assert.Equal(TestEvents.Now.ToUniversalTime(), ev.TimeGenerated));
    }

    [Fact]
    public void AwsQueueParser_ValidatesBoundsAndFailsFastOnOversizedS3Batch()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new AwsQueueMessageParser(new AwsQueueOptions
        {
            SourceId = "aws-q",
            MaximumFindingsPerMessage = 0
        }));

        AwsQueueMessageParser parser = new(new AwsQueueOptions
        {
            SourceId = "aws-q",
            MaximumFindingsPerMessage = 2
        });
        string s3Json = """
            {
              "Records": [
                { "eventSource": "aws:s3", "eventName": "ObjectCreated:Put", "s3": { "bucket": { "name": "b" }, "object": { "key": "k1" } } },
                { "eventSource": "aws:s3", "eventName": "ObjectCreated:Put", "s3": { "bucket": { "name": "b" }, "object": { "key": "k2" } } },
                { "eventSource": "aws:s3", "eventName": "ObjectCreated:Put", "s3": { "bucket": { "name": "b" }, "object": { "key": "k3" } } }
              ]
            }
            """;
        Assert.Throws<AwsTelemetryBatchTooLargeException>(() => parser.Parse(s3Json, TestEvents.Now));
    }

    [Fact]
    public void FirehoseReader_HandlesMalformedMessageTypeAndNonObjectLogEventsWithoutCrashing()
    {
        FirehoseLogObjectOptions options = new() { SourceId = "fh-1" };
        Assert.Throws<ArgumentOutOfRangeException>(() => FirehoseLogObjectReader.Read(
            new MemoryStream(), new FirehoseLogObjectOptions { SourceId = "fh-1", MaximumDecompressedBytes = 0 }));

        const string malformed =
            """{"messageType":123,"logGroup":"g","logStream":"s","logEvents":[null,42,{"message":"[1,2,3] {\"schemaVersion\":\"1.0.0\",\"eventId\":\"e1\",\"eventType\":\"authentication_failure\"}"}]}""";
        using MemoryStream stream = new(Encoding.UTF8.GetBytes(malformed));
        FirehoseLogObject parsed = FirehoseLogObjectReader.Read(stream, options);

        Assert.Equal(3, parsed.LogEvents);
        Assert.Single(parsed.Envelopes);
    }

    [Fact]
    public void GcpMapper_RejectsBareIntegerCallerIpAndBlankProjectSegment()
    {
        GcpSecurityEventMapper mapper = new(new GcpSourceOptions { SourceId = "gcp-1" });
        const string json =
            """
            {
              "insertId": "ins-1",
              "logName": "projects//logs/cloudaudit.googleapis.com%2Factivity",
              "timestamp": "2026-10-01T00:00:00Z",
              "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "serviceName": "iam.googleapis.com",
                "methodName": "CreateServiceAccount",
                "requestMetadata": { "callerIp": "12345" }
              }
            }
            """;

        GcpMappedMessage mapped = mapper.Map(Encoding.UTF8.GetBytes(json), TestEvents.Now);
        Assert.NotNull(mapped.Event);
        Assert.Null(mapped.Event!.Source);
        Assert.Equal("12345", mapped.Event.Labels?["gcp.callerIp"]);
        Assert.Null(mapped.Event.Application.TenantId);
    }

    [Fact]
    public void FileTailOptions_RejectsOversizedConfigFileDuringStreamingRead()
    {
        using TemporaryDirectory directory = new();
        string big = Path.Combine(directory.Path, "file-config.json");
        File.WriteAllBytes(big, new byte[300 * 1024]);

        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.LoadFile(big));

        // UTF-8 BOM-prefixed configuration file loads cleanly.
        string root = Path.GetFullPath(directory.Path);
        string logFile = Path.Combine(root, "auth.log");
        string bomConfigPath = Path.Combine(root, "file-config-bom.json");
        string configJson = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "FileTailSource",
              "allowedRoots": [{{System.Text.Json.JsonSerializer.Serialize(root)}}],
              "inputs": [
                {
                  "id": "auth",
                  "path": {{System.Text.Json.JsonSerializer.Serialize(logFile)}},
                  "route": { "pack": "linux-authlog-ssh", "parser": 0 }
                }
              ]
            }
            """;
        File.WriteAllBytes(bomConfigPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(configJson)]);
        FileTailSourceConfiguration parsed = FileTailSourceConfigurationLoader.LoadFile(bomConfigPath);
        Assert.Single(parsed.Inputs);
    }

    [Fact]
    public void CloudSources_HandleMalformedEscapesRecursiveTrustPoliciesUndefinedKindsAndUnicodeAccountIds()
    {
        // Undefined AWS source kind and non-ASCII Unicode digits in account ID fail closed.
        Assert.Throws<ArgumentOutOfRangeException>(() => new AwsSourceOptions
        {
            SourceId = "aws-bad-kind",
            Kind = (AwsTelemetrySourceKind)99
        }.Validate());
        Assert.Throws<ArgumentException>(() => new AwsSourceOptions
        {
            SourceId = "aws-unicode-acct",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            AccountId = "٠١٢٣٤٥٦٧٨٩٠١"
        }.Validate());

        AwsSecurityEventMapper ctMapper = new(new AwsSourceOptions
        {
            SourceId = "aws-iam",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            MaximumBatchEvents = 2
        });

        // Malformed percent-escape in UpdateAssumeRolePolicy trust policy throws typed malformed error.
        const string badEscapePolicy = """
            {
              "Records": [{
                "eventID": "evt-esc",
                "eventName": "UpdateAssumeRolePolicy",
                "eventSource": "iam.amazonaws.com",
                "eventTime": "2026-10-01T00:00:00Z",
                "requestParameters": { "roleName": "app-role", "policyDocument": "%ZZbad" }
              }]
            }
            """;
        Assert.Throws<AwsTelemetryPermissionContextException>(() => ctMapper.MapJsonDocument(badEscapePolicy, TestEvents.Now));

        // Doubly JSON-encoded string trust policy is refused without unbounded recursion.
        const string nestedStringPolicy = """
            {
              "Records": [{
                "eventID": "evt-nest",
                "eventName": "UpdateAssumeRolePolicy",
                "eventSource": "iam.amazonaws.com",
                "eventTime": "2026-10-01T00:00:00Z",
                "requestParameters": { "roleName": "app-role", "policyDocument": "\"{\\\"Statement\\\":[]}\"" }
              }]
            }
            """;
        Assert.Throws<AwsTelemetryPermissionContextException>(() => ctMapper.MapJsonDocument(nestedStringPolicy, TestEvents.Now));

        // Oversized batch fails fast before expanding the array.
        const string oversizedBatch = """{"Records":[{},{},{}]}""";
        Assert.Throws<AwsTelemetryBatchTooLargeException>(() => ctMapper.MapJsonDocument(oversizedBatch, TestEvents.Now));

        // NUL-byte key, empty bucket, or negative object size in S3 notifications throw typed malformed record exceptions.
        AwsQueueMessageParser queueParser = new(new AwsQueueOptions { SourceId = "aws-q" });
        foreach (string badS3Message in new[]
        {
            """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"b"},"object":{"key":"logs/a%00b.json"}}}]}""",
            """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"   "},"object":{"key":"logs/ok.json"}}}]}""",
            """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"b"},"object":{"key":"logs/ok.json","size":-1}}}]}"""
        })
        {
            Assert.Throws<AwsTelemetryMalformedRecordException>(() => queueParser.Parse(badS3Message, TestEvents.Now));
        }

        // Malformed percent-escape in GCP logName falls back safely instead of throwing UriFormatException.
        GcpSecurityEventMapper gcpMapper = new(new GcpSourceOptions { SourceId = "gcp-esc" });
        const string badGcpLogName = """
            {
              "insertId": "ins-esc",
              "logName": "projects/proj-1/logs/%ZZactivity",
              "timestamp": "2026-10-01T00:00:00Z",
              "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "serviceName": "iam.googleapis.com",
                "methodName": "CreateServiceAccount"
              }
            }
            """;
        GcpMappedMessage mapped = gcpMapper.Map(Encoding.UTF8.GetBytes(badGcpLogName), TestEvents.Now);
        Assert.NotNull(mapped.Event);
        Assert.Equal("projects/proj-1/logs/%ZZactivity", mapped.Event!.Labels?["gcp.logName"]);
    }

    [Fact]
    public async Task WefEndpointHandler_EnforcesAllowListMachineBindingDurableBookmarksAndBackpressure()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        WindowsEventLogSourceConfiguration config = new(
            "bower.security/v1",
            "WindowsEventLogSource",
            [
                new WindowsEventSubscriptionOptions(
                    "security-logon",
                    "Security",
                    [4625],
                    "windows-security-logon",
                    0,
                    ["Microsoft-Windows-Security-Auditing"])
            ]);
        FakeCursorStore cursors = new();
        RecordingSink sink = new();
        FakeClock clock = new(TestEvents.Now);
        WefSubscriptionEndpointHandler handler = new(config, sink, cursors, clock);

        // 1. Machine identity mismatch is rejected (403) before any submission.
        string spoofed = BuildWefEventsSoap("bower-security-logon", "other.corp.local", "uuid:msg-spoof", "<BookmarkList><Bookmark Channel='Security' RecordId='10' IsCurrent='true'/></BookmarkList>", [EventXml(4625, 10)]);
        WefEndpointResponse spoofResp = await handler.HandleAsync(Encoding.UTF8.GetBytes(spoofed), "dc01.corp.local", cancellation);
        Assert.Equal(403, spoofResp.StatusCode);
        Assert.Equal(WefEndpointFailures.MachineIdentityMismatch, spoofResp.FailureCode);
        Assert.Empty(sink.Records);

        // 2. Unknown subscription is refused (404).
        string unknown = BuildWefEventsSoap("bower-unknown", "dc01.corp.local", "uuid:msg-unk", null, [EventXml(4625, 10)]);
        WefEndpointResponse unkResp = await handler.HandleAsync(Encoding.UTF8.GetBytes(unknown), "dc01.corp.local", cancellation);
        Assert.Equal(404, unkResp.StatusCode);
        Assert.Equal(WefEndpointFailures.SubscriptionUnknown, unkResp.FailureCode);

        // 3. Backpressure stops batch and MUST NOT advance durable bookmark.
        sink.NextOutcome = WindowsEventSubmitOutcome.Unavailable;
        string bookmark1 = "<BookmarkList><Bookmark Channel=\"Security\" RecordId=\"10\" IsCurrent=\"true\"/></BookmarkList>";
        string bpSoap = BuildWefEventsSoap("bower-security-logon", "dc01.corp.local", "uuid:msg-bp", bookmark1, [EventXml(4625, 10)]);
        WefEndpointResponse bpResp = await handler.HandleAsync(Encoding.UTF8.GetBytes(bpSoap), "dc01.corp.local", cancellation);
        Assert.Equal(503, bpResp.StatusCode);
        Assert.Equal(WefEndpointFailures.Backpressure, bpResp.FailureCode);
        Assert.Null(await cursors.ReadAsync(WefSubscriptionEndpointHandler.CursorKey("security-logon", "dc01.corp.local"), cancellation));

        // 4. Valid batch filters non-allowlisted event 4624, queues 4625, and persists bookmark.
        sink.NextOutcome = WindowsEventSubmitOutcome.Queued;
        string okSoap = BuildWefEventsSoap("bower-security-logon", "dc01.corp.local", "uuid:msg-ok", bookmark1, [EventXml(4625, 10), EventXml(4624, 11)]);
        WefEndpointResponse okResp = await handler.HandleAsync(Encoding.UTF8.GetBytes(okSoap), "dc01.corp.local", cancellation);
        Assert.Equal(200, okResp.StatusCode);
        Assert.Contains(WefSoapEnvelopeParser.ActionAck, okResp.SoapXml, StringComparison.Ordinal);
        Assert.Single(sink.Records);
        SourceCursorSnapshot? stored = await cursors.ReadAsync(WefSubscriptionEndpointHandler.CursorKey("security-logon", "dc01.corp.local"), cancellation);
        Assert.NotNull(stored);
        Assert.Contains("RecordId=\"10\"", stored!.Value, StringComparison.Ordinal);

        // 5. Enumerate returns the configured subscription and persisted bookmark for that client.
        string enumSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <s:Header>
                <a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>
                <a:MessageID>uuid:enum-1</a:MessageID>
              </s:Header>
              <s:Body />
            </s:Envelope>
            """;
        WefEndpointResponse enumResp = await handler.HandleAsync(Encoding.UTF8.GetBytes(enumSoap), "dc01.corp.local", cancellation);
        Assert.Equal(200, enumResp.StatusCode);
        Assert.Contains("bower-security-logon", enumResp.SoapXml, StringComparison.Ordinal);
        Assert.Contains("RecordId=\"10\"", enumResp.SoapXml, StringComparison.Ordinal);

        // 6. Heartbeat updates counters cleanly.
        string hbSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                        xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid">
              <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/Heartbeat</a:Action>
                <a:MessageID>uuid:hb-1</a:MessageID>
                <e:Identifier>bower-security-logon</e:Identifier>
                <m:MachineID>dc01.corp.local</m:MachineID>
              </s:Header>
              <s:Body />
            </s:Envelope>
            """;
        WefEndpointResponse hbResp = await handler.HandleAsync(Encoding.UTF8.GetBytes(hbSoap), "dc01.corp.local", cancellation);
        Assert.Equal(200, hbResp.StatusCode);

        WefClientStatus status = Assert.Single(handler.Snapshot());
        Assert.Equal(1, status.EventsAccepted);
        Assert.Equal(1, status.EventsQueued);
        Assert.Equal(1, status.EventsFilteredOut);
        Assert.Equal(1, status.Backpressure);
        Assert.Equal(1, status.Heartbeats);
        Assert.True(status.HasBookmark);
    }

    [Fact]
    public void WefAndWindowsXml_RejectDeeplyNestedXmlBombsAndAcceptUtf8BomStrings()
    {
        // Deeply nested SOAP XML (> 64 levels) fails cleanly with XmlInvalid instead of overflowing the stack.
        string deepSoap = new string('a', 0)
            + string.Concat(Enumerable.Repeat("<a>", 80))
            + string.Concat(Enumerable.Repeat("</a>", 80));
        WefSoapException soapError = Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(deepSoap));
        Assert.Equal(WefSoapFailures.XmlInvalid, soapError.Code);

        // Deeply nested Windows Event XML (> 64 levels) fails cleanly with XmlInvalid.
        WindowsEventFormatException evtError = Assert.Throws<WindowsEventFormatException>(() => WindowsEventXml.Parse(deepSoap));
        Assert.Equal(WindowsEventFailures.XmlInvalid, evtError.Code);

        // Deeply nested Bookmark XML (> 16 levels) fails cleanly with BookmarkInvalid.
        string deepBookmark = "<BookmarkList>"
            + string.Concat(Enumerable.Repeat("<b>", 20))
            + string.Concat(Enumerable.Repeat("</b>", 20))
            + "</BookmarkList>";
        string soapWithDeepBookmark = BuildWefEventsSoap(
            "bower-security-logon",
            "dc01.corp.local",
            "uuid:deep-bm",
            deepBookmark,
            [EventXml(4625, 1)]);
        WefSoapException bmError = Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(soapWithDeepBookmark));
        Assert.Equal(WefSoapFailures.BookmarkInvalid, bmError.Code);

        // UTF-8 BOM-prefixed strings parse cleanly in both string entry points.
        WindowsEvent bomEvent = WindowsEventXml.Parse("\uFEFF" + EventXml(4625, 99));
        Assert.Equal(4625, bomEvent.EventId);
        Assert.Equal(99, bomEvent.RecordId);

        string okSoap = BuildWefEventsSoap("bower-security-logon", "dc01.corp.local", "uuid:bom-ok", null, [EventXml(4625, 99)]);
        WefSoapEnvelope bomSoap = WefSoapEnvelopeParser.Parse("\uFEFF" + okSoap);
        Assert.Equal(WefSoapAction.Events, bomSoap.Action);
        Assert.Single(bomSoap.RawEvents);
    }

    [Fact]
    public void AmaSyslogAndS3Options_RejectNulSocketPathAndEmptyKmsKeyId()
    {
        Assert.NotNull(AmaSyslogOutputOptions.SocketPathProblem("/dev/log\0extra"));

        S3OutputOptions emptyKms = new()
        {
            Bucket = "bower-security-archive",
            Region = "ap-southeast-2",
            CollectorId = "edge-01",
            ServerSideEncryption = S3OutputOptions.SseKms,
            KmsKeyId = string.Empty
        };
        Assert.Throws<InvalidOperationException>(() => emptyKms.Validate());
    }

    private static string BuildWefEventsSoap(string subscriptionId, string machineId, string messageId, string? bookmarkXml, IEnumerable<string> events)
    {
        XNamespace s = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace a = WefSoapEnvelopeParser.AddressingNamespace;
        XNamespace w = WefSoapEnvelopeParser.WsManNamespace;
        XNamespace e = WefSoapEnvelopeParser.WsEventingNamespace;
        XNamespace m = WefSoapEnvelopeParser.MachineIdNamespace;
        XNamespace wl = WefSoapEnvelopeParser.WindowsEventLogNamespace;

        List<XElement> headers =
        [
            new XElement(a + "Action", WefSoapEnvelopeParser.ActionEvents),
            new XElement(a + "MessageID", messageId),
            new XElement(e + "Identifier", subscriptionId),
            new XElement(m + "MachineID", machineId)
        ];
        if (bookmarkXml is not null)
        {
            headers.Add(new XElement(w + "Bookmark", XElement.Parse(bookmarkXml)));
        }

        XElement doc = new(
            s + "Envelope",
            new XAttribute(XNamespace.Xmlns + "s", s.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "a", a.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "w", w.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "e", e.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "m", m.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "wl", wl.NamespaceName),
            new XElement(s + "Header", headers),
            new XElement(
                s + "Body",
                new XElement(
                    wl + "Events",
                    events.Select(xml => new XElement(wl + "Event", xml)))));
        return doc.ToString(SaveOptions.DisableFormatting);
    }

    private static string EventXml(int eventId, long recordId) =>
        $$"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing" />
            <EventID>{{eventId}}</EventID>
            <TimeCreated SystemTime="2026-10-01T00:00:00.0000000Z" />
            <EventRecordID>{{recordId}}</EventRecordID>
            <Channel>Security</Channel>
            <Computer>dc01.corp.local</Computer>
          </System>
          <EventData>
            <Data Name="TargetUserName">alice</Data>
            <Data Name="IpAddress">192.0.2.10</Data>
          </EventData>
        </Event>
        """;

    private sealed class RecordingSink : IWindowsEventSink
    {
        public WindowsEventSubmitOutcome NextOutcome { get; set; } = WindowsEventSubmitOutcome.Queued;

        public List<string> Records { get; } = [];

        public ValueTask<WindowsEventSubmitOutcome> SubmitAsync(
            WindowsEventSubscriptionOptions subscription,
            string record,
            CancellationToken cancellationToken)
        {
            if (NextOutcome == WindowsEventSubmitOutcome.Queued)
            {
                Records.Add(record);
            }

            return ValueTask.FromResult(NextOutcome);
        }
    }

    private sealed class FakeCursorStore : ISourceCursorStore
    {
        private readonly Dictionary<string, SourceCursorSnapshot> store = new(StringComparer.Ordinal);

        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken = default) =>
            Task.FromResult(store.TryGetValue(sourceId, out SourceCursorSnapshot? value) ? value : null);

        public Task<bool> TryAdvanceAsync(
            string sourceId,
            long expectedVersion,
            string value,
            DateTimeOffset updatedAt,
            CancellationToken cancellationToken = default)
        {
            long current = store.TryGetValue(sourceId, out SourceCursorSnapshot? existing) ? existing.Version : 0;
            if (current != expectedVersion)
            {
                return Task.FromResult(false);
            }

            store[sourceId] = new SourceCursorSnapshot(value, expectedVersion + 1);
            return Task.FromResult(true);
        }
    }

    [Fact]
    public void RelayHttp_CreateBatchHandler_DisablesDecompressionAndEnforcesTls12Floor()
    {
        using TemporaryDirectory directory = new();
        using System.Security.Cryptography.ECDsa key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        System.Security.Cryptography.X509Certificates.CertificateRequest req = new("CN=relay-downstream", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        using System.Security.Cryptography.X509Certificates.X509Certificate2 cert = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        string certPath = Path.Combine(directory.Path, "client.pem");
        string keyPath = Path.Combine(directory.Path, "client.key");
        File.WriteAllText(certPath, cert.ExportCertificatePem());
        File.WriteAllText(keyPath, key.ExportPkcs8PrivateKeyPem());

        Bower.Collector.CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = directory.Path,
            CollectorId = "edge-01",
            RelayUrl = new Uri("https://relay.example.test:8443"),
            RelayClientCertificateFile = certPath,
            RelayClientKeyFile = keyPath
        };

        using Bower.Collector.Relay.RelayHttp relayHttp = new(settings);
        using SocketsHttpHandler handler = relayHttp.CreateBatchHandler();
        Assert.Equal(System.Net.DecompressionMethods.None, handler.AutomaticDecompression);
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.False(handler.UseProxy);
        Assert.Equal(
            System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
            handler.SslOptions.EnabledSslProtocols);

        // Idempotent disposal must not throw.
        relayHttp.Dispose();
        relayHttp.Dispose();
    }

    [Fact]
    public async Task GcpMapper_WefEnumerate_AndAmaSpool_HandleDuplicateKeysSurrogatesCorruptBookmarksAndLongIds()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        // GCP mapper rejects duplicate JSON keys cleanly as malformed and preserves UTF-16 surrogate pairs on Clip.
        GcpSecurityEventMapper gcpMapper = new(new GcpSourceOptions { SourceId = "gcp-hardening" });
        const string dupGcpJson = """{"insertId":"1","insertId":"2","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog"}}""";
        Assert.Throws<GcpTelemetryMalformedException>(() => gcpMapper.Map(Encoding.UTF8.GetBytes(dupGcpJson), TestEvents.Now));

        string longUserWithSurrogate = new string('u', 255) + "\U0001F512";
        string gcpSurrogateJson = System.Text.Json.JsonSerializer.Serialize(new
        {
            insertId = "ins-surrogate",
            logName = "projects/proj-1/logs/cloudaudit.googleapis.com%2Factivity",
            timestamp = "2026-10-01T00:00:00Z",
            protoPayload = new Dictionary<string, object?>
            {
                ["@type"] = "type.googleapis.com/google.cloud.audit.AuditLog",
                ["serviceName"] = "iam.googleapis.com",
                ["methodName"] = "CreateServiceAccount",
                ["authenticationInfo"] = new { principalEmail = longUserWithSurrogate }
            }
        });
        GcpMappedMessage mapped = gcpMapper.Map(Encoding.UTF8.GetBytes(gcpSurrogateJson), TestEvents.Now);
        Assert.NotNull(mapped.Event?.Actor?.Username);
        Assert.Equal(255, mapped.Event!.Actor!.Username!.Length);
        Assert.False(char.IsHighSurrogate(mapped.Event.Actor.Username[^1]));

        // WEF Enumerate omits a corrupted cursor containing XML-illegal control characters instead of returning 503.
        WindowsEventLogSourceConfiguration wefConfig = new(
            "bower.security/v1",
            "WindowsEventLogSource",
            [
                new WindowsEventSubscriptionOptions(
                    "security-logon",
                    "Security",
                    [4625],
                    "windows-security-logon",
                    0,
                    ["Microsoft-Windows-Security-Auditing"])
            ]);
        FakeCursorStore cursors = new();
        await cursors.TryAdvanceAsync(
            WefSubscriptionEndpointHandler.CursorKey("security-logon", "dc02.corp.local"),
            0,
            "<BookmarkList>\u0000corrupt</BookmarkList>",
            TestEvents.Now,
            cancellation);
        WefSubscriptionEndpointHandler wefHandler = new(wefConfig, new RecordingSink(), cursors, new FakeClock(TestEvents.Now));
        const string enumSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <s:Header>
                <a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>
                <a:MessageID>uuid:enum-corrupt</a:MessageID>
              </s:Header>
              <s:Body />
            </s:Envelope>
            """;
        WefEndpointResponse enumResp = await wefHandler.HandleAsync(Encoding.UTF8.GetBytes(enumSoap), "dc02.corp.local", cancellation);
        Assert.Equal(200, enumResp.StatusCode);
        Assert.Contains("bower-security-logon", enumResp.SoapXml, StringComparison.Ordinal);
        Assert.DoesNotContain("Bookmark>", enumResp.SoapXml, StringComparison.Ordinal);

        // AmaSpoolOptions rejects overlong identifiers that could cause PathTooLongException.
        using TemporaryDirectory temp = new();
        Assert.Throws<ArgumentException>(() => new AmaSpoolOutput(new AmaSpoolOptions
        {
            Id = "ama-spool",
            CollectorId = new string('c', 129),
            StreamName = "Custom-BowerSecurityEvents_CL",
            ActiveDirectory = Path.Combine(temp.Path, "active"),
            ReadyDirectory = Path.Combine(temp.Path, "ready")
        }));
    }

    [Fact]
    public async Task MicrosoftCloudFileTailAndWef_HardenTokensStrictUtf8CursorsSurrogatesCommentsAndDuplicateSoapHeaders()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory temp = new();

        // 1. MicrosoftCloudHttp rejects non-ASCII and >16 KiB bearer tokens, and guards NaN jitter in Backoff.
        MicrosoftCloudInputOptions msInput = new(
            "intune-audit",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-2222-3333-4444-555555555555",
            new MicrosoftCloudRoute("microsoft-intune", 0));
        foreach (string badToken in new[] { "tok\u00E9n", new string('t', 16_385) })
        {
            using HttpClient httpClient = new(new RejectingHandler());
            MicrosoftCloudHttp msHttp = new(httpClient, new FixedTokenProvider(badToken), new FakeClock(TestEvents.Now), () => double.NaN);
            MicrosoftCloudException tokenError = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
                msHttp.SendAsync(HttpMethod.Get, new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"), msInput, "https://graph.microsoft.com/.default", "graph.microsoft.com", cancellation));
            Assert.Equal(MicrosoftCloudFailures.Unauthorised, tokenError.Code);
            Assert.Equal(msHttp.BaseDelay, msHttp.Backoff(1));
        }

        // 2. MicrosoftCloudSourceConfigurationLoader & MicrosoftCloudCursor: strict UTF-8, surrogates, pack/cert bounds, duplicate keys.
        string badUtf8File = Path.Combine(temp.Path, "bad-utf8.json");
        File.WriteAllBytes(badUtf8File, [0xFF, 0xFE, 0xFD]);
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.LoadFile(badUtf8File));
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse("{\"apiVersion\":\"\uD800\"}"));
        string longPackMsConfig = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "MicrosoftCloudSource",
              "inputs": [
                {
                  "id": "intune-1",
                  "sourceKind": "intune-audit",
                  "tenantId": "11111111-2222-3333-4444-555555555555",
                  "route": { "pack": "{{new string('p', 65)}}", "parser": 0 }
                }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(longPackMsConfig));
        Assert.Null(MicrosoftCloudCursor.Deserialize(
            """{"schemaVersion":1,"schemaVersion":1,"sourceKind":"intune-audit"}""",
            MicrosoftCloudKinds.IntuneAudit));
        Assert.Null(MicrosoftCloudCursor.Deserialize(
            """{"schemaVersion":"1","sourceKind":"intune-audit"}""",
            MicrosoftCloudKinds.IntuneAudit));
        Assert.Null(MicrosoftCloudCursor.Deserialize(
            "{\"schemaVersion\":1,\"sourceKind\":\"\uD800\"}",
            MicrosoftCloudKinds.IntuneAudit));
        Assert.Null(MicrosoftCloudCursor.Deserialize(
            """{"schemaVersion":1,"sourceKind":"intune-audit","windowStart":"2026-10-01T00:00:00Z","windowEnd":"2026-10-01T01:00:00Z","page":"https://graph.microsoft.com/next\u0007"}""",
            MicrosoftCloudKinds.IntuneAudit));

        // 3. FileTailSourceConfigurationLoader & FileTailCursor: strict UTF-8, surrogates, pack cap, BOM & duplicate keys.
        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.LoadFile(badUtf8File));
        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse("{\"apiVersion\":\"\uD800\"}"));
        string root = Path.GetFullPath(temp.Path);
        string longPackFileConfig = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "FileTailSource",
              "allowedRoots": [{{System.Text.Json.JsonSerializer.Serialize(root)}}],
              "inputs": [
                {
                  "id": "auth",
                  "path": {{System.Text.Json.JsonSerializer.Serialize(Path.Combine(root, "auth.log"))}},
                  "route": { "pack": "{{new string('p', 65)}}", "parser": 0 }
                }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse(longPackFileConfig));

        FileTailCursor validFileCursor = new(FileTailCursor.CurrentSchemaVersion, string.Empty, 0);
        Assert.NotNull(FileTailCursor.Deserialize("\uFEFF" + validFileCursor.Serialize()));
        Assert.Null(FileTailCursor.Deserialize("""{"schemaVersion":2,"schemaVersion":2,"fingerprint":"","offset":0}"""));
        Assert.Null(FileTailCursor.Deserialize("""{"schemaVersion":"2","fingerprint":"","offset":0}"""));
        Assert.Null(FileTailCursor.Deserialize("{\"schemaVersion\":2,\"fingerprint\":\"\uD800\",\"offset\":0}"));
        Assert.True(FileTailCursor.IsOtherSchema("\uFEFF{\"schemaVersion\":1}"));
        Assert.False(FileTailCursor.IsOtherSchema("""{"schemaVersion":1,"schemaVersion":1}"""));
        Assert.False(FileTailCursor.IsOtherSchema("{\"schemaVersion\":1,\"x\":\"\uD800\"}"));

        // 4. WindowsEventLog config, bookmarks, WEC subscription comment sanitisation, and WEF duplicate SOAP headers.
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.LoadFile(badUtf8File));
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.Parse("{\"apiVersion\":\"\uD800\"}"));
        string longPackWelConfig = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                { "id": "sec-1", "channel": "Security", "eventIds": [4625], "pack": "{{new string('p', 65)}}", "parser": 0 }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.Parse(longPackWelConfig));
        Assert.Throws<InvalidDataException>(() => WindowsEventBookmark.Deserialize("{\"schemaVersion\":2,\"channel\":\"\uD800\",\"recordId\":1}", "Security"));

        string bomNativeBookmark = "\uFEFF" + WindowsNativeBookmark.Create("Security", 42);
        Assert.Equal(42L, WindowsNativeBookmark.Position(bomNativeBookmark, "Security"));
        string deepNativeBookmark = "<BookmarkList>"
            + string.Concat(Enumerable.Repeat("<a>", 20))
            + string.Concat(Enumerable.Repeat("</a>", 20))
            + "</BookmarkList>";
        Assert.Throws<System.Xml.XmlException>(() => WindowsNativeBookmark.Position(deepNativeBookmark, "Security"));

        WindowsEventSubscriptionOptions doubleHyphenSub = new("win--sec", "Security", [4625], "windows--pack", 0);
        string wecXml = WecSubscription.Generate(doubleHyphenSub, new WecSubscriptionOptions());
        Assert.NotNull(XDocument.Parse(wecXml).Root);

        // Duplicate SOAP MachineID or Bookmark headers fail closed instead of picking the first silently.
        const string dupMachineSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                        xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid">
              <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/Heartbeat</a:Action>
                <e:Identifier>bower-security-logon</e:Identifier>
                <m:MachineID>dc01.corp.local</m:MachineID>
                <m:MachineID>spoofed.corp.local</m:MachineID>
              </s:Header>
              <s:Body />
            </s:Envelope>
            """;
        Assert.Equal(
            WefSoapFailures.SoapInvalid,
            Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(dupMachineSoap)).Code);

        const string dupBookmarkChildrenSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
                        xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing">
              <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/Heartbeat</a:Action>
                <e:Identifier>bower-security-logon</e:Identifier>
                <w:Bookmark>
                  <BookmarkList><Bookmark Channel="Security" RecordId="1" IsCurrent="true"/></BookmarkList>
                  <BookmarkList><Bookmark Channel="Security" RecordId="2" IsCurrent="true"/></BookmarkList>
                </w:Bookmark>
              </s:Header>
              <s:Body />
            </s:Envelope>
            """;
        Assert.Equal(
            WefSoapFailures.BookmarkInvalid,
            Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(dupBookmarkChildrenSoap)).Code);
    }

    [Fact]
    public async Task WefWindowsEventLogAndFileTail_PropagateCancellationOnTransportOrStorageErrorDuringShutdown()
    {
        WindowsEventLogSourceConfiguration wefConfig = new(
            "bower.security/v1",
            "WindowsEventLogSource",
            [
                new WindowsEventSubscriptionOptions(
                    "security-logon",
                    "Security",
                    [4625],
                    "windows-security-logon",
                    0,
                    ["Microsoft-Windows-Security-Auditing"])
            ]);
        FakeClock clock = new(TestEvents.Now);

        // 1. WefSubscriptionEndpointHandler propagates cancellation instead of returning 503 when cursor read or submit throws IOException after cancel.
        using CancellationTokenSource enumCancel = new();
        WefSubscriptionEndpointHandler failingEnumCursorHandler = new(
            wefConfig,
            new RecordingSink(),
            new CancelCtsThenThrowCursorStore(enumCancel),
            clock);
        const string enumSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <s:Header>
                <a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>
                <a:MessageID>uuid:enum-cancel</a:MessageID>
              </s:Header>
              <s:Body />
            </s:Envelope>
            """;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => failingEnumCursorHandler.HandleAsync(Encoding.UTF8.GetBytes(enumSoap), "dc01.corp.local", enumCancel.Token));

        string eventsSoap = BuildWefEventsSoap(
            "bower-security-logon",
            "dc01.corp.local",
            "uuid:evt-cancel",
            null,
            [EventXml(4625, 42)]);
        using CancellationTokenSource eventCursorCancel = new();
        WefSubscriptionEndpointHandler failingEventCursorHandler = new(
            wefConfig,
            new RecordingSink(),
            new CancelCtsThenThrowCursorStore(eventCursorCancel),
            clock);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => failingEventCursorHandler.HandleAsync(Encoding.UTF8.GetBytes(eventsSoap), "dc01.corp.local", eventCursorCancel.Token));

        using CancellationTokenSource eventSubmitCancel = new();
        WefSubscriptionEndpointHandler failingSubmitHandler = new(
            wefConfig,
            new CancelCtsThenThrowWindowsSink(eventSubmitCancel),
            new FakeCursorStore(),
            clock);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => failingSubmitHandler.HandleAsync(Encoding.UTF8.GetBytes(eventsSoap), "dc01.corp.local", eventSubmitCancel.Token));

        // 2. WindowsEventLogSource propagates cancellation on IOException from sink during shutdown without incrementing SubmitFailures.
        WindowsEventLogSourceConfiguration winPollConfig = new(
            "bower.security/v1",
            "WindowsEventLogSource",
            [
                new WindowsEventSubscriptionOptions(
                    "security-logon",
                    "Security",
                    [4625],
                    "windows-security-logon",
                    0,
                    ["Microsoft-Windows-Security-Auditing"],
                    ReadExisting: true)
            ]);
        using CancellationTokenSource explicitWinCancel = new();
        await using WindowsEventLogSource winSourceCancelled = new(
            winPollConfig,
            new CancelCtsThenThrowWindowsSink(explicitWinCancel),
            new FakeCursorStore(),
            new SingleEventChannelFactory(43, EventXml(4625, 43)),
            clock);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => winSourceCancelled.PollOnceAsync("security-logon", explicitWinCancel.Token));
        WindowsEventSubscriptionStatus winStatus = Assert.Single(winSourceCancelled.Snapshot());
        Assert.Equal(0, winStatus.SubmitFailures);

        // 3. FileTailSource rewinds cleanly without incrementing SubmitFailures when sink throws IOException during shutdown.
        using TemporaryDirectory tempDir = new();
        string logPath = Path.Combine(tempDir.Path, "auth.log");
        await File.WriteAllTextAsync(logPath, "first line\nsecond line\n", TestContext.Current.CancellationToken);
        FileTailSourceConfiguration fileConfig = new(
            "bower.security/v1",
            "FileTailSource",
            [tempDir.Path],
            [new FileTailInputOptions("auth", logPath, new FileTailRoute("linux-authlog-ssh", 0), StartAt: "beginning")]);
        using CancellationTokenSource fileCancel = new();
        await using FileTailSource fileSource = new(
            fileConfig,
            new CancelCtsThenThrowFileSink(fileCancel),
            new FakeCursorStore(),
            clock);
        await fileSource.PollOnceAsync("auth", fileCancel.Token);
        FileTailInputStatus fileStatus = Assert.Single(fileSource.Snapshot());
        Assert.Equal(0, fileStatus.SubmitFailures);
    }

    private sealed class CancelCtsThenThrowCursorStore(CancellationTokenSource cts) : ISourceCursorStore
    {
        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated SQLite error during shutdown.");
        }

        public Task<bool> TryAdvanceAsync(string sourceId, long expectedVersion, string value, DateTimeOffset updatedAt, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated SQLite error during shutdown.");
        }
    }

    private sealed class CancelCtsThenThrowWindowsSink(CancellationTokenSource cts) : IWindowsEventSink
    {
        public ValueTask<WindowsEventSubmitOutcome> SubmitAsync(WindowsEventSubscriptionOptions subscription, string record, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated sink IO error during shutdown.");
        }
    }

    private sealed class SingleEventChannelFactory(long recordId, string xml) : IWindowsEventChannelFactory
    {
        public IWindowsEventChannel Open(string channel) => new SingleEventChannel(recordId, xml);

        private sealed class SingleEventChannel(long recordId, string xml) : IWindowsEventChannel
        {
            private bool yielded;

            public WindowsChannelRange GetRange() => new(1, 100);

            public IReadOnlyList<WindowsRawEvent> Read(WindowsEventQuery query, int maximum, bool includeMessage, CancellationToken cancellationToken)
            {
                if (yielded)
                {
                    return [];
                }

                yielded = true;
                return [new WindowsRawEvent(recordId, xml, null)];
            }

            public void Dispose()
            {
            }
        }
    }

    private sealed class CancelCtsThenThrowFileSink(CancellationTokenSource cts) : IFileTailSink
    {
        public ValueTask<FileTailSubmitOutcome> SubmitAsync(FileTailInputOptions input, string record, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new IOException("Simulated sink IO error during shutdown.");
        }
    }

    private sealed class FixedTokenProvider(string token) : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken) => ValueTask.FromResult(token);
    }

    private sealed class RejectingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("HTTP send should not be invoked for rejected tokens.");
    }
}
