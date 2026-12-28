using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

public sealed class WefSoapProtocolTests
{
    private static readonly WindowsEventSubscriptionOptions SecurityLogonSubscription = new(
        Id: "wef-security-logon",
        Channel: "ForwardedEvents",
        EventIds: [4625],
        Pack: "windows-security-logon",
        Parser: 0,
        Providers: ["Microsoft-Windows-Security-Auditing"]);

    private static string SampleEventXml(
        int eventId = 4625,
        long recordId = 101,
        string provider = "Microsoft-Windows-Security-Auditing",
        string computer = "dc01.corp.example",
        string username = "alice") =>
        $"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{eventId}</EventID><Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime="2026-12-20T04:15:30.1234567Z"/><EventRecordID>{recordId}</EventRecordID><Channel>Security</Channel><Computer>{computer}</Computer></System><EventData><Data Name="TargetUserName">{username}</Data><Data Name="IpAddress">198.51.100.42</Data></EventData></Event>""";

    private static string BuildEventsEnvelope(
        IEnumerable<string> eventElements,
        string subscriptionId = "bower-security-logon",
        string machineId = "dc01.corp.example",
        string messageId = "uuid:01941234-5678-7abc-8def-0123456789ab",
        string? bookmarkXml = """<BookmarkList><Bookmark Channel="Security" RecordId="101" IsCurrent="true"/></BookmarkList>""")
    {
        string bookmarkHeader = bookmarkXml is null ? string.Empty : $"<w:Bookmark>{bookmarkXml}</w:Bookmark>";
        return $"""
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
                        xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                        xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid"
                        xmlns:wl="http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog">
              <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/Events</a:Action>
                <a:MessageID>{messageId}</a:MessageID>
                <e:Identifier>{subscriptionId}</e:Identifier>
                <m:MachineID>{machineId}</m:MachineID>
                {bookmarkHeader}
              </s:Header>
              <s:Body>
                <wl:Events>
                  {string.Join('\n', eventElements)}
                </wl:Events>
              </s:Body>
            </s:Envelope>
            """;
    }

    [Fact]
    public void ParseAndEvaluateBatch_AcceptsAllowListedEscapedAndInlineEventsAndFiltersOthers()
    {
        string escaped4625 = $"<wl:Event>{System.Security.SecurityElement.Escape(SampleEventXml(4625, 101))}</wl:Event>";
        string inline4625 = $"<wl:Event>{SampleEventXml(4625, 102, username: "bob")}</wl:Event>";
        string deniedEventId = $"<wl:Event>{System.Security.SecurityElement.Escape(SampleEventXml(4624, 103))}</wl:Event>";
        string deniedProvider = $"<wl:Event>{System.Security.SecurityElement.Escape(SampleEventXml(4625, 104, provider: "Other-Provider"))}</wl:Event>";
        string malformedEvent = "<wl:Event>&lt;not-valid-xml</wl:Event>";

        string soap = BuildEventsEnvelope([escaped4625, inline4625, deniedEventId, deniedProvider, malformedEvent]);
        WefSoapEnvelope parsed = WefSoapEnvelopeParser.Parse(Encoding.UTF8.GetBytes(soap));

        Assert.Equal(WefSoapAction.Events, parsed.Action);
        Assert.Equal("bower-security-logon", parsed.SubscriptionId);
        Assert.Equal("dc01.corp.example", parsed.MachineId);
        Assert.Equal("uuid:01941234-5678-7abc-8def-0123456789ab", parsed.MessageId);
        Assert.NotNull(parsed.BookmarkXml);
        Assert.Equal(101L, WindowsNativeBookmark.Position(parsed.BookmarkXml!, "Security"));
        Assert.Equal(5, parsed.RawEvents.Count);

        WefBatchEvaluation evaluated = WefSoapEnvelopeParser.EvaluateBatch(parsed, SecurityLogonSubscription);
        Assert.Equal(2, evaluated.Accepted.Count);
        Assert.Equal(2, evaluated.FilteredOutCount);
        Assert.Equal(1, evaluated.MalformedCount);
        Assert.Equal(0, evaluated.OversizedCount);

        using JsonDocument doc = JsonDocument.Parse(evaluated.Accepted[0].RecordJson);
        Assert.Equal("wef-security-logon", doc.RootElement.GetProperty("subscription").GetString());
        Assert.Equal("4625", doc.RootElement.GetProperty("eventId").GetString());
        Assert.Equal("alice", doc.RootElement.GetProperty("data.TargetUserName").GetString());
    }

    [Fact]
    public void Parse_HandlesHeartbeatAndEndActions()
    {
        const string heartbeatSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                        xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid">
              <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/Heartbeat</a:Action>
                <a:MessageID>uuid:hb-1</a:MessageID>
                <e:Identifier>bower-security-logon</e:Identifier>
                <m:MachineID>dc02.corp.example</m:MachineID>
              </s:Header>
              <s:Body/>
            </s:Envelope>
            """;

        WefSoapEnvelope parsed = WefSoapEnvelopeParser.Parse(heartbeatSoap);
        Assert.Equal(WefSoapAction.Heartbeat, parsed.Action);
        Assert.Equal("dc02.corp.example", parsed.MachineId);
        Assert.Empty(parsed.RawEvents);
    }

    [Fact]
    public void Parse_RejectsXxeDtdOversizedEnvelopeOversizedBatchUnsupportedActionAndBadBookmark()
    {
        const string xxe = """
            <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body>&xxe;</s:Body></s:Envelope>
            """;
        Assert.Equal(WefSoapFailures.XmlInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(xxe)).Code);

        byte[] oversized = new byte[WefSoapLimits.MaximumEnvelopeBytes + 1];
        Assert.Equal(WefSoapFailures.EnvelopeTooLarge, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(oversized)).Code);

        string tooManyEvents = BuildEventsEnvelope(Enumerable.Repeat("<wl:Event/>", WefSoapLimits.MaximumEventsPerBatch + 1));
        Assert.Equal(WefSoapFailures.BatchTooLarge, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(tooManyEvents)).Code);

        string badSub = BuildEventsEnvelope([], subscriptionId: "../escape");
        Assert.Equal(WefSoapFailures.SubscriptionInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(badSub)).Code);

        string badBookmark = BuildEventsEnvelope([], bookmarkXml: "<NotABookmarkList/>");
        Assert.Equal(WefSoapFailures.BookmarkInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(badBookmark)).Code);

        const string unsupportedAction = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <s:Header><a:Action>http://example.invalid/custom/Action</a:Action></s:Header>
              <s:Body/>
            </s:Envelope>
            """;
        Assert.Equal(WefSoapFailures.ActionUnsupported, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(unsupportedAction)).Code);
    }

    [Fact]
    public void Responses_ProduceWellFormedUtf8Soap12AckAndFault()
    {
        string ackXml = WefSoapResponses.Ack("uuid:req-1", "uuid:resp-1");
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"utf-8\"?>", ackXml, StringComparison.Ordinal);
        XDocument ackDoc = XDocument.Parse(ackXml);
        XNamespace soap = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace wsa = WefSoapEnvelopeParser.AddressingNamespace;
        Assert.Equal(WefSoapEnvelopeParser.ActionAck, ackDoc.Root!.Element(soap + "Header")!.Element(wsa + "Action")!.Value);
        Assert.Equal("uuid:req-1", ackDoc.Root!.Element(soap + "Header")!.Element(wsa + "RelatesTo")!.Value);

        string faultXml = WefSoapResponses.Fault("uuid:req-2", "InvalidParameter", "Subscription rejected.", "uuid:resp-2");
        XDocument faultDoc = XDocument.Parse(faultXml);
        Assert.NotNull(faultDoc.Root!.Element(soap + "Body")!.Element(soap + "Fault"));
        Assert.Contains("Subscription rejected.", faultXml, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_AcceptsUtf8BomPrefixedSoapAndEnforcesChannelAllowList()
    {
        string securityEvent = SampleEventXml(4625, 201, computer: "dc03.corp.example", username: "carol");
        string forgedApplicationEvent = securityEvent.Replace("<Channel>Security</Channel>", "<Channel>Application</Channel>", StringComparison.Ordinal);
        string soap = BuildEventsEnvelope(
        [
            $"<wl:Event>{System.Security.SecurityElement.Escape(securityEvent)}</wl:Event>",
            $"<wl:Event>{System.Security.SecurityElement.Escape(forgedApplicationEvent)}</wl:Event>"
        ]);

        byte[] bomPrefixed = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(soap)];
        WefSoapEnvelope parsed = WefSoapEnvelopeParser.Parse(bomPrefixed);
        Assert.Equal(2, parsed.RawEvents.Count);
        Assert.Equal(WefSoapFailures.XmlInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse([0xEF, 0xBB, 0xBF])).Code);

        // Security-only subscription accepts Security channel and drops Application channel spoofing.
        WindowsEventSubscriptionOptions securityOnly = SecurityLogonSubscription with { Channel = "Security" };
        WefBatchEvaluation strictResult = WefSoapEnvelopeParser.EvaluateBatch(parsed, securityOnly);
        Assert.Single(strictResult.Accepted);
        Assert.Equal(1, strictResult.FilteredOutCount);

        // ForwardedEvents subscription still accepts forwarded events regardless of originating channel.
        WefBatchEvaluation forwardedResult = WefSoapEnvelopeParser.EvaluateBatch(parsed, SecurityLogonSubscription);
        Assert.Equal(2, forwardedResult.Accepted.Count);
        Assert.Equal(0, forwardedResult.FilteredOutCount);

        // BOM-prefixed escaped bookmark text inside <w:Bookmark> is accepted cleanly.
        string bomBookmark = "\uFEFF" + System.Security.SecurityElement.Escape(
            """<BookmarkList><Bookmark Channel="Security" RecordId="202" IsCurrent="true"/></BookmarkList>""");
        string soapWithBomBookmark = BuildEventsEnvelope([], bookmarkXml: bomBookmark);
        WefSoapEnvelope parsedBookmark = WefSoapEnvelopeParser.Parse(soapWithBomBookmark);
        Assert.Equal(202L, WindowsNativeBookmark.Position(parsedBookmark.BookmarkXml!, "Security"));
    }

    [Fact]
    public void Responses_WecSubscription_AndConfigLoader_HardenXmlCharsSurrogatesAndEnums()
    {
        // WefSoapResponses omits invalid XML/surrogate RelatesTo and sanitizes Fault subcode/reason
        // instead of throwing ArgumentException in XmlWriter.
        XNamespace soap = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace wsa = WefSoapEnvelopeParser.AddressingNamespace;

        string ackWithBadHeaders = WefSoapResponses.Ack("uuid:bad\0\uD800", "uuid:bad\uFFFE");
        XDocument ackDoc = XDocument.Parse(ackWithBadHeaders);
        Assert.Null(ackDoc.Root!.Element(soap + "Header")!.Element(wsa + "RelatesTo"));
        Assert.StartsWith("uuid:", ackDoc.Root!.Element(soap + "Header")!.Element(wsa + "MessageID")!.Value, StringComparison.Ordinal);

        string faultWithBadFields = WefSoapResponses.Fault("uuid:bad\uD800", "Bad\0Code", "Reason \uD800 \uFFFE text", "uuid:resp\x01");
        XDocument faultDoc = XDocument.Parse(faultWithBadFields);
        Assert.Null(faultDoc.Root!.Element(soap + "Header")!.Element(wsa + "RelatesTo"));
        XElement faultElement = faultDoc.Root!.Element(soap + "Body")!.Element(soap + "Fault")!;
        Assert.Equal("s:Sender", faultElement.Element(soap + "Code")!.Element(soap + "Value")!.Value);
        string subcodeQName = faultElement.Element(soap + "Code")!.Element(soap + "Subcode")!.Element(soap + "Value")!.Value;
        Assert.StartsWith("w:", subcodeQName, StringComparison.Ordinal);
        Assert.Equal(subcodeQName[2..], XmlConvert.VerifyNCName(subcodeQName[2..]));

        // 5xx server faults emit SOAP 1.2 s:Receiver and leading-digit/punctuation subcodes stay valid NCNames.
        string serverFaultXml = WefSoapResponses.Fault("uuid:req-503", "503:busy now", "Queue busy.", "uuid:resp-503", serverFault: true);
        XDocument serverFaultDoc = XDocument.Parse(serverFaultXml);
        XElement serverFaultElement = serverFaultDoc.Root!.Element(soap + "Body")!.Element(soap + "Fault")!;
        Assert.Equal("s:Receiver", serverFaultElement.Element(soap + "Code")!.Element(soap + "Value")!.Value);
        string serverSubcode = serverFaultElement.Element(soap + "Code")!.Element(soap + "Subcode")!.Element(soap + "Value")!.Value;
        Assert.Equal("w:_503_busy_now", serverSubcode);
        Assert.Equal(serverSubcode[2..], XmlConvert.VerifyNCName(serverSubcode[2..]));

        // EventData/Data@Name with an unpaired UTF-16 surrogate is escaped in WindowsEvent.Data keys too.
        string eventWithSurrogateAttrName = SampleEventXml(4625, 299)
            .Replace("Name=\"TargetUserName\"", "Name=\"Target&#xD800;User\"", StringComparison.Ordinal);
        WindowsEvent parsedSurrogateName = WindowsEventXml.Parse(eventWithSurrogateAttrName);
        Assert.All(parsedSurrogateName.Data, pair =>
        {
            Assert.DoesNotContain((char)0xD800, pair.Key);
            Assert.DoesNotContain((char)0xD800, pair.Value);
        });
        Assert.Contains(parsedSurrogateName.Data, pair => pair.Key == "data.Target\uFFFDD800User");

        // WecSubscription.Generate rejects undefined delivery modes, duplicate thumbprints, and lone surrogates.
        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            SecurityLogonSubscription,
            new WecSubscriptionOptions(Mode: (WecDeliveryMode)99)));
        string thumb = new('A', 40);
        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            SecurityLogonSubscription,
            new WecSubscriptionOptions(IssuerCaThumbprints: [thumb, thumb.ToLowerInvariant()])));
        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            SecurityLogonSubscription with { Pack = "pack-\uD800" },
            new WecSubscriptionOptions()));

        // WindowsEventLogSourceConfigurationLoader converts escaped lone surrogate JSON into InvalidDataException
        // and handles UTF-8 BOM-prefixed files cleanly.
        const string surrogateConfig = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                { "id": "sec", "channel": "Security", "eventIds": [4625], "pack": "pack-\uD800", "parser": 0 }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.Parse(surrogateConfig));

        using TemporaryDirectory temp = new();
        string bomConfigPath = Path.Combine(temp.Path, "wef-bom.json");
        const string validConfig = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                { "id": "sec", "channel": "Security", "eventIds": [4625], "pack": "windows-security-logon", "parser": 0 }
              ]
            }
            """;
        File.WriteAllBytes(bomConfigPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(validConfig)]);
        WindowsEventLogSourceConfiguration loaded = WindowsEventLogSourceConfigurationLoader.LoadFile(bomConfigPath);
        Assert.Single(loaded.Subscriptions);
    }

    [Fact]
    public void Parse_RejectsDuplicateEventsContainersMultipleInlineEventsUnpairedSurrogatesAndAllowsExactLimitWithBom()
    {
        // Duplicate <wl:Events> or mixed <wl:Events>/<w:Events> containers must fail closed instead of dropping events.
        string singleEvent = $"<wl:Event>{System.Security.SecurityElement.Escape(SampleEventXml(4625, 301))}</wl:Event>";
        string duplicateContainers = BuildEventsEnvelope([singleEvent]).Replace(
            "</wl:Events>",
            $"</wl:Events><w:Events>{singleEvent}</w:Events>",
            StringComparison.Ordinal);
        Assert.Equal(WefSoapFailures.SoapInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(duplicateContainers)).Code);

        // Multiple inline <Event> elements inside one <wl:Event> wrapper must fail closed instead of dropping extras.
        string doubleInline = $"<wl:Event>{SampleEventXml(4625, 302)}{SampleEventXml(4625, 303)}</wl:Event>";
        string doubleInlineSoap = BuildEventsEnvelope([doubleInline]);
        Assert.Equal(WefSoapFailures.SoapInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(doubleInlineSoap)).Code);

        // Unpaired UTF-16 surrogates in SOAP XML fail closed with XmlInvalid instead of ArgumentException.
        string surrogateSoap = BuildEventsEnvelope([]).Replace("dc01.corp.example", "dc01\uD800.corp.example", StringComparison.Ordinal);
        Assert.Equal(WefSoapFailures.XmlInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(surrogateSoap)).Code);

        // UTF-8 BOM-prefixed envelope whose XML payload is exactly MaximumEnvelopeBytes is accepted;
        // 1 byte larger (with or without BOM) still fails with EnvelopeTooLarge.
        string baseSoap = BuildEventsEnvelope([]);
        int baseBytes = Encoding.UTF8.GetByteCount(baseSoap);
        string paddedSoap = baseSoap + new string(' ', WefSoapLimits.MaximumEnvelopeBytes - baseBytes);
        byte[] exactUtf8 = Encoding.UTF8.GetBytes(paddedSoap);
        Assert.Equal(WefSoapLimits.MaximumEnvelopeBytes, exactUtf8.Length);

        byte[] exactWithBom = [0xEF, 0xBB, 0xBF, .. exactUtf8];
        WefSoapEnvelope parsedExact = WefSoapEnvelopeParser.Parse(exactWithBom);
        Assert.Equal(WefSoapAction.Events, parsedExact.Action);

        byte[] overByOneWithBom = [0xEF, 0xBB, 0xBF, .. exactUtf8, (byte)' '];
        Assert.Equal(WefSoapFailures.EnvelopeTooLarge, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(overByOneWithBom)).Code);

        byte[] overByOneWithoutBom = [.. exactUtf8, (byte)' '];
        Assert.Equal(WefSoapFailures.EnvelopeTooLarge, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(overByOneWithoutBom)).Code);
    }

    [Fact]
    public async Task EvaluateBatch_And_Enumerate_RejectDuplicateEventSystemElementsAndNonBookmarkListCursors()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // An event with duplicate <EventID> elements fails closed as malformed rather than matching first-wins.
        string dupIdEvent = SampleEventXml(4625, 401)
            .Replace("<EventID>4625</EventID>", "<EventID>4625</EventID><EventID>9999</EventID>", StringComparison.Ordinal);
        string validEvent = SampleEventXml(4625, 402);
        string soap = BuildEventsEnvelope([
            $"<wl:Event>{System.Security.SecurityElement.Escape(dupIdEvent)}</wl:Event>",
            $"<wl:Event>{System.Security.SecurityElement.Escape(validEvent)}</wl:Event>"
        ]);
        WefSoapEnvelope parsed = WefSoapEnvelopeParser.Parse(soap);
        WefBatchEvaluation evaluation = WefSoapEnvelopeParser.EvaluateBatch(parsed, SecurityLogonSubscription);
        Assert.Equal(1, evaluation.MalformedCount);
        Assert.Single(evaluation.Accepted);
        Assert.Equal(402, evaluation.Accepted[0].Event.RecordId);

        // Enumerate omits stored cursors that are not valid DTD-free <BookmarkList> XML.
        using SqliteTemporaryDirectory temp = new();
        Bower.Persistence.EfSourceCursorStore cursors = new(Path.Combine(temp.Path, "wef-cursors.db"));
        await cursors.InitializeAsync(ct);
        string key = WefSubscriptionEndpointHandler.CursorKey(SecurityLogonSubscription.Id, "dc01.corp.example");
        await cursors.TryAdvanceAsync(key, 0, "<NotABookmark/>", TestEvents.Now, ct);

        WindowsEventLogSourceConfiguration config = new(
            "bower.security/v1",
            "WindowsEventLogSource",
            [SecurityLogonSubscription]);
        WefSubscriptionEndpointHandler handler = new(config, new NoOpWindowsEventSink(), cursors, new FakeClock(TestEvents.Now));
        const string enumerateSoap = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid">
              <s:Header>
                <a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>
                <a:MessageID>uuid:enum-1</a:MessageID>
                <m:MachineID>dc01.corp.example</m:MachineID>
              </s:Header>
              <s:Body/>
            </s:Envelope>
            """;
        WefEndpointResponse response = await handler.HandleAsync(Encoding.UTF8.GetBytes(enumerateSoap), "dc01.corp.example", ct);
        Assert.Equal(200, response.StatusCode);
        Assert.DoesNotContain("NotABookmark", response.SoapXml, StringComparison.Ordinal);
        Assert.DoesNotContain(":Bookmark", response.SoapXml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EndpointHandler_And_Parser_PreserveUnchangedAtomicBookmarkVersionExistingBookmarkStatusAndRejectCommentSurrogates()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Raw unpaired UTF-16 surrogates inside XML comments fail closed in Parse(string) too.
        string commentSurrogate = BuildEventsEnvelope([]).Replace("<s:Body>", "<!-- \uD800 --><s:Body>", StringComparison.Ordinal);
        Assert.Equal(WefSoapFailures.XmlInvalid, Assert.Throws<WefSoapException>(() => WefSoapEnvelopeParser.Parse(commentSurrogate)).Code);

        using SqliteTemporaryDirectory temp = new();
        Bower.Persistence.EfSourceCursorStore cursors = new(Path.Combine(temp.Path, "wef-atomic.db"));
        await cursors.InitializeAsync(ct);

        WindowsEventLogSourceConfiguration config = new(
            "bower.security/v1",
            "WindowsEventLogSource",
            [SecurityLogonSubscription]);
        RecordingAtomicSink sink = new();
        WefSubscriptionEndpointHandler handler = new(config, sink, cursors, new FakeClock(TestEvents.Now));

        const string bookmark = """<BookmarkList><Bookmark Channel="Security" RecordId="501" IsCurrent="true"/></BookmarkList>""";
        string firstPush = BuildEventsEnvelope(
            [$"<wl:Event>{System.Security.SecurityElement.Escape(SampleEventXml(4625, 501))}</wl:Event>"],
            subscriptionId: "bower-" + SecurityLogonSubscription.Id,
            machineId: "dc05.corp.example",
            bookmarkXml: bookmark);
        WefEndpointResponse firstResponse = await handler.HandleAsync(Encoding.UTF8.GetBytes(firstPush), "dc05.corp.example", ct);
        Assert.Equal(200, firstResponse.StatusCode);
        Assert.Equal(1, sink.AtomicCursorCommits);
        Assert.Equal(0, sink.PlainBatchCommits);

        string cursorKey = WefSubscriptionEndpointHandler.CursorKey(SecurityLogonSubscription.Id, "dc05.corp.example");
        Bower.Abstractions.SourceCursorSnapshot? storedAfterFirst = await cursors.ReadAsync(cursorKey, ct);
        Assert.NotNull(storedAfterFirst);
        long initialVersion = storedAfterFirst!.Version;

        // Replaying the identical bookmark must commit the event batch without bumping cursor version.
        string duplicateBookmarkPush = BuildEventsEnvelope(
            [$"<wl:Event>{System.Security.SecurityElement.Escape(SampleEventXml(4625, 502))}</wl:Event>"],
            subscriptionId: "bower-" + SecurityLogonSubscription.Id,
            machineId: "dc05.corp.example",
            bookmarkXml: bookmark);
        WefEndpointResponse secondResponse = await handler.HandleAsync(Encoding.UTF8.GetBytes(duplicateBookmarkPush), "dc05.corp.example", ct);
        Assert.Equal(200, secondResponse.StatusCode);
        Assert.Equal(1, sink.AtomicCursorCommits);
        Assert.Equal(1, sink.PlainBatchCommits);

        Bower.Abstractions.SourceCursorSnapshot? storedAfterSecond = await cursors.ReadAsync(cursorKey, ct);
        Assert.NotNull(storedAfterSecond);
        Assert.Equal(initialVersion, storedAfterSecond!.Version);

        // Fresh handler after restart recognises the persisted bookmark even when an Events batch omits <Bookmark>.
        WefSubscriptionEndpointHandler restarted = new(config, sink, cursors, new FakeClock(TestEvents.Now));
        string noBookmarkPush = BuildEventsEnvelope(
            [$"<wl:Event>{System.Security.SecurityElement.Escape(SampleEventXml(4625, 503))}</wl:Event>"],
            subscriptionId: "bower-" + SecurityLogonSubscription.Id,
            machineId: "dc05.corp.example",
            bookmarkXml: null);
        WefEndpointResponse thirdResponse = await restarted.HandleAsync(Encoding.UTF8.GetBytes(noBookmarkPush), "dc05.corp.example", ct);
        Assert.Equal(200, thirdResponse.StatusCode);
        WefClientStatus status = Assert.Single(restarted.Snapshot());
        Assert.True(status.HasBookmark);
    }

    [Fact]
    public void EndpointHandler_RejectsCollidingSubscriptionIdsAndInvalidIdsAtConstruction()
    {
        WindowsEventSubscriptionOptions plain = SecurityLogonSubscription with { Id = "security-logon" };
        WindowsEventSubscriptionOptions prefixed = SecurityLogonSubscription with { Id = "bower-security-logon", Channel = "System", EventIds = [7045] };
        WindowsEventSubscriptionOptions duplicateCase = SecurityLogonSubscription with { Id = "SECURITY-LOGON", Channel = "System", EventIds = [7045] };
        WindowsEventSubscriptionOptions controlCharId = SecurityLogonSubscription with { Id = "bad\nid" };
        Bower.Abstractions.ISourceCursorStore cursors = new NoOpCursorStore();

        Assert.Throws<ArgumentException>(() => new WefSubscriptionEndpointHandler(
            new WindowsEventLogSourceConfiguration("bower.security/v1", "WindowsEventLogSource", [plain, prefixed]),
            new NoOpWindowsEventSink(),
            cursors));

        Assert.Throws<ArgumentException>(() => new WefSubscriptionEndpointHandler(
            new WindowsEventLogSourceConfiguration("bower.security/v1", "WindowsEventLogSource", [prefixed, plain]),
            new NoOpWindowsEventSink(),
            cursors));

        Assert.Throws<ArgumentException>(() => new WefSubscriptionEndpointHandler(
            new WindowsEventLogSourceConfiguration("bower.security/v1", "WindowsEventLogSource", [plain, duplicateCase]),
            new NoOpWindowsEventSink(),
            cursors));

        Assert.Throws<ArgumentException>(() => new WefSubscriptionEndpointHandler(
            new WindowsEventLogSourceConfiguration("bower.security/v1", "WindowsEventLogSource", [controlCharId]),
            new NoOpWindowsEventSink(),
            cursors));

        Assert.Throws<ArgumentException>(() => new WefSubscriptionEndpointHandler(
            new WindowsEventLogSourceConfiguration("bower.security/v1", "WindowsEventLogSource", [null!]),
            new NoOpWindowsEventSink(),
            cursors));
    }

    private sealed class NoOpCursorStore : Bower.Abstractions.ISourceCursorStore
    {
        public Task<Bower.Abstractions.SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken = default) =>
            Task.FromResult<Bower.Abstractions.SourceCursorSnapshot?>(null);

        public Task<bool> TryAdvanceAsync(
            string sourceId,
            long expectedVersion,
            string value,
            DateTimeOffset updatedAt,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }

    private sealed class RecordingAtomicSink : IWindowsEventSink, IWindowsEventBatchSink
    {
        public int AtomicCursorCommits { get; private set; }
        public int PlainBatchCommits { get; private set; }

        public ValueTask<IWindowsEventBatch> BeginBatchAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<IWindowsEventBatch>(new AtomicBatch(this));

        public ValueTask<WindowsEventSubmitOutcome> SubmitAsync(
            WindowsEventSubscriptionOptions subscription,
            string recordJson,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(WindowsEventSubmitOutcome.Queued);

        private sealed class AtomicBatch(RecordingAtomicSink owner) : IWindowsEventAtomicBatch
        {
            public void Join() { }

            public Task<bool> CommitAsync(CancellationToken cancellationToken)
            {
                owner.PlainBatchCommits++;
                return Task.FromResult(true);
            }

            public bool CanAdvanceCursor(Bower.Abstractions.ISourceCursorStore cursors) => true;

            public void BeginRecord() { }

            public void EndRecord(bool handled) { }

            public async Task<WindowsEventAtomicCommit> CommitWithCursorAsync(
                Bower.Abstractions.ISourceCursorStore cursors,
                string sourceId,
                long expectedVersion,
                string value,
                DateTimeOffset updatedAt,
                CancellationToken cancellationToken)
            {
                owner.AtomicCursorCommits++;
                bool advanced = await cursors.TryAdvanceAsync(sourceId, expectedVersion, value, updatedAt, cancellationToken);
                return advanced ? WindowsEventAtomicCommit.Committed : WindowsEventAtomicCommit.Conflict;
            }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class NoOpWindowsEventSink : IWindowsEventSink
    {
        public ValueTask<WindowsEventSubmitOutcome> SubmitAsync(
            WindowsEventSubscriptionOptions subscription,
            string recordJson,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(WindowsEventSubmitOutcome.Queued);
    }
}
