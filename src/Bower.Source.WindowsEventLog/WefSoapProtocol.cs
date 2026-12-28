using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Bower.Source.WindowsEventLog;

/// <summary>Protocol bounds for native Windows Event Forwarding (MS-WSMV / WS-Eventing) SOAP 1.2 messages.</summary>
public static class WefSoapLimits
{
    public const int MaximumEnvelopeBytes = 2 * 1024 * 1024;
    public const int MaximumEventsPerBatch = 256;
    public const int MaximumBookmarkLength = 4096;
    public const int MaximumSubscriptionIdLength = 128;
    public const int MaximumMachineNameLength = 255;
    public const int MaximumMessageIdLength = 256;
}

/// <summary>Stable, metadata-only failure codes for native WEF SOAP parsing. Never carry event content.</summary>
public static class WefSoapFailures
{
    public const string EnvelopeTooLarge = "wef-envelope-too-large";
    public const string XmlInvalid = "wef-xml-invalid";
    public const string SoapInvalid = "wef-soap-invalid";
    public const string ActionUnsupported = "wef-action-unsupported";
    public const string BatchTooLarge = "wef-batch-too-large";
    public const string SubscriptionInvalid = "wef-subscription-invalid";
    public const string BookmarkInvalid = "wef-bookmark-invalid";
}

public sealed class WefSoapException(string code) : FormatException(code)
{
    public string Code { get; } = code;
}

/// <summary>Supported WS-Eventing / MS-WSMV actions received on a WEF push endpoint.</summary>
public enum WefSoapAction
{
    Events,
    Heartbeat,
    End,
    Enumerate
}

/// <summary>Parsed metadata and bounded raw event payloads from one WEF SOAP 1.2 envelope.</summary>
public sealed record WefSoapEnvelope(
    WefSoapAction Action,
    string? MessageId,
    string? SubscriptionId,
    string? MachineId,
    string? BookmarkXml,
    IReadOnlyList<string> RawEvents);

/// <summary>One allow-listed, parsed WEF event ready for the signed pack parser.</summary>
public sealed record WefAcceptedEvent(
    WindowsEvent Event,
    string RecordJson);

/// <summary>
/// Deterministic evaluation of one WEF <see cref="WefSoapAction.Events"/> batch against a
/// subscription's allow-list. Metadata counts only; never includes dropped or raw event text.
/// </summary>
public sealed record WefBatchEvaluation(
    IReadOnlyList<WefAcceptedEvent> Accepted,
    int FilteredOutCount,
    int MalformedCount,
    int OversizedCount);

/// <summary>
/// Platform-neutral, bounded, fail-closed SOAP 1.2 parser for Windows Event Forwarding
/// (MS-WSMV / WS-Eventing) push batches and heartbeats. Prohibits DTDs and external entities,
/// enforces strict envelope and batch caps, and routes every forwarded <c>&lt;Event&gt;</c>
/// through <see cref="WindowsEventXml.Parse"/> and the subscription's event ID / provider
/// allow-list before a record can reach redaction or policy.
/// </summary>
public static class WefSoapEnvelopeParser
{
    public const string SoapEnvelopeNamespace = "http://www.w3.org/2003/05/soap-envelope";
    public const string AddressingNamespace = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    public const string WsManNamespace = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
    public const string MicrosoftWsManNamespace = "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd";
    public const string MachineIdNamespace = "http://schemas.microsoft.com/wbem/wsman/1/machineid";
    public const string WsEventingNamespace = "http://schemas.xmlsoap.org/ws/2004/08/eventing";
    public const string WindowsEventLogNamespace = "http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog";
    public const string WindowsEventNamespace = "http://schemas.microsoft.com/win/2004/08/events/event";

    public const string ActionEvents = "http://schemas.dmtf.org/wbem/wsman/1/wsman/Events";
    public const string ActionHeartbeat = "http://schemas.dmtf.org/wbem/wsman/1/wsman/Heartbeat";
    public const string ActionEnd = "http://schemas.dmtf.org/wbem/wsman/1/wsman/End";
    public const string ActionEnumerate = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";
    public const string ActionAck = "http://schemas.dmtf.org/wbem/wsman/1/wsman/Ack";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static WefSoapEnvelope Parse(ReadOnlySpan<byte> utf8SoapXml)
    {
        if (utf8SoapXml.Length >= 3 && utf8SoapXml[0] == 0xEF && utf8SoapXml[1] == 0xBB && utf8SoapXml[2] == 0xBF)
        {
            utf8SoapXml = utf8SoapXml[3..];
        }

        if (utf8SoapXml.IsEmpty)
        {
            throw new WefSoapException(WefSoapFailures.XmlInvalid);
        }

        if (utf8SoapXml.Length > WefSoapLimits.MaximumEnvelopeBytes)
        {
            throw new WefSoapException(WefSoapFailures.EnvelopeTooLarge);
        }

        string text;
        try
        {
            text = StrictUtf8.GetString(utf8SoapXml);
        }
        catch (DecoderFallbackException)
        {
            throw new WefSoapException(WefSoapFailures.XmlInvalid);
        }

        return Parse(text);
    }

    public static WefSoapEnvelope Parse(string soapXml)
    {
        ArgumentNullException.ThrowIfNull(soapXml);
        if (soapXml.StartsWith('\uFEFF'))
        {
            soapXml = soapXml[1..];
        }

        int byteCount;
        try
        {
            byteCount = StrictUtf8.GetByteCount(soapXml);
        }
        catch (EncoderFallbackException)
        {
            throw new WefSoapException(WefSoapFailures.XmlInvalid);
        }

        if (byteCount > WefSoapLimits.MaximumEnvelopeBytes)
        {
            throw new WefSoapException(WefSoapFailures.EnvelopeTooLarge);
        }

        XDocument document;
        try
        {
            XmlReaderSettings settings = new()
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = WefSoapLimits.MaximumEnvelopeBytes,
                MaxCharactersFromEntities = 0,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true
            };
            document = WindowsEventXml.LoadBoundedDocument(soapXml, settings, WindowsEventXml.MaximumXmlDepth);
        }
        catch (Exception exception) when (exception is XmlException or ArgumentException)
        {
            throw new WefSoapException(WefSoapFailures.XmlInvalid);
        }

        XNamespace soap = SoapEnvelopeNamespace;
        XNamespace wsa = AddressingNamespace;
        XNamespace wsman = WsManNamespace;
        XNamespace msWsman = MicrosoftWsManNamespace;
        XNamespace machineNs = MachineIdNamespace;
        XNamespace wse = WsEventingNamespace;
        XNamespace winLog = WindowsEventLogNamespace;
        XNamespace winEvent = WindowsEventNamespace;

        XElement? root = document.Root;
        if (root is null || root.Name != soap + "Envelope")
        {
            throw new WefSoapException(WefSoapFailures.SoapInvalid);
        }

        XElement? header = SingleOptional(root, WefSoapFailures.SoapInvalid, soap + "Header");
        XElement? body = SingleOptional(root, WefSoapFailures.SoapInvalid, soap + "Body");
        if (header is null || body is null)
        {
            throw new WefSoapException(WefSoapFailures.SoapInvalid);
        }

        string? actionText = TrimOrNull(SingleOptional(header, WefSoapFailures.SoapInvalid, wsa + "Action")?.Value);
        WefSoapAction action = actionText switch
        {
            ActionEvents => WefSoapAction.Events,
            ActionHeartbeat => WefSoapAction.Heartbeat,
            ActionEnd => WefSoapAction.End,
            ActionEnumerate => WefSoapAction.Enumerate,
            null => throw new WefSoapException(WefSoapFailures.SoapInvalid),
            _ => throw new WefSoapException(WefSoapFailures.ActionUnsupported)
        };

        string? messageId = BoundedHeader(
            SingleOptional(header, WefSoapFailures.SoapInvalid, wsa + "MessageID")?.Value,
            WefSoapLimits.MaximumMessageIdLength);
        string? machineId = BoundedHeader(
            SingleOptional(header, WefSoapFailures.SoapInvalid, machineNs + "MachineID")?.Value,
            WefSoapLimits.MaximumMachineNameLength);
        string? subscriptionId = BoundedHeader(
            SingleOptional(header, WefSoapFailures.SoapInvalid, wse + "Identifier", wsman + "Identifier", msWsman + "SubscriptionId")?.Value,
            WefSoapLimits.MaximumSubscriptionIdLength);

        if (subscriptionId is not null && !WecRuntimeStatusParser.IsValidSubscriptionName(subscriptionId))
        {
            throw new WefSoapException(WefSoapFailures.SubscriptionInvalid);
        }

        string? bookmarkXml = ExtractBookmark(SingleOptional(header, WefSoapFailures.BookmarkInvalid, wsman + "Bookmark", msWsman + "Bookmark"));

        List<string> rawEvents = [];
        if (action == WefSoapAction.Events)
        {
            XElement? eventsContainer = SingleOptional(body, WefSoapFailures.SoapInvalid, winLog + "Events", wsman + "Events");
            if (eventsContainer is null)
            {
                throw new WefSoapException(WefSoapFailures.SoapInvalid);
            }

            foreach (XElement eventNode in eventsContainer.Elements())
            {
                if (!string.Equals(eventNode.Name.LocalName, "Event", StringComparison.Ordinal))
                {
                    continue;
                }

                if (rawEvents.Count >= WefSoapLimits.MaximumEventsPerBatch)
                {
                    throw new WefSoapException(WefSoapFailures.BatchTooLarge);
                }

                // MS-WSMV sends either an escaped <Event>...</Event> string inside wl:Event
                // or an inline Windows Event XML element directly under Events.
                XElement? inlineEvent;
                if (eventNode.Name == winEvent + "Event")
                {
                    inlineEvent = eventNode;
                }
                else
                {
                    inlineEvent = SingleOptional(eventNode, WefSoapFailures.SoapInvalid, winEvent + "Event");
                    if (inlineEvent is not null && eventNode.Elements().Skip(1).Any())
                    {
                        throw new WefSoapException(WefSoapFailures.SoapInvalid);
                    }
                }

                string rawXml = inlineEvent is not null
                    ? inlineEvent.ToString(SaveOptions.DisableFormatting)
                    : eventNode.Value.Trim();
                rawEvents.Add(rawXml);
            }
        }

        return new WefSoapEnvelope(action, messageId, subscriptionId, machineId, bookmarkXml, rawEvents);
    }

    /// <summary>
    /// Parses every event in <paramref name="envelope"/> and enforces the subscription's event
    /// ID and provider allow-list (default deny). Events outside the allow-list are counted and
    /// dropped in memory; malformed or oversized events are counted without aborting the batch.
    /// </summary>
    public static WefBatchEvaluation EvaluateBatch(
        WefSoapEnvelope envelope,
        WindowsEventSubscriptionOptions subscription)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(subscription);

        if (envelope.Action != WefSoapAction.Events)
        {
            return new WefBatchEvaluation([], 0, 0, 0);
        }

        WindowsEventQuery allowList = WindowsEventQuery.For(subscription, afterRecordId: 0);
        List<WefAcceptedEvent> accepted = [];
        int filteredOut = 0;
        int malformed = 0;
        int oversized = 0;

        foreach (string rawXml in envelope.RawEvents)
        {
            WindowsEvent parsed;
            try
            {
                parsed = WindowsEventXml.Parse(rawXml);
            }
            catch (WindowsEventFormatException exception)
            {
                if (exception.Code is WindowsEventFailures.XmlTooLarge or WindowsEventFailures.RecordTooLarge)
                {
                    oversized++;
                }
                else
                {
                    malformed++;
                }

                continue;
            }

            bool channelMatches = string.Equals(subscription.Channel, "ForwardedEvents", StringComparison.OrdinalIgnoreCase)
                || string.Equals(parsed.Channel, subscription.Channel, StringComparison.OrdinalIgnoreCase);
            if (!channelMatches || !allowList.Matches(parsed.EventId, parsed.Provider, parsed.RecordId))
            {
                filteredOut++;
                continue;
            }

            string recordJson;
            try
            {
                recordJson = WindowsEventRecord.Build(parsed, subscription.Id, message: null);
            }
            catch (WindowsEventFormatException exception)
            {
                if (exception.Code is WindowsEventFailures.XmlTooLarge or WindowsEventFailures.RecordTooLarge)
                {
                    oversized++;
                }
                else
                {
                    malformed++;
                }

                continue;
            }

            accepted.Add(new WefAcceptedEvent(parsed, recordJson));
        }

        return new WefBatchEvaluation(accepted, filteredOut, malformed, oversized);
    }

    private static string? ExtractBookmark(XElement? bookmarkElement)
    {
        if (bookmarkElement is null)
        {
            return null;
        }

        XElement[] children = [.. bookmarkElement.Elements()];
        if (children.Length > 1)
        {
            throw new WefSoapException(WefSoapFailures.BookmarkInvalid);
        }

        XElement? list = children.Length == 1 && string.Equals(children[0].Name.LocalName, "BookmarkList", StringComparison.Ordinal)
            ? children[0]
            : null;
        if (children.Length > 0 && list is null)
        {
            throw new WefSoapException(WefSoapFailures.BookmarkInvalid);
        }

        string xml = list is not null
            ? list.ToString(SaveOptions.DisableFormatting)
            : bookmarkElement.Value.Trim();
        if (xml.StartsWith('\uFEFF'))
        {
            xml = xml[1..].TrimStart();
        }

        if (string.IsNullOrEmpty(xml))
        {
            return null;
        }

        if (!IsValidBookmarkXml(xml))
        {
            throw new WefSoapException(WefSoapFailures.BookmarkInvalid);
        }

        return xml;
    }

    /// <summary>Validates that a bookmark is bounded, well-formed DTD-free XML rooted at <c>&lt;BookmarkList&gt;</c>.</summary>
    internal static bool IsValidBookmarkXml(string? xml)
    {
        if (string.IsNullOrWhiteSpace(xml) || xml.Length > WefSoapLimits.MaximumBookmarkLength)
        {
            return false;
        }

        try
        {
            XmlReaderSettings settings = new()
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = WefSoapLimits.MaximumBookmarkLength,
                MaxCharactersFromEntities = 0
            };
            XDocument parsedDoc = WindowsEventXml.LoadBoundedDocument(xml, settings, maxDepth: 16);
            return parsedDoc.Root is not null
                && string.Equals(parsedDoc.Root.Name.LocalName, "BookmarkList", StringComparison.Ordinal);
        }
        catch (Exception exception) when (exception is XmlException or ArgumentException)
        {
            return false;
        }
    }

    private static XElement? SingleOptional(XElement parent, string duplicateFailureCode, params XName[] names)
    {
        XElement? found = null;
        foreach (XElement child in parent.Elements())
        {
            if (Array.IndexOf(names, child.Name) >= 0)
            {
                if (found is not null)
                {
                    throw new WefSoapException(duplicateFailureCode);
                }

                found = child;
            }
        }

        return found;
    }

    private static string? TrimOrNull(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string? BoundedHeader(string? value, int maximumLength)
    {
        string? trimmed = TrimOrNull(value);
        if (trimmed is null)
        {
            return null;
        }

        if (trimmed.Length > maximumLength || !WefSoapResponses.IsSafeXmlHeaderText(trimmed))
        {
            throw new WefSoapException(WefSoapFailures.SoapInvalid);
        }

        return trimmed;
    }
}

/// <summary>Deterministic SOAP 1.2 XML response builders for a native WEF collector endpoint.</summary>
public static class WefSoapResponses
{
    private const string AnonymousRole = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";
    private const string FaultAction = "http://schemas.xmlsoap.org/ws/2004/08/addressing/fault";

    public static string Ack(string? relatesToMessageId, string? responseMessageId = null) =>
        BuildEnvelope(WefSoapEnvelopeParser.ActionAck, relatesToMessageId, responseMessageId, bodyContent: null);

    public static string Fault(
        string? relatesToMessageId,
        string subcode,
        string reason,
        string? responseMessageId = null,
        bool serverFault = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subcode);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        string safeSubcode = SanitizeXmlLocalName(subcode, 128, "InvalidMessage");
        string safeReason = SanitizeXmlText(reason, 512, "WEF request rejected.");
        XNamespace soap = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace wsman = WefSoapEnvelopeParser.WsManNamespace;
        XElement fault = new(
            soap + "Fault",
            new XElement(
                soap + "Code",
                new XElement(soap + "Value", serverFault ? "s:Receiver" : "s:Sender"),
                new XElement(soap + "Subcode", new XElement(soap + "Value", $"w:{safeSubcode}"))),
            new XElement(
                soap + "Reason",
                new XElement(soap + "Text", new XAttribute(XNamespace.Xml + "lang", "en-AU"), safeReason)));
        return BuildEnvelope(FaultAction, relatesToMessageId, responseMessageId, fault, wsman);
    }

    internal static string? TrySanitizeHeaderValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        return trimmed.Length <= WefSoapLimits.MaximumMessageIdLength && IsSafeXmlHeaderText(trimmed)
            ? trimmed
            : null;
    }

    internal static bool IsSafeXmlHeaderText(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return false;
                }

                index++;
                continue;
            }

            if (char.IsLowSurrogate(current) || char.IsControl(current) || !XmlConvert.IsXmlChar(current))
            {
                return false;
            }
        }

        return true;
    }

    private static string SanitizeXmlLocalName(string value, int maxLength, string fallback)
    {
        StringBuilder cleaned = new(Math.Min(value.Length, maxLength));
        bool previousUnderscore = false;
        foreach (char current in value)
        {
            if (cleaned.Length >= maxLength)
            {
                break;
            }

            if (char.IsAsciiLetterOrDigit(current) || current is '-' or '_' or '.')
            {
                if (cleaned.Length == 0 && !(char.IsAsciiLetter(current) || current == '_'))
                {
                    cleaned.Append('_');
                    if (cleaned.Length >= maxLength)
                    {
                        break;
                    }
                }

                cleaned.Append(current);
                previousUnderscore = current == '_';
            }
            else if (cleaned.Length > 0 && !previousUnderscore)
            {
                cleaned.Append('_');
                previousUnderscore = true;
            }
        }

        string result = cleaned.ToString().TrimEnd('_');
        return result.Length == 0 || result == "_" ? fallback : result;
    }

    private static string SanitizeXmlText(string value, int maxLength, string fallback)
    {
        StringBuilder cleaned = new(Math.Min(value.Length, maxLength));
        for (int index = 0; index < value.Length; index++)
        {
            if (cleaned.Length >= maxLength)
            {
                break;
            }

            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    if (cleaned.Length + 2 > maxLength)
                    {
                        break;
                    }

                    cleaned.Append(current);
                    cleaned.Append(value[index + 1]);
                    index++;
                }
                else
                {
                    cleaned.Append(' ');
                }
            }
            else if (char.IsLowSurrogate(current) || char.IsControl(current) || !XmlConvert.IsXmlChar(current))
            {
                cleaned.Append(' ');
            }
            else
            {
                cleaned.Append(current);
            }
        }

        string result = cleaned.ToString().Trim();
        return result.Length == 0 ? fallback : result;
    }

    private static string BuildEnvelope(
        string action,
        string? relatesToMessageId,
        string? responseMessageId,
        XElement? bodyContent,
        XNamespace? extraWsmanNamespace = null)
    {
        XNamespace soap = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace wsa = WefSoapEnvelopeParser.AddressingNamespace;

        string safeResponseMessageId = TrySanitizeHeaderValue(responseMessageId) ?? $"uuid:{Guid.CreateVersion7():D}";
        List<XElement> headers =
        [
            new XElement(wsa + "Action", action),
            new XElement(wsa + "To", AnonymousRole),
            new XElement(wsa + "MessageID", safeResponseMessageId)
        ];
        if (TrySanitizeHeaderValue(relatesToMessageId) is { } safeRelatesTo)
        {
            headers.Add(new XElement(wsa + "RelatesTo", safeRelatesTo));
        }

        List<object> envelopeContent =
        [
            new XAttribute(XNamespace.Xmlns + "s", soap.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "a", wsa.NamespaceName)
        ];
        if (extraWsmanNamespace is not null)
        {
            envelopeContent.Add(new XAttribute(XNamespace.Xmlns + "w", extraWsmanNamespace.NamespaceName));
        }

        envelopeContent.Add(new XElement(soap + "Header", headers));
        envelopeContent.Add(bodyContent is null ? new XElement(soap + "Body") : new XElement(soap + "Body", bodyContent));

        XDocument doc = new(new XDeclaration("1.0", "utf-8", null), new XElement(soap + "Envelope", envelopeContent));
        using MemoryStream stream = new();
        using (XmlWriter writer = XmlWriter.Create(stream, new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            Indent = false,
            OmitXmlDeclaration = false
        }))
        {
            doc.Save(writer);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }
}
