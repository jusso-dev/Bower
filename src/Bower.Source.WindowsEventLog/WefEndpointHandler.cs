using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Bower.Abstractions;

namespace Bower.Source.WindowsEventLog;

/// <summary>Additional failure codes returned by <see cref="WefSubscriptionEndpointHandler"/>.</summary>
public static class WefEndpointFailures
{
    public const string MachineIdentityRequired = "wef-machine-identity-required";
    public const string MachineIdentityMismatch = "wef-machine-identity-mismatch";
    public const string SubscriptionUnknown = "wef-subscription-unknown";
    public const string Backpressure = "wef-backpressure";
    public const string CursorConflict = "wef-cursor-conflict";
    public const string SubmitFailed = "wef-submit-failed";
}

/// <summary>HTTP-level result of processing one authenticated WEF SOAP 1.2 request.</summary>
public sealed record WefEndpointResponse(
    int StatusCode,
    string ContentType,
    string SoapXml,
    string? FailureCode = null);

/// <summary>Metadata-only per-client WEF counters. Never includes event content or bookmarks.</summary>
public sealed record WefClientStatus(
    string SubscriptionId,
    string MachineId,
    long EventsAccepted,
    long EventsQueued,
    long EventsDuplicates,
    long EventsFilteredOut,
    long EventsMalformed,
    long EventsOversized,
    long Backpressure,
    long Heartbeats,
    bool HasBookmark,
    DateTimeOffset LastSeenAt);

/// <summary>
/// Platform-neutral, fail-closed handler for native Windows Event Forwarding (MS-WSMV /
/// WS-Eventing) push requests (<c>Enumerate</c>, <c>Events</c>, <c>Heartbeat</c>, <c>End</c>).
/// <para>
/// Enforces the configured subscription event ID / provider allow-list before anything enters
/// the pipeline, binds per-client durable bookmarks to the authenticated transport machine
/// identity in <see cref="ISourceCursorStore"/>, and never advances a bookmark when the queue
/// applies backpressure or a batch fails to commit.
/// </para>
/// </summary>
public sealed class WefSubscriptionEndpointHandler
{
    public const string SoapMediaType = "application/soap+xml; charset=utf-8";
    public const int MaximumTrackedClients = 1_024;
    private const int ClientLockStripes = 256;
    private const string EnumerationNamespace = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";
    private const string ActionEnumerateResponse = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/EnumerateResponse";
    private const string AnonymousRole = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";
    private const string SubscriptionManagerNamespace = "http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog/Subscription";

    private readonly Dictionary<string, WindowsEventSubscriptionOptions> subscriptions;
    private readonly IReadOnlyList<WindowsEventSubscriptionOptions> orderedSubscriptions;
    private readonly IWindowsEventSink sink;
    private readonly ISourceCursorStore cursors;
    private readonly TimeProvider clock;
    private readonly ConcurrentDictionary<string, ClientTracker> trackers = new(StringComparer.Ordinal);
    private readonly Lock trackerGate = new();
    private readonly SemaphoreSlim[] clientLocks = Enumerable.Range(0, ClientLockStripes).Select(_ => new SemaphoreSlim(1, 1)).ToArray();
    private readonly bool requireMatchingMachineId;

    public WefSubscriptionEndpointHandler(
        WindowsEventLogSourceConfiguration configuration,
        IWindowsEventSink sink,
        ISourceCursorStore cursors,
        TimeProvider? clock = null,
        bool requireMatchingMachineId = true)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(cursors);

        this.sink = sink;
        this.cursors = cursors;
        this.clock = clock ?? TimeProvider.System;
        this.requireMatchingMachineId = requireMatchingMachineId;
        if (configuration.Subscriptions is null)
        {
            throw new ArgumentException("WEF configuration must list subscriptions.", nameof(configuration));
        }

        subscriptions = new Dictionary<string, WindowsEventSubscriptionOptions>(StringComparer.OrdinalIgnoreCase);
        List<WindowsEventSubscriptionOptions> ordered = [];
        foreach (WindowsEventSubscriptionOptions subscription in configuration.Subscriptions)
        {
            if (subscription is null
                || string.IsNullOrWhiteSpace(subscription.Id)
                || !WefSoapResponses.IsSafeXmlHeaderText(subscription.Id))
            {
                throw new ArgumentException("WEF subscriptions must be non-null with valid non-control ids.", nameof(configuration));
            }

            string advertisedId = "bower-" + subscription.Id;
            if (!subscriptions.TryAdd(subscription.Id, subscription)
                || !subscriptions.TryAdd(advertisedId, subscription))
            {
                throw new ArgumentException(
                    $"WEF subscription '{subscription.Id}' collides with another subscription identifier.",
                    nameof(configuration));
            }

            ordered.Add(subscription);
        }

        orderedSubscriptions = [.. ordered.OrderBy(item => item.Id, StringComparer.Ordinal)];
    }

    public async Task<WefEndpointResponse> HandleAsync(
        ReadOnlyMemory<byte> soapRequestUtf8,
        string authenticatedMachineId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(authenticatedMachineId)
            || authenticatedMachineId.Trim().Length > WefSoapLimits.MaximumMachineNameLength
            || !WefSoapResponses.IsSafeXmlHeaderText(authenticatedMachineId.Trim()))
        {
            return Fault(401, null, WefEndpointFailures.MachineIdentityRequired, "Authenticated machine identity is required.");
        }

        string machineId = authenticatedMachineId.Trim();
        WefSoapEnvelope envelope;
        try
        {
            envelope = WefSoapEnvelopeParser.Parse(soapRequestUtf8.Span);
        }
        catch (WefSoapException exception)
        {
            int status = exception.Code switch
            {
                WefSoapFailures.EnvelopeTooLarge or WefSoapFailures.BatchTooLarge => 413,
                WefSoapFailures.ActionUnsupported => 400,
                _ => 400
            };
            return Fault(status, null, exception.Code, $"WEF request rejected ({exception.Code}).");
        }

        if (requireMatchingMachineId
            && envelope.MachineId is not null
            && !string.Equals(envelope.MachineId, machineId, StringComparison.OrdinalIgnoreCase))
        {
            return Fault(403, envelope.MessageId, WefEndpointFailures.MachineIdentityMismatch, "SOAP MachineID does not match authenticated identity.");
        }

        if (envelope.Action == WefSoapAction.Enumerate)
        {
            try
            {
                string xml = await BuildEnumerateResponseAsync(envelope.MessageId, machineId, cancellationToken);
                return new WefEndpointResponse(200, SoapMediaType, xml);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Fault(503, envelope.MessageId, WefEndpointFailures.SubmitFailed, "Bookmark store is temporarily unavailable; retry later.");
            }
        }

        if (envelope.SubscriptionId is null
            || !subscriptions.TryGetValue(envelope.SubscriptionId, out WindowsEventSubscriptionOptions? subscription))
        {
            return Fault(404, envelope.MessageId, WefEndpointFailures.SubscriptionUnknown, "Subscription is not configured on this collector.");
        }

        string clientKey = CursorKey(subscription.Id, machineId);
        DateTimeOffset now = clock.GetUtcNow();

        if (envelope.Action is WefSoapAction.Heartbeat or WefSoapAction.End)
        {
            ClientTracker? tracker = TryTrackClient(clientKey, subscription.Id, machineId, now);
            if (tracker is not null)
            {
                if (envelope.Action == WefSoapAction.Heartbeat)
                {
                    Interlocked.Increment(ref tracker.Heartbeats);
                }

                UpdateLastSeen(tracker, now.UtcTicks);
            }

            return new WefEndpointResponse(200, SoapMediaType, WefSoapResponses.Ack(envelope.MessageId));
        }

        return await HandleEventsAsync(envelope, subscription, machineId, clientKey, now, cancellationToken);
    }

    public IReadOnlyList<WefClientStatus> Snapshot() =>
        trackers.Values
            .OrderBy(item => item.SubscriptionId, StringComparer.Ordinal)
            .ThenBy(item => item.MachineId, StringComparer.Ordinal)
            .Select(item => item.Snapshot())
            .ToArray();

    internal static string CursorKey(string subscriptionId, string machineId)
    {
        string lowerMachine = machineId.ToLowerInvariant();
        string direct = $"wef:{subscriptionId}:{lowerMachine}";
        if (direct.Length <= 128)
        {
            return direct;
        }

        // EfSourceCursorStore caps SourceId at 128 characters, whereas Windows FQDNs can
        // reach 255 characters. Use a domain-separated SHA-256 digest ('#' cannot match
        // 'wef:' direct keys) so long hosts persist durable bookmarks without 503 loops.
        string digest = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes($"{subscriptionId}\u001f{lowerMachine}")));
        return $"wef#sha256:{digest}";
    }

    private async Task<WefEndpointResponse> HandleEventsAsync(
        WefSoapEnvelope envelope,
        WindowsEventSubscriptionOptions subscription,
        string machineId,
        string clientKey,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        SemaphoreSlim gate = clientLocks[ClientLockStripeIndex(clientKey)];
        await gate.WaitAsync(cancellationToken);
        try
        {
            SourceCursorSnapshot? snapshot;
            try
            {
                snapshot = await cursors.ReadAsync(clientKey, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Fault(503, envelope.MessageId, WefEndpointFailures.SubmitFailed, "Bookmark store is temporarily unavailable; retry later.");
            }

            WefBatchEvaluation evaluation = WefSoapEnvelopeParser.EvaluateBatch(envelope, subscription);
            ClientTracker? tracker = TryTrackClient(clientKey, subscription.Id, machineId, now);

            long queued = 0;
            long duplicates = 0;
            bool backpressure = false;

            IWindowsEventBatch? batch;
            try
            {
                batch = evaluation.Accepted.Count > 0 && sink is IWindowsEventBatchSink batchSink
                    ? await batchSink.BeginBatchAsync(cancellationToken)
                    : null;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Fault(503, envelope.MessageId, WefEndpointFailures.SubmitFailed, "Event submission failed; retry later.");
            }

            IWindowsEventAtomicBatch? atomic = batch as IWindowsEventAtomicBatch;
            bool bookmarkChanged = envelope.BookmarkXml is not null
                && !string.Equals(envelope.BookmarkXml, snapshot?.Value, StringComparison.Ordinal);
            bool commitWithCursor = atomic is not null
                && bookmarkChanged
                && atomic.CanAdvanceCursor(cursors);

            try
            {
                batch?.Join();
                foreach (WefAcceptedEvent accepted in evaluation.Accepted)
                {
                    atomic?.BeginRecord();
                    WindowsEventSubmitOutcome outcome;
                    try
                    {
                        outcome = await sink.SubmitAsync(subscription, accepted.RecordJson, cancellationToken);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        atomic?.EndRecord(handled: false);
                        throw;
                    }
                    catch (Exception)
                    {
                        atomic?.EndRecord(handled: false);
                        cancellationToken.ThrowIfCancellationRequested();
                        return Fault(503, envelope.MessageId, WefEndpointFailures.SubmitFailed, "Event submission failed; retry later.");
                    }

                    if (outcome == WindowsEventSubmitOutcome.Unavailable)
                    {
                        atomic?.EndRecord(handled: false);
                        backpressure = true;
                        break;
                    }

                    atomic?.EndRecord(handled: true);
                    if (outcome == WindowsEventSubmitOutcome.Queued)
                    {
                        queued++;
                    }
                    else if (outcome == WindowsEventSubmitOutcome.Duplicate)
                    {
                        duplicates++;
                    }
                }

                if (backpressure)
                {
                    if (tracker is not null)
                    {
                        Interlocked.Increment(ref tracker.Backpressure);
                        UpdateLastSeen(tracker, now.UtcTicks);
                    }

                    return Fault(503, envelope.MessageId, WefEndpointFailures.Backpressure, "Collector queue is applying backpressure; retry later.");
                }

                if (commitWithCursor)
                {
                    WindowsEventAtomicCommit result;
                    try
                    {
                        result = await atomic!.CommitWithCursorAsync(
                            cursors,
                            clientKey,
                            snapshot?.Version ?? 0,
                            envelope.BookmarkXml!,
                            clock.GetUtcNow(),
                            CancellationToken.None);
                    }
                    catch (Exception)
                    {
                        return Fault(503, envelope.MessageId, WefEndpointFailures.SubmitFailed, "Event commit failed; retry later.");
                    }

                    if (result == WindowsEventAtomicCommit.Refused)
                    {
                        if (tracker is not null)
                        {
                            Interlocked.Increment(ref tracker.Backpressure);
                            UpdateLastSeen(tracker, now.UtcTicks);
                        }

                        return Fault(503, envelope.MessageId, WefEndpointFailures.Backpressure, "Collector queue refused batch commit; retry later.");
                    }

                    if (result == WindowsEventAtomicCommit.Conflict)
                    {
                        return Fault(503, envelope.MessageId, WefEndpointFailures.CursorConflict, "Bookmark cursor conflict; retry later.");
                    }
                }
                else
                {
                    bool committed;
                    try
                    {
                        committed = batch is null || await batch.CommitAsync(CancellationToken.None);
                    }
                    catch (Exception)
                    {
                        return Fault(503, envelope.MessageId, WefEndpointFailures.SubmitFailed, "Event commit failed; retry later.");
                    }

                    if (!committed)
                    {
                        if (tracker is not null)
                        {
                            Interlocked.Increment(ref tracker.Backpressure);
                            UpdateLastSeen(tracker, now.UtcTicks);
                        }

                        return Fault(503, envelope.MessageId, WefEndpointFailures.Backpressure, "Collector queue refused batch commit; retry later.");
                    }

                    if (bookmarkChanged)
                    {
                        bool advanced;
                        try
                        {
                            advanced = await cursors.TryAdvanceAsync(
                                clientKey,
                                snapshot?.Version ?? 0,
                                envelope.BookmarkXml!,
                                clock.GetUtcNow(),
                                CancellationToken.None);
                        }
                        catch (Exception)
                        {
                            return Fault(503, envelope.MessageId, WefEndpointFailures.SubmitFailed, "Bookmark store is temporarily unavailable; retry later.");
                        }

                        if (!advanced)
                        {
                            return Fault(503, envelope.MessageId, WefEndpointFailures.CursorConflict, "Bookmark cursor conflict; retry later.");
                        }
                    }
                }
            }
            finally
            {
                if (batch is not null)
                {
                    await batch.DisposeAsync();
                }
            }

            if (tracker is not null)
            {
                Interlocked.Add(ref tracker.EventsAccepted, evaluation.Accepted.Count);
                Interlocked.Add(ref tracker.EventsQueued, queued);
                Interlocked.Add(ref tracker.EventsDuplicates, duplicates);
                Interlocked.Add(ref tracker.EventsFilteredOut, evaluation.FilteredOutCount);
                Interlocked.Add(ref tracker.EventsMalformed, evaluation.MalformedCount);
                Interlocked.Add(ref tracker.EventsOversized, evaluation.OversizedCount);
                if (envelope.BookmarkXml is not null
                    || (snapshot is not null && IsSafeXmlBookmark(snapshot.Value) && WefSoapEnvelopeParser.IsValidBookmarkXml(snapshot.Value)))
                {
                    tracker.HasBookmark = true;
                }

                UpdateLastSeen(tracker, now.UtcTicks);
            }

            return new WefEndpointResponse(200, SoapMediaType, WefSoapResponses.Ack(envelope.MessageId));
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<string> BuildEnumerateResponseAsync(
        string? relatesToMessageId,
        string machineId,
        CancellationToken cancellationToken)
    {
        XNamespace soap = WefSoapEnvelopeParser.SoapEnvelopeNamespace;
        XNamespace wsa = WefSoapEnvelopeParser.AddressingNamespace;
        XNamespace wsen = EnumerationNamespace;
        XNamespace wsman = WefSoapEnvelopeParser.WsManNamespace;
        XNamespace subNs = SubscriptionManagerNamespace;

        List<XElement> items = [];
        foreach (WindowsEventSubscriptionOptions subscription in orderedSubscriptions)
        {
            string xpath = WindowsEventQuery.For(subscription, afterRecordId: 0).ToXPath(includeRecordPosition: false);
            SourceCursorSnapshot? bookmark = await cursors.ReadAsync(CursorKey(subscription.Id, machineId), cancellationToken);
            List<object> subElements =
            [
                new XElement(subNs + "SubscriptionId", "bower-" + subscription.Id),
                new XElement(subNs + "Channel", subscription.Channel),
                new XElement(subNs + "Query", xpath)
            ];
            if (bookmark is not null
                && IsSafeXmlBookmark(bookmark.Value)
                && WefSoapEnvelopeParser.IsValidBookmarkXml(bookmark.Value))
            {
                subElements.Add(new XElement(wsman + "Bookmark", bookmark.Value));
            }

            items.Add(new XElement(subNs + "Subscription", subElements));
        }

        List<XElement> headers =
        [
            new XElement(wsa + "Action", ActionEnumerateResponse),
            new XElement(wsa + "To", AnonymousRole),
            new XElement(wsa + "MessageID", $"uuid:{Guid.CreateVersion7():D}")
        ];
        if (WefSoapResponses.TrySanitizeHeaderValue(relatesToMessageId) is { } safeRelatesTo)
        {
            headers.Add(new XElement(wsa + "RelatesTo", safeRelatesTo));
        }

        XElement body = new(
            soap + "Body",
            new XElement(
                wsen + "EnumerateResponse",
                new XElement(wsman + "Items", items),
                new XElement(wsman + "EndOfSequence")));

        XDocument doc = new(
            new XDeclaration("1.0", "utf-8", null),
            new XElement(
                soap + "Envelope",
                new XAttribute(XNamespace.Xmlns + "s", soap.NamespaceName),
                new XAttribute(XNamespace.Xmlns + "a", wsa.NamespaceName),
                new XAttribute(XNamespace.Xmlns + "n", wsen.NamespaceName),
                new XAttribute(XNamespace.Xmlns + "w", wsman.NamespaceName),
                new XAttribute(XNamespace.Xmlns + "m", subNs.NamespaceName),
                new XElement(soap + "Header", headers),
                body));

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

    private ClientTracker? TryTrackClient(string key, string subscriptionId, string machineId, DateTimeOffset now)
    {
        if (trackers.TryGetValue(key, out ClientTracker? existing))
        {
            return existing;
        }

        lock (trackerGate)
        {
            if (trackers.TryGetValue(key, out existing))
            {
                return existing;
            }

            if (trackers.Count >= MaximumTrackedClients)
            {
                return null;
            }

            ClientTracker created = new(subscriptionId, machineId, now.UtcTicks);
            trackers[key] = created;
            return created;
        }
    }

    private static int ClientLockStripeIndex(string clientKey)
    {
        uint hash = 2166136261u;
        foreach (char character in clientKey)
        {
            hash ^= character;
            hash *= 16777619u;
        }

        return (int)(hash % ClientLockStripes);
    }

    private static void UpdateLastSeen(ClientTracker tracker, long candidateTicks)
    {
        long observed = Interlocked.Read(ref tracker.LastSeenTicks);
        while (candidateTicks > observed)
        {
            long prior = Interlocked.CompareExchange(ref tracker.LastSeenTicks, candidateTicks, observed);
            if (prior == observed)
            {
                return;
            }

            observed = prior;
        }
    }

    private static bool IsSafeXmlBookmark(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > WefSoapLimits.MaximumBookmarkLength)
        {
            return false;
        }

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

            if (char.IsLowSurrogate(current) || !XmlConvert.IsXmlChar(current))
            {
                return false;
            }
        }

        return true;
    }

    private static WefEndpointResponse Fault(int statusCode, string? relatesTo, string code, string reason) =>
        new(statusCode, SoapMediaType, WefSoapResponses.Fault(relatesTo, code, reason, serverFault: statusCode >= 500), code);

    private sealed class ClientTracker(string subscriptionId, string machineId, long lastSeenTicks)
    {
        public string SubscriptionId { get; } = subscriptionId;

        public string MachineId { get; } = machineId;

        public long EventsAccepted;
        public long EventsQueued;
        public long EventsDuplicates;
        public long EventsFilteredOut;
        public long EventsMalformed;
        public long EventsOversized;
        public long Backpressure;
        public long Heartbeats;
        public long LastSeenTicks = lastSeenTicks;
        public volatile bool HasBookmark;

        public WefClientStatus Snapshot() => new(
            SubscriptionId,
            MachineId,
            Interlocked.Read(ref EventsAccepted),
            Interlocked.Read(ref EventsQueued),
            Interlocked.Read(ref EventsDuplicates),
            Interlocked.Read(ref EventsFilteredOut),
            Interlocked.Read(ref EventsMalformed),
            Interlocked.Read(ref EventsOversized),
            Interlocked.Read(ref Backpressure),
            Interlocked.Read(ref Heartbeats),
            HasBookmark,
            new DateTimeOffset(Interlocked.Read(ref LastSeenTicks), TimeSpan.Zero));
    }
}
