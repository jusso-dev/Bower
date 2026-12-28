using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Bower.Persistence;

namespace Bower.Functions.Collector;

/// <summary>Result of checking an event identity against the durable identity record store.</summary>
public enum EventIdentityCheckOutcome
{
    /// <summary>No prior record existed; the identity has been durably recorded (enqueue pending).</summary>
    New,

    /// <summary>
    /// Identical event was previously recorded, but durable enqueue was not yet confirmed
    /// (for example due to a crash or enqueue failure); caller must proceed with Service Bus enqueue.
    /// </summary>
    DuplicatePendingEnqueue,

    /// <summary>
    /// Identical event was already durably enqueued; caller should return 200 without re-sending
    /// to Service Bus, preventing duplicate delivery even after the duplicate-detection window closes.
    /// </summary>
    DuplicateEnqueued,

    /// <summary>A different event already owns this <c>eventId</c>; caller must receive HTTP 409.</summary>
    Conflict
}

/// <summary>Transient identity store failure; intake fails closed with 503 and Retry-After.</summary>
public sealed class EventIdentityStoreUnavailableException(string message) : Exception(message);

/// <summary>
/// Durable identity record store (<c>eventId</c> hash to canonical fingerprint, key-rotation-safe
/// normalized content hash, and enqueue completion flag). Stores hashes and state only: never
/// event bodies, payloads or secrets.
/// </summary>
public interface IEventIdentityStore
{
    Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
        string eventId,
        string fingerprint,
        string contentHash,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        string? exactFingerprint = null,
        string? exactContentHash = null);

    Task MarkEnqueuedAsync(
        string eventId,
        DateTimeOffset enqueuedAtUtc,
        CancellationToken cancellationToken,
        string? fingerprint = null);
}

/// <summary>
/// Process-local identity store for Development mode and unit tests. Bounded in size so
/// long local runs never grow without limit. Tracks both <c>eventId</c> and broker
/// fingerprint (<c>EventIdentity</c>) so distinct <c>eventId</c> envelopes colliding on the
/// same <c>eventOriginalId</c> receive <see cref="EventIdentityCheckOutcome.Conflict"/> instead
/// of being silently dropped by Service Bus duplicate detection.
/// </summary>
public sealed class InMemoryEventIdentityStore(int maximumEntries = 100_000) : IEventIdentityStore
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, StoredIdentity> records = new(StringComparer.Ordinal);
    private readonly Dictionary<string, StoredIdentity> fingerprintRecords = new(StringComparer.Ordinal);
    private readonly int maximumEntries = Math.Max(1, maximumEntries);

    public Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
        string eventId,
        string fingerprint,
        string contentHash,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        string? exactFingerprint = null,
        string? exactContentHash = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        ArgumentException.ThrowIfNullOrWhiteSpace(contentHash);
        cancellationToken.ThrowIfCancellationRequested();

        string effectiveExactFp = string.IsNullOrWhiteSpace(exactFingerprint) ? fingerprint : exactFingerprint;
        string effectiveExactHash = string.IsNullOrWhiteSpace(exactContentHash) ? contentHash : exactContentHash;
        string eventKey = EventIdentityKeys.HashEventId(eventId);
        string fpKey = EventIdentityKeys.HashFingerprint(fingerprint);

        lock (gate)
        {
            if (records.TryGetValue(eventKey, out StoredIdentity? existing))
            {
                if (!EventIdentityComparison.Matches(existing.Fingerprint, existing.ContentHash, fingerprint, contentHash, effectiveExactFp, effectiveExactHash))
                {
                    return Task.FromResult(EventIdentityCheckOutcome.Conflict);
                }

                string existingFpKey = EventIdentityKeys.HashFingerprint(existing.Fingerprint);
                bool enqueued = existing.Enqueued
                    || (fingerprintRecords.TryGetValue(existingFpKey, out StoredIdentity? fpExisting) && fpExisting.Enqueued);
                return Task.FromResult(enqueued
                    ? EventIdentityCheckOutcome.DuplicateEnqueued
                    : EventIdentityCheckOutcome.DuplicatePendingEnqueue);
            }

            if (fingerprintRecords.TryGetValue(fpKey, out StoredIdentity? byFp))
            {
                if (!EventIdentityComparison.ContentMatches(byFp.ContentHash, contentHash, effectiveExactHash))
                {
                    return Task.FromResult(EventIdentityCheckOutcome.Conflict);
                }

                return Task.FromResult(byFp.Enqueued
                    ? EventIdentityCheckOutcome.DuplicateEnqueued
                    : EventIdentityCheckOutcome.DuplicatePendingEnqueue);
            }

            if (!string.Equals(effectiveExactFp, fingerprint, StringComparison.Ordinal))
            {
                string exactFpKey = EventIdentityKeys.HashFingerprint(effectiveExactFp);
                if (fingerprintRecords.TryGetValue(exactFpKey, out StoredIdentity? byExactFp))
                {
                    if (!EventIdentityComparison.ContentMatches(byExactFp.ContentHash, contentHash, effectiveExactHash))
                    {
                        return Task.FromResult(EventIdentityCheckOutcome.Conflict);
                    }

                    return Task.FromResult(byExactFp.Enqueued
                        ? EventIdentityCheckOutcome.DuplicateEnqueued
                        : EventIdentityCheckOutcome.DuplicatePendingEnqueue);
                }
            }

            if (records.Count >= maximumEntries)
            {
                throw new EventIdentityStoreUnavailableException("Local identity store capacity reached.");
            }

            StoredIdentity candidate = new(fingerprint, contentHash, now, Enqueued: false);
            records[eventKey] = candidate;
            fingerprintRecords[fpKey] = candidate;
            return Task.FromResult(EventIdentityCheckOutcome.New);
        }
    }

    public Task MarkEnqueuedAsync(
        string eventId,
        DateTimeOffset enqueuedAtUtc,
        CancellationToken cancellationToken,
        string? fingerprint = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        cancellationToken.ThrowIfCancellationRequested();

        string eventKey = EventIdentityKeys.HashEventId(eventId);
        lock (gate)
        {
            bool updated = false;
            string? knownFingerprint = fingerprint;
            if (records.TryGetValue(eventKey, out StoredIdentity? existing))
            {
                StoredIdentity confirmed = existing with { Enqueued = true, EnqueuedAtUtc = enqueuedAtUtc };
                records[eventKey] = confirmed;
                knownFingerprint ??= existing.Fingerprint;
                updated = true;
            }

            if (!string.IsNullOrWhiteSpace(knownFingerprint))
            {
                string fpKey = EventIdentityKeys.HashFingerprint(knownFingerprint);
                if (fingerprintRecords.TryGetValue(fpKey, out StoredIdentity? fpExisting))
                {
                    fingerprintRecords[fpKey] = fpExisting with { Enqueued = true, EnqueuedAtUtc = enqueuedAtUtc };
                    updated = true;
                }
            }

            if (!updated)
            {
                throw new InvalidOperationException("Identity record missing.");
            }
        }

        return Task.CompletedTask;
    }

    private sealed record StoredIdentity(
        string Fingerprint,
        string ContentHash,
        DateTimeOffset RecordedAtUtc,
        bool Enqueued,
        DateTimeOffset? EnqueuedAtUtc = null);
}

/// <summary>
/// Azure Table Storage implementation of <see cref="IEventIdentityStore"/> using OAuth
/// (<see cref="TokenCredential"/>, scope <c>https://storage.azure.com/.default</c>) and
/// Table REST JSON (<c>odata=nometadata</c>). Works with <c>allowSharedKeyAccess: false</c>,
/// bounds the full operation including response-body consumption with a linked deadline,
/// adds no SDK dependency, and stores only SHA-256 hashes (never raw <c>eventId</c> or bodies).
/// </summary>
public sealed class TableEventIdentityStore : IEventIdentityStore, IDisposable
{
    private const string ApiVersion = "2020-12-06";
    private const int MaximumResponseBytes = 16 * 1024;
    private static readonly TokenRequestContext StorageScope = new(["https://storage.azure.com/.default"]);

    private readonly Uri baseUri;
    private readonly string tableName;
    private readonly TokenCredential credential;
    private readonly HttpClient httpClient;
    private readonly TimeSpan operationTimeout;
    private readonly TimeProvider clock;
    private readonly bool ownsClient;
    private int disposed;

    public TableEventIdentityStore(
        Uri tableEndpoint,
        string tableName,
        TokenCredential credential,
        HttpClient? httpClient = null,
        TimeSpan? operationTimeout = null,
        TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(tableEndpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        ArgumentNullException.ThrowIfNull(credential);
        if (!tableEndpoint.IsAbsoluteUri
            || tableEndpoint.Scheme != Uri.UriSchemeHttps
            || string.IsNullOrEmpty(tableEndpoint.Host)
            || tableEndpoint.OriginalString.Any(char.IsControl)
            || FunctionSettings.HasUnpairedSurrogate(tableEndpoint.OriginalString)
            || !string.IsNullOrEmpty(tableEndpoint.UserInfo)
            || !string.IsNullOrEmpty(tableEndpoint.Query)
            || !string.IsNullOrEmpty(tableEndpoint.Fragment))
        {
            throw new ArgumentException("Table endpoint must be an HTTPS URL without credentials, query parameters, control characters, unpaired surrogates or a fragment.", nameof(tableEndpoint));
        }

        if (tableName.Length is < 3 or > 63
            || !char.IsAsciiLetter(tableName[0])
            || !tableName.All(char.IsAsciiLetterOrDigit))
        {
            throw new ArgumentException("Table name must be 3-63 ASCII alphanumeric characters starting with a letter.", nameof(tableName));
        }

        if (operationTimeout is { } configuredTimeout
            && (configuredTimeout <= TimeSpan.Zero || configuredTimeout > TimeSpan.FromMilliseconds(int.MaxValue)))
        {
            throw new ArgumentOutOfRangeException(nameof(operationTimeout), "Operation timeout must be positive and within timer bounds.");
        }

        baseUri = new Uri(tableEndpoint.GetLeftPart(UriPartial.Authority).TrimEnd('/') + "/");
        this.tableName = tableName;
        this.credential = credential;
        this.operationTimeout = operationTimeout ?? TimeSpan.FromSeconds(15);
        this.clock = clock ?? TimeProvider.System;
        if (httpClient is null)
        {
            this.httpClient = new HttpClient(CreateHttpHandler(baseUri), disposeHandler: true)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
            ownsClient = true;
        }
        else
        {
            this.httpClient = httpClient;
            ownsClient = false;
        }
    }

    internal static SocketsHttpHandler CreateHttpHandler(Uri? endpoint = null)
    {
        SocketsHttpHandler handler = new()
        {
            UseProxy = endpoint is null
                || (string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                    && !endpoint.IsLoopback),
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return handler;
    }

    public async Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
        string eventId,
        string fingerprint,
        string contentHash,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        string? exactFingerprint = null,
        string? exactContentHash = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        ArgumentException.ThrowIfNullOrWhiteSpace(contentHash);

        string effectiveExactFp = string.IsNullOrWhiteSpace(exactFingerprint) ? fingerprint : exactFingerprint;
        string effectiveExactHash = string.IsNullOrWhiteSpace(exactContentHash) ? contentHash : exactContentHash;

        using CancellationTokenSource timeoutCts = new(operationTimeout, clock);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        CancellationToken opToken = deadline.Token;

        (string eventPk, string eventRk) = EventIdentityKeys.PartitionAndRow(eventId);
        (string fpPk, string fpRk) = EventIdentityKeys.FingerprintPartitionAndRow(fingerprint);
        string token = await AcquireTokenAsync(opToken, cancellationToken);

        // When keyed comparison is enabled over an existing exact-mode record whose hostname
        // fingerprint changed, inspect the existing eventId row first so retries keep exact mode.
        if (!string.Equals(effectiveExactFp, fingerprint, StringComparison.Ordinal))
        {
            TableIdentityEntity? existingEvent = await TryGetEntityAsync(eventPk, eventRk, token, opToken, cancellationToken);
            if (existingEvent is not null)
            {
                if (!EventIdentityComparison.Matches(
                    existingEvent.Fingerprint,
                    existingEvent.ContentHash,
                    fingerprint,
                    contentHash,
                    effectiveExactFp,
                    effectiveExactHash))
                {
                    return EventIdentityCheckOutcome.Conflict;
                }

                return existingEvent.Enqueued
                    ? EventIdentityCheckOutcome.DuplicateEnqueued
                    : EventIdentityCheckOutcome.DuplicatePendingEnqueue;
            }

            (string exactFpPk, string exactFpRk) = EventIdentityKeys.FingerprintPartitionAndRow(effectiveExactFp);
            TableIdentityEntity? existingExactFp = await TryGetEntityAsync(exactFpPk, exactFpRk, token, opToken, cancellationToken);
            if (existingExactFp is not null)
            {
                if (!EventIdentityComparison.ContentMatches(existingExactFp.ContentHash, contentHash, effectiveExactHash))
                {
                    return EventIdentityCheckOutcome.Conflict;
                }

                return existingExactFp.Enqueued
                    ? EventIdentityCheckOutcome.DuplicateEnqueued
                    : EventIdentityCheckOutcome.DuplicatePendingEnqueue;
            }
        }

        // 1. Claim or check the broker fingerprint index first so two distinct eventIds mapping
        //    to the same EventIdentity (shared eventOriginalId) cannot silently drop the second
        //    body at Service Bus duplicate detection or leave an orphan eventId row on conflict.
        bool claimedFingerprint = false;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            HttpStatusCode fpInsert = await InsertEntityAsync(
                new TableIdentityEntity(fpPk, fpRk, fingerprint, contentHash, now.ToString("O"), Enqueued: false),
                token,
                opToken,
                cancellationToken);
            if (fpInsert is HttpStatusCode.Created or HttpStatusCode.NoContent)
            {
                claimedFingerprint = true;
                break;
            }

            if (fpInsert != HttpStatusCode.Conflict)
            {
                throw new EventIdentityStoreUnavailableException("Identity table rejected fingerprint insert.");
            }

            TableIdentityEntity? existingFp = await TryGetEntityAsync(fpPk, fpRk, token, opToken, cancellationToken);
            if (existingFp is null)
            {
                if (attempt == 0)
                {
                    continue;
                }

                throw new EventIdentityStoreUnavailableException("Identity table fingerprint lookup returned an unexpected status.");
            }

            if (!EventIdentityComparison.ContentMatches(existingFp.ContentHash, contentHash, effectiveExactHash))
            {
                return EventIdentityCheckOutcome.Conflict;
            }

            if (existingFp.Enqueued)
            {
                return EventIdentityCheckOutcome.DuplicateEnqueued;
            }

            // Also check the eventId row in case a caller marked only the eventId row enqueued.
            TableIdentityEntity? existingByEvent = await TryGetEntityAsync(eventPk, eventRk, token, opToken, cancellationToken);
            if (existingByEvent is not null && existingByEvent.Enqueued)
            {
                return EventIdentityCheckOutcome.DuplicateEnqueued;
            }

            return EventIdentityCheckOutcome.DuplicatePendingEnqueue;
        }

        // 2. Insert the eventId record. If eventId already exists (for example with a different
        //    fingerprint), clean up the newly claimed fingerprint row and compare against eventId.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            HttpStatusCode insertStatus = await InsertEntityAsync(
                new TableIdentityEntity(eventPk, eventRk, fingerprint, contentHash, now.ToString("O"), Enqueued: false),
                token,
                opToken,
                cancellationToken);
            if (insertStatus is HttpStatusCode.Created or HttpStatusCode.NoContent)
            {
                return EventIdentityCheckOutcome.New;
            }

            if (insertStatus != HttpStatusCode.Conflict)
            {
                throw new EventIdentityStoreUnavailableException("Identity table rejected insert.");
            }

            if (claimedFingerprint)
            {
                await TryDeleteEntityAsync(fpPk, fpRk, token, opToken, cancellationToken);
                claimedFingerprint = false;
            }

            TableIdentityEntity? existing = await TryGetEntityAsync(eventPk, eventRk, token, opToken, cancellationToken);
            if (existing is null)
            {
                if (attempt == 0)
                {
                    continue;
                }

                throw new EventIdentityStoreUnavailableException("Identity table lookup returned an unexpected status.");
            }

            if (!EventIdentityComparison.Matches(
                existing.Fingerprint,
                existing.ContentHash,
                fingerprint,
                contentHash,
                effectiveExactFp,
                effectiveExactHash))
            {
                return EventIdentityCheckOutcome.Conflict;
            }

            return existing.Enqueued
                ? EventIdentityCheckOutcome.DuplicateEnqueued
                : EventIdentityCheckOutcome.DuplicatePendingEnqueue;
        }

        throw new EventIdentityStoreUnavailableException("Identity table record could not be confirmed.");
    }

    public async Task MarkEnqueuedAsync(
        string eventId,
        DateTimeOffset enqueuedAtUtc,
        CancellationToken cancellationToken,
        string? fingerprint = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        using CancellationTokenSource timeoutCts = new(operationTimeout, clock);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        CancellationToken opToken = deadline.Token;

        string token = await AcquireTokenAsync(opToken, cancellationToken);
        string payload = JsonSerializer.Serialize(
            new TableIdentityMergeEntity(Enqueued: true, enqueuedAtUtc.ToString("O")),
            FunctionJsonContext.Default.TableIdentityMergeEntity);

        bool updatedAny = false;
        if (!string.IsNullOrWhiteSpace(fingerprint))
        {
            (string fpPk, string fpRk) = EventIdentityKeys.FingerprintPartitionAndRow(fingerprint);
            HttpStatusCode fpStatus = await MergeEntityAsync(fpPk, fpRk, payload, token, opToken, cancellationToken);
            if ((int)fpStatus is >= 200 and < 300)
            {
                updatedAny = true;
            }
            else if (fpStatus != HttpStatusCode.NotFound)
            {
                throw new EventIdentityStoreUnavailableException("Identity table fingerprint enqueue confirmation failed.");
            }
        }

        (string eventPk, string eventRk) = EventIdentityKeys.PartitionAndRow(eventId);
        HttpStatusCode eventStatus = await MergeEntityAsync(eventPk, eventRk, payload, token, opToken, cancellationToken);
        if ((int)eventStatus is >= 200 and < 300)
        {
            return;
        }

        if (eventStatus == HttpStatusCode.NotFound && updatedAny)
        {
            // A retry with a distinct eventId matched an existing eventOriginalId fingerprint row.
            return;
        }

        throw new EventIdentityStoreUnavailableException("Identity table enqueue confirmation failed.");
    }

    private async Task<HttpStatusCode> InsertEntityAsync(
        TableIdentityEntity entity,
        string token,
        CancellationToken opToken,
        CancellationToken callerToken)
    {
        string payload = JsonSerializer.Serialize(entity, FunctionJsonContext.Default.TableIdentityEntity);
        using HttpRequestMessage insert = CreateRequest(HttpMethod.Post, tableName, token);
        insert.Headers.Add("Prefer", "return-no-content");
        insert.Content = new StringContent(payload, Encoding.UTF8, "application/json");
        try
        {
            using HttpResponseMessage response = await httpClient.SendAsync(insert, HttpCompletionOption.ResponseHeadersRead, opToken);
            await TryDrainAsync(response.Content, opToken, callerToken);
            return response.StatusCode;
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            throw new EventIdentityStoreUnavailableException("Identity table insert failed or timed out.");
        }
    }

    private async Task<TableIdentityEntity?> TryGetEntityAsync(
        string partitionKey,
        string rowKey,
        string token,
        CancellationToken opToken,
        CancellationToken callerToken)
    {
        string lookupPath = $"{tableName}(PartitionKey='{partitionKey}',RowKey='{rowKey}')";
        using HttpRequestMessage lookup = CreateRequest(HttpMethod.Get, lookupPath, token);
        HttpResponseMessage lookupResponse;
        try
        {
            lookupResponse = await httpClient.SendAsync(lookup, HttpCompletionOption.ResponseHeadersRead, opToken);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            throw new EventIdentityStoreUnavailableException("Identity table lookup failed or timed out.");
        }

        using (lookupResponse)
        {
            if (lookupResponse.StatusCode == HttpStatusCode.NotFound)
            {
                await TryDrainAsync(lookupResponse.Content, opToken, callerToken);
                return null;
            }

            if (lookupResponse.StatusCode != HttpStatusCode.OK)
            {
                await TryDrainAsync(lookupResponse.Content, opToken, callerToken);
                throw new EventIdentityStoreUnavailableException("Identity table lookup returned an unexpected status.");
            }

            byte[]? body;
            try
            {
                await using Stream stream = await lookupResponse.Content.ReadAsStreamAsync(opToken);
                body = await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(
                    stream,
                    MaximumResponseBytes + 3,
                    opToken,
                    bufferSize: 4096);
            }
            catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                callerToken.ThrowIfCancellationRequested();
                throw new EventIdentityStoreUnavailableException("Identity table response read failed or timed out.");
            }

            if (body is null)
            {
                throw new EventIdentityStoreUnavailableException("Identity table lookup exceeded the response bound.");
            }

            ReadOnlyMemory<byte> payload = body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF
                ? body.AsMemory(3)
                : body.AsMemory();
            if (payload.Length > MaximumResponseBytes)
            {
                throw new EventIdentityStoreUnavailableException("Identity table lookup exceeded the response bound.");
            }

            TableIdentityEntity? existing;
            try
            {
                using (JsonDocument document = JsonDocument.Parse(
                    payload,
                    new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 }))
                {
                    if (document.RootElement.ValueKind != JsonValueKind.Object)
                    {
                        throw new EventIdentityStoreUnavailableException("Identity table record was malformed.");
                    }

                    HashSet<string> seenKeys = new(StringComparer.OrdinalIgnoreCase);
                    foreach (JsonProperty property in document.RootElement.EnumerateObject())
                    {
                        if (!seenKeys.Add(property.Name))
                        {
                            throw new EventIdentityStoreUnavailableException("Identity table record was malformed.");
                        }
                    }
                }

                existing = JsonSerializer.Deserialize(payload.Span, FunctionJsonContext.Default.TableIdentityEntity);
            }
            catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
            {
                throw new EventIdentityStoreUnavailableException("Identity table record was malformed.");
            }

            if (existing is null
                || string.IsNullOrEmpty(existing.Fingerprint)
                || string.IsNullOrEmpty(existing.ContentHash)
                || FunctionSettings.HasUnpairedSurrogate(existing.Fingerprint)
                || FunctionSettings.HasUnpairedSurrogate(existing.ContentHash))
            {
                throw new EventIdentityStoreUnavailableException("Identity table record was incomplete.");
            }

            return existing;
        }
    }

    private async Task<HttpStatusCode> MergeEntityAsync(
        string partitionKey,
        string rowKey,
        string payload,
        string token,
        CancellationToken opToken,
        CancellationToken callerToken)
    {
        string path = $"{tableName}(PartitionKey='{partitionKey}',RowKey='{rowKey}')";
        using HttpRequestMessage merge = CreateRequest(new HttpMethod("MERGE"), path, token);
        merge.Headers.Add("If-Match", "*");
        merge.Content = new StringContent(payload, Encoding.UTF8, "application/json");
        try
        {
            using HttpResponseMessage response = await httpClient.SendAsync(merge, HttpCompletionOption.ResponseHeadersRead, opToken);
            await TryDrainAsync(response.Content, opToken, callerToken);
            return response.StatusCode;
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            throw new EventIdentityStoreUnavailableException("Identity table enqueue confirmation timed out.");
        }
    }

    private async Task TryDeleteEntityAsync(
        string partitionKey,
        string rowKey,
        string token,
        CancellationToken opToken,
        CancellationToken callerToken)
    {
        string path = $"{tableName}(PartitionKey='{partitionKey}',RowKey='{rowKey}')";
        using HttpRequestMessage delete = CreateRequest(HttpMethod.Delete, path, token);
        delete.Headers.Add("If-Match", "*");
        try
        {
            using HttpResponseMessage response = await httpClient.SendAsync(delete, HttpCompletionOption.ResponseHeadersRead, opToken);
            await TryDrainAsync(response.Content, opToken, callerToken);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            // Best-effort cleanup of an uncommitted fingerprint row after an eventId conflict.
        }
    }

    private async Task<string> AcquireTokenAsync(CancellationToken opToken, CancellationToken callerToken)
    {
        try
        {
            AccessToken access = await credential.GetTokenAsync(StorageScope, opToken);
            if (string.IsNullOrWhiteSpace(access.Token)
                || access.Token.Length > EntraProducerAuthenticator.MaximumTokenLength
                || access.Token.Any(ch => ch < 0x21 || ch > 0x7E))
            {
                throw new EventIdentityStoreUnavailableException("Identity table token was empty or invalid.");
            }

            return access.Token;
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EventIdentityStoreUnavailableException)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            throw new EventIdentityStoreUnavailableException("Identity table token acquisition failed.");
        }
    }

    private static async Task TryDrainAsync(HttpContent content, CancellationToken opToken, CancellationToken callerToken)
    {
        try
        {
            await Bower.Abstractions.HttpGuardHelpers.DrainBoundedAsync(content, 4096, opToken);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            callerToken.ThrowIfCancellationRequested();
            // Best-effort drain for keep-alive reuse; never mask the status code.
        }
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string relativePath, string token)
    {
        HttpRequestMessage request = new(method, new Uri(baseUri, relativePath));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json")
        {
            Parameters = { new NameValueHeaderValue("odata", "nometadata") }
        });
        request.Headers.Add("x-ms-version", ApiVersion);
        request.Headers.Add("DataServiceVersion", "3.0");
        return request;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        if (ownsClient)
        {
            httpClient.Dispose();
        }
    }
}

/// <summary>Deterministic, storage-safe keys derived from <c>eventId</c> and fingerprint without persisting raw IDs.</summary>
public static class EventIdentityKeys
{
    public static string HashEventId(string eventId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("bower-id-v1\u001f" + eventId));
        return Convert.ToHexStringLower(hash);
    }

    public static (string PartitionKey, string RowKey) PartitionAndRow(string eventId)
    {
        string hash = HashEventId(eventId);
        return (hash[..2], hash);
    }

    public static string HashFingerprint(string fingerprint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("bower-fp-v1\u001f" + fingerprint));
        return Convert.ToHexStringLower(hash);
    }

    public static (string PartitionKey, string RowKey) FingerprintPartitionAndRow(string fingerprint)
    {
        string hash = HashFingerprint(fingerprint);
        return ("fp-" + hash[..2], hash);
    }
}

internal static class EventIdentityComparison
{
    /// <summary>
    /// Preserves the comparison mode a stored identity record was written with: exact-mode
    /// (<c>sha256:</c>) records compare against exact fingerprint/content hash so enabling
    /// <c>BOWER_IDENTITY_HASH_KEY_FILE</c> never strands pending retries with false 409 conflicts,
    /// while keyed-mode (<c>sha256-cmp-v1:</c>) records compare against keyed digests.
    /// </summary>
    public static bool Matches(
        string storedFingerprint,
        string storedContentHash,
        string candidateFingerprint,
        string candidateContentHash,
        string exactFingerprint,
        string exactContentHash)
    {
        if (ReplayContent.IsKeyedComparisonHash(storedContentHash))
        {
            return ReplayContent.IsKeyedComparisonHash(candidateContentHash)
                && string.Equals(storedFingerprint, candidateFingerprint, StringComparison.Ordinal)
                && string.Equals(storedContentHash, candidateContentHash, StringComparison.Ordinal);
        }

        return string.Equals(storedFingerprint, exactFingerprint, StringComparison.Ordinal)
            && string.Equals(storedContentHash, exactContentHash, StringComparison.Ordinal);
    }

    public static bool ContentMatches(
        string storedContentHash,
        string candidateContentHash,
        string exactContentHash)
    {
        if (ReplayContent.IsKeyedComparisonHash(storedContentHash))
        {
            return ReplayContent.IsKeyedComparisonHash(candidateContentHash)
                && string.Equals(storedContentHash, candidateContentHash, StringComparison.Ordinal);
        }

        return string.Equals(storedContentHash, exactContentHash, StringComparison.Ordinal);
    }
}
