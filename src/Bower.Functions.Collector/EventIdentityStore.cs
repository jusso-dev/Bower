using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure.Core;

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
/// normalized content hash, and enqueue completion flag). Stores hashes and state only — never
/// event bodies, payloads or secrets.
/// </summary>
public interface IEventIdentityStore
{
    Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
        string eventId,
        string fingerprint,
        string contentHash,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task MarkEnqueuedAsync(
        string eventId,
        DateTimeOffset enqueuedAtUtc,
        CancellationToken cancellationToken);
}

/// <summary>
/// Process-local identity store for Development mode and unit tests. Bounded in size so
/// long local runs never grow without limit.
/// </summary>
public sealed class InMemoryEventIdentityStore(int maximumEntries = 100_000) : IEventIdentityStore
{
    private readonly ConcurrentDictionary<string, StoredIdentity> records = new(StringComparer.Ordinal);
    private readonly int maximumEntries = Math.Max(1, maximumEntries);

    public Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
        string eventId,
        string fingerprint,
        string contentHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        ArgumentException.ThrowIfNullOrWhiteSpace(contentHash);
        cancellationToken.ThrowIfCancellationRequested();

        string key = EventIdentityKeys.HashEventId(eventId);
        StoredIdentity candidate = new(fingerprint, contentHash, now, Enqueued: false);
        while (true)
        {
            if (records.TryGetValue(key, out StoredIdentity? existing))
            {
                bool matches = string.Equals(existing.Fingerprint, fingerprint, StringComparison.Ordinal)
                    && string.Equals(existing.ContentHash, contentHash, StringComparison.Ordinal);
                if (!matches)
                {
                    return Task.FromResult(EventIdentityCheckOutcome.Conflict);
                }

                return Task.FromResult(existing.Enqueued
                    ? EventIdentityCheckOutcome.DuplicateEnqueued
                    : EventIdentityCheckOutcome.DuplicatePendingEnqueue);
            }

            if (records.Count >= maximumEntries)
            {
                throw new EventIdentityStoreUnavailableException("Local identity store capacity reached.");
            }

            if (records.TryAdd(key, candidate))
            {
                return Task.FromResult(EventIdentityCheckOutcome.New);
            }
        }
    }

    public Task MarkEnqueuedAsync(
        string eventId,
        DateTimeOffset enqueuedAtUtc,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        cancellationToken.ThrowIfCancellationRequested();
        string key = EventIdentityKeys.HashEventId(eventId);
        records.AddOrUpdate(
            key,
            static (_, _) => throw new InvalidOperationException("Identity record missing."),
            static (_, existing, timestamp) => existing with { Enqueued = true, EnqueuedAtUtc = timestamp },
            enqueuedAtUtc);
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
    private readonly bool ownsClient;

    public TableEventIdentityStore(
        Uri tableEndpoint,
        string tableName,
        TokenCredential credential,
        HttpClient? httpClient = null,
        TimeSpan? operationTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(tableEndpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        ArgumentNullException.ThrowIfNull(credential);
        if (tableEndpoint.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(tableEndpoint.UserInfo)
            || !string.IsNullOrEmpty(tableEndpoint.Query))
        {
            throw new ArgumentException("Table endpoint must be an HTTPS URL without credentials or query parameters.", nameof(tableEndpoint));
        }

        baseUri = new Uri(tableEndpoint.GetLeftPart(UriPartial.Authority).TrimEnd('/') + "/");
        this.tableName = tableName;
        this.credential = credential;
        this.operationTimeout = operationTimeout ?? TimeSpan.FromSeconds(15);
        if (httpClient is null)
        {
            this.httpClient = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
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

    public async Task<EventIdentityCheckOutcome> CheckAndRecordAsync(
        string eventId,
        string fingerprint,
        string contentHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        ArgumentException.ThrowIfNullOrWhiteSpace(contentHash);

        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(operationTimeout);
        CancellationToken opToken = deadline.Token;

        (string partitionKey, string rowKey) = EventIdentityKeys.PartitionAndRow(eventId);
        string token = await AcquireTokenAsync(opToken, cancellationToken);

        for (int attempt = 0; attempt < 2; attempt++)
        {
            TableIdentityEntity entity = new(partitionKey, rowKey, fingerprint, contentHash, now.ToString("O"), Enqueued: false);
            string payload = JsonSerializer.Serialize(entity, FunctionJsonContext.Default.TableIdentityEntity);

            using HttpRequestMessage insert = CreateRequest(HttpMethod.Post, tableName, token);
            insert.Headers.Add("Prefer", "return-no-content");
            insert.Content = new StringContent(payload, Encoding.UTF8, "application/json");

            HttpResponseMessage insertResponse;
            try
            {
                insertResponse = await httpClient.SendAsync(insert, HttpCompletionOption.ResponseHeadersRead, opToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                throw new EventIdentityStoreUnavailableException("Identity table insert failed or timed out.");
            }

            using (insertResponse)
            {
                if (insertResponse.StatusCode is HttpStatusCode.Created or HttpStatusCode.NoContent)
                {
                    return EventIdentityCheckOutcome.New;
                }

                if (insertResponse.StatusCode != HttpStatusCode.Conflict)
                {
                    throw new EventIdentityStoreUnavailableException("Identity table rejected insert.");
                }
            }

            // 409 EntityAlreadyExists: read existing record and verify identity + normalized content hash.
            string lookupPath = $"{tableName}(PartitionKey='{partitionKey}',RowKey='{rowKey}')";
            using HttpRequestMessage lookup = CreateRequest(HttpMethod.Get, lookupPath, token);
            HttpResponseMessage lookupResponse;
            try
            {
                lookupResponse = await httpClient.SendAsync(lookup, HttpCompletionOption.ResponseHeadersRead, opToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                throw new EventIdentityStoreUnavailableException("Identity table lookup failed or timed out.");
            }

            using (lookupResponse)
            {
                if (lookupResponse.StatusCode == HttpStatusCode.NotFound && attempt == 0)
                {
                    // Record expired between insert conflict and lookup; retry insert once.
                    continue;
                }

                if (lookupResponse.StatusCode != HttpStatusCode.OK)
                {
                    throw new EventIdentityStoreUnavailableException("Identity table lookup returned an unexpected status.");
                }

                byte[]? body;
                try
                {
                    await using Stream stream = await lookupResponse.Content.ReadAsStreamAsync(opToken);
                    body = await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(
                        stream,
                        MaximumResponseBytes,
                        opToken,
                        bufferSize: 4096);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    throw new EventIdentityStoreUnavailableException("Identity table response read failed or timed out.");
                }

                if (body is null)
                {
                    throw new EventIdentityStoreUnavailableException("Identity table lookup exceeded the response bound.");
                }

                TableIdentityEntity? existing;
                try
                {
                    existing = JsonSerializer.Deserialize(body, FunctionJsonContext.Default.TableIdentityEntity);
                }
                catch (JsonException)
                {
                    throw new EventIdentityStoreUnavailableException("Identity table record was malformed.");
                }

                if (existing is null || string.IsNullOrEmpty(existing.Fingerprint) || string.IsNullOrEmpty(existing.ContentHash))
                {
                    throw new EventIdentityStoreUnavailableException("Identity table record was incomplete.");
                }

                bool matches = string.Equals(existing.Fingerprint, fingerprint, StringComparison.Ordinal)
                    && string.Equals(existing.ContentHash, contentHash, StringComparison.Ordinal);
                if (!matches)
                {
                    return EventIdentityCheckOutcome.Conflict;
                }

                return existing.Enqueued
                    ? EventIdentityCheckOutcome.DuplicateEnqueued
                    : EventIdentityCheckOutcome.DuplicatePendingEnqueue;
            }
        }

        throw new EventIdentityStoreUnavailableException("Identity table record could not be confirmed.");
    }

    public async Task MarkEnqueuedAsync(
        string eventId,
        DateTimeOffset enqueuedAtUtc,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(operationTimeout);
        CancellationToken opToken = deadline.Token;

        (string partitionKey, string rowKey) = EventIdentityKeys.PartitionAndRow(eventId);
        string token = await AcquireTokenAsync(opToken, cancellationToken);
        string path = $"{tableName}(PartitionKey='{partitionKey}',RowKey='{rowKey}')";
        TableIdentityMergeEntity patch = new(Enqueued: true, enqueuedAtUtc.ToString("O"));
        string payload = JsonSerializer.Serialize(patch, FunctionJsonContext.Default.TableIdentityMergeEntity);

        using HttpRequestMessage merge = CreateRequest(new HttpMethod("MERGE"), path, token);
        merge.Headers.Add("If-Match", "*");
        merge.Content = new StringContent(payload, Encoding.UTF8, "application/json");
        try
        {
            using HttpResponseMessage response = await httpClient.SendAsync(merge, HttpCompletionOption.ResponseHeadersRead, opToken);
            if (!response.IsSuccessStatusCode)
            {
                throw new EventIdentityStoreUnavailableException("Identity table enqueue confirmation failed.");
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EventIdentityStoreUnavailableException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new EventIdentityStoreUnavailableException("Identity table enqueue confirmation timed out.");
        }
    }

    private async Task<string> AcquireTokenAsync(CancellationToken opToken, CancellationToken callerToken)
    {
        try
        {
            AccessToken access = await credential.GetTokenAsync(StorageScope, opToken);
            if (string.IsNullOrWhiteSpace(access.Token))
            {
                throw new EventIdentityStoreUnavailableException("Identity table token was empty.");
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
            throw new EventIdentityStoreUnavailableException("Identity table token acquisition failed.");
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
        if (ownsClient)
        {
            httpClient.Dispose();
        }
    }
}

/// <summary>Deterministic, storage-safe keys derived from <c>eventId</c> without persisting raw IDs.</summary>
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
}

/// <summary>Process-local, payload-free conflict diagnostics matching <c>docs/operations/event-identity-conflicts.md</c>.</summary>
public sealed class FunctionEventIdentityConflicts
{
    public const string Reason = "event-identity-conflict";
    public const string Remediation =
        "Preserve the upstream event without acknowledging or discarding it. Repair the producer's globally unique, " +
        "retry-stable event ID mapping before retrying; do not automatically regenerate IDs.";
    public const int MaximumProducers = 1024;

    private readonly Lock gate = new();
    private readonly Dictionary<string, long> producers = new(StringComparer.Ordinal);
    private long unattributed;
    private long overflow;

    public void Record(string producer, bool authenticated)
    {
        lock (gate)
        {
            if (!authenticated)
            {
                unattributed = Increment(unattributed);
            }
            else if (producers.TryGetValue(producer, out long count))
            {
                producers[producer] = Increment(count);
            }
            else if (producers.Count < MaximumProducers && producer.Length is > 0 and <= 64)
            {
                producers.Add(producer, 1);
            }
            else
            {
                overflow = Increment(overflow);
            }
        }
    }

    public EventIdentityConflictSnapshot Snapshot()
    {
        lock (gate)
        {
            return new EventIdentityConflictSnapshot(
                [.. producers.OrderBy(item => item.Key, StringComparer.Ordinal)
                    .Select(item => new ProducerConflictCount(item.Key, item.Value))],
                unattributed,
                overflow);
        }
    }

    private static long Increment(long count) => count == long.MaxValue ? count : count + 1;
}

public sealed record ProducerConflictCount(string Producer, long Count);

public sealed record EventIdentityConflictSnapshot(
    IReadOnlyList<ProducerConflictCount> Producers,
    long Unattributed,
    long Overflow);
