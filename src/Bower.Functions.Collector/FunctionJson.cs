using System.Text.Json;
using System.Text.Json.Serialization;
using Bower.Core;

namespace Bower.Functions.Collector;

// Response bodies. Ingest and error shapes match the HTTP collector (camelCase, same field
// order) with additive fields for durable Service Bus queue state and identity conflicts.

internal sealed record ErrorResponse(string Error);

internal sealed record HealthResponse(string Status);

internal sealed record IngestResponse(
    string? EventId,
    string Decision,
    bool Queued,
    bool Duplicate,
    IReadOnlyList<string> Reasons,
    IngestPolicyResponse? Policy,
    bool Delivered)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Remediation { get; init; }
}

internal sealed record IngestPolicyResponse(string PolicyId, string PolicyVersion, string PolicyHash, int Score);

internal sealed record StatusResponse(
    string Status,
    string Mode,
    StatusPolicyResponse Policy,
    StatusDeliveryResponse Delivery,
    int ProducerScopes)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public EventIdentityConflictSnapshot? EventIdentityConflicts { get; init; }
}

internal sealed record StatusPolicyResponse(
    string Hash,
    IReadOnlyList<StatusPolicyItem> Policies,
    IReadOnlyList<StatusPackItem> Packs,
    string? PrivacyProfile);

internal sealed record StatusPolicyItem(string Id, string Version);

internal sealed record StatusPackItem(string Id, string Version, string PackHash);

internal sealed record StatusDeliveryResponse(
    string Output,
    string StreamName,
    string Credential,
    bool DurableQueue,
    bool Ledger)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? QueueName { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ServiceBusTier { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? QueueDepth { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? DeadLetterCount { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ScheduledCount { get; init; }
}

internal sealed record TableIdentityEntity(
    [property: JsonPropertyName("PartitionKey")] string PartitionKey,
    [property: JsonPropertyName("RowKey")] string RowKey,
    [property: JsonPropertyName("Fingerprint")] string Fingerprint,
    [property: JsonPropertyName("ContentHash")] string ContentHash,
    [property: JsonPropertyName("RecordedAtUtc")] string RecordedAtUtc,
    [property: JsonPropertyName("Enqueued")] bool Enqueued = false);

internal sealed record TableIdentityMergeEntity(
    [property: JsonPropertyName("Enqueued")] bool Enqueued,
    [property: JsonPropertyName("EnqueuedAtUtc")] string EnqueuedAtUtc);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, NumberHandling = JsonNumberHandling.Strict)]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(HealthResponse))]
[JsonSerializable(typeof(IngestResponse))]
[JsonSerializable(typeof(StatusResponse))]
[JsonSerializable(typeof(TableIdentityEntity))]
[JsonSerializable(typeof(TableIdentityMergeEntity))]
[JsonSerializable(typeof(ServiceBusQueuedEnvelope))]
[JsonSerializable(typeof(DurableDeadLetterSnapshot))]
[JsonSerializable(typeof(DurableDeadLetterReplayRequest))]
[JsonSerializable(typeof(DurableDeadLetterReplayResult))]
[JsonSerializable(typeof(EventIdentityConflictSnapshot))]
internal sealed partial class FunctionJsonContext : JsonSerializerContext;
