namespace Bower.Management.Api;

/// <summary>Dead-letter message count grouped by Bower reason code.</summary>
public sealed record DurableIngestReasonCount(string Reason, int Count);

/// <summary>
/// Metadata-only view of one dead-lettered Azure Service Bus message.
/// Never carries event payloads, actor values or secrets.
/// </summary>
public sealed record DurableIngestDeadLetterItem(
    long SequenceNumber,
    string MessageId,
    string? EventId,
    string? EventType,
    string Reason,
    DateTimeOffset EnqueuedAtUtc,
    int DeliveryCount,
    long SizeBytes);

/// <summary>Fleet-level status and metadata-only dead-letter queue listing for durable Azure ingest.</summary>
public sealed record DurableIngestDeadLetterResponse(
    bool Configured,
    string? CollectorHost,
    string? QueueName,
    long ActiveMessages,
    long DeadLetterMessages,
    long ScheduledMessages,
    IReadOnlyList<DurableIngestReasonCount> ReasonCounts,
    IReadOnlyList<DurableIngestDeadLetterItem> Items);

/// <summary>Operator request to replay selected dead-lettered messages back to the active queue.</summary>
public sealed record DurableIngestReplayRequest(
    IReadOnlyList<long>? SequenceNumbers = null,
    string? Reason = null,
    int MaxCount = 50,
    string? Justification = null);

/// <summary>Audited outcome of a dead-letter replay operation.</summary>
public sealed record DurableIngestReplayResponse(
    int Replayed,
    int Skipped,
    IReadOnlyList<long> ReplayedSequenceNumbers,
    DateTimeOffset AuditedAtUtc,
    bool OutcomeAuditRecorded = true);

/// <summary>Wire DTO returned by the Azure Functions collector's <c>GET /v1/dead-letters</c>.</summary>
public sealed record FunctionDeadLetterWireSnapshot(
    string QueueName,
    long ActiveMessages,
    long DeadLetterMessages,
    long ScheduledMessages,
    IReadOnlyList<DurableIngestReasonCount> ReasonCounts,
    IReadOnlyList<DurableIngestDeadLetterItem> Items);

/// <summary>Wire DTO sent to the Azure Functions collector's <c>POST /v1/dead-letters/replay</c>.</summary>
public sealed record FunctionDeadLetterWireReplayRequest(
    IReadOnlyList<long>? SequenceNumbers,
    string? Reason,
    int MaxCount);

/// <summary>Wire DTO returned by the Azure Functions collector's <c>POST /v1/dead-letters/replay</c>.</summary>
public sealed record FunctionDeadLetterWireReplayResult(
    int Replayed,
    int Skipped,
    IReadOnlyList<long> ReplayedSequenceNumbers);
