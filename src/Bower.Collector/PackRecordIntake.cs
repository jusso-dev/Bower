using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Core;
using Bower.Packs;
using Bower.Persistence;
using Bower.Pipeline;
using Bower.Pipeline.Transforms;

namespace Bower.Collector;

/// <summary>What happened to one source record handed to a pack parser.</summary>
internal enum PackRecordOutcome
{
    Queued,
    Duplicate,
    Suppressed,
    NotSelected,
    Rejected,
    Invalid,
    TooLarge,
    Unavailable
}

/// <summary>
/// The collector side shared by in-process sources (syslog, Windows Event Log). A record
/// becomes an event only through a signed pack parser (its match filter must select it),
/// then redaction, policy and the durable queue, exactly like <c>/v1/packs/.../events</c>.
/// <see cref="PackRecordOutcome.Queued"/> means the event is durably enqueued: at once, or,
/// when the caller reads inside a group commit (<see cref="Bower.Persistence.QueueEnqueueBatch"/>),
/// when that commit returns true. Until then it is not durable, and the caller must not move
/// its cursor past it; counters and tap frames for it are recorded only after the commit.
/// </summary>
internal sealed class PackRecordIntake(
    Func<PolicyBundle> bundleProvider,
    SecurityEventProcessor processor,
    CollectorIdentity identity,
    ManagedPrivacyProfileState managedPrivacy,
    PipelineTelemetry telemetry,
    TimeProvider timeProvider,
    EventTap? tap = null,
    CollectorIntakeGate? intakeGate = null)
{
    public PackRecordIntake(
        PolicyBundle bundle,
        SecurityEventProcessor processor,
        CollectorIdentity identity,
        ManagedPrivacyProfileState managedPrivacy,
        PipelineTelemetry telemetry,
        TimeProvider timeProvider,
        EventTap? tap = null,
        CollectorIntakeGate? intakeGate = null)
        : this(() => bundle, processor, identity, managedPrivacy, telemetry, timeProvider, tap, intakeGate)
    {
    }
    /// <summary>The active parser of a loaded signed pack, or null.</summary>
    public static CustomLogParserConfiguration? Parser(PolicyBundle bundle, string pack, int parser)
    {
        LoadedPack? loaded = bundle.LoadedPacks.SingleOrDefault(item => item.Manifest.Id == pack);
        return loaded is not null && parser >= 0 && parser < loaded.Parsers.Count && loaded.Parsers[parser].Runtime is not null
            ? loaded.Parsers[parser]
            : null;
    }

    public static void RequireParser(PolicyBundle bundle, string pack, int parser, string subject)
    {
        if (Parser(bundle, pack, parser) is null)
        {
            throw new InvalidOperationException(
                $"{subject} pack {pack} parser {parser} is not an active parser of a loaded pack.");
        }
    }

    public static TOutcome MapOutcome<TOutcome>(
        PackRecordOutcome outcome,
        TOutcome queued,
        TOutcome duplicate,
        TOutcome suppressed,
        TOutcome notSelected,
        TOutcome invalid,
        TOutcome tooLarge,
        TOutcome unavailable,
        TOutcome rejected) => outcome switch
        {
            PackRecordOutcome.Queued => queued,
            PackRecordOutcome.Duplicate => duplicate,
            PackRecordOutcome.Suppressed => suppressed,
            PackRecordOutcome.NotSelected => notSelected,
            PackRecordOutcome.Invalid => invalid,
            PackRecordOutcome.TooLarge => tooLarge,
            PackRecordOutcome.Unavailable => unavailable,
            _ => rejected
        };

    public async ValueTask<PackRecordOutcome> SubmitAsync(
        string pack,
        int parserIndex,
        string sourceAdapter,
        string record,
        CancellationToken cancellationToken)
    {
        if (intakeGate is { IsPaused: true } || !managedPrivacy.AcceptsEvents)
        {
            return PackRecordOutcome.Unavailable;
        }

        CustomLogParserConfiguration? parser = Parser(bundleProvider(), pack, parserIndex);
        if (parser is null)
        {
            return PackRecordOutcome.Unavailable;
        }
        SecurityEventEnvelope? envelope;
        try
        {
            envelope = PackRuntime.Parse(parser, record, timeProvider.GetUtcNow());
        }
        catch (InvalidDataException exception) when (exception.Message == "pack-record-too-large")
        {
            return PackRecordOutcome.TooLarge;
        }
        catch (Exception exception) when (exception is JsonException or InvalidDataException or ArgumentException or InvalidOperationException)
        {
            return PackRecordOutcome.Invalid;
        }
        catch (TransformException exception)
        {
            // Quarantine without persisting, as /v1/packs/.../events does: the record never
            // reaches redaction, policy or the queue, and only the stable code is counted.
            ProcessingResult quarantined =
                ProcessingResult.Failed(DecisionAction.Quarantine, exception.Code, ProcessingStage.Transform);
            processor.WhenDurable(() =>
            {
                telemetry.Record(quarantined, Encoding.UTF8.GetByteCount(record));
                tap?.Publish(quarantined);
            });
            return PackRecordOutcome.Rejected;
        }

        if (envelope is null)
        {
            return PackRecordOutcome.NotSelected;
        }

        ProcessingResult result;
        try
        {
            result = await processor.ProcessAsync(
                JsonSerializer.Serialize(envelope, BowerJson.Envelope),
                identity with { SourceAdapter = sourceAdapter },
                // Records reach this class only from in-process sources, which compute the id.
                new RedactionContext(GeneratedEventIds.FromSourceRecord(record)),
                cancellationToken);
        }
        catch (QueueCapacityExceededException)
        {
            return PackRecordOutcome.Unavailable;
        }
        catch (Exception exception) when (QueueStorageErrors.IsBusy(exception))
        {
            // Queue database busy (for example a retention batch): nothing was enqueued, so
            // the source retries the same record, exactly as for a full queue.
            return PackRecordOutcome.Unavailable;
        }

        if (result.RedactionRetryRequired)
        {
            // Never advance a WEC bookmark or treat a rejected stream frame as consumed.
            return PackRecordOutcome.Unavailable;
        }

        if (result.Action is not (DecisionAction.Accept or DecisionAction.RedactAndAccept))
        {
            return PackRecordOutcome.Rejected;
        }

        return result.Suppressed ? PackRecordOutcome.Suppressed
            : result.Duplicate ? PackRecordOutcome.Duplicate
            : PackRecordOutcome.Queued;
    }

}
