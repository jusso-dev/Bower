using System.Text.Json;
using System.Text.Json.Serialization;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Detection;

namespace Bower.Packs;

/// <summary>Local detection on selected, redacted semantic events. Evidence travels in the same durable row.</summary>
public sealed class PackDetectionRedactor(
    IEventRedactor inner,
    ITelemetryPolicyEvaluator policies,
    IReadOnlyList<DetectionRule> rules) : IEventRedactor
{
    public const string EvidenceAttribute = "bowerDetections";

    // Compile Sigma rules once per redactor instead of re-parsing every rule on every event.
    private readonly DetectionEngine? engine = rules.Count > 0 ? new DetectionEngine(rules) : null;

    public RedactionResult Redact(string json) => Redact(json, RedactionContext.None);

    public RedactionResult Redact(string json, RedactionContext context)
    {
        RedactionResult result = inner.Redact(json, context);
        if (!result.Succeeded || result.RedactedJson is null)
        {
            return result;
        }

        // The inner redactor can remove or change the ID, in which case deserializing
        // before the processor would turn a retryable identity refusal into a permanent
        // pack-detection failure. Never expose either ID or run detections on that event.
        if (RedactedEventIdentity.Compare(json, result.RedactedJson) == RedactedEventIdentity.Comparison.Changed)
        {
            return new RedactionResult(false, null, [], [], RedactedEventIdentity.RetryReason);
        }

        // Fast path when no detection rules are active and the redacted JSON cannot carry
        // forged bowerDetections (including via JSON \uXXXX escapes): avoid a full
        // deserialize + re-serialize cycle while preserving inner-corruption detection.
        bool mayContainForgedEvidence =
            result.RedactedJson.Contains(EvidenceAttribute, StringComparison.OrdinalIgnoreCase)
            || result.RedactedJson.Contains("\\u", StringComparison.OrdinalIgnoreCase);
        if (engine is null && !mayContainForgedEvidence)
        {
            try
            {
                using JsonDocument _ = JsonDocument.Parse(
                    result.RedactedJson,
                    new JsonDocumentOptions { MaxDepth = 64 });
                return result;
            }
            catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
            {
                // Fall through to distinguish malformed input from inner-damaged output.
            }
        }

        SecurityEventEnvelope envelope;
        try
        {
            envelope = JsonSerializer.Deserialize(result.RedactedJson, BowerJson.Envelope)
                ?? throw new JsonException();
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            // Distinguish a malformed original from a valid original damaged by redaction.
            // The former reaches the processor's normal schema check; the latter must retry.
            try
            {
                if (JsonSerializer.Deserialize(json, BowerJson.Envelope) is null)
                {
                    return result;
                }
            }
            catch (Exception innerException) when (innerException is JsonException or ArgumentException or InvalidOperationException)
            {
                return result;
            }
            return new RedactionResult(false, null, [], [], "pack-detection-failed");
        }

        try
        {
            bool modified = false;
            Dictionary<string, JsonElement>? attributes = null;
            if (envelope.Attributes is { Count: > 0 } existing)
            {
                // Producers cannot forge local engine evidence. Also strip it when no rules are active.
                foreach (string key in existing.Keys)
                {
                    if (key.Equals(EvidenceAttribute, StringComparison.OrdinalIgnoreCase))
                    {
                        attributes ??= new Dictionary<string, JsonElement>(existing, StringComparer.Ordinal);
                        attributes.Remove(key);
                        modified = true;
                    }
                }
            }

            if (modified)
            {
                envelope = envelope with { Attributes = attributes!.Count == 0 ? null : attributes };
            }

            if (engine is not null && policies.Evaluate(envelope).Action is DecisionAction.Accept or DecisionAction.RedactAndAccept)
            {
                DetectionEvidence[] evidence = engine.EvaluateStateless(envelope).Alerts
                    .Select(alert => new DetectionEvidence(alert.RuleId, alert.RuleVersion, alert.RuleHash, alert.MitreTechniques))
                    .OrderBy(item => item.RuleId, StringComparer.Ordinal).ToArray();
                if (evidence.Length > 0)
                {
                    attributes ??= new Dictionary<string, JsonElement>(envelope.Attributes ?? new Dictionary<string, JsonElement>(), StringComparer.Ordinal);
                    attributes[EvidenceAttribute] = JsonSerializer.SerializeToElement(evidence, DetectionEvidenceJson.Default.DetectionEvidenceArray);
                    envelope = envelope with { Attributes = attributes };
                    modified = true;
                }
            }

            return modified ? result with { RedactedJson = JsonSerializer.Serialize(envelope, BowerJson.Envelope) } : result;
        }
        catch (Exception exception) when (exception is JsonException or InvalidDataException or ArgumentException or InvalidOperationException)
        {
            return new RedactionResult(false, null, [], [], "pack-detection-failed");
        }
    }
}

internal sealed record DetectionEvidence(string RuleId, string RuleVersion, string RuleHash, IReadOnlyList<string> MitreTechniques);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(DetectionEvidence[]))]
internal sealed partial class DetectionEvidenceJson : JsonSerializerContext;
