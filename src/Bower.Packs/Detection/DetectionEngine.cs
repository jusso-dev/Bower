using System.Text.Json;
using Bower.Contracts;

namespace Bower.Detection;

public sealed class DetectionEngine
{
    private readonly System.Collections.ObjectModel.ReadOnlyCollection<DetectionRule> rules;
    private readonly HashSet<string> suppressedRuleIds;
    private const int MaximumFingerprints = 4096;
    private readonly HashSet<string> seenFingerprints = new(StringComparer.Ordinal);
    private readonly Queue<string> fingerprintOrder = new();
    private readonly object gate = new();
    private readonly DetectionSemantics[] semantics;

    private readonly TimeProvider clock;

    public DetectionEngine(
        IEnumerable<DetectionRule> rules,
        IEnumerable<string>? suppressedRuleIds = null,
        TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        this.clock = clock ?? TimeProvider.System;
        DetectionRule[] ruleArray = rules.ToArray();
        if (ruleArray.Any(rule => rule is null))
        {
            throw new ArgumentException("Detection rules cannot contain null entries.", nameof(rules));
        }

        this.rules = Array.AsReadOnly(ruleArray);
        semantics = this.rules.Select(rule => new DetectionSemantics(rule.DetectionFields, rule.Condition)).ToArray();
        this.suppressedRuleIds = new HashSet<string>(
            suppressedRuleIds ?? [],
            StringComparer.OrdinalIgnoreCase);
    }

    public static DetectionEngine FromDirectory(
        string directory,
        IEnumerable<string>? suppressedRuleIds = null)
    {
        return new DetectionEngine(SigmaRuleLoader.LoadDirectory(directory), suppressedRuleIds);
    }

    public IReadOnlyList<DetectionRule> Rules => rules;

    public DetectionEvaluationResult Evaluate(SecurityEventEnvelope envelope, DateTimeOffset? now = null)
    {
        lock (gate)
        {
            return EvaluateCore(envelope, now, deduplicate: true);
        }
    }

    /// <summary>
    /// Thread-safe, stateless evaluation reusing the compiled rules without mutating
    /// cross-event fingerprint deduplication state (used on the hot ingest path).
    /// </summary>
    public DetectionEvaluationResult EvaluateStateless(SecurityEventEnvelope envelope, DateTimeOffset? now = null) =>
        EvaluateCore(envelope, now, deduplicate: false);

    private DetectionEvaluationResult EvaluateCore(SecurityEventEnvelope envelope, DateTimeOffset? now, bool deduplicate)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        DateTimeOffset detectedAt = now ?? clock.GetUtcNow();
        List<DetectionAlert> alerts = [];
        List<string> suppressed = [];

        // Invalid event fields are an evaluation failure, never a successful no-match.
        // PackDetectionRedactor converts this failure to quarantine before persistence.
        if (envelope.Labels?.Count > 256 || envelope.Attributes?.Count > 256) { throw InvalidEvent(); }
        if (envelope.Labels is not null && envelope.Labels.Keys.Distinct(StringComparer.OrdinalIgnoreCase).Count() != envelope.Labels.Count
            || envelope.Attributes is not null && envelope.Attributes.Keys.Distinct(StringComparer.OrdinalIgnoreCase).Count() != envelope.Attributes.Count)
        {
            throw InvalidEvent();
        }
        Dictionary<string, string> haystack = BuildHaystack(envelope);
        if (haystack.Any(pair => pair.Key.Length > 128 || pair.Value.Length > 65538))
        {
            throw InvalidEvent();
        }
        for (int index = 0; index < rules.Count; index++)
        {
            DetectionRule rule = rules[index];
            if (suppressedRuleIds.Contains(rule.Id))
            {
                suppressed.Add(rule.Id);
                continue;
            }

            if (!semantics[index].Matches(haystack, out List<string> matchedFields))
            {
                continue;
            }

            if (deduplicate)
            {
                string fingerprint = Fingerprint(rule, envelope.EventId);
                if (!seenFingerprints.Add(fingerprint))
                {
                    continue;
                }

                fingerprintOrder.Enqueue(fingerprint);
                if (fingerprintOrder.Count > MaximumFingerprints) { seenFingerprints.Remove(fingerprintOrder.Dequeue()); }
            }

            alerts.Add(
                new DetectionAlert(
                    Guid.CreateVersion7().ToString(),
                    rule.Id,
                    rule.Title,
                    rule.Version,
                    rule.RuleHash,
                    rule.Level,
                    RiskScore(rule.Level),
                    detectedAt,
                    envelope.EventId,
                    envelope.EventType,
                    envelope.Actor?.Username ?? envelope.Actor?.UserId,
                    envelope.Source?.IpAddress,
                    rule.MitreTechniques,
                    matchedFields,
                    $"{rule.Title} matched event {envelope.EventType} ({envelope.EventAction})"));
        }

        return new DetectionEvaluationResult(alerts, suppressed.Distinct(StringComparer.OrdinalIgnoreCase).ToArray());
    }

    public DetectionEvaluationResult EvaluateJson(string eventJson, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(eventJson);
        if (eventJson.StartsWith('\uFEFF'))
        {
            eventJson = eventJson[1..];
        }

        if (System.Text.Encoding.UTF8.GetByteCount(eventJson) > 1024 * 1024) { throw DetectionSemantics.Invalid(); }
        SecurityEventEnvelope? envelope;
        try
        {
            using JsonDocument _ = JsonDocument.Parse(
                eventJson,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 });
            envelope = JsonSerializer.Deserialize(eventJson, BowerJson.Envelope);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException("Event JSON contains invalid Unicode characters.", exception);
        }
        if (envelope is null)
        {
            throw new InvalidDataException("Event JSON did not deserialize to SecurityEventEnvelope.");
        }

        return Evaluate(envelope, now);
    }

    private static InvalidDataException InvalidEvent() => new("Ambiguous or over-limit detection event fields.");

    private static string Fingerprint(DetectionRule rule, string eventId)
    {
        using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[4];
        foreach (string value in new[] { rule.Id, eventId, rule.RuleHash })
        {
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(value);
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static Dictionary<string, string> BuildHaystack(SecurityEventEnvelope envelope)
    {
        if (envelope.Application is null
            || envelope.EventType is null
            || envelope.EventAction is null
            || envelope.EventCategory is null
            || envelope.EventId is null)
        {
            throw InvalidEvent();
        }

        Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase)
        {
            ["EventType"] = envelope.EventType,
            ["EventAction"] = envelope.EventAction,
            ["EventCategory"] = envelope.EventCategory,
            ["EventResult"] = envelope.EventResult.ToString(),
            ["EventOutcomeReason"] = envelope.EventOutcomeReason ?? string.Empty,
            ["ActorUsername"] = envelope.Actor?.Username ?? string.Empty,
            ["ActorUserId"] = envelope.Actor?.UserId ?? string.Empty,
            ["SourceIp"] = envelope.Source?.IpAddress ?? string.Empty,
            ["TargetName"] = envelope.Target?.Name ?? string.Empty,
            ["TargetType"] = envelope.Target?.Type ?? string.Empty,
            ["Application"] = envelope.Application.Name
        };

        if (envelope.Labels is not null)
        {
            foreach ((string key, string value) in envelope.Labels)
            {
                if (!key.StartsWith("attributes.", StringComparison.OrdinalIgnoreCase)) { values.TryAdd(key, value); }
            }
        }

        foreach (string key in values.Keys.ToArray()) { values[key] = "s:" + values[key]; }
        // Attributes use an explicit namespace and retain their JSON scalar type.
        // Label keys cannot shadow typed attributes.
        if (envelope.Attributes is not null)
        {
            foreach ((string key, JsonElement value) in envelope.Attributes)
            {
                string field = "attributes." + key;
                values.Remove(field);
                string? scalar = value.ValueKind switch
                {
                    JsonValueKind.String => "s:" + ReadAttributeString(value),
                    JsonValueKind.True => "b:true",
                    JsonValueKind.False => "b:false",
                    JsonValueKind.Number when value.TryGetInt64(out long number) => "n:" + number.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    _ => null
                };
                if (scalar is not null) { values[field] = scalar; }
            }
        }
        return values;
    }

    private static string? ReadAttributeString(JsonElement value)
    {
        try
        {
            return value.GetString();
        }
        catch (InvalidOperationException)
        {
            throw InvalidEvent();
        }
    }

    private static int RiskScore(string level)
    {
        return level.ToLowerInvariant() switch
        {
            "informational" => 10,
            "low" => 25,
            "medium" => 50,
            "high" => 75,
            "critical" => 95,
            _ => 40
        };
    }
}
