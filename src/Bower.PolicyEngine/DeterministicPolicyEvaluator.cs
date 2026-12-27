using System.Collections.Frozen;
using Bower.Abstractions;
using Bower.Contracts;

namespace Bower.PolicyEngine;

public sealed class DeterministicPolicyEvaluator : ITelemetryPolicyEvaluator
{
    private sealed class CompiledPolicy
    {
        public required LoadedPolicy Loaded { get; init; }
        public required TelemetryPolicy Policy { get; init; }
        public required FrozenSet<string>? Categories { get; init; }
        public required FrozenSet<string>? Actions { get; init; }
        public required FrozenSet<string>? Results { get; init; }
        public required FrozenSet<string>? Severities { get; init; }
        public required string[] RequiredFields { get; init; }
        public required string[] AtLeastOne { get; init; }
        public required string[] RecommendedFields { get; init; }
        public required string[] MissingRecommendedWarnings { get; init; }
        public required string AtLeastOneLabel { get; init; }
        public required DecisionAction ConfiguredAction { get; init; }
    }

    private static readonly PolicyDecision DefaultDenyDecision = new(
        DecisionAction.Reject,
        "BWR-POL-DEFAULT-DENY",
        "1.0.0",
        "builtin:default-deny-v1",
        0,
        ["No approved policy matched event category and type"],
        []);

    private readonly FrozenDictionary<string, CompiledPolicy[]> byEventType;

    public DeterministicPolicyEvaluator(IEnumerable<LoadedPolicy> policies)
    {
        ArgumentNullException.ThrowIfNull(policies);
        LoadedPolicy[] materialized = policies.ToArray();
        foreach (LoadedPolicy item in materialized)
        {
            if (item is null || item.Policy is null || item.Policy.Metadata is null || item.Policy.Match is null || item.Policy.Requirements is null || item.Policy.Decision is null)
            {
                throw new ArgumentException("Policies must not contain null entries or incomplete policy sections.", nameof(policies));
            }
        }

        CompiledPolicy[] ordered = materialized
            .OrderBy(item => item.Policy.Metadata.Id, StringComparer.Ordinal)
            .Select(Compile)
            .ToArray();

        Dictionary<string, List<CompiledPolicy>> index = new(StringComparer.Ordinal);
        foreach (CompiledPolicy compiled in ordered)
        {
            foreach (string eventType in compiled.Policy.Match.EventTypes)
            {
                if (!index.TryGetValue(eventType, out List<CompiledPolicy>? list))
                {
                    list = [];
                    index[eventType] = list;
                }

                if (list.Count == 0 || !ReferenceEquals(list[^1], compiled))
                {
                    list.Add(compiled);
                }
            }
        }

        byEventType = index.ToFrozenDictionary(
            pair => pair.Key,
            pair => pair.Value.ToArray(),
            StringComparer.Ordinal);
    }

    public PolicyDecision Evaluate(SecurityEventEnvelope candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        CompiledPolicy? compiled = null;
        if (!string.IsNullOrEmpty(candidate.EventType)
            && byEventType.TryGetValue(candidate.EventType, out CompiledPolicy[]? candidates))
        {
            foreach (CompiledPolicy item in candidates)
            {
                if (Matches(item, candidate))
                {
                    compiled = item;
                    break;
                }
            }
        }

        if (compiled is null)
        {
            return DefaultDenyDecision;
        }

        TelemetryPolicy policy = compiled.Policy;
        List<string>? missingRequired = null;
        foreach (string path in compiled.RequiredFields)
        {
            if (!EventFieldReader.HasValue(candidate, path))
            {
                missingRequired ??= [];
                missingRequired.Add($"Missing required field: {path}");
            }
        }

        if (compiled.AtLeastOne.Length > 0)
        {
            bool hasAny = false;
            foreach (string path in compiled.AtLeastOne)
            {
                if (EventFieldReader.HasValue(candidate, path))
                {
                    hasAny = true;
                    break;
                }
            }

            if (!hasAny)
            {
                missingRequired ??= [];
                missingRequired.Add(compiled.AtLeastOneLabel);
            }
        }

        int recommendedPresent = 0;
        List<string>? warnings = null;
        for (int i = 0; i < compiled.RecommendedFields.Length; i++)
        {
            if (EventFieldReader.HasValue(candidate, compiled.RecommendedFields[i]))
            {
                recommendedPresent++;
            }
            else if (missingRequired is null)
            {
                warnings ??= [];
                warnings.Add(compiled.MissingRecommendedWarnings[i]);
            }
        }

        if (missingRequired is not null)
        {
            return new PolicyDecision(
                DecisionAction.Quarantine,
                policy.Metadata.Id,
                policy.Metadata.Version,
                compiled.Loaded.Hash,
                CalculateScore(candidate, missingRequired.Count, recommendedPresent),
                missingRequired,
                []);
        }

        int score = CalculateScore(candidate, 0, recommendedPresent);
        DecisionAction action = score < policy.Decision.MinimumValueScore
            ? DecisionAction.Reject
            : compiled.ConfiguredAction;

        List<string> reasons = new(4)
        {
            $"Approved semantic event type: {candidate.EventType}",
            "All required investigation fields present",
            score < policy.Decision.MinimumValueScore
                ? $"Value score {score} is below minimum {policy.Decision.MinimumValueScore}"
                : $"Value score {score} meets minimum {policy.Decision.MinimumValueScore}"
        };

        if (action == DecisionAction.Aggregate)
        {
            action = DecisionAction.Accept;
            reasons.Add("Aggregate: counted in a telemetry_aggregation_summary, not stored");
        }

        SuppressionDirective? suppression = null;
        if (action is DecisionAction.Accept or DecisionAction.RedactAndAccept && policy.Suppression is { } rule)
        {
            string[] values = new string[rule.KeyFields.Count];
            for (int i = 0; i < rule.KeyFields.Count; i++)
            {
                values[i] = EventFieldReader.GetSuppressionKeyValue(candidate, rule.KeyFields[i]);
            }

            suppression = new SuppressionDirective(rule.KeyFields, values, rule.WindowSeconds, rule.AllowPerWindow);
        }

        return new PolicyDecision(
            action,
            policy.Metadata.Id,
            policy.Metadata.Version,
            compiled.Loaded.Hash,
            score,
            reasons,
            (IReadOnlyList<string>?)warnings ?? [],
            suppression);
    }

    private static CompiledPolicy Compile(LoadedPolicy loaded)
    {
        TelemetryPolicy policy = loaded.Policy;
        PolicyMatch match = policy.Match;
        string[] recommended = policy.Requirements.RecommendedFields.ToArray();
        string[] missingWarnings = new string[recommended.Length];
        for (int i = 0; i < recommended.Length; i++)
        {
            missingWarnings[i] = $"Missing recommended field: {recommended[i]}";
        }

        return new CompiledPolicy
        {
            Loaded = loaded,
            Policy = policy,
            Categories = match.EventCategories.Count == 0 ? null : match.EventCategories.ToFrozenSet(StringComparer.Ordinal),
            Actions = match.EventActions is null ? null : match.EventActions.ToFrozenSet(StringComparer.Ordinal),
            Results = match.EventResults is null ? null : match.EventResults.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            Severities = match.EventSeverities is null ? null : match.EventSeverities.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            RequiredFields = policy.Requirements.RequiredFields.ToArray(),
            AtLeastOne = policy.Requirements.AtLeastOne.ToArray(),
            RecommendedFields = recommended,
            MissingRecommendedWarnings = missingWarnings,
            AtLeastOneLabel = $"Missing required field: one-of({string.Join(",", policy.Requirements.AtLeastOne)})",
            ConfiguredAction = ParseAction(policy.Decision.Action)
        };
    }

    private static bool Matches(CompiledPolicy compiled, SecurityEventEnvelope candidate) =>
        (compiled.Categories is null || compiled.Categories.Contains(candidate.EventCategory))
        && (compiled.Actions is null || compiled.Actions.Contains(candidate.EventAction))
        && (compiled.Results is null || compiled.Results.Contains(ResultName(candidate.EventResult)))
        && (compiled.Severities is null || compiled.Severities.Contains(SeverityName(candidate.EventSeverity)));

    private static string ResultName(EventResult result) => result switch
    {
        EventResult.Success => "success",
        EventResult.Failure => "failure",
        EventResult.Denied => "denied",
        EventResult.Unknown => "unknown",
        _ => result.ToString().ToLowerInvariant()
    };

    private static string SeverityName(EventSeverity severity) => severity switch
    {
        EventSeverity.Informational => "informational",
        EventSeverity.Low => "low",
        EventSeverity.Medium => "medium",
        EventSeverity.High => "high",
        EventSeverity.Critical => "critical",
        _ => severity.ToString().ToLowerInvariant()
    };

    private static int CalculateScore(SecurityEventEnvelope candidate, int missingRequiredCount, int recommendedPresent)
    {
        int score = 40
            + Math.Max(0, 30 - (missingRequiredCount * 15))
            + (candidate.Actor is not null ? 10 : 0)
            + (candidate.Target is not null ? 5 : 0)
            + (candidate.Source is not null ? 5 : 0)
            + (!string.IsNullOrWhiteSpace(candidate.Request?.CorrelationId) ? 10 : 0)
            + Math.Min(5, recommendedPresent);
        return Math.Min(100, score);
    }

    private static DecisionAction ParseAction(string value) =>
        PolicyLoader.TryParseAction(value, out DecisionAction action)
            ? action
            : DecisionAction.Reject;
}
