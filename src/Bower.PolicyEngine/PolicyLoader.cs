using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.PolicyEngine.Yaml;
using YamlDotNet.Core;

namespace Bower.PolicyEngine;

public static class PolicyLoader
{
    private const int MaximumPolicyBytes = 1_048_576;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static IReadOnlyList<LoadedPolicy> LoadDirectory(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(directory))
        {
            throw new ArgumentException("Policy directory path must not contain control characters or unpaired surrogates.", nameof(directory));
        }

        if (!Directory.Exists(directory))
        {
            throw new DirectoryNotFoundException($"Policy directory does not exist: {directory}");
        }

        return Directory
            .EnumerateFiles(directory, "*.yaml", SearchOption.TopDirectoryOnly)
            .Order(StringComparer.Ordinal)
            .Select(LoadFile)
            .ToArray();
    }

    public static LoadedPolicy LoadFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(path))
        {
            throw new ArgumentException("Policy file path must not contain control characters or unpaired surrogates.", nameof(path));
        }

        byte[]? bytes;
        try
        {
            bytes = HttpGuardHelpers.ReadBoundedFileBytes(path, MaximumPolicyBytes + 3);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new FileNotFoundException("Policy file does not exist.", path, exception);
        }

        if (bytes is null)
        {
            throw new InvalidDataException("Policy exceeds maximum size.");
        }

        ReadOnlySpan<byte> span = bytes;
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            span = span[3..];
        }

        if (span.Length > MaximumPolicyBytes)
        {
            throw new InvalidDataException("Policy exceeds maximum size.");
        }

        string yaml;
        try
        {
            yaml = StrictUtf8.GetString(span);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException($"Policy '{Path.GetFileName(path)}' is not valid UTF-8.", exception);
        }

        return LoadYaml(yaml, path);
    }

    /// <summary>Loads a policy from YAML text (used for signed packs).</summary>
    public static LoadedPolicy LoadYaml(string yaml, string sourceName)
    {
        ArgumentNullException.ThrowIfNull(yaml);
        if (yaml.StartsWith('\uFEFF'))
        {
            yaml = yaml[1..];
        }

        if (HttpGuardHelpers.ContainsUnpairedSurrogate(yaml))
        {
            throw new InvalidDataException($"Policy '{Path.GetFileName(sourceName ?? string.Empty)}' contains an unpaired UTF-16 surrogate.");
        }

        if (Encoding.UTF8.GetByteCount(yaml) > MaximumPolicyBytes)
        {
            throw new InvalidDataException("Policy exceeds maximum size.");
        }

        string path = sourceName;
        // Strict: an unknown or misspelt key (for example "requirments") must fail the load
        // rather than silently drop the requirements it was meant to carry.
        TelemetryPolicy policy;
        try
        {
            policy = PolicyYamlReader.Read(yaml)
                ?? throw new InvalidDataException("Policy is empty.");
        }
        catch (YamlException exception)
        {
            throw new InvalidDataException(
                $"Policy '{Path.GetFileName(path)}' is invalid at line {exception.Start.Line}: {exception.Message}",
                exception);
        }

        Validate(policy);
        string canonicalJson = JsonSerializer.Serialize(policy, PolicyHashJsonContext.Default.TelemetryPolicy);
        string hash = $"sha256:{Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson)))}";
        return new LoadedPolicy(policy, hash, path);
    }

    private static void Validate(TelemetryPolicy policy)
    {
        if (!string.Equals(policy.ApiVersion, "bower.security/v1", StringComparison.Ordinal)
            || !string.Equals(policy.Kind, "TelemetryPolicy", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Unsupported policy apiVersion or kind.");
        }

        // YAML can leave any section, list or list item null (missing key, `~`, `- ~`).
        // The evaluator dereferences all of them, so they are rejected here rather than
        // failing every evaluation later.
        if (policy.Metadata is null
            || string.IsNullOrWhiteSpace(policy.Metadata.Id)
            || string.IsNullOrWhiteSpace(policy.Metadata.Version))
        {
            throw new InvalidDataException("Policy metadata id and version are required.");
        }

        if (policy.Metadata.Id.Length > 256
            || policy.Metadata.Version.Length > 128
            || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(policy.Metadata.Id)
            || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(policy.Metadata.Version)
            || (policy.Metadata.Name is not null && HttpGuardHelpers.ContainsUnpairedSurrogate(policy.Metadata.Name))
            || (policy.Metadata.Owner is not null && HttpGuardHelpers.ContainsUnpairedSurrogate(policy.Metadata.Owner))
            || (policy.Routing?.Profile is not null && HttpGuardHelpers.ContainsUnpairedSurrogate(policy.Routing.Profile))
            || (policy.Routing?.Destination is not null && HttpGuardHelpers.ContainsUnpairedSurrogate(policy.Routing.Destination)))
        {
            throw new InvalidDataException("Policy metadata and routing fields must not contain control characters, unpaired surrogates, or exceed length bounds.");
        }

        // Default deny: a policy must name the exact event types it approves. A
        // category-only match would accept any new or unknown type in that category.
        if (policy.Match?.EventTypes is not { Count: > 0 } eventTypes
            || eventTypes.Any(string.IsNullOrWhiteSpace))
        {
            throw new InvalidDataException("Policy match must list at least one eventType.");
        }

        if (eventTypes.Count > 256 || eventTypes.Any(value => value.Length > 256 || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(value)))
        {
            throw new InvalidDataException("Policy match eventTypes must contain at most 256 values of at most 256 characters.");
        }

        if (policy.Decision is null)
        {
            throw new InvalidDataException("Policy decision section is required.");
        }

        if (!TryParseAction(policy.Decision.Action, out _))
        {
            throw new InvalidDataException($"Unsupported policy action: {SanitizeForMessage(policy.Decision.Action)}");
        }

        if (policy.Decision.MinimumValueScore is < 0 or > 100)
        {
            throw new InvalidDataException("minimumValueScore must be between 0 and 100.");
        }

        if (policy.Match.EventCategories is null
            || policy.Match.EventCategories.Any(string.IsNullOrWhiteSpace))
        {
            throw new InvalidDataException(
                "Policy match eventCategories must be a list of non-blank values.");
        }

        if (policy.Match.EventCategories.Count > 256 || policy.Match.EventCategories.Any(value => value.Length > 256 || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(value)))
        {
            throw new InvalidDataException(
                "Policy match eventCategories must contain at most 256 values of at most 256 characters.");
        }

        if (policy.Requirements is null)
        {
            throw new InvalidDataException("Policy requirements section is required.");
        }

        ValidatePredicate(policy.Match.EventActions, "eventActions");
        ValidatePredicate(policy.Match.EventResults, "eventResults", ["unknown", "success", "failure", "denied"]);
        ValidatePredicate(policy.Match.EventSeverities, "eventSeverities", ["informational", "low", "medium", "high", "critical"]);

        // A null or blank path can never be present: as a required field it would quarantine
        // every matching event with "Missing required field: ".
        ValidateFieldPaths(policy.Requirements.RequiredFields, "requiredFields");
        ValidateFieldPaths(policy.Requirements.AtLeastOne, "atLeastOne");
        ValidateFieldPaths(policy.Requirements.RecommendedFields, "recommendedFields");

        if (policy.Suppression is { } suppression)
        {
            ValidateSuppression(policy, suppression);
        }
        else if (TryParseAction(policy.Decision.Action, out DecisionAction configured) && configured == DecisionAction.Aggregate)
        {
            throw new InvalidDataException(
                "An aggregate policy needs a suppression section: its keyFields and windowSeconds define the counts.");
        }
    }

    public const int MaximumSuppressionKeyFields = 5;

    private static void ValidateSuppression(TelemetryPolicy policy, PolicySuppression suppression)
    {
        if (policy.Decision.NeverSample)
        {
            throw new InvalidDataException("A neverSample policy cannot define suppression.");
        }

        if (!TryParseAction(policy.Decision.Action, out DecisionAction action)
            || action is not (DecisionAction.Accept or DecisionAction.RedactAndAccept or DecisionAction.Aggregate))
        {
            throw new InvalidDataException("Suppression applies only to accept, redact-and-accept or aggregate policies.");
        }

        if (policy.Match.EventTypes.Contains(SecurityEventTypes.TelemetryAggregationSummary))
        {
            throw new InvalidDataException("Suppression summaries cannot themselves be suppressed.");
        }

        if (suppression.KeyFields is not { Count: >= 1 and <= MaximumSuppressionKeyFields } keyFields
            || keyFields.Distinct(StringComparer.Ordinal).Count() != keyFields.Count
            || keyFields.Any(path => !EventFieldReader.IsSuppressionKey(path)))
        {
            throw new InvalidDataException(
                $"Policy suppression keyFields must list 1–{MaximumSuppressionKeyFields} distinct string field paths.");
        }

        if (suppression.WindowSeconds is < 1 or > 86_400)
        {
            throw new InvalidDataException("Policy suppression windowSeconds must be between 1 and 86400.");
        }

        // Aggregate stores no individual event: every match is counted. allowPerWindow is
        // meaningless there, so it must be 0 or omitted (0).
        if (action == DecisionAction.Aggregate)
        {
            if (suppression.AllowPerWindow != 0)
            {
                throw new InvalidDataException("An aggregate policy stores no individual events: omit allowPerWindow or set it to 0.");
            }
        }
        else if (suppression.AllowPerWindow is < 1 or > 100_000)
        {
            throw new InvalidDataException("Policy suppression allowPerWindow must be between 1 and 100000.");
        }
    }

    /// <summary>
    /// A set that suppresses must also accept the summary event, so suppressed counts are
    /// always delivered. Checked when a bundle is assembled from directories and packs.
    /// </summary>
    public static void ValidateSet(IReadOnlyCollection<LoadedPolicy> policies)
    {
        ArgumentNullException.ThrowIfNull(policies);
        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (LoadedPolicy item in policies)
        {
            if (item is null || item.Policy is null || item.Policy.Metadata is null)
            {
                throw new ArgumentException("Policy set must not contain null policies.", nameof(policies));
            }

            string id = item.Policy.Metadata.Id;
            if (!ids.Add(id))
            {
                throw new InvalidDataException($"Policy id '{id}' is defined more than once.");
            }
        }

        if (!policies.Any(item => item.Policy.Suppression is not null))
        {
            return;
        }

        bool summaryAccepted = policies.Any(item =>
            item.Policy.Match.EventTypes.Contains(SecurityEventTypes.TelemetryAggregationSummary)
            && TryParseAction(item.Policy.Decision.Action, out DecisionAction action)
            && action is DecisionAction.Accept or DecisionAction.RedactAndAccept);
        if (!summaryAccepted)
        {
            throw new InvalidDataException(
                $"Policies define suppression but none accepts '{SecurityEventTypes.TelemetryAggregationSummary}'.");
        }
    }

    private static void ValidatePredicate(List<string>? values, string name, string[]? allowed = null)
    {
        if (values is not null && (values.Count is 0 or > 256
            || values.Any(value => string.IsNullOrWhiteSpace(value) || value.Length > 256 || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(value)
                || allowed is not null && !allowed.Contains(value, StringComparer.Ordinal))))
        {
            throw new InvalidDataException($"Policy match {name} must contain 1–256 approved non-blank values.");
        }
    }

    private static void ValidateFieldPaths(List<string>? paths, string name)
    {
        if (paths is null || paths.Any(string.IsNullOrWhiteSpace))
        {
            throw new InvalidDataException(
                $"Policy requirements {name} must be a list of non-blank field paths.");
        }

        if (paths.Count > 256 || paths.Any(value => value.Length > 256 || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(value)))
        {
            throw new InvalidDataException(
                $"Policy requirements {name} must contain at most 256 paths of at most 256 characters.");
        }
    }

    private static string SanitizeForMessage(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        const int maxLength = 64;
        StringBuilder builder = new(Math.Min(value.Length, maxLength));
        for (int index = 0; index < value.Length && builder.Length < maxLength; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    if (builder.Length + 2 > maxLength)
                    {
                        break;
                    }

                    builder.Append(current);
                    builder.Append(value[index + 1]);
                    index++;
                }
                else
                {
                    builder.Append('?');
                }

                continue;
            }

            if (char.IsLowSurrogate(current) || char.IsControl(current))
            {
                builder.Append('?');
                continue;
            }

            builder.Append(current);
        }

        if (value.Length > maxLength)
        {
            builder.Append("...");
        }

        return builder.ToString();
    }

    /// <summary>Parses a named action. Numeric values are rejected.</summary>
    internal static bool TryParseAction(string? value, out DecisionAction action)
    {
        action = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        string normalized = value.Replace("-", string.Empty, StringComparison.Ordinal);
        string? name = Enum.GetNames<DecisionAction>()
            .FirstOrDefault(item => string.Equals(item, normalized, StringComparison.OrdinalIgnoreCase));
        return name is not null && Enum.TryParse(name, out action);
    }
}

public sealed record LoadedPolicy(TelemetryPolicy Policy, string Hash, string SourcePath);
