using System.Buffers;
using System.Text.RegularExpressions;
using Bower.Redaction.Privacy;

namespace Bower.Redaction.Detectors.Secrets;

public sealed partial class AwsSecretDetector : RegexDetectorBase
{
    private static readonly SearchValues<string> Prefilter = SearchValues.Create(
        ["akia", "asia", "secret", "aws_session_token"],
        StringComparison.OrdinalIgnoreCase);

    public override string Id => DetectorIds.Aws;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => AwsRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 16 || !text.ContainsAny(Prefilter))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    protected override string? SubKind(ReadOnlySpan<char> matched)
    {
        if (matched.StartsWith("AKIA", StringComparison.OrdinalIgnoreCase) ||
            matched.StartsWith("ASIA", StringComparison.OrdinalIgnoreCase))
        {
            return "access-key-id";
        }

        if (matched.Contains("ASIA", StringComparison.OrdinalIgnoreCase) ||
            matched.Contains("session", StringComparison.OrdinalIgnoreCase))
        {
            return "session-token";
        }

        return "secret-access-key";
    }

    [GeneratedRegex(
        @"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|(?:aws)?_?secret_?(?:access)?_?key\s*[:=]\s*\S+|aws_session_token\s*[:=]\s*\S+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AwsRegex();
}

public sealed partial class AzureSecretDetector : RegexDetectorBase
{
    private static readonly SearchValues<string> Prefilter = SearchValues.Create(
        ["DefaultEndpointsProtocol=", "AccountKey=", "SharedAccessSignature=", "sv="],
        StringComparison.OrdinalIgnoreCase);

    public override string Id => DetectorIds.Azure;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => AzureRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 16 || !text.Contains('=') || !text.ContainsAny(Prefilter))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{20,}|sv=\d{4}-\d{2}-\d{2}[^;\s]*sig=[A-Za-z0-9%]+|SharedAccessSignature=[^\s;]+|AccountKey=[A-Za-z0-9+/=]{40,}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex AzureRegex();
}

public sealed partial class EntraTokenDetector : RegexDetectorBase
{
    private static readonly SearchValues<string> Prefilter = SearchValues.Create(
        ["eyj", "device_code"],
        StringComparison.OrdinalIgnoreCase);

    public override string Id => DetectorIds.Entra;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => EntraRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 22 || !text.ContainsAny(Prefilter))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"\b(?:eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b|device_code\s*[:=]\s*[A-Za-z0-9\-_]{10,}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EntraRegex();
}

public sealed partial class GcpSecretDetector : RegexDetectorBase
{
    private static readonly SearchValues<string> Prefilter = SearchValues.Create(
        ["service_account", "private_key", "AIza", "ya29."],
        StringComparison.Ordinal);

    public override string Id => DetectorIds.Gcp;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => GcpRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 6 || !text.ContainsAny(Prefilter))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"""type""\s*:\s*""service_account""|""private_key""\s*:\s*""-----BEGIN|AIza[0-9A-Za-z\-_]{35}|ya29\.[0-9A-Za-z\-_]+",
        RegexOptions.CultureInvariant)]
    private static partial Regex GcpRegex();
}

public sealed partial class JwtDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Jwt;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => JwtRegex();
    protected override bool RequiresValidation => true;

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 7 || !text.Contains("eyJ", StringComparison.Ordinal))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    protected override bool Validate(ReadOnlySpan<char> matched)
    {
        int first = matched.IndexOf('.');
        if (first <= 0)
        {
            return false;
        }

        int second = matched[(first + 1)..].IndexOf('.');
        if (second <= 0)
        {
            return false;
        }

        int secondAbs = first + 1 + second;
        if (secondAbs >= matched.Length - 1)
        {
            return false;
        }

        return matched.StartsWith("eyJ", StringComparison.Ordinal);
    }

    [GeneratedRegex(
        @"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex JwtRegex();
}

public sealed partial class OAuthTokenDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.OAuth;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => OAuthRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 10 || !text.Contains("_token", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"\b(?:access_token|refresh_token|id_token)\s*[:=]\s*[A-Za-z0-9\-._~+/]+=*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OAuthRegex();
}

/// <summary>
/// Provider API key patterns. New providers are registered without changing the engine.
/// </summary>
public sealed partial class ApiKeyDetector : ISensitiveDetector
{
    public string Id => DetectorIds.ApiKey;
    public string Category => DetectorCategories.Secrets;

    // Single SIMD pre-filter covering every literal prefix across all 14 compiled patterns.
    // Patterns that require context (Datadog/PagerDuty) also require one of ContextMarkers.
    private static readonly SearchValues<string> ExactMarkers = SearchValues.Create(
        [
            "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "xox",
            "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_",
            "SK", "cfx", "v1.0-", "ATATT3", "00", "mongodb", "snowflakecomputing.com"
        ],
        StringComparison.Ordinal);

    private static readonly SearchValues<string> ContextMarkers = SearchValues.Create(
        ["pagerduty", "datadog", "api_key", "apikey"],
        StringComparison.OrdinalIgnoreCase);

    private static readonly (string Provider, Regex Regex)[] Compiled =
    [
        ("OpenAI", OpenAIRegex()),
        ("Anthropic", AnthropicRegex()),
        ("GitHub", GitHubRegex()),
        ("GitLab", GitLabRegex()),
        ("Slack", SlackRegex()),
        ("Stripe", StripeRegex()),
        ("Twilio", TwilioRegex()),
        ("Cloudflare", CloudflareRegex()),
        ("Atlassian", AtlassianRegex()),
        ("Datadog", DatadogRegex()),
        ("PagerDuty", PagerDutyRegex()),
        ("Okta", OktaRegex()),
        ("MongoDB", MongoDBRegex()),
        ("Snowflake", SnowflakeRegex())
    ];

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 12)
        {
            return;
        }

        bool hasExact = text.ContainsAny(ExactMarkers);
        bool hasContext = text.ContainsAny(ContextMarkers);
        if (!hasExact && !hasContext)
        {
            return;
        }

        foreach ((string provider, Regex regex) in Compiled)
        {
            if (provider is "PagerDuty" or "Datadog")
            {
                if (!hasContext || (
                    !text.Contains(provider, StringComparison.OrdinalIgnoreCase) &&
                    !text.Contains("api_key", StringComparison.OrdinalIgnoreCase) &&
                    !text.Contains("apikey", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }
            }
            else if (!hasExact)
            {
                continue;
            }

            foreach (ValueMatch match in regex.EnumerateMatches(text))
            {
                matches.Add(new DetectionMatch(
                    Id,
                    Category,
                    match.Index,
                    match.Length,
                    Validated: false,
                    SubKind: provider));
            }
        }
    }

    [GeneratedRegex(@"\bsk-[A-Za-z0-9]{20,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex OpenAIRegex();

    [GeneratedRegex(@"\bsk-ant-[A-Za-z0-9\-_]{20,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex AnthropicRegex();

    [GeneratedRegex(@"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex GitHubRegex();

    [GeneratedRegex(@"\bglpat-[A-Za-z0-9\-_]{20,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex GitLabRegex();

    [GeneratedRegex(@"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex SlackRegex();

    [GeneratedRegex(@"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{20,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex StripeRegex();

    [GeneratedRegex(@"\bSK[0-9a-fA-F]{32}\b", RegexOptions.CultureInvariant)]
    private static partial Regex TwilioRegex();

    [GeneratedRegex(@"\b(?:cfx|v1\.0-)[A-Za-z0-9_\-]{20,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex CloudflareRegex();

    [GeneratedRegex(@"\bATATT3[A-Za-z0-9=_\-]{20,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex AtlassianRegex();

    [GeneratedRegex(@"\b(?:[a-f0-9]{32}|ddog_api_key)\b", RegexOptions.CultureInvariant)]
    private static partial Regex DatadogRegex();

    [GeneratedRegex(@"\b[a-f0-9]{32}\b", RegexOptions.CultureInvariant)]
    private static partial Regex PagerDutyRegex();

    [GeneratedRegex(@"\b00[A-Za-z0-9_\-]{40,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex OktaRegex();

    [GeneratedRegex(@"\bmongodb(?:\+srv)?:\/\/[^\s]+\b", RegexOptions.CultureInvariant)]
    private static partial Regex MongoDBRegex();

    [GeneratedRegex(@"\b[A-Za-z0-9]{8,}-[A-Za-z0-9]{4,}\.[A-Za-z0-9]+\.snowflakecomputing\.com\b", RegexOptions.CultureInvariant)]
    private static partial Regex SnowflakeRegex();
}

public sealed partial class KubernetesSecretDetector : RegexDetectorBase
{
    private static readonly SearchValues<string> Prefilter = SearchValues.Create(
        ["eyj", "kubeconfig", "kind:"],
        StringComparison.OrdinalIgnoreCase);

    public override string Id => DetectorIds.Kubernetes;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => K8sRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 7 || !text.ContainsAny(Prefilter))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b|kubeconfig|kind:\s*Config[\s\S]{0,80}users:|Bearer\s+eyJ[A-Za-z0-9_-]+\.",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex K8sRegex();
}

public sealed partial class DockerCredentialDetector : RegexDetectorBase
{
    private static readonly SearchValues<string> Prefilter = SearchValues.Create(
        ["docker", "auths", "\"auth\"", "registry"],
        StringComparison.OrdinalIgnoreCase);

    public override string Id => DetectorIds.Docker;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => DockerRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 6 || !text.ContainsAny(Prefilter))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"(?:\bdocker\s+login\b|\bauths\s*\{|""auth""\s*:\s*""[A-Za-z0-9+/=]{20,}"")|registry[^\n]{0,40}password\s*[:=]\s*\S+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DockerRegex();
}

public sealed partial class DatabaseCredentialDetector : RegexDetectorBase
{
    private static readonly SearchValues<string> Prefilter = SearchValues.Create(
        ["://", "password=", "pwd="],
        StringComparison.OrdinalIgnoreCase);

    public override string Id => DetectorIds.Database;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => DbRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 9 || !text.ContainsAny(Prefilter))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"(?:Server|Data Source|Host)=[^;]+;.*(?:Password|Pwd)=[^;]+|jdbc:[a-z0-9]+:\/\/[^\s]+|postgres(?:ql)?:\/\/[^\s]+|mysql:\/\/[^\s]+|mongodb(?:\+srv)?:\/\/[^\s]+|Driver=\{[^}]+\}.*Pwd=",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex DbRegex();
}

public sealed partial class EnvironmentVariableSecretDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.EnvVar;
    public override string Category => DetectorCategories.Secrets;
    protected override Regex Pattern => EnvRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 7 || !text.Contains('='))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(
        @"\b(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|CLIENT_SECRET|ACCESS_KEY|AUTH_TOKEN)\s*=\s*\S+",
        RegexOptions.CultureInvariant)]
    private static partial Regex EnvRegex();
}
