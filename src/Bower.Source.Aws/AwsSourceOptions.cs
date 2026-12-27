namespace Bower.Source.Aws;

public enum AwsTelemetrySourceKind
{
    CloudTrail,
    GuardDuty,
    SecurityHub,
    CloudWatchLogs
}

public sealed record AwsSourceOptions
{
    public required string SourceId { get; init; }

    public required AwsTelemetrySourceKind Kind { get; init; }

    public string? AccountId { get; init; }

    public string? Region { get; init; }

    public string Environment { get; init; } = "production";

    public string ApplicationName { get; init; } = "aws-security";

    public int MaximumRecordBytes { get; init; } = 65_536;

    public int MaximumBatchEvents { get; init; } = 1_000;

    /// <summary>
    /// Copies the original record into the <c>aws.raw</c> attribute. Raw records can hold
    /// request parameters, so this is off by default and forwarding hosts should leave it off.
    /// </summary>
    public bool IncludeRawRecord { get; init; }

    /// <summary>Stable hash of the mapping configuration, reported as the collector configuration hash.</summary>
    public string ConfigurationHash()
    {
        string material = string.Join(
            '\u001f',
            SourceId,
            Kind,
            AccountId,
            Region,
            Environment,
            ApplicationName,
            MaximumRecordBytes.ToString(System.Globalization.CultureInfo.InvariantCulture),
            MaximumBatchEvents.ToString(System.Globalization.CultureInfo.InvariantCulture),
            IncludeRawRecord);
        return Convert.ToHexString(
                System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(material)))
            .ToLowerInvariant()[..16];
    }

    public void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(SourceId);

        if (!Enum.IsDefined(Kind))
        {
            throw new ArgumentOutOfRangeException(nameof(Kind), "AWS telemetry source kind is unsupported.");
        }

        if (SourceId.Length > 128 || SourceId.Any(char.IsControl))
        {
            throw new ArgumentException("Source identifier cannot exceed 128 characters or contain control characters.");
        }

        if (string.IsNullOrWhiteSpace(Environment) || Environment.Any(char.IsControl)
            || string.IsNullOrWhiteSpace(ApplicationName) || ApplicationName.Any(char.IsControl))
        {
            throw new ArgumentException("Environment and application name are required and cannot contain control characters.");
        }

        if (MaximumRecordBytes is < 1_024 or > 1_048_576)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaximumRecordBytes),
                "Maximum record size must be between 1 KiB and 1 MiB.");
        }

        if (MaximumBatchEvents is < 1 or > 10_000)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaximumBatchEvents),
                "Batch size must be between 1 and 10,000.");
        }

        if (AccountId is not null &&
            (AccountId.Length != 12 || !AccountId.All(char.IsAsciiDigit)))
        {
            throw new ArgumentException("AWS account id must be 12 ASCII digits when provided.");
        }

        if (Region is not null
            && (string.IsNullOrWhiteSpace(Region) || Region.Length > 64 || Region.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))))
        {
            throw new ArgumentException("AWS region must be 1-64 non-whitespace, non-control characters when provided.");
        }
    }
}
