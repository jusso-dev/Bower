using Bower.Contracts;

namespace Bower.Forwarding;

/// <summary>
/// The <c>X-Bower-Origin</c> request header: where a forwarded event came from, reported by a
/// producer the operator trusts (<c>BOWER_ORIGIN_PRODUCERS</c>), never read from the event
/// itself (#228, #253). Format: <c>cloudwatch-logs; logGroup=&lt;group&gt;; logStream=&lt;stream&gt;</c>,
/// each value percent-encoded. Anything else, or any header from an untrusted producer, is
/// ignored: the event is still accepted, just without an origin.
/// </summary>
public static class OriginHeader
{
    public const string Name = "X-Bower-Origin";

    public const string CloudWatchLogs = "cloudwatch-logs";

    /// <summary>CloudWatch Logs limits: log group names 512 characters, stream names 512.</summary>
    public const int MaximumValueLength = 512;

    /// <summary>Maximum encoded length of a valid <c>X-Bower-Origin</c> header value.</summary>
    public const int MaximumHeaderLength = 2 * MaximumValueLength * 3 + 64;

    /// <summary>The header value for a CloudWatch Logs log group and stream.</summary>
    public static string Format(string logGroup, string logStream)
    {
        ArgumentException.ThrowIfNullOrEmpty(logGroup);
        ArgumentException.ThrowIfNullOrEmpty(logStream);
        if (!TryFormat(logGroup, logStream, out string? formatted))
        {
            throw new ArgumentException(
                $"CloudWatch Logs origin values must be 1 to {MaximumValueLength} valid characters without control characters or unpaired surrogates.");
        }

        return formatted;
    }

    /// <summary>Formats a CloudWatch Logs origin header value when both components are valid, otherwise false.</summary>
    public static bool TryFormat(
        string? logGroup,
        string? logStream,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? header)
    {
        if (!IsValidComponent(logGroup) || !IsValidComponent(logStream))
        {
            header = null;
            return false;
        }

        header = $"{CloudWatchLogs}; logGroup={Uri.EscapeDataString(logGroup!)}; logStream={Uri.EscapeDataString(logStream!)}";
        return true;
    }

    private static bool IsValidComponent(string? value) =>
        value is { Length: >= 1 and <= MaximumValueLength }
        && !value.Any(char.IsControl)
        && !ContainsUnpairedSurrogate(value);

    /// <summary>The origin from a trusted producer's header, or null.</summary>
    public static EventOrigin? Read(string? value, string producer, IReadOnlyList<string> trustedProducers)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaximumHeaderLength
            || value.Any(char.IsControl)
            || !trustedProducers.Contains(producer, StringComparer.Ordinal))
        {
            return null;
        }

        string[] parts = value.Split(';', StringSplitOptions.TrimEntries);
        if (parts.Length != 3 || parts[0] != CloudWatchLogs)
        {
            return null;
        }

        string? group = Field(parts[1], "logGroup");
        string? stream = Field(parts[2], "logStream");
        return group is null || stream is null
            ? null
            : new EventOrigin { Kind = CloudWatchLogs, LogGroup = group, LogStream = stream };
    }

    private static string? Field(string part, string name)
    {
        if (!part.StartsWith(name + "=", StringComparison.Ordinal))
        {
            return null;
        }

        string decoded;
        try
        {
            decoded = Uri.UnescapeDataString(part[(name.Length + 1)..]);
        }
        catch (UriFormatException)
        {
            return null;
        }

        // No control characters or unpaired UTF-16 surrogates, bounded as CloudWatch bounds them.
        return decoded.Length is < 1 or > MaximumValueLength
            || decoded.Any(char.IsControl)
            || ContainsUnpairedSurrogate(decoded)
                ? null
                : decoded;
    }

    private static bool ContainsUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(current))
            {
                return true;
            }
        }

        return false;
    }
}
