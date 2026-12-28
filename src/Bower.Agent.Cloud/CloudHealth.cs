using System.Globalization;
using System.Text;

namespace Bower.Agent.Cloud;

/// <summary>Container health check: every configured source must have completed a pass recently.</summary>
public static class CloudHealth
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // Long-poll (20 s) plus the maximum back-off (5 min), with margin.
    private static readonly TimeSpan Allowed = TimeSpan.FromMinutes(12);

    public static int Check(CloudAgentSettings settings, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        clock ??= TimeProvider.System;
        List<string> sources = [];
        if (settings.Aws is not null)
        {
            sources.Add("aws-sqs");
        }

        if (settings.Gcp is not null)
        {
            sources.Add("gcp-pubsub");
        }

        if (sources.Count == 0)
        {
            return 1;
        }

        foreach (string source in sources)
        {
            try
            {
                byte[]? raw = Bower.Abstractions.HttpGuardHelpers.ReadBoundedFileBytes(settings.HeartbeatPath(source), 128);
                if (raw is null)
                {
                    return 1;
                }

                ReadOnlySpan<byte> span = raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF
                    ? raw.AsSpan(3)
                    : raw;
                string value = StrictUtf8.GetString(span).Trim();
                DateTimeOffset last = DateTimeOffset.Parse(
                    value,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
                if (clock.GetUtcNow() - last > Allowed)
                {
                    return 1;
                }
            }
            catch (Exception exception) when (exception is IOException or FormatException or DecoderFallbackException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return 1;
            }
        }

        return 0;
    }
}
