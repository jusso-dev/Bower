using System.Globalization;
using System.Text;

namespace Bower.Agent.Docker;

/// <summary>Container health check: the worker must have completed a pass recently.</summary>
public static class SidecarHealth
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static int Check(SidecarSettings settings, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        clock ??= TimeProvider.System;
        try
        {
            byte[]? raw = Bower.Abstractions.HttpGuardHelpers.ReadBoundedFileBytes(settings.HeartbeatPath, 128);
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
            long pollTicks = Math.Max(0, settings.PollInterval.Ticks);
            long sixPolls = pollTicks > long.MaxValue / 6 ? long.MaxValue : pollTicks * 6;
            TimeSpan allowed = TimeSpan.FromTicks(Math.Max(sixPolls, TimeSpan.FromMinutes(3).Ticks));
            return clock.GetUtcNow() - last <= allowed ? 0 : 1;
        }
        catch (Exception exception) when (exception is IOException or FormatException or DecoderFallbackException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return 1;
        }
    }
}
