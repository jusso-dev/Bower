using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Bower.Contracts;

namespace Bower.Persistence;

public static class EventIdentity
{
    private static readonly byte[] VersionPrefix = "17:bower-identity-v2"u8.ToArray();
    private static readonly byte[] EventKind = "5:event"u8.ToArray();
    private static readonly byte[] OriginalKind = "8:original"u8.ToArray();

    public static string Create(SecurityEventEnvelope value) =>
        CreateCore(value, hostnameOverride: null);

    /// <summary>
    /// Computes the event identity fingerprint while replacing an HMAC-pseudonymized
    /// <c>source.hostname</c> with a keyed digest under <paramref name="comparisonKey"/> of the
    /// pre-redaction hostname so the fingerprint and derived Service Bus <c>MessageId</c> stay
    /// stable across privacy HMAC key rotations without storing raw hostnames or colliding
    /// distinct hosts sharing an <c>eventOriginalId</c>.
    /// </summary>
    public static string CreateRotationSafe(
        SecurityEventEnvelope value,
        string? rawSourceHostname,
        ReadOnlySpan<byte> comparisonKey)
    {
        ArgumentNullException.ThrowIfNull(value);
        string? redactedHostname = value.Source?.Hostname;
        if (!comparisonKey.IsEmpty
            && !string.IsNullOrEmpty(redactedHostname)
            && ReplayContent.IsHmacPseudonym(redactedHostname)
            && !string.IsNullOrEmpty(rawSourceHostname))
        {
            byte[] mac = HMACSHA256.HashData(
                comparisonKey,
                Encoding.UTF8.GetBytes($"source.hostname\u001f{rawSourceHostname}"));
            return CreateCore(value, "hmac-cmp-v1:" + Convert.ToHexStringLower(mac));
        }

        return CreateCore(value, hostnameOverride: null);
    }

    private static string CreateCore(SecurityEventEnvelope value, string? hostnameOverride)
    {
        ArgumentNullException.ThrowIfNull(value);
        // Length framing prevents delimiter collisions. Identity, never semantic similarity.
        string p1 = value.Collector?.Id ?? string.Empty;
        string p2 = value.Collector?.SourceAdapter ?? string.Empty;
        string p3 = value.Application?.Name ?? string.Empty;
        string p4 = value.Application?.Environment ?? string.Empty;
        string p5 = value.Application?.TenantId ?? string.Empty;
        string p6 = value.Application?.Instance ?? string.Empty;
        string p7 = hostnameOverride ?? value.Source?.Hostname ?? string.Empty;
        bool hasOriginal = !string.IsNullOrEmpty(value.EventOriginalId);
        string p9 = hasOriginal ? value.EventOriginalId! : value.EventId;

        int maxBytes = VersionPrefix.Length + OriginalKind.Length + 8 * 12
            + Encoding.UTF8.GetMaxByteCount(p1.Length)
            + Encoding.UTF8.GetMaxByteCount(p2.Length)
            + Encoding.UTF8.GetMaxByteCount(p3.Length)
            + Encoding.UTF8.GetMaxByteCount(p4.Length)
            + Encoding.UTF8.GetMaxByteCount(p5.Length)
            + Encoding.UTF8.GetMaxByteCount(p6.Length)
            + Encoding.UTF8.GetMaxByteCount(p7.Length)
            + Encoding.UTF8.GetMaxByteCount(p9.Length);

        byte[]? rented = maxBytes <= 512 ? null : ArrayPool<byte>.Shared.Rent(maxBytes);
        Span<byte> buffer = rented is null ? stackalloc byte[512] : rented;
        try
        {
            int pos = 0;
            VersionPrefix.CopyTo(buffer[pos..]);
            pos += VersionPrefix.Length;

            WritePart(buffer, ref pos, p1);
            WritePart(buffer, ref pos, p2);
            WritePart(buffer, ref pos, p3);
            WritePart(buffer, ref pos, p4);
            WritePart(buffer, ref pos, p5);
            WritePart(buffer, ref pos, p6);
            WritePart(buffer, ref pos, p7);

            byte[] kind = hasOriginal ? OriginalKind : EventKind;
            kind.CopyTo(buffer[pos..]);
            pos += kind.Length;

            WritePart(buffer, ref pos, p9);

            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(buffer[..pos], hash);
            return "sha256:v2:" + Convert.ToHexStringLower(hash);
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    private static void WritePart(Span<byte> buffer, ref int pos, string part)
    {
        int byteCount = Encoding.UTF8.GetByteCount(part);
        Utf8Formatter.TryFormat(byteCount, buffer[pos..], out int written);
        pos += written;
        buffer[pos++] = (byte)':';
        if (byteCount > 0)
        {
            pos += Encoding.UTF8.GetBytes(part, buffer[pos..]);
        }
    }
}
