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

    public static string Create(SecurityEventEnvelope value)
    {
        ArgumentNullException.ThrowIfNull(value);
        // Length framing prevents delimiter collisions. Identity, never semantic similarity.
        string p1 = value.Collector?.Id ?? string.Empty;
        string p2 = value.Collector?.SourceAdapter ?? string.Empty;
        string p3 = value.Application?.Name ?? string.Empty;
        string p4 = value.Application?.Environment ?? string.Empty;
        string p5 = value.Application?.TenantId ?? string.Empty;
        string p6 = value.Application?.Instance ?? string.Empty;
        string p7 = value.Source?.Hostname ?? string.Empty;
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
