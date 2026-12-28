using System.Buffers;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Bower.Abstractions;

/// <summary>
/// Shared bounded HTTP body reading, Retry-After clamping, and custom root CA TLS validation
/// helpers used across collectors, outputs, forwarders, and functions.
/// </summary>
public static class HttpGuardHelpers
{
    private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";
    private const int MaximumCaBundleBytes = 1_048_576;

    /// <summary>Reads at most <paramref name="maximumBytes"/> from <paramref name="content"/>; returns null when exceeded.</summary>
    public static async Task<byte[]?> ReadBoundedAsync(
        HttpContent content,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (content.Headers.ContentLength > maximumBytes)
        {
            return null;
        }

        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken);
        return await ReadBoundedAsync(stream, maximumBytes, cancellationToken);
    }

    /// <summary>
    /// Drains and discards up to <paramref name="maximumBytes"/> of an unused HTTP response body
    /// so <see cref="SocketsHttpHandler"/> can return the connection to its keep-alive pool.
    /// Larger bodies are skipped so a hostile or verbose endpoint cannot stall delivery.
    /// </summary>
    public static async Task DrainBoundedAsync(
        HttpContent content,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (maximumBytes <= 0 || content.Headers.ContentLength > maximumBytes)
        {
            return;
        }

        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(Math.Min(maximumBytes, 8 * 1024));
        try
        {
            int remaining = maximumBytes;
            while (remaining > 0)
            {
                int read = await stream.ReadAsync(
                    buffer.AsMemory(0, Math.Min(buffer.Length, remaining)),
                    cancellationToken);
                if (read == 0)
                {
                    break;
                }

                remaining -= read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    /// <summary>Reads at most <paramref name="maximumBytes"/> from <paramref name="stream"/>; returns null when exceeded.</summary>
    public static async Task<byte[]?> ReadBoundedAsync(
        Stream stream,
        int maximumBytes,
        CancellationToken cancellationToken,
        int bufferSize = 16 * 1024)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentOutOfRangeException.ThrowIfNegative(maximumBytes);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(bufferSize, 0);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            using MemoryStream copy = new();
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)) > 0)
            {
                if (copy.Length + read > maximumBytes)
                {
                    return null;
                }

                copy.Write(buffer, 0, read);
            }

            return copy.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    /// <summary>
    /// Parses HTTP Retry-After (delta seconds or HTTP date); past values return null and future
    /// values are clamped to <paramref name="maximumDelay"/>.
    /// </summary>
    public static DateTimeOffset? ReadRetryAfter(
        RetryConditionHeaderValue? header,
        DateTimeOffset now,
        TimeSpan maximumDelay)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumDelay, TimeSpan.Zero);
        if (header is null)
        {
            return null;
        }

        if (header.Delta is { } delta)
        {
            if (delta <= TimeSpan.Zero)
            {
                return null;
            }

            TimeSpan bounded = delta > maximumDelay ? maximumDelay : delta;
            return AddClamped(now, bounded);
        }

        if (header.Date is { } date)
        {
            if (date <= now)
            {
                return null;
            }

            DateTimeOffset cap = AddClamped(now, maximumDelay);
            return date > cap ? cap : date;
        }

        return null;
    }

    private static DateTimeOffset AddClamped(DateTimeOffset timestamp, TimeSpan delay)
    {
        DateTimeOffset utc = timestamp.ToUniversalTime();
        TimeSpan remainingUtc = DateTimeOffset.MaxValue - utc;
        if (delay >= remainingUtc)
        {
            return DateTimeOffset.MaxValue;
        }

        TimeSpan remainingLocal = DateTime.MaxValue - timestamp.DateTime;
        return delay <= remainingLocal ? timestamp.Add(delay) : utc.Add(delay);
    }

    /// <summary>
    /// Loads a PEM CA bundle from <paramref name="path"/>; fails closed with a clear message naming
    /// <paramref name="settingName"/> if unreadable, oversized, empty, or containing non-root intermediates when
    /// <paramref name="requireSelfSignedRoots"/> is set.
    /// </summary>
    public static X509Certificate2Collection ReadCaBundle(
        string path,
        string settingName,
        bool requireSelfSignedRoots = false)
    {
        X509Certificate2Collection roots = [];
        try
        {
            string pem = ReadBoundedText(path, MaximumCaBundleBytes);
            roots.ImportFromPem(pem);
        }
        catch (Exception exception) when (exception is IOException
            or InvalidDataException
            or UnauthorizedAccessException
            or ArgumentException
            or NotSupportedException
            or CryptographicException)
        {
            DisposeCollection(roots);
        }

        if (roots.Count == 0)
        {
            throw new InvalidOperationException(
                $"{settingName} must name a readable PEM file of CA certificates.");
        }

        if (requireSelfSignedRoots
            && roots.Any(root => !root.SubjectName.RawData.AsSpan().SequenceEqual(root.IssuerName.RawData)))
        {
            DisposeCollection(roots);
            throw new InvalidOperationException(
                $"{settingName} must hold only self-signed root CA certificates, not intermediates.");
        }

        return roots;
    }

    /// <summary>Returns true when <paramref name="value"/> contains an unpaired UTF-16 surrogate.</summary>
    public static bool ContainsUnpairedSurrogate(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        for (int index = 0; index < value.Length; index++)
        {
            char character = value[index];
            if (char.IsHighSurrogate(character))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(character))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns true when <paramref name="value"/> contains a control character or an unpaired UTF-16 surrogate.</summary>
    public static bool ContainsControlOrUnpairedSurrogate(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        for (int index = 0; index < value.Length; index++)
        {
            char character = value[index];
            if (char.IsControl(character))
            {
                return true;
            }

            if (char.IsHighSurrogate(character))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(character))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Synchronously reads at most <paramref name="maximumBytes"/> from a local file without
    /// relying on a TOCTOU pre-check; returns null when the file exceeds the limit.
    /// </summary>
    public static byte[]? ReadBoundedFileBytes(string path, int maximumBytes) =>
        ReadBoundedFileBytesCore(path, maximumBytes, clearIntermediate: false);

    private static byte[]? ReadBoundedFileBytesCore(string path, int maximumBytes, bool clearIntermediate)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (ContainsControlOrUnpairedSurrogate(path))
        {
            throw new ArgumentException("File path must not contain control characters or unpaired surrogates.", nameof(path));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(maximumBytes);
        using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] buffer = new byte[(int)Math.Min((long)maximumBytes + 1, 8192)];
        using MemoryStream copy = new();
        try
        {
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (copy.Length + read > maximumBytes)
                {
                    return null;
                }

                copy.Write(buffer, 0, read);
            }

            return copy.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            if (clearIntermediate && copy.TryGetBuffer(out ArraySegment<byte> segment) && segment.Array is not null)
            {
                CryptographicOperations.ZeroMemory(segment.Array);
            }
        }
    }

    /// <summary>
    /// Synchronously reads at most <paramref name="maximumBytes"/> of UTF-8 text from a local file,
    /// stripping a leading UTF-8 BOM if present; returns null when the file exceeds the limit.
    /// </summary>
    public static string? ReadBoundedFileUtf8(string path, int maximumBytes, bool clearBuffer = false)
    {
        byte[]? bytes = ReadBoundedFileBytesCore(path, maximumBytes, clearBuffer);
        if (bytes is null)
        {
            return null;
        }

        try
        {
            ReadOnlySpan<byte> span = bytes;
            if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            {
                span = span[3..];
            }

            return System.Text.Encoding.UTF8.GetString(span);
        }
        finally
        {
            if (clearBuffer)
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    private static string ReadBoundedText(string path, int maximumBytes) =>
        ReadBoundedFileUtf8(path, maximumBytes)
        ?? throw new InvalidDataException($"PEM file exceeds {maximumBytes} bytes.");

    private static void DisposeCollection(X509Certificate2Collection collection)
    {
        foreach (X509Certificate2 certificate in collection)
        {
            certificate.Dispose();
        }

        collection.Clear();
    }

    /// <summary>
    /// Accepts what the platform accepts. Otherwise only a chain error may be retried, and
    /// only against the configured roots: a name mismatch or a missing certificate is final.
    /// </summary>
    public static bool ValidateCustomRootCertificate(
        X509Certificate? certificate,
        X509Chain? presented,
        SslPolicyErrors errors,
        X509Certificate2Collection roots)
    {
        if (errors == SslPolicyErrors.None)
        {
            return true;
        }

        if (errors != SslPolicyErrors.RemoteCertificateChainErrors || certificate is null)
        {
            return false;
        }

        using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        using X509Chain chain = new();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthenticationOid));
        if (presented is not null)
        {
            foreach (X509ChainElement element in presented.ChainElements)
            {
                chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        return chain.Build(leaf);
    }
}
