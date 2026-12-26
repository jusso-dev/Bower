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
        DateTimeOffset? at = header?.Delta is { } delta ? now.Add(delta) : header?.Date;
        return at is null || at <= now ? null : at > now.Add(maximumDelay) ? now.Add(maximumDelay) : at;
    }

    /// <summary>
    /// Loads a PEM CA bundle from <paramref name="path"/>; fails closed with a clear message naming
    /// <paramref name="settingName"/> if unreadable, empty, or containing non-root intermediates when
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
            roots.ImportFromPemFile(path);
        }
        catch (Exception exception) when (exception is IOException
            or UnauthorizedAccessException
            or CryptographicException)
        {
            roots.Clear();
        }

        if (roots.Count == 0)
        {
            throw new InvalidOperationException(
                $"{settingName} must name a readable PEM file of CA certificates.");
        }

        if (requireSelfSignedRoots
            && roots.Any(root => !root.SubjectName.RawData.AsSpan().SequenceEqual(root.IssuerName.RawData)))
        {
            throw new InvalidOperationException(
                $"{settingName} must hold only self-signed root CA certificates, not intermediates.");
        }

        return roots;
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
