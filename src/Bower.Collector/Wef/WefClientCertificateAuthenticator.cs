using System.Security.Cryptography.X509Certificates;
using Bower.Abstractions;
using Bower.Collector.Relay;
using Bower.Source.WindowsEventLog;

namespace Bower.Collector.Wef;

/// <summary>
/// Mutual TLS client certificate validation and machine identity extraction for the native
/// Windows Event Forwarding listener (<c>BOWER_WEF_CLIENT_CA_BUNDLE</c>).
/// <para>
/// Every presented certificate must chain to a CA certificate in the configured PEM bundle,
/// be within its validity period, permit Client Authentication (EKU 1.3.6.1.5.5.7.3.2 when
/// EKU is present), not be a CA certificate itself, and carry a valid non-wildcard machine
/// identity in a DNS Subject Alternative Name or Subject Common Name.
/// </para>
/// </summary>
public sealed class WefClientCertificateAuthenticator : IDisposable
{
    private const string SettingName = "BOWER_WEF_CLIENT_CA_BUNDLE";
    private readonly X509Certificate2Collection trustedRoots;
    private readonly Lock gate = new();
    private bool disposed;

    private WefClientCertificateAuthenticator(X509Certificate2Collection trustedRoots) =>
        this.trustedRoots = trustedRoots;

    public int TrustedRootCount => trustedRoots.Count;

    public static WefClientCertificateAuthenticator Load(string caBundlePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(caBundlePath);
        X509Certificate2Collection roots = HttpGuardHelpers.ReadCaBundle(caBundlePath, SettingName);
        if (roots.Count == 0)
        {
            throw new InvalidOperationException($"{SettingName} must contain at least one PEM CA certificate.");
        }

        return new WefClientCertificateAuthenticator(roots);
    }

    /// <summary>
    /// Validates the presented client certificate against the configured CA bundle and returns
    /// the authenticated machine identity, or <c>null</c> if rejected.
    /// </summary>
    public string? ValidateAndIdentify(X509Certificate2? certificate, DateTimeOffset now)
    {
        if (certificate is null || Volatile.Read(ref disposed))
        {
            return null;
        }

        if (!RelayCertificates.IsUsableClientCertificate(certificate, now))
        {
            return null;
        }

        // Refuse CA certificates presented as forwarder client identities.
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is X509BasicConstraintsExtension constraints && constraints.CertificateAuthority)
            {
                return null;
            }
        }

        string? machineId = ExtractMachineId(certificate);
        if (machineId is null)
        {
            return null;
        }

        lock (gate)
        {
            if (disposed)
            {
                return null;
            }

            using X509Chain chain = new();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(trustedRoots);
            chain.ChainPolicy.ExtraStore.AddRange(trustedRoots);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationTime = now.UtcDateTime;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

            if (!chain.Build(certificate) || chain.ChainStatus.Length > 0)
            {
                return null;
            }
        }

        return machineId;
    }

    internal static string? ExtractMachineId(X509Certificate2 certificate)
    {
        string? firstSafeDnsSan = null;
        bool sawDnsSan = false;
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is X509SubjectAlternativeNameExtension san)
            {
                foreach (string dnsName in san.EnumerateDnsNames())
                {
                    sawDnsSan = true;
                    string candidate = dnsName.Trim();
                    if (!IsSafeMachineId(candidate))
                    {
                        // Fail closed: a wildcard or malformed DNS SAN disqualifies the
                        // certificate even when another DNS SAN on the same cert is valid.
                        return null;
                    }

                    firstSafeDnsSan ??= candidate;
                }
            }
        }

        // If DNS SANs are present on the certificate, never bypass them via CN.
        if (sawDnsSan)
        {
            return firstSafeDnsSan;
        }

        string simpleName = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false).Trim();
        return IsSafeMachineId(simpleName) ? simpleName : null;
    }

    internal static bool IsSafeMachineId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)
            || value.Length > WefSoapLimits.MaximumMachineNameLength
            || value[0] is '.' or '-'
            || value[^1] is '.' or '-'
            || value.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char ch in value)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed)
            {
                return;
            }

            disposed = true;
            foreach (X509Certificate2 root in trustedRoots)
            {
                root.Dispose();
            }

            trustedRoots.Clear();
        }
    }
}
