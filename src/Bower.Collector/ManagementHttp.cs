using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Bower.Abstractions;

namespace Bower.Collector;

/// <summary>
/// The management channel's HTTP handler. Without explicit settings the runtime's standard
/// proxy variables (HTTPS_PROXY, HTTP_PROXY, NO_PROXY) apply, as for every .NET HttpClient.
/// BOWER_MANAGEMENT_PROXY replaces them for this channel, with optional credentials read
/// from a file. BOWER_MANAGEMENT_CA_BUNDLE adds roots (for example a TLS-inspection proxy
/// CA) to the system roots: certificate and host name verification is never disabled.
/// Credentials are held in memory only and never logged.
/// </summary>
public static class ManagementHttp
{
    public const int MaximumProxyPasswordBytes = 4096;

    public static SocketsHttpHandler CreateHandler(CollectorSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        SocketsHttpHandler handler = new()
        {
            // Never route cleartext or loopback management traffic (and enrolment/assertion tokens)
            // through environment HTTP_PROXY/HTTPS_PROXY unless BOWER_MANAGEMENT_PROXY is explicit.
            UseProxy = settings.ManagementEndpoint is null
                || (string.Equals(settings.ManagementEndpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                    && !settings.ManagementEndpoint.IsLoopback),
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        try
        {
            if (settings.ManagementProxy is not null)
            {
                WebProxy proxy = new(settings.ManagementProxy);
                if (settings.ManagementProxyUsername is not null)
                {
                    proxy.Credentials = new NetworkCredential(
                        settings.ManagementProxyUsername,
                        ReadPassword(settings.ManagementProxyPasswordFile!));
                }

                handler.Proxy = proxy;
                handler.UseProxy = true;
            }

            if (settings.ManagementCaBundle is not null)
            {
                X509Certificate2Collection roots = ReadCaBundle(settings.ManagementCaBundle);
                handler.SslOptions.RemoteCertificateValidationCallback =
                    (_, certificate, chain, errors) => Validate(certificate, chain, errors, roots);
            }

            return handler;
        }
        catch
        {
            handler.Dispose();
            throw;
        }
    }

    internal static bool Validate(
        X509Certificate? certificate,
        X509Chain? presented,
        SslPolicyErrors errors,
        X509Certificate2Collection roots) =>
        HttpGuardHelpers.ValidateCustomRootCertificate(certificate, presented, errors, roots);

    public static X509Certificate2Collection ReadCaBundle(string path) =>
        HttpGuardHelpers.ReadCaBundle(path, "BOWER_MANAGEMENT_CA_BUNDLE");

    private static string ReadPassword(string path)
    {
        try
        {
            // A trailing newline from `echo` or a secret mount is not part of the password.
            string? text = CollectorSettings.ReadBoundedFileStrictUtf8(path, MaximumProxyPasswordBytes, clearBuffer: true);
            if (text is null)
            {
                throw new InvalidOperationException(
                    $"BOWER_MANAGEMENT_PROXY_PASSWORD_FILE must be at most {MaximumProxyPasswordBytes} bytes.");
            }

            string password = text.TrimEnd('\r', '\n');
            if (password.Any(char.IsControl))
            {
                throw new InvalidOperationException(
                    "BOWER_MANAGEMENT_PROXY_PASSWORD_FILE must not contain control characters.");
            }

            return password;
        }
        catch (DecoderFallbackException)
        {
            throw new InvalidOperationException("BOWER_MANAGEMENT_PROXY_PASSWORD_FILE must be valid UTF-8.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new InvalidOperationException("BOWER_MANAGEMENT_PROXY_PASSWORD_FILE must name a readable file.");
        }
    }
}
