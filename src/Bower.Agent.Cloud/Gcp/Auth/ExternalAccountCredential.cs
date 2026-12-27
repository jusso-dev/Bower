using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Bower.Agent.Cloud.Gcp.Auth;

/// <summary>
/// Workload Identity Federation (<c>external_account</c>, AIP-4117): read a subject token
/// from a file, a local URL or a SigV4-signed AWS GetCallerIdentity request, exchange it at
/// Google STS (RFC 8693) and optionally impersonate a service account through IAM Credentials
/// <c>generateAccessToken</c>. Executable-sourced and X.509 credential sources are refused.
/// </summary>
internal sealed partial class ExternalAccountCredential : IGoogleCredential
{
    public const string TokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange";
    public const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";
    public const string AwsTokenType = "urn:ietf:params:aws:token-type:aws4_request";

    private const int DefaultLifetimeSeconds = 3600;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Subject token types Google STS accepts for file and URL sources.</summary>
    private static readonly HashSet<string> OidcSamlTokenTypes = new(StringComparer.Ordinal)
    {
        "urn:ietf:params:oauth:token-type:jwt",
        "urn:ietf:params:oauth:token-type:id_token",
        "urn:ietf:params:oauth:token-type:saml2",
        AccessTokenType
    };

    private readonly GoogleAuthHttp http;
    private readonly Func<string, string?> environment;
    private readonly TimeProvider time;
    private readonly IReadOnlyList<string> scopes;
    private readonly string audience;
    private readonly string subjectTokenType;
    private readonly Uri tokenUrl;
    private readonly Uri? impersonationUrl;
    private readonly int lifetimeSeconds;
    private readonly string? clientId;
    private readonly string? clientSecret;
    private readonly string? workforceUserProject;
    private readonly Func<CancellationToken, Task<string>> subjectToken;

    public ExternalAccountCredential(
        GoogleCredentialFile file,
        IReadOnlyList<string> scopes,
        GoogleAuthHttp http,
        Func<string, string?> environment,
        TimeProvider time)
    {
        this.http = http;
        this.environment = environment;
        this.time = time;
        this.scopes = scopes;
        string universe = GoogleOAuth.UniverseDomain(file, environment);

        audience = file.Audience ?? string.Empty;
        if (audience.Length > 512 || !AudiencePattern().IsMatch(audience))
        {
            throw new InvalidOperationException(
                "The external_account audience must be a workload or workforce identity pool provider "
                + "(//iam.googleapis.com/.../workloadIdentityPools/{pool}/providers/{provider}).");
        }

        subjectTokenType = file.SubjectTokenType ?? throw new InvalidOperationException(
            "The external_account credential has no subject_token_type.");
        tokenUrl = GoogleOAuth.RequireGoogleEndpoint(file.TokenUrl, "token_url", universe);
        if (!string.IsNullOrEmpty(file.ServiceAccountImpersonationUrl))
        {
            impersonationUrl = GoogleOAuth.RequireGoogleEndpoint(
                file.ServiceAccountImpersonationUrl,
                "service_account_impersonation_url",
                universe);
            if (!impersonationUrl.AbsolutePath.EndsWith(":generateAccessToken", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "The service_account_impersonation_url must call IAM Credentials generateAccessToken.");
            }
        }

        lifetimeSeconds = file.ServiceAccountImpersonation?.TokenLifetimeSeconds ?? DefaultLifetimeSeconds;
        if (lifetimeSeconds is < 600 or > 43200)
        {
            throw new InvalidOperationException(
                "service_account_impersonation.token_lifetime_seconds must be between 600 and 43200.");
        }

        clientId = string.IsNullOrEmpty(file.ClientId) ? null : file.ClientId;
        clientSecret = file.ClientSecret;
        if (!string.IsNullOrEmpty(file.WorkforcePoolUserProject))
        {
            if (!audience.Contains("/workforcePools/", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "workforce_pool_user_project is only valid for a workforce identity pool audience.");
            }

            workforceUserProject = file.WorkforcePoolUserProject;
        }

        CredentialSource source = file.CredentialSource ?? throw new InvalidOperationException(
            "The external_account credential has no credential_source.");
        subjectToken = SelectSource(source);
    }

    public string Kind => "external_account (Workload Identity Federation)";

    public async Task<GoogleAccessToken> FetchAsync(CancellationToken cancellationToken)
    {
        string subject = await subjectToken(cancellationToken);
        if (string.IsNullOrEmpty(subject))
        {
            throw new InvalidOperationException("The external_account credential source returned an empty subject token.");
        }

        // With impersonation STS issues a cloud-platform token for the IAM call; the
        // requested scopes go to generateAccessToken (AIP-4117).
        GoogleAccessToken federated = await ExchangeAsync(
            subject,
            impersonationUrl is null ? string.Join(' ', scopes) : GoogleOAuth.CloudPlatformScope,
            cancellationToken);
        return impersonationUrl is null ? federated : await ImpersonateAsync(federated, cancellationToken);
    }

    private async Task<GoogleAccessToken> ExchangeAsync(string subject, string scope, CancellationToken cancellationToken)
    {
        List<KeyValuePair<string, string>> fields =
        [
            new("grant_type", TokenExchangeGrant),
            new("audience", audience),
            new("scope", scope),
            new("requested_token_type", AccessTokenType),
            new("subject_token", subject),
            new("subject_token_type", subjectTokenType)
        ];
        if (workforceUserProject is not null && clientId is null)
        {
            fields.Add(new(
                "options",
                JsonSerializer.Serialize(new StsOptions(workforceUserProject), GoogleAuthJsonContext.Default.StsOptions)));
        }

        using HttpRequestMessage request = GoogleOAuth.FormPost(tokenUrl, fields);
        if (clientId is not null)
        {
            byte[] basicBytes = Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}");
            try
            {
                request.Headers.Authorization = new AuthenticationHeaderValue(
                    "Basic",
                    Convert.ToBase64String(basicBytes));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(basicBytes);
            }
        }

        HttpResult result = await http.SendAsync(
            request,
            "Google STS token exchange",
            GoogleAuthHttp.MaximumResponseBytes,
            cancellationToken);
        return GoogleOAuth.ReadTokenResponse(result.Body, "Google STS token exchange", time.GetUtcNow(), AccessTokenType);
    }

    private async Task<GoogleAccessToken> ImpersonateAsync(GoogleAccessToken federated, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, impersonationUrl)
        {
            Content = JsonContent.Create(
                new GenerateAccessTokenRequest(scopes, lifetimeSeconds.ToString(CultureInfo.InvariantCulture) + "s"),
                GoogleAuthJsonContext.Default.GenerateAccessTokenRequest)
        };
        GoogleOAuth.Bearer(request, federated.Value);
        HttpResult result = await http.SendAsync(
            request,
            "IAM Credentials generateAccessToken",
            GoogleAuthHttp.MaximumResponseBytes,
            cancellationToken);
        GenerateAccessTokenResponse response = GoogleOAuth.Deserialize(
            result.Body,
            GoogleAuthJsonContext.Default.GenerateAccessTokenResponse,
            "IAM Credentials generateAccessToken");
        if (!GoogleOAuth.IsValidBearerToken(response.AccessToken))
        {
            throw new InvalidOperationException("IAM Credentials generateAccessToken returned no valid access token.");
        }

        return new GoogleAccessToken(
            response.AccessToken!,
            GoogleOAuth.ParseRfc3339(response.ExpireTime, "IAM Credentials generateAccessToken"));
    }

    private Func<CancellationToken, Task<string>> SelectSource(CredentialSource source)
    {
        if (source.Executable is not null)
        {
            // Configuration must never execute code (Bower invariant), whatever
            // GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES says.
            throw new InvalidOperationException(
                "Executable-sourced Workload Identity Federation credentials are not supported; "
                + "use a file, URL or AWS credential source.");
        }

        if (source.Certificate is not null)
        {
            throw new InvalidOperationException(
                "X.509 (certificate) Workload Identity Federation credentials are not supported.");
        }

        if (source.EnvironmentId is { } environmentId)
        {
            if (!environmentId.StartsWith("aws", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Unsupported credential_source.environment_id.");
            }

            if (environmentId != "aws1")
            {
                throw new InvalidOperationException(
                    $"credential_source.environment_id {environmentId} needs a newer Bower; only aws1 is supported.");
            }

            if (subjectTokenType != AwsTokenType)
            {
                throw new InvalidOperationException($"An AWS credential source needs subject_token_type {AwsTokenType}.");
            }

            AwsSubjectTokenSource aws = new(source, audience, http, environment, time);
            return aws.GetAsync;
        }

        if (!OidcSamlTokenTypes.Contains(subjectTokenType))
        {
            throw new InvalidOperationException("Unsupported subject_token_type for a file or URL credential source.");
        }

        (bool json, string? field) = Format(source.Format);
        if (!string.IsNullOrEmpty(source.File))
        {
            // AIP-4117: file takes precedence over url.
            string path = source.File;
            return async cancellationToken =>
            {
                byte[] fileBytes = await ReadFileAsync(path, cancellationToken);
                try
                {
                    return Extract(fileBytes, json, field, "credential_source.file");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(fileBytes);
                }
            };
        }

        if (!string.IsNullOrEmpty(source.Url))
        {
            if (source.Url.Any(char.IsControl)
                || CloudAgentSettings.HasUnpairedSurrogate(source.Url)
                || !Uri.TryCreate(source.Url, UriKind.Absolute, out Uri? url)
                || string.IsNullOrWhiteSpace(url.Host)
                || !string.IsNullOrEmpty(url.UserInfo))
            {
                throw new InvalidOperationException("credential_source.url must be an absolute URL.");
            }

            if (url.Scheme != Uri.UriSchemeHttps
                && !(url.Scheme == Uri.UriSchemeHttp && GoogleAuthHttp.IsMetadataOrLoopback(url)))
            {
                throw new InvalidOperationException(
                    "credential_source.url must use HTTPS unless it is a metadata server or loopback address.");
            }

            IReadOnlyDictionary<string, string> headers = source.Headers ?? new Dictionary<string, string>();
            return async cancellationToken =>
            {
                using HttpRequestMessage request = new(HttpMethod.Get, url);
                foreach ((string name, string value) in headers)
                {
                    if (string.IsNullOrWhiteSpace(name)
                        || name.Any(character => char.IsWhiteSpace(character) || char.IsControl(character) || character == ':')
                        || CloudAgentSettings.HasUnpairedSurrogate(name)
                        || value.Any(char.IsControl)
                        || CloudAgentSettings.HasUnpairedSurrogate(value)
                        || !request.Headers.TryAddWithoutValidation(name, value))
                    {
                        throw new InvalidOperationException("credential_source.headers contains an invalid header.");
                    }
                }

                HttpResult result = await http.SendAsync(
                    request,
                    "Subject token request",
                    GoogleAuthHttp.MaximumSubjectTokenBytes,
                    cancellationToken);
                try
                {
                    return Extract(result.Body, json, field, "credential_source.url");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(result.Body);
                }
            };
        }

        throw new InvalidOperationException(
            "credential_source must set file, url or environment_id (executable and certificate sources are not supported).");
    }

    private static (bool Json, string? Field) Format(SubjectTokenFormat? format)
    {
        string type = format?.Type ?? "text";
        if (string.Equals(type, "text", StringComparison.OrdinalIgnoreCase))
        {
            return (false, null);
        }

        if (!string.Equals(type, "json", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("credential_source.format.type must be text or json.");
        }

        return string.IsNullOrEmpty(format?.SubjectTokenFieldName)
            ? throw new InvalidOperationException("credential_source.format.subject_token_field_name is required for json.")
            : (true, format.SubjectTokenFieldName);
    }

    private async Task<byte[]> ReadFileAsync(string path, CancellationToken cancellationToken)
    {
        if (path.Any(char.IsControl)
            || CloudAgentSettings.HasUnpairedSurrogate(path)
            || !Path.IsPathFullyQualified(path)
            || path.Split(['/', '\\']).Any(segment => segment == ".."))
        {
            throw new InvalidOperationException("credential_source.file must be a canonical absolute path without '..' segments.");
        }

        string fullPath = Path.GetFullPath(path);
        string? allowedRootsRaw = environment("BOWER_GCP_ALLOWED_CREDENTIAL_FILE_ROOTS");
        if (!string.IsNullOrWhiteSpace(allowedRootsRaw))
        {
            StringComparison comparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;
            string[] roots = allowedRootsRaw.Split(
                [Path.PathSeparator, ','],
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            bool permitted = roots.Any(root =>
            {
                string canonicalRoot;
                try
                {
                    if (root.Any(char.IsControl) || CloudAgentSettings.HasUnpairedSurrogate(root))
                    {
                        throw new InvalidOperationException("BOWER_GCP_ALLOWED_CREDENTIAL_FILE_ROOTS contains an invalid path.");
                    }

                    canonicalRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
                }
                catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    throw new InvalidOperationException("BOWER_GCP_ALLOWED_CREDENTIAL_FILE_ROOTS contains an invalid path.", exception);
                }

                return fullPath.StartsWith(canonicalRoot, comparison);
            });
            if (!permitted)
            {
                throw new InvalidOperationException("credential_source.file is outside BOWER_GCP_ALLOWED_CREDENTIAL_FILE_ROOTS.");
            }
        }

        try
        {
            await using FileStream stream = new(
                fullPath,
                new FileStreamOptions { Mode = FileMode.Open, Access = FileAccess.Read, Options = FileOptions.Asynchronous });
            const int maximumRawBytes = GoogleAuthHttp.MaximumSubjectTokenBytes + 3;
            if (stream.CanSeek && stream.Length > maximumRawBytes)
            {
                throw new InvalidOperationException(
                    $"credential_source.file exceeds {GoogleAuthHttp.MaximumSubjectTokenBytes} bytes.");
            }

            using StreamContent content = new(stream);
            byte[] raw = await GoogleAuthHttp.ReadBoundedAsync(
                content,
                maximumRawBytes,
                "credential_source.file",
                cancellationToken);
            bool hasBom = raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF;
            if ((hasBom ? raw.Length - 3 : raw.Length) > GoogleAuthHttp.MaximumSubjectTokenBytes)
            {
                CryptographicOperations.ZeroMemory(raw);
                throw new InvalidOperationException(
                    $"credential_source.file exceeds {GoogleAuthHttp.MaximumSubjectTokenBytes} bytes.");
            }

            return raw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Projected tokens rotate by symlink swap; a missing file is a retryable failure.
            throw new InvalidOperationException(
                $"credential_source.file could not be read ({exception.GetType().Name}).");
        }
    }

    private static string Extract(byte[] body, bool json, string? field, string origin)
    {
        ReadOnlyMemory<byte> payload = body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF
            ? body.AsMemory(3)
            : body;
        if (!json)
        {
            try
            {
                return StrictUtf8.GetString(payload.Span).Trim();
            }
            catch (DecoderFallbackException)
            {
                throw new InvalidOperationException($"The {origin} response is not valid UTF-8.");
            }
        }

        string? extracted = null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { MaxDepth = 16, AllowDuplicateProperties = false });
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty(field!, out JsonElement value)
                && value.ValueKind == JsonValueKind.String)
            {
                extracted = value.GetString();
            }
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new InvalidOperationException($"The {origin} response is not valid JSON.");
        }

        return extracted ?? throw new InvalidOperationException($"The {origin} JSON has no string field {field}.");
    }

    /// <summary>
    /// //iam.{universe}/projects/{n}/locations/{l}/workloadIdentityPools/{p}/providers/{id} or
    /// //iam.{universe}/locations/{l}/workforcePools/{p}/providers/{id}.
    /// </summary>
    [GeneratedRegex(
        @"\A//iam\.[a-z0-9.-]+/(projects/[A-Za-z0-9._-]+/locations/[A-Za-z0-9._-]+/workloadIdentityPools|locations/[A-Za-z0-9._-]+/workforcePools)/[A-Za-z0-9._-]+/providers/[A-Za-z0-9._-]+\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex AudiencePattern();
}
