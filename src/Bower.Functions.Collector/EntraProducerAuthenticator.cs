using System.Security.Authentication;
using System.Security.Claims;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Bower.Functions.Collector;

public enum AuthenticationFailure
{
    None,

    /// <summary>No bearer token was presented (401).</summary>
    Missing,

    /// <summary>Signature, issuer, tenant, audience, lifetime or token version failed (401).</summary>
    Invalid,

    /// <summary>A valid token without the producer app role or a producer identity claim (403).</summary>
    Forbidden,

    /// <summary>Signing keys could not be retrieved; the caller should retry (503).</summary>
    Unavailable
}

/// <summary>An authenticated producer. Never carries the token.</summary>
public sealed record ProducerCaller(string Producer);

public sealed record AuthenticationOutcome(ProducerCaller? Caller, AuthenticationFailure Failure)
{
    public static AuthenticationOutcome Fail(AuthenticationFailure failure) => new(null, failure);
}

/// <summary>An authenticated operator or viewer for DLQ inspection and audited replay.</summary>
public sealed record OperatorCaller(string SubjectId, bool CanReplay);

public sealed record OperatorAuthenticationOutcome(OperatorCaller? Caller, AuthenticationFailure Failure)
{
    public static OperatorAuthenticationOutcome Fail(AuthenticationFailure failure) => new(null, failure);
}

public interface IProducerAuthenticator
{
    Task<AuthenticationOutcome> AuthenticateAsync(string? authorizationHeader, CancellationToken cancellationToken);
}

public interface IOperatorAuthenticator
{
    Task<OperatorAuthenticationOutcome> AuthenticateAsync(
        string? authorizationHeader,
        bool requireWrite,
        CancellationToken cancellationToken);
}

/// <summary>
/// Shared Microsoft Entra v2 JWT validation (bearer extraction, RS256 OIDC key lookup with
/// single rollover refresh, exact v2 issuer, <c>tid</c>, <c>ver</c> and audience).
/// </summary>
internal sealed class EntraJwtValidator
{
    private static readonly HttpClient MetadataHttpClient = CreateMetadataHttpClient();
    private readonly IConfigurationManager<OpenIdConnectConfiguration> metadata;
    private readonly JsonWebTokenHandler handler = new() { MapInboundClaims = false };
    private readonly string tenantId;
    private readonly string audience;

    public EntraJwtValidator(
        string tenantId,
        string audience,
        IConfigurationManager<OpenIdConnectConfiguration>? metadata = null)
    {
        if (!Guid.TryParse(tenantId, out Guid tenant) || tenant == Guid.Empty)
        {
            throw new ArgumentException("Tenant ID must be a GUID.", nameof(tenantId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(audience);
        if (audience.Length > 256
            || audience.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
            || FunctionSettings.HasUnpairedSurrogate(audience)
            || audience.Contains('*', StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "Audience must be an exact application (client) ID or URI without wildcards, whitespace or control characters.",
                nameof(audience));
        }

        this.tenantId = tenant.ToString("D");
        this.audience = audience;
        Issuer = $"https://login.microsoftonline.com/{this.tenantId}/v2.0";
        this.metadata = metadata ?? CreateMetadataManager(this.tenantId);
    }

    public string Issuer { get; }

    public IConfigurationManager<OpenIdConnectConfiguration> Metadata => metadata;

    internal static SocketsHttpHandler CreateMetadataHttpHandler()
    {
        SocketsHttpHandler handler = new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = System.Net.DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return handler;
    }

    internal static HttpClient CreateMetadataHttpClient() =>
        new(CreateMetadataHttpHandler())
        {
            Timeout = TimeSpan.FromSeconds(15),
            MaxResponseContentBufferSize = 1_048_576
        };

    public static ConfigurationManager<OpenIdConnectConfiguration> CreateMetadataManager(string normalizedTenantId) =>
        new(
            $"https://login.microsoftonline.com/{normalizedTenantId}/v2.0/.well-known/openid-configuration",
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(MetadataHttpClient) { RequireHttps = true });

    public async Task<(ClaimsIdentity? Identity, AuthenticationFailure Failure)> ValidateAsync(
        string? authorizationHeader,
        CancellationToken cancellationToken)
    {
        const string prefix = "Bearer ";
        if (string.IsNullOrWhiteSpace(authorizationHeader))
        {
            return (null, AuthenticationFailure.Missing);
        }

        if (!authorizationHeader.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return (null, AuthenticationFailure.Invalid);
        }

        string token = authorizationHeader[prefix.Length..].Trim();
        if (token.Length == 0
            || token.Length > EntraProducerAuthenticator.MaximumTokenLength
            || token.Any(ch => ch < 0x21 || ch > 0x7E))
        {
            return (null, AuthenticationFailure.Invalid);
        }

        TokenValidationResult result;
        try
        {
            result = await ValidateTokenAsync(token, cancellationToken);
            if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
            {
                // Key rollover: refresh the signing keys once, then decide.
                metadata.RequestRefresh();
                result = await ValidateTokenAsync(token, cancellationToken);
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Metadata retrieval failed (network or service). Retryable, never a credential verdict.
            return (null, AuthenticationFailure.Unavailable);
        }

        if (!result.IsValid)
        {
            return (null, AuthenticationFailure.Invalid);
        }

        ClaimsIdentity identity = result.ClaimsIdentity;
        if (!string.Equals(identity.FindFirst("tid")?.Value, tenantId, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(identity.FindFirst("ver")?.Value, "2.0", StringComparison.Ordinal))
        {
            return (null, AuthenticationFailure.Invalid);
        }

        return (identity, AuthenticationFailure.None);
    }

    private async Task<TokenValidationResult> ValidateTokenAsync(string token, CancellationToken cancellationToken)
    {
        OpenIdConnectConfiguration configuration = await metadata.GetConfigurationAsync(cancellationToken);
        TokenValidationParameters parameters = new()
        {
            ValidIssuer = Issuer,
            ValidAudience = audience,
            IssuerSigningKeys = configuration.SigningKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            RequireAudience = true,
            ClockSkew = TimeSpan.FromMinutes(2),
            NameClaimType = "oid",
            RoleClaimType = "roles"
        };
        return await handler.ValidateTokenAsync(token, parameters);
    }
}

/// <summary>
/// Validates Microsoft Entra v2 access tokens in code: RS256 signature against the tenant's
/// OIDC signing keys, exact v2 issuer and <c>tid</c>, exact audience, lifetime, then the
/// application-only <c>Bower.Producer</c> app role. The producer id used for producer scopes
/// is the caller's <c>oid</c> (service principal object ID) or <c>azp</c> (client ID).
/// Tokens and validation exception text are never logged or returned.
/// </summary>
public sealed class EntraProducerAuthenticator : IProducerAuthenticator
{
    public const string ProducerRole = "Bower.Producer";
    public const int MaximumTokenLength = 16 * 1024;

    private readonly EntraJwtValidator validator;
    private readonly string producerClaim;

    public EntraProducerAuthenticator(
        string tenantId,
        string audience,
        string producerClaim,
        IConfigurationManager<OpenIdConnectConfiguration>? metadata = null)
    {
        validator = new EntraJwtValidator(tenantId, audience, metadata);
        this.producerClaim = producerClaim is "oid" or "azp"
            ? producerClaim
            : throw new ArgumentException("Producer claim must be oid or azp.", nameof(producerClaim));
    }

    public string Issuer => validator.Issuer;

    internal IConfigurationManager<OpenIdConnectConfiguration> Metadata => validator.Metadata;

    public async Task<AuthenticationOutcome> AuthenticateAsync(
        string? authorizationHeader,
        CancellationToken cancellationToken)
    {
        (ClaimsIdentity? identity, AuthenticationFailure failure) = await validator.ValidateAsync(authorizationHeader, cancellationToken);
        if (identity is null)
        {
            return AuthenticationOutcome.Fail(failure);
        }

        // Application-only role (allowedMemberTypes: Application); a delegated user token
        // cannot carry it, and an explicit idtyp other than app is refused.
        string? tokenType = identity.FindFirst("idtyp")?.Value;
        if (!identity.FindAll("roles").Any(claim => string.Equals(claim.Value, ProducerRole, StringComparison.Ordinal))
            || (tokenType is not null && !string.Equals(tokenType, "app", StringComparison.Ordinal))
            || identity.FindFirst("scp") is not null)
        {
            return AuthenticationOutcome.Fail(AuthenticationFailure.Forbidden);
        }

        string? producer = identity.FindFirst(producerClaim)?.Value;
        if (!Guid.TryParse(producer, out Guid producerId) || producerId == Guid.Empty)
        {
            return AuthenticationOutcome.Fail(AuthenticationFailure.Forbidden);
        }

        return new AuthenticationOutcome(new ProducerCaller(producerId.ToString("D")), AuthenticationFailure.None);
    }
}

/// <summary>
/// Validates Microsoft Entra v2 tokens for dead-letter inspection (<c>Bower.Viewer</c>,
/// <c>Bower.Operator</c>, or <c>Bower.Administrator</c>) and audited replay (<c>Bower.Operator</c>
/// or <c>Bower.Administrator</c>). Producer-only (<c>Bower.Producer</c>) tokens are always refused.
/// </summary>
public sealed class EntraOperatorAuthenticator(
    string tenantId,
    string audience,
    IConfigurationManager<OpenIdConnectConfiguration>? metadata = null) : IOperatorAuthenticator
{
    public const string ViewerRole = "Bower.Viewer";
    public const string OperatorRole = "Bower.Operator";
    public const string AdministratorRole = "Bower.Administrator";

    private readonly EntraJwtValidator validator = new(tenantId, audience, metadata);

    public async Task<OperatorAuthenticationOutcome> AuthenticateAsync(
        string? authorizationHeader,
        bool requireWrite,
        CancellationToken cancellationToken)
    {
        (ClaimsIdentity? identity, AuthenticationFailure failure) = await validator.ValidateAsync(authorizationHeader, cancellationToken);
        if (identity is null)
        {
            return OperatorAuthenticationOutcome.Fail(failure);
        }

        HashSet<string> roles = new(identity.FindAll("roles").Select(claim => claim.Value), StringComparer.Ordinal);
        bool canReplay = roles.Contains(OperatorRole) || roles.Contains(AdministratorRole);
        bool canRead = canReplay || roles.Contains(ViewerRole);
        if ((requireWrite && !canReplay) || (!requireWrite && !canRead))
        {
            return OperatorAuthenticationOutcome.Fail(AuthenticationFailure.Forbidden);
        }

        string? oid = identity.FindFirst("oid")?.Value;
        if (!Guid.TryParse(oid, out Guid subjectId) || subjectId == Guid.Empty)
        {
            return OperatorAuthenticationOutcome.Fail(AuthenticationFailure.Forbidden);
        }

        return new OperatorAuthenticationOutcome(new OperatorCaller(subjectId.ToString("D"), canReplay), AuthenticationFailure.None);
    }
}

/// <summary>
/// Development-only bypass: every request is producer <c>development</c>. Constructed only
/// when <see cref="FunctionSettings.Validate"/> accepted Development mode.
/// </summary>
public sealed class DevelopmentProducerAuthenticator : IProducerAuthenticator
{
    public const string Producer = "development";

    public Task<AuthenticationOutcome> AuthenticateAsync(string? authorizationHeader, CancellationToken cancellationToken) =>
        Task.FromResult(new AuthenticationOutcome(new ProducerCaller(Producer), AuthenticationFailure.None));
}

/// <summary>Development-only operator bypass. Never constructed outside Development.</summary>
public sealed class DevelopmentOperatorAuthenticator : IOperatorAuthenticator
{
    public const string Operator = "development-operator";

    public Task<OperatorAuthenticationOutcome> AuthenticateAsync(
        string? authorizationHeader,
        bool requireWrite,
        CancellationToken cancellationToken) =>
        Task.FromResult(new OperatorAuthenticationOutcome(new OperatorCaller(Operator, CanReplay: true), AuthenticationFailure.None));
}
