using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Collector.Jobs;
using Bower.Core;
using Bower.Integrity;
using Bower.Jobs;

namespace Bower.Collector;

public sealed record VerifiedProducerScopeDeployment(
    string CollectorId,
    string Environment,
    string ScopesHash,
    ProducerAuthorization Authorization,
    DateTimeOffset ExpiresAt);

public sealed record VerifiedEndpointConfig(
    string CollectorId,
    string Environment,
    string ConfigId,
    string ConfigHash,
    string OutputMode,
    bool IntakePaused);

/// <summary>Verifies signed producer-scope and endpoint-config documents from Management API.</summary>
public static class ManagedEndpointControlVerifier
{
    public const string ProducerScopesKind = "bower.producer-scopes/v1";
    public const string EndpointConfigKind = "bower.collector-endpoint-config/v1";

    public const int MaximumDocumentBytes = 1_048_576;

    public static VerifiedProducerScopeDeployment? VerifyProducerScopes(
        ReadOnlySpan<byte> utf8Document,
        string collectorId,
        IReadOnlyList<string> trustedPublicKeyPems,
        DateTimeOffset now)
    {
        if (trustedPublicKeyPems.Count == 0 || utf8Document.IsEmpty || utf8Document.Length > MaximumDocumentBytes + 3)
        {
            return null;
        }

        if (utf8Document.Length >= 3 && utf8Document[0] == 0xEF && utf8Document[1] == 0xBB && utf8Document[2] == 0xBF)
        {
            utf8Document = utf8Document[3..];
        }

        if (utf8Document.IsEmpty || utf8Document.Length > MaximumDocumentBytes)
        {
            return null;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(
                utf8Document,
                documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 }) as JsonObject;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }

        if (root is null
            || TryGetString(root, "kind") != ProducerScopesKind
            || TryGetString(root, "collectorId") is not { } docCollector
            || !string.Equals(docCollector, collectorId, StringComparison.Ordinal)
            || TryGetString(root, "environment") is not { Length: > 0 } environment
            || TryGetString(root, "issuedAt") is not { } issuedText
            || TryGetString(root, "expiresAt") is not { } expiresText
            || TryGetString(root, "scopesHash") is not { Length: > 0 } scopesHash
            || root["scopes"] is not JsonArray scopesNode
            || root["signature"] is not JsonObject sigNode)
        {
            return null;
        }

        if (!TryExtractSignature(sigNode, out DetachedSignature? signature)
            || !ManagementCommandVerifier.TryParseTimestamp(issuedText, out DateTimeOffset issuedAt)
            || !ManagementCommandVerifier.TryParseTimestamp(expiresText, out DateTimeOffset expiresAt)
            || issuedAt - now > ManagementCommandVerifier.MaximumClockSkew
            || expiresAt <= issuedAt
            || expiresAt <= now)
        {
            return null;
        }

        byte[] signedBytes;
        try
        {
            string actualHash = "sha256:" + Sha256Hex.Of(CanonicalJson.Bytes(scopesNode));
            if (!string.Equals(actualHash, scopesHash, StringComparison.Ordinal))
            {
                return null;
            }

            JsonObject signedPayload = new()
            {
                ["kind"] = ProducerScopesKind,
                ["collectorId"] = docCollector,
                ["environment"] = environment,
                ["issuedAt"] = issuedText,
                ["expiresAt"] = expiresText,
                ["scopesHash"] = scopesHash,
                ["scopes"] = scopesNode.DeepClone()
            };
            signedBytes = CanonicalJson.Bytes(signedPayload);
        }
        catch (InvalidDataException)
        {
            return null;
        }

        if (!DetachedSigner.Verify(signedBytes, signature!, trustedPublicKeyPems))
        {
            return null;
        }

        try
        {
            ProducerAuthorization authorization = ProducerAuthorization.FromJson(scopesNode.ToJsonString());
            return new VerifiedProducerScopeDeployment(docCollector, environment, scopesHash, authorization, expiresAt);
        }
        catch (Exception exception) when (exception is FormatException or ArgumentException or JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    public static VerifiedEndpointConfig? VerifyEndpointConfig(
        ReadOnlySpan<byte> utf8Document,
        string collectorId,
        IReadOnlyList<string> trustedPublicKeyPems,
        DateTimeOffset now)
    {
        if (trustedPublicKeyPems.Count == 0 || utf8Document.IsEmpty || utf8Document.Length > MaximumDocumentBytes + 3)
        {
            return null;
        }

        if (utf8Document.Length >= 3 && utf8Document[0] == 0xEF && utf8Document[1] == 0xBB && utf8Document[2] == 0xBF)
        {
            utf8Document = utf8Document[3..];
        }

        if (utf8Document.IsEmpty || utf8Document.Length > MaximumDocumentBytes)
        {
            return null;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(
                utf8Document,
                documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 }) as JsonObject;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }

        if (root is null
            || TryGetString(root, "kind") != EndpointConfigKind
            || TryGetString(root, "collectorId") is not { } docCollector
            || !string.Equals(docCollector, collectorId, StringComparison.Ordinal)
            || TryGetString(root, "environment") is not { Length: > 0 } environment
            || TryGetString(root, "configId") is not { Length: > 0 } configId
            || TryGetString(root, "configHash") is not { Length: > 0 } configHash
            || TryGetString(root, "outputMode") is not { Length: > 0 } outputMode
            || TryGetString(root, "issuedAt") is not { } issuedText
            || TryGetString(root, "expiresAt") is not { } expiresText
            || root["signature"] is not JsonObject sigNode)
        {
            return null;
        }

        if (!TryExtractSignature(sigNode, out DetachedSignature? signature)
            || !ManagementCommandVerifier.TryParseTimestamp(issuedText, out DateTimeOffset issuedAt)
            || !ManagementCommandVerifier.TryParseTimestamp(expiresText, out DateTimeOffset expiresAt)
            || issuedAt - now > ManagementCommandVerifier.MaximumClockSkew
            || expiresAt <= issuedAt
            || expiresAt <= now)
        {
            return null;
        }

        if (!TryGetOptionalBool(root, "intakePaused", out bool intakePaused))
        {
            return null;
        }

        byte[] signedBytes;
        try
        {
            JsonObject signedPayload = new()
            {
                ["kind"] = EndpointConfigKind,
                ["collectorId"] = docCollector,
                ["environment"] = environment,
                ["configId"] = configId,
                ["configHash"] = configHash,
                ["outputMode"] = outputMode,
                ["amaSyslogFacility"] = root["amaSyslogFacility"]?.DeepClone(),
                ["amaSyslogMaxBytes"] = root["amaSyslogMaxBytes"]?.DeepClone(),
                ["amaSpoolPath"] = root["amaSpoolPath"]?.DeepClone(),
                ["ingestRatePerMinute"] = root["ingestRatePerMinute"]?.DeepClone(),
                ["intakePaused"] = intakePaused,
                ["heartbeatIntervalSeconds"] = root["heartbeatIntervalSeconds"]?.DeepClone(),
                ["issuedAt"] = issuedText,
                ["expiresAt"] = expiresText
            };
            signedBytes = CanonicalJson.Bytes(signedPayload);
        }
        catch (InvalidDataException)
        {
            return null;
        }

        if (!DetachedSigner.Verify(signedBytes, signature!, trustedPublicKeyPems))
        {
            return null;
        }

        return new VerifiedEndpointConfig(docCollector, environment, configId, configHash, outputMode, intakePaused);
    }

    private static bool TryExtractSignature(JsonObject node, out DetachedSignature? signature)
    {
        signature = null;
        if (TryGetString(node, "algorithm") is not { Length: > 0 } algorithm
            || TryGetString(node, "keyId") is not { Length: > 0 } keyId
            || TryGetString(node, "value") is not { Length: > 0 } value)
        {
            return false;
        }

        signature = new DetachedSignature(algorithm, keyId, value);
        return true;
    }

    private static string? TryGetString(JsonObject obj, string property)
    {
        if (obj[property] is not JsonValue value)
        {
            return null;
        }

        try
        {
            return value.TryGetValue(out string? text) ? text : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static bool TryGetOptionalBool(JsonObject obj, string property, out bool value)
    {
        value = false;
        JsonNode? node = obj[property];
        if (node is null)
        {
            return true;
        }

        return node is JsonValue jsonValue && jsonValue.TryGetValue(out value);
    }
}

/// <summary>
/// Periodically fetches ECDSA-signed producer scopes and endpoint-config directives from
/// Management API when trusted command keys are configured. Management outages never stop
/// local collection or delivery.
/// </summary>
public sealed partial class ManagedEndpointControlSyncJob(
    IHttpClientFactory httpClientFactory,
    TokenCredential credential,
    CollectorSettings settings,
    ProducerAuthorizationHolder producerHolder,
    CollectorIntakeGate intakeGate,
    TimeProvider clock,
    ILogger<ManagedEndpointControlSyncJob> logger)
{
    public const string Id = "managed-endpoint-controls";
    private const int MaximumDocumentBytes = 1_048_576;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(15);

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        if (settings.ManagementEndpoint is null || settings.ManagementCommandTrustedKeyFiles.Count == 0)
        {
            return;
        }

        List<string> trustedKeys = DetachedSigner.LoadTrustedPublicKeys(settings.ManagementCommandTrustedKeyFiles, out string? keyError);
        if (keyError is not null || trustedKeys.Count == 0)
        {
            if (keyError is not null)
            {
                LogTrustedKeysUnavailable(logger, keyError);
            }

            return;
        }

        AccessToken token;
        using (CancellationTokenSource tokenTimer = new(RequestTimeout, clock))
        using (CancellationTokenSource tokenAttempt = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, tokenTimer.Token))
        {
            try
            {
                token = await credential.GetTokenAsync(
                    new TokenRequestContext([settings.ManagementScope ?? "api://bower-management/.default"]),
                    tokenAttempt.Token);
            }
            catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return;
            }
        }

        if (!CollectorSettings.IsValidBearerToken(token.Token))
        {
            return;
        }

        HttpClient client = httpClientFactory.CreateClient(ManagementHeartbeatJob.HttpClientName);
        await SyncProducerScopesAsync(client, token.Token, trustedKeys, cancellationToken);
        await SyncEndpointConfigAsync(client, token.Token, trustedKeys, cancellationToken);
    }

    private async Task SyncProducerScopesAsync(
        HttpClient client,
        string bearerToken,
        IReadOnlyList<string> trustedKeys,
        CancellationToken cancellationToken)
    {
        byte[]? bytes = await FetchBoundedAsync(
            client,
            $"api/collectors/{Uri.EscapeDataString(settings.CollectorId)}/producer-scopes/deployment",
            bearerToken,
            cancellationToken);
        if (bytes is null)
        {
            return;
        }

        VerifiedProducerScopeDeployment? verified = ManagedEndpointControlVerifier.VerifyProducerScopes(
            bytes, settings.CollectorId, trustedKeys, clock.GetUtcNow());
        if (verified is null || verified.Environment != settings.Environment)
        {
            LogVerificationFailed(logger, "producer-scopes");
            return;
        }

        bool changed = producerHolder.ManagedScopesHash != verified.ScopesHash;
        producerHolder.ApplyManagedScopes(verified.Authorization, verified.ScopesHash, verified.ExpiresAt);
        if (changed)
        {
            LogProducerScopesApplied(logger, verified.ScopesHash, verified.Authorization.ScopeCount);
        }
    }

    private async Task SyncEndpointConfigAsync(
        HttpClient client,
        string bearerToken,
        IReadOnlyList<string> trustedKeys,
        CancellationToken cancellationToken)
    {
        byte[]? bytes = await FetchBoundedAsync(
            client,
            $"api/collectors/{Uri.EscapeDataString(settings.CollectorId)}/endpoint-config/deployment",
            bearerToken,
            cancellationToken);
        if (bytes is null)
        {
            return;
        }

        VerifiedEndpointConfig? verified = ManagedEndpointControlVerifier.VerifyEndpointConfig(
            bytes, settings.CollectorId, trustedKeys, clock.GetUtcNow());
        if (verified is null || verified.Environment != settings.Environment)
        {
            LogVerificationFailed(logger, "endpoint-config");
            return;
        }

        if (intakeGate.SetConfiguredPause(verified.IntakePaused))
        {
            LogEndpointConfigApplied(logger, verified.ConfigHash, verified.OutputMode, verified.IntakePaused);
        }
    }

    private async Task<byte[]?> FetchBoundedAsync(
        HttpClient client,
        string relativeUrl,
        string bearerToken,
        CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, relativeUrl)
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", bearerToken) }
        };
        try
        {
            using CancellationTokenSource timer = new(RequestTimeout, clock);
            using CancellationTokenSource requestTimeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, timer.Token);
            using HttpResponseMessage response = await client.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, requestTimeout.Token);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                await Bower.Abstractions.HttpGuardHelpers.DrainBoundedAsync(
                    response.Content, 16 * 1024, requestTimeout.Token);
                return null;
            }

            return await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(
                response.Content, MaximumDocumentBytes + 3, requestTimeout.Token);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException
            || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
    }

    [LoggerMessage(
        EventId = 1480,
        Level = LogLevel.Information,
        Message = "Applied signed managed producer scopes {ScopesHash} ({Count} scope(s)).")]
    private static partial void LogProducerScopesApplied(ILogger logger, string scopesHash, int count);

    [LoggerMessage(
        EventId = 1481,
        Level = LogLevel.Information,
        Message = "Applied signed managed endpoint config {ConfigHash} (output={OutputMode}, intakePaused={IntakePaused}).")]
    private static partial void LogEndpointConfigApplied(ILogger logger, string configHash, string outputMode, bool intakePaused);

    [LoggerMessage(
        EventId = 1482,
        Level = LogLevel.Warning,
        Message = "Rejected managed {DocumentKind} deployment: signature or binding verification failed.")]
    private static partial void LogVerificationFailed(ILogger logger, string documentKind);

    [LoggerMessage(
        EventId = 1483,
        Level = LogLevel.Warning,
        Message = "Skipped managed endpoint controls sync because trusted command keys could not be loaded: {Reason}")]
    private static partial void LogTrustedKeysUnavailable(ILogger logger, string reason);
}
