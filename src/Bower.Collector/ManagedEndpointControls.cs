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
    ProducerAuthorization Authorization);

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

    public static VerifiedProducerScopeDeployment? VerifyProducerScopes(
        ReadOnlySpan<byte> utf8Document,
        string collectorId,
        IReadOnlyList<string> trustedPublicKeyPems,
        DateTimeOffset now)
    {
        if (trustedPublicKeyPems.Count == 0 || utf8Document.IsEmpty)
        {
            return null;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(utf8Document) as JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }

        if (root is null
            || root["kind"]?.GetValue<string>() != ProducerScopesKind
            || root["collectorId"]?.GetValue<string>() is not { } docCollector
            || !string.Equals(docCollector, collectorId, StringComparison.Ordinal)
            || root["environment"]?.GetValue<string>() is not { Length: > 0 } environment
            || root["issuedAt"]?.GetValue<string>() is not { } issuedText
            || root["expiresAt"]?.GetValue<string>() is not { } expiresText
            || root["scopesHash"]?.GetValue<string>() is not { Length: > 0 } scopesHash
            || root["scopes"] is not JsonArray scopesNode
            || root["signature"] is not JsonObject sigNode)
        {
            return null;
        }

        if (!TryExtractSignature(sigNode, out DetachedSignature? signature)
            || !ManagementCommandVerifier.TryParseTimestamp(issuedText, out DateTimeOffset issuedAt)
            || !ManagementCommandVerifier.TryParseTimestamp(expiresText, out DateTimeOffset expiresAt)
            || issuedAt > now + ManagementCommandVerifier.MaximumClockSkew
            || expiresAt <= now)
        {
            return null;
        }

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
        if (!DetachedSigner.Verify(CanonicalJson.Bytes(signedPayload), signature!, trustedPublicKeyPems))
        {
            return null;
        }

        try
        {
            ProducerAuthorization authorization = ProducerAuthorization.FromJson(scopesNode.ToJsonString());
            return new VerifiedProducerScopeDeployment(docCollector, environment, scopesHash, authorization);
        }
        catch (FormatException)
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
        if (trustedPublicKeyPems.Count == 0 || utf8Document.IsEmpty)
        {
            return null;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(utf8Document) as JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }

        if (root is null
            || root["kind"]?.GetValue<string>() != EndpointConfigKind
            || root["collectorId"]?.GetValue<string>() is not { } docCollector
            || !string.Equals(docCollector, collectorId, StringComparison.Ordinal)
            || root["environment"]?.GetValue<string>() is not { Length: > 0 } environment
            || root["configId"]?.GetValue<string>() is not { Length: > 0 } configId
            || root["configHash"]?.GetValue<string>() is not { Length: > 0 } configHash
            || root["outputMode"]?.GetValue<string>() is not { Length: > 0 } outputMode
            || root["issuedAt"]?.GetValue<string>() is not { } issuedText
            || root["expiresAt"]?.GetValue<string>() is not { } expiresText
            || root["signature"] is not JsonObject sigNode)
        {
            return null;
        }

        if (!TryExtractSignature(sigNode, out DetachedSignature? signature)
            || !ManagementCommandVerifier.TryParseTimestamp(issuedText, out DateTimeOffset issuedAt)
            || !ManagementCommandVerifier.TryParseTimestamp(expiresText, out DateTimeOffset expiresAt)
            || issuedAt > now + ManagementCommandVerifier.MaximumClockSkew
            || expiresAt <= now)
        {
            return null;
        }

        bool intakePaused = root["intakePaused"]?.GetValue<bool>() ?? false;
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
        if (!DetachedSigner.Verify(CanonicalJson.Bytes(signedPayload), signature!, trustedPublicKeyPems))
        {
            return null;
        }

        return new VerifiedEndpointConfig(docCollector, environment, configId, configHash, outputMode, intakePaused);
    }

    private static bool TryExtractSignature(JsonObject node, out DetachedSignature? signature)
    {
        signature = null;
        if (node["algorithm"]?.GetValue<string>() is not { Length: > 0 } algorithm
            || node["keyId"]?.GetValue<string>() is not { Length: > 0 } keyId
            || node["value"]?.GetValue<string>() is not { Length: > 0 } value)
        {
            return false;
        }

        signature = new DetachedSignature(algorithm, keyId, value);
        return true;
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

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        if (settings.ManagementEndpoint is null || settings.ManagementCommandTrustedKeyFiles.Count == 0)
        {
            return;
        }

        List<string> trustedKeys = LoadTrustedKeys();
        if (trustedKeys.Count == 0)
        {
            return;
        }

        AccessToken token;
        try
        {
            token = await credential.GetTokenAsync(
                new TokenRequestContext([settings.ManagementScope ?? "api://bower-management/.default"]),
                cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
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
        if (verified is null)
        {
            LogVerificationFailed(logger, "producer-scopes");
            return;
        }

        if (!string.Equals(producerHolder.ManagedScopesHash, verified.ScopesHash, StringComparison.Ordinal))
        {
            producerHolder.ApplyManagedScopes(verified.Authorization, verified.ScopesHash);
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
        if (verified is null)
        {
            LogVerificationFailed(logger, "endpoint-config");
            return;
        }

        if (verified.IntakePaused && !intakeGate.IsPaused)
        {
            intakeGate.Pause();
            LogEndpointConfigApplied(logger, verified.ConfigHash, verified.OutputMode, true);
        }
        else if (!verified.IntakePaused && intakeGate.IsPaused)
        {
            intakeGate.Resume();
            LogEndpointConfigApplied(logger, verified.ConfigHash, verified.OutputMode, false);
        }
    }

    private static async Task<byte[]?> FetchBoundedAsync(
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
            using HttpResponseMessage response = await client.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return null;
            }

            if (response.Content.Headers.ContentLength > MaximumDocumentBytes)
            {
                return null;
            }

            using CancellationTokenSource bodyTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            bodyTimeout.CancelAfter(TimeSpan.FromSeconds(15));
            await using Stream stream = await response.Content.ReadAsStreamAsync(bodyTimeout.Token);
            using MemoryStream buffer = new();
            byte[] chunk = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(chunk, bodyTimeout.Token)) > 0)
            {
                if (buffer.Length + read > MaximumDocumentBytes)
                {
                    return null;
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
        catch (Exception exception) when (exception is HttpRequestException
            || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return null;
        }
    }

    private List<string> LoadTrustedKeys()
    {
        List<string> keys = [];
        foreach (string path in settings.ManagementCommandTrustedKeyFiles)
        {
            try
            {
                keys.Add(File.ReadAllText(path));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // Skip unreadable key files; verification fails closed when empty.
            }
        }

        return keys;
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
}
