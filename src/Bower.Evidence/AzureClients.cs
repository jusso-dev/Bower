using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using Azure.Identity;

namespace Bower.Evidence;

/// <summary>Rows from a Log Analytics query, as column-name dictionaries.</summary>
public sealed record QueryRows(IReadOnlyList<IReadOnlyDictionary<string, JsonNode?>> Rows, string? Error);

public interface ILogAnalyticsQuery
{
    Task<QueryRows> QueryAsync(string workspaceId, string kql, TimeSpan timespan, CancellationToken cancellationToken);
}

public interface IArmReader
{
    /// <summary>GETs an ARM resource; null when it does not exist or is not readable.</summary>
    Task<JsonObject?> GetAsync(string resourceId, string apiVersion, CancellationToken cancellationToken);
}

/// <summary>Builds the read-only verifier credential (kept separate from the ingest identity).</summary>
public static class VerifierCredential
{
    public static TokenCredential Create(string? mode, string? clientId = null) =>
        (mode ?? "azure-cli").ToLowerInvariant() switch
        {
            "azure-cli" => new AzureCliCredential(),
            "managed-identity" => string.IsNullOrWhiteSpace(clientId)
                ? new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned)
                : new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(clientId)),
            "workload-identity" => new WorkloadIdentityCredential(),
            "environment" => new EnvironmentCredential(),
            _ => throw new ArgumentException("Credential must be azure-cli, managed-identity, workload-identity or environment.")
        };
}

/// <summary>Log Analytics query REST API (read-only).</summary>
public sealed class LogAnalyticsQueryClient(HttpClient http, TokenCredential credential, TimeProvider? clock = null) : ILogAnalyticsQuery
{
    private const int MaximumResponseBytes = 4 * 1024 * 1024;
    private static readonly string[] Scopes = ["https://api.loganalytics.io/.default"];
    private readonly TimeProvider clock = clock ?? TimeProvider.System;

    // Duplicate keys fail the parse; MaxDepth is the reader default.
    private static readonly JsonDocumentOptions QueryDocumentOptions = new() { AllowDuplicateProperties = false, MaxDepth = 64 };

    public async Task<QueryRows> QueryAsync(string workspaceId, string kql, TimeSpan timespan, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentException.ThrowIfNullOrWhiteSpace(workspaceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(kql);
        if (BoundedResponseReader.ContainsControlOrWhitespaceCharacter(workspaceId)
            || BoundedResponseReader.ContainsUnpairedSurrogate(workspaceId))
        {
            throw new ArgumentException("Workspace ID contains invalid whitespace, surrogate or control characters.", nameof(workspaceId));
        }

        if (BoundedResponseReader.ContainsUnpairedSurrogate(kql))
        {
            throw new ArgumentException("Query text must not contain unpaired UTF-16 surrogates.", nameof(kql));
        }

        if (timespan <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timespan), "Query timespan must be greater than zero.");
        }

        TimeSpan timeout = BoundedResponseReader.ResolveTimeout(http);
        using CancellationTokenSource timeoutCts = new(timeout, clock);
        using CancellationTokenSource attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        try
        {
            AccessToken token = await credential.GetTokenAsync(new TokenRequestContext(Scopes), attemptCts.Token);
            if (string.IsNullOrWhiteSpace(token.Token)
                || token.Token.Length > BoundedResponseReader.MaximumBearerTokenLength
                || BoundedResponseReader.ContainsInvalidTokenCharacter(token.Token))
            {
                throw new InvalidOperationException("Log Analytics credential returned an invalid bearer token.");
            }

            using HttpRequestMessage request = new(
                HttpMethod.Post,
                new Uri($"https://api.loganalytics.azure.com/v1/workspaces/{Uri.EscapeDataString(workspaceId)}/query"))
            {
                Content = new StringContent(
                    JsonSerializer.Serialize(
                        new LogAnalyticsQueryRequest(kql, System.Xml.XmlConvert.ToString(timespan)),
                        EvidenceJsonContext.Default.LogAnalyticsQueryRequest),
                    Encoding.UTF8,
                    "application/json")
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);
            // Log Analytics caches query responses by default. Polling must see fresh
            // destination state rather than repeatedly receiving a cached empty result.
            request.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true };

            using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptCts.Token);
            if (!response.IsSuccessStatusCode)
            {
                string? errorBody = await ReadBestEffortErrorBodyAsync(response.Content, attemptCts.Token, cancellationToken);
                // Only the error code is kept; bodies can echo query text. Gateways can answer
                // with an empty, oversized, stalled or HTML body: fall back to the status code.
                return new QueryRows([], (errorBody is null ? null : ErrorCode(errorBody)) ?? $"http-{(int)response.StatusCode}");
            }

            string? body = await BoundedResponseReader.ReadStringAsync(response.Content, MaximumResponseBytes, attemptCts.Token);
            return body is null ? Invalid : Parse(body);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw BoundedResponseReader.CreateTimeoutException(timeout, exception);
        }
    }

    private static async Task<string?> ReadBestEffortErrorBodyAsync(
        HttpContent content,
        CancellationToken attemptToken,
        CancellationToken callerToken)
    {
        try
        {
            return await BoundedResponseReader.ReadStringAsync(content, MaximumResponseBytes, attemptToken);
        }
        catch (Exception exception) when ((exception is IOException or HttpRequestException && !callerToken.IsCancellationRequested)
            || (exception is OperationCanceledException && !callerToken.IsCancellationRequested))
        {
            return null;
        }
    }

    private static string? ErrorCode(string body)
    {
        try
        {
            if (JsonNode.Parse(body, documentOptions: QueryDocumentOptions)?["error"]?["code"] is JsonValue code
                && code.TryGetValue(out string? text)
                && !string.IsNullOrWhiteSpace(text)
                && text.Length <= 128
                && !BoundedResponseReader.ContainsControlCharacter(text)
                && !BoundedResponseReader.ContainsUnpairedSurrogate(text))
            {
                return text;
            }

            return null;
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    internal static QueryRows Parse(string body)
    {
        // A 2xx answer must be a JSON object. An empty body (204 No Content) or a gateway's
        // non-JSON page is a failed query, never an empty result; the body is not kept.
        if (ParseObject(body) is not JsonObject root)
        {
            return Invalid;
        }

        if (root.TryGetPropertyValue("error", out JsonNode? error) && error is not null)
        {
            // A successful HTTP response can contain partial results and an error.
            // Do not use those rows as complete evidence.
            return new QueryRows([], ProbeOutcomes.QueryIncompleteCode);
        }

        // Log Analytics always returns at least the PrimaryResult table with column and row
        // arrays; zero rows is an empty rows array. Anything less cannot prove absence.
        if (root["tables"] is not JsonArray { Count: > 0 } tables
            || tables[0] is not JsonObject table
            || table["columns"] is not JsonArray columnNodes
            || table["rows"] is not JsonArray rowNodes)
        {
            return Invalid;
        }

        List<string> columns = [];
        foreach (JsonNode? column in columnNodes)
        {
            // A repeated column name would make the cell kept for it ambiguous.
            if (column is not JsonObject named || ProbeOutcomes.Text(named["name"]) is not { } name || columns.Contains(name))
            {
                return Invalid;
            }

            columns.Add(name);
        }

        List<IReadOnlyDictionary<string, JsonNode?>> rows = [];
        foreach (JsonNode? rowNode in rowNodes)
        {
            // A row must have one cell per column: a short row is not a record of anything.
            if (rowNode is not JsonArray row || row.Count != columns.Count)
            {
                return Invalid;
            }

            Dictionary<string, JsonNode?> values = new(StringComparer.Ordinal);
            for (int index = 0; index < columns.Count; index++)
            {
                values[columns[index]] = row[index]?.DeepClone();
            }

            rows.Add(values);
        }

        return new QueryRows(rows, null);
    }

    private static QueryRows Invalid => new([], ProbeOutcomes.QueryInvalidResponseCode);

    private static JsonObject? ParseObject(string body)
    {
        if (body.StartsWith('\uFEFF'))
        {
            body = body[1..];
        }

        try
        {
            // An escaped lone surrogate parses but throws when the string is read, so every
            // string and property name is decoded here first.
            byte[] utf8 = BoundedResponseReader.StrictUtf8.GetBytes(body);
            Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = QueryDocumentOptions.MaxDepth });
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
                {
                    if (BoundedResponseReader.ContainsUnpairedSurrogate(reader.GetString()))
                    {
                        return null;
                    }
                }
            }

            // Rejecting duplicate keys here means no later read can throw an exception whose
            // message names a key.
            return JsonNode.Parse(utf8, documentOptions: QueryDocumentOptions) as JsonObject;
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }
}

/// <summary>Azure Resource Manager GET (read-only).</summary>
public sealed class ArmReader(HttpClient http, TokenCredential credential, TimeProvider? clock = null) : IArmReader
{
    private const int MaximumResponseBytes = 4 * 1024 * 1024;
    private const int MaximumErrorDrainBytes = 64 * 1024;
    private static readonly string[] Scopes = ["https://management.azure.com/.default"];
    private static readonly JsonDocumentOptions ArmDocumentOptions = new() { AllowDuplicateProperties = false, MaxDepth = 64 };
    private readonly TimeProvider clock = clock ?? TimeProvider.System;

    public async Task<JsonObject?> GetAsync(string resourceId, string apiVersion, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(apiVersion);
        if (BoundedResponseReader.ContainsControlOrWhitespaceCharacter(apiVersion)
            || BoundedResponseReader.ContainsUnpairedSurrogate(apiVersion))
        {
            throw new ArgumentException("API version contains invalid whitespace, surrogate or control characters.", nameof(apiVersion));
        }

        if (!IsSafeResourceId(resourceId) || BoundedResponseReader.ContainsUnpairedSurrogate(resourceId))
        {
            throw new ArgumentException("Resource id must start with /subscriptions/ and contain only path segments.", nameof(resourceId));
        }

        TimeSpan timeout = BoundedResponseReader.ResolveTimeout(http);
        using CancellationTokenSource timeoutCts = new(timeout, clock);
        using CancellationTokenSource attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        string? body;
        try
        {
            AccessToken token = await credential.GetTokenAsync(new TokenRequestContext(Scopes), attemptCts.Token);
            if (string.IsNullOrWhiteSpace(token.Token)
                || token.Token.Length > BoundedResponseReader.MaximumBearerTokenLength
                || BoundedResponseReader.ContainsInvalidTokenCharacter(token.Token))
            {
                throw new InvalidOperationException("ARM credential returned an invalid bearer token.");
            }

            using HttpRequestMessage request = new(
                HttpMethod.Get,
                new Uri($"https://management.azure.com{resourceId}?api-version={Uri.EscapeDataString(apiVersion)}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);

            using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptCts.Token);
            if (!response.IsSuccessStatusCode)
            {
                await BoundedResponseReader.DrainBoundedAsync(response.Content, MaximumErrorDrainBytes, attemptCts.Token, cancellationToken);
                return null;
            }

            body = await BoundedResponseReader.ReadStringAsync(response.Content, MaximumResponseBytes, attemptCts.Token);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw BoundedResponseReader.CreateTimeoutException(timeout, exception);
        }

        if (body is null)
        {
            return null;
        }

        try
        {
            byte[] utf8 = BoundedResponseReader.StrictUtf8.GetBytes(body);
            Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = ArmDocumentOptions.MaxDepth });
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
                {
                    if (BoundedResponseReader.ContainsUnpairedSurrogate(reader.GetString()))
                    {
                        return null;
                    }
                }
            }

            return JsonNode.Parse(utf8, documentOptions: ArmDocumentOptions) as JsonObject;
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    private static bool IsSafeResourceId(string resourceId)
    {
        if (!resourceId.StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (resourceId.IndexOfAny(['?', '#', '\\', '@', '%']) >= 0
            || resourceId.Any(character => char.IsControl(character) || char.IsWhiteSpace(character))
            || resourceId.Contains("//", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (string segment in resourceId.Split('/'))
        {
            if (segment is "." or "..")
            {
                return false;
            }
        }

        return true;
    }
}

internal static class BoundedResponseReader
{
    public const int MaximumBearerTokenLength = 16 * 1024;

    public static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static TimeSpan ResolveTimeout(HttpClient http) =>
        http.Timeout is { } configured && configured > TimeSpan.Zero && configured != Timeout.InfiniteTimeSpan
            ? configured
            : TimeSpan.FromSeconds(100);

    public static TaskCanceledException CreateTimeoutException(TimeSpan timeout, Exception inner) =>
        new(
            $"The request was canceled due to the configured timeout of {timeout.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)} seconds elapsing.",
            new TimeoutException($"HTTP request timed out after {timeout.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)} seconds.", inner));

    public static bool ContainsControlCharacter(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (char character in value)
        {
            if (char.IsControl(character))
            {
                return true;
            }
        }

        return false;
    }

    public static bool ContainsControlOrWhitespaceCharacter(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (char character in value)
        {
            if (char.IsControl(character) || char.IsWhiteSpace(character))
            {
                return true;
            }
        }

        return false;
    }

    public static bool ContainsInvalidTokenCharacter(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (char character in value)
        {
            if (!char.IsAscii(character) || char.IsControl(character) || char.IsWhiteSpace(character))
            {
                return true;
            }
        }

        return false;
    }

    public static bool ContainsUnpairedSurrogate(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (!char.IsSurrogate(current))
            {
                continue;
            }

            if (char.IsHighSurrogate(current)
                && index + 1 < value.Length
                && char.IsLowSurrogate(value[index + 1]))
            {
                index++;
                continue;
            }

            return true;
        }

        return false;
    }

    public static async Task<string?> ReadStringAsync(HttpContent content, int maxBytes, CancellationToken cancellationToken)
    {
        long wireLimit = (long)maxBytes + 3;
        if (content.Headers.ContentLength is { } length && length > wireLimit)
        {
            return null;
        }

        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken);
        using MemoryStream buffer = new();
        byte[] chunk = new byte[16 * 1024];
        long total = 0;
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            total += read;
            if (total > wireLimit)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        ReadOnlySpan<byte> span = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            span = span[3..];
        }

        if (span.Length > maxBytes)
        {
            return null;
        }

        try
        {
            return StrictUtf8.GetString(span);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    public static async Task DrainBoundedAsync(
        HttpContent content,
        int maxBytes,
        CancellationToken attemptToken,
        CancellationToken callerToken)
    {
        try
        {
            if (content.Headers.ContentLength is { } length && length > maxBytes)
            {
                return;
            }

            await using Stream stream = await content.ReadAsStreamAsync(attemptToken);
            byte[] buffer = new byte[4096];
            int drained = 0;
            while (drained < maxBytes)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, maxBytes - drained)), attemptToken);
                if (read == 0)
                {
                    break;
                }

                drained += read;
            }
        }
        catch (Exception exception) when ((exception is IOException or HttpRequestException && !callerToken.IsCancellationRequested)
            || (exception is OperationCanceledException && !callerToken.IsCancellationRequested))
        {
            // Keep-alive draining is best effort and must not mask the HTTP status.
        }
    }
}
