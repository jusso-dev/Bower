using System.Text.Json;
using Bower.Abstractions;

namespace Bower.Core;

/// <summary>
/// Exact producer identity tuples. Loaded once; changing scopes requires restart. Shared by
/// the HTTP collector (producer = ingest token id) and the Azure Functions collector
/// (producer = Entra caller identity); the file format and semantics are identical.
/// </summary>
public sealed class ProducerAuthorization
{
    private sealed record Identity(
        string Name, string Environment, string? TenantId, string? Instance,
        string? Hostname, string? IpAddress, int? Port);

    private readonly HashSet<(string Producer, Identity Identity)> scopes = [];
    private readonly bool singleTrustDomain;

    public ProducerAuthorization(string? path, bool singleTrustDomain = false)
    {
        this.singleTrustDomain = singleTrustDomain;
        if (path is null)
        {
            return; // Default deny; authentication alone grants no event identity.
        }

        if (singleTrustDomain)
        {
            throw new InvalidOperationException("Producer scopes and single trust domain mode are mutually exclusive.");
        }

        try
        {
            Load(ReadBoundedScopesText(path));
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or FormatException or KeyNotFoundException or ArgumentException)
        {
            // Never echo configuration or candidate values in diagnostics.
            throw new FormatException("Invalid producer scopes file.");
        }
    }

    private ProducerAuthorization()
    {
    }

    /// <summary>Maximum scopes document size (file or inline setting).</summary>
    public const int MaximumScopesBytes = 1_048_576;

    /// <summary>Number of configured identity tuples (metadata only, for status).</summary>
    public int ScopeCount => scopes.Count;

    /// <summary>
    /// Loads the same JSON array format as the scopes file from configuration text, for hosts
    /// without a mounted file (for example an app setting). Null or blank means default deny.
    /// </summary>
    public static ProducerAuthorization FromJson(string? json)
    {
        ProducerAuthorization authorization = new();
        if (string.IsNullOrWhiteSpace(json))
        {
            return authorization;
        }

        if (json[0] == '\uFEFF')
        {
            json = json[1..];
            if (string.IsNullOrWhiteSpace(json))
            {
                return authorization;
            }
        }

        try
        {
            if (HttpGuardHelpers.ContainsUnpairedSurrogate(json)
                || System.Text.Encoding.UTF8.GetByteCount(json) > MaximumScopesBytes)
            {
                throw new FormatException();
            }

            authorization.Load(json);
            return authorization;
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or FormatException or KeyNotFoundException or ArgumentException)
        {
            throw new FormatException("Invalid producer scopes document.");
        }
    }

    private static readonly System.Text.UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private void Load(string json)
    {
        try
        {
            _ = StrictUtf8.GetByteCount(json);
        }
        catch (System.Text.EncoderFallbackException exception)
        {
            throw new FormatException("Producer scopes document contains invalid UTF-16 surrogates.", exception);
        }

        using JsonDocument document = JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 8 });
        if (document.RootElement.GetArrayLength() > 4096)
        {
            throw new FormatException();
        }

        foreach (JsonElement item in document.RootElement.EnumerateArray())
        {
            CheckObject(item, ["producer", "application", "source"]);
            string producer = RequiredString(item, "producer", configuration: true);
            if (producer.Length > 64 || producer.Any(char.IsWhiteSpace))
            {
                throw new FormatException();
            }

            scopes.Add((producer, ReadIdentity(item, configuration: true)));
        }
    }

    public bool IsAuthorized(string producer, JsonElement candidate)
    {
        if (singleTrustDomain)
        {
            return true;
        }

        try
        {
            Identity identity = ReadIdentity(candidate, configuration: false);
            return scopes.Contains((producer, identity));
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or FormatException or KeyNotFoundException)
        {
            return false;
        }
    }

    /// <summary>Combines this baseline authorization with additional verified managed scopes.</summary>
    public ProducerAuthorization MergeWith(ProducerAuthorization additional)
    {
        ArgumentNullException.ThrowIfNull(additional);
        if (singleTrustDomain)
        {
            return this;
        }

        ProducerAuthorization merged = new();
        merged.scopes.UnionWith(scopes);
        merged.scopes.UnionWith(additional.scopes);

        return merged;
    }

    private static Identity ReadIdentity(JsonElement root, bool configuration)
    {
        CheckObject(root);
        JsonElement application = root.GetProperty("application");
        CheckObject(application, configuration ? ["name", "environment", "tenantId", "instance"] : null);
        JsonElement source = root.TryGetProperty("source", out JsonElement value) ? value : default;
        if (source.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null))
        {
            CheckObject(source, configuration ? ["hostname", "ipAddress", "port"] : null);
        }

        int? parsedPort = source.ValueKind == JsonValueKind.Object && source.TryGetProperty("port", out JsonElement port)
            && port.ValueKind != JsonValueKind.Null ? port.GetInt32() : null;
        if (configuration && parsedPort is < 1 or > 65535)
        {
            throw new FormatException();
        }

        return new Identity(
            RequiredString(application, "name", configuration), RequiredString(application, "environment", configuration),
            OptionalString(application, "tenantId", configuration), OptionalString(application, "instance", configuration),
            OptionalString(source, "hostname", configuration), OptionalString(source, "ipAddress", configuration),
            parsedPort);
    }

    private static string ReadBoundedScopesText(string path)
    {
        byte[] bytes = HttpGuardHelpers.ReadBoundedFileBytes(path, MaximumScopesBytes + 3)
            ?? throw new FormatException();
        ReadOnlySpan<byte> span = bytes;
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            span = span[3..];
        }

        if (span.Length > MaximumScopesBytes)
        {
            throw new FormatException();
        }

        try
        {
            return StrictUtf8.GetString(span);
        }
        catch (System.Text.DecoderFallbackException exception)
        {
            throw new FormatException("Invalid producer scopes file.", exception);
        }
    }

    private static void CheckObject(JsonElement value, string[]? allowed = null)
    {
        HashSet<string> names = new(StringComparer.Ordinal);
        foreach (JsonProperty property in value.EnumerateObject())
        {
            if (!names.Add(property.Name) || (allowed is not null && !allowed.Contains(property.Name, StringComparer.Ordinal)))
            {
                throw new FormatException();
            }
        }
    }

    private static string RequiredString(JsonElement value, string name, bool configuration) =>
        OptionalString(value, name, configuration) is { } text && !string.IsNullOrWhiteSpace(text)
            ? text : throw new FormatException();

    private static string? OptionalString(JsonElement value, string name, bool configuration)
    {
        string? text = value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out JsonElement field)
            ? field.GetString() : null;
        if (configuration && text is not null && HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(text))
        {
            throw new FormatException();
        }

        return text;
    }
}

/// <summary>
/// Thread-safe holder combining local startup producer scopes with verified ECDSA-signed
/// managed scopes pulled from the Management API.
/// </summary>
public sealed class ProducerAuthorizationHolder(ProducerAuthorization baseline, TimeProvider? clock = null)
{
    private sealed record Deployment(ProducerAuthorization Combined, string Hash, DateTimeOffset ExpiresAt);
    private readonly ProducerAuthorization local = baseline ?? throw new ArgumentNullException(nameof(baseline));
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private Deployment? managed;

    private Deployment? Active => Volatile.Read(ref managed) is { } deployment && time.GetUtcNow() < deployment.ExpiresAt
        ? deployment : null;

    public ProducerAuthorization Current => Active?.Combined ?? local;

    public string? ManagedScopesHash => Active?.Hash;

    public bool IsAuthorized(string producer, JsonElement candidate) =>
        Current.IsAuthorized(producer, candidate);

    public void ApplyManagedScopes(ProducerAuthorization authorization, string hash, DateTimeOffset expiresAt)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        ArgumentException.ThrowIfNullOrWhiteSpace(hash);
        Deployment? previous = Volatile.Read(ref managed);
        ProducerAuthorization combined = previous?.Hash == hash ? previous.Combined : local.MergeWith(authorization);
        Volatile.Write(ref managed, new Deployment(combined, hash, expiresAt));
    }
}
