using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Bower.Persistence;

public static class ReplayContent
{
    public static bool Equivalent(string left, string right) =>
        string.Equals(Normalize(left), Normalize(right), StringComparison.Ordinal);

    /// <summary>
    /// SHA-256 hash of the canonically normalized payload (excluding collector decoration).
    /// Safe to persist in a durable identity record without storing event bodies.
    /// </summary>
    public static string ComputeHash(string payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string normalized = Normalize(payload);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return "sha256:" + Convert.ToHexStringLower(hash);
    }

    /// <summary>
    /// SHA-256 hash of the canonically normalized redacted envelope that remains stable across
    /// privacy HMAC key rotations while still distinguishing different pseudonymized source
    /// values under the same <paramref name="eventId"/> without creating an unkeyed verifier.
    /// Any leaf carrying an HMAC pseudonym (<c>hmac-sha256:&lt;keyId&gt;:&lt;64-hex&gt;</c>) is
    /// replaced inside the hash preimage with a keyed HMAC-SHA256 digest (using the separately
    /// managed <paramref name="comparisonKey"/>) of the corresponding pre-redaction leaf from
    /// <paramref name="sourcePayload"/>. When <paramref name="comparisonKey"/> is empty, falls
    /// back to exact <see cref="ComputeHash(string)"/> so no unkeyed digest of raw PII is ever
    /// produced or persisted.
    /// </summary>
    public static string ComputeRotationSafeHash(
        string redactedPayload,
        string? sourcePayload,
        string eventId,
        ReadOnlySpan<byte> comparisonKey)
    {
        ArgumentNullException.ThrowIfNull(redactedPayload);
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        if (string.IsNullOrEmpty(sourcePayload) || comparisonKey.IsEmpty)
        {
            return ComputeHash(redactedPayload);
        }

        string normalized = NormalizeRotationSafe(redactedPayload, sourcePayload, eventId, comparisonKey);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return "sha256:" + Convert.ToHexStringLower(hash);
    }

    private static string Normalize(string payload)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 32 });
            JsonElement root = document.RootElement;
            bool envelope = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("schemaVersion", out _)
                && root.TryGetProperty("eventType", out _);
            bool original = envelope && root.TryGetProperty("eventOriginalId", out JsonElement id)
                && id.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(id.GetString());
            using MemoryStream stream = new();
            using (Utf8JsonWriter writer = new(stream))
            {
                Write(writer, root, sourceValue: null, eventId: null, comparisonKey: ReadOnlySpan<byte>.Empty, path: string.Empty, envelope, original);
            }
            return Encoding.UTF8.GetString(stream.ToArray());
        }
        catch (JsonException)
        {
            return payload;
        }
    }

    private static string NormalizeRotationSafe(
        string redactedPayload,
        string sourcePayload,
        string eventId,
        ReadOnlySpan<byte> comparisonKey)
    {
        try
        {
            using JsonDocument redactedDoc = JsonDocument.Parse(redactedPayload, new JsonDocumentOptions { MaxDepth = 32 });
            using JsonDocument sourceDoc = JsonDocument.Parse(sourcePayload, new JsonDocumentOptions { MaxDepth = 32 });
            JsonElement root = redactedDoc.RootElement;
            bool envelope = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("schemaVersion", out _)
                && root.TryGetProperty("eventType", out _);
            bool original = envelope && root.TryGetProperty("eventOriginalId", out JsonElement id)
                && id.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(id.GetString());
            using MemoryStream stream = new();
            using (Utf8JsonWriter writer = new(stream))
            {
                Write(writer, root, sourceDoc.RootElement, eventId, comparisonKey, path: string.Empty, envelope, original);
            }
            return Encoding.UTF8.GetString(stream.ToArray());
        }
        catch (JsonException)
        {
            return Normalize(redactedPayload);
        }
    }

    private static void Write(
        Utf8JsonWriter writer,
        JsonElement value,
        JsonElement? sourceValue,
        string? eventId,
        ReadOnlySpan<byte> comparisonKey,
        string path = "",
        bool envelope = false,
        bool original = false)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            writer.WriteStartObject();
            foreach (JsonProperty property in value.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
            {
                // Exclude only collector decoration, never unknown source fields.
                if (envelope && (property.Name is "collector" or "security" or "timeObserved"
                    || (original && property.Name == "eventId")))
                {
                    continue;
                }

                JsonElement? childSource = TryGetSourceProperty(sourceValue, property.Name);
                string childPath = string.IsNullOrEmpty(path) ? property.Name : $"{path}.{property.Name}";

                if (envelope && property.Name == "attributes")
                {
                    if (property.Value.ValueKind == JsonValueKind.Null) continue;
                    if (property.Value.ValueKind == JsonValueKind.Object)
                    {
                        JsonProperty[] sourceAttributes = [.. property.Value.EnumerateObject()
                            .Where(item => !item.Name.Equals("bowerDetections", StringComparison.OrdinalIgnoreCase))
                            .OrderBy(item => item.Name, StringComparer.Ordinal)];
                        if (sourceAttributes.Length == 0) continue;
                        writer.WritePropertyName(property.Name);
                        writer.WriteStartObject();
                        foreach (JsonProperty attribute in sourceAttributes)
                        {
                            writer.WritePropertyName(attribute.Name);
                            Write(
                                writer,
                                attribute.Value,
                                TryGetSourceProperty(childSource, attribute.Name),
                                eventId,
                                comparisonKey,
                                $"{childPath}.{attribute.Name}");
                        }
                        writer.WriteEndObject();
                        continue;
                    }
                }
                writer.WritePropertyName(property.Name);
                Write(writer, property.Value, childSource, eventId, comparisonKey, childPath);
            }
            writer.WriteEndObject();
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            writer.WriteStartArray();
            bool hasSourceArray = sourceValue is { ValueKind: JsonValueKind.Array };
            JsonElement.ArrayEnumerator sourceEnumerator = hasSourceArray
                ? sourceValue!.Value.EnumerateArray()
                : default;
            int index = 0;
            foreach (JsonElement child in value.EnumerateArray())
            {
                JsonElement? childSource = hasSourceArray && sourceEnumerator.MoveNext()
                    ? sourceEnumerator.Current
                    : null;
                Write(writer, child, childSource, eventId, comparisonKey, $"{path}[{index}]");
                index++;
            }
            writer.WriteEndArray();
        }
        else if (eventId is not null
            && !comparisonKey.IsEmpty
            && value.ValueKind == JsonValueKind.String
            && value.GetString() is { } text
            && IsHmacPseudonym(text)
            && TryGetSourceScalarText(sourceValue, out string? rawText))
        {
            byte[] leafMac = HMACSHA256.HashData(comparisonKey, Encoding.UTF8.GetBytes($"{eventId}\u001f{path}\u001f{rawText}"));
            writer.WriteStringValue("hmac-cmp-v1:" + Convert.ToHexStringLower(leafMac));
        }
        else
        {
            value.WriteTo(writer);
        }
    }

    private static bool TryGetSourceScalarText(JsonElement? sourceValue, out string? text)
    {
        if (sourceValue is { } element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.String:
                    text = element.GetString();
                    return text is not null;
                case JsonValueKind.Number:
                case JsonValueKind.True:
                case JsonValueKind.False:
                    text = element.GetRawText();
                    return !string.IsNullOrEmpty(text);
            }
        }

        text = null;
        return false;
    }

    private static JsonElement? TryGetSourceProperty(JsonElement? source, string name)
    {
        if (source is not { ValueKind: JsonValueKind.Object } obj)
        {
            return null;
        }

        if (obj.TryGetProperty(name, out JsonElement exact))
        {
            return exact;
        }

        foreach (JsonProperty property in obj.EnumerateObject())
        {
            if (property.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return property.Value;
            }
        }

        return null;
    }

    private static bool IsHmacPseudonym(string text)
    {
        const string prefix = "hmac-sha256:";
        if (!text.StartsWith(prefix, StringComparison.Ordinal))
        {
            return false;
        }

        int lastColon = text.LastIndexOf(':');
        if (lastColon <= prefix.Length)
        {
            return false;
        }

        ReadOnlySpan<char> hex = text.AsSpan(lastColon + 1);
        if (hex.Length != 64)
        {
            return false;
        }

        foreach (char ch in hex)
        {
            if (!Uri.IsHexDigit(ch))
            {
                return false;
            }
        }

        return true;
    }
}
