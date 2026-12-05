using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Bower.Persistence;

public static class ReplayContent
{
    public static bool Equivalent(string left, string right) =>
        string.Equals(Normalize(left), Normalize(right), StringComparison.Ordinal);

    /// <summary>
    /// SHA-256 hash of the canonically normalized redacted envelope (excluding collector
    /// decoration and normalizing keyed HMAC pseudonyms so privacy HMAC key rotations keep
    /// retries deduplicated instead of raising 409 conflicts). Safe to persist in a durable
    /// identity record without storing event bodies.
    /// </summary>
    public static string ComputeHash(string payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string normalized = Normalize(payload, normalizeHmacTokens: true);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return "sha256:" + Convert.ToHexStringLower(hash);
    }

    private static string Normalize(string payload, bool normalizeHmacTokens = false)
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
                Write(writer, root, envelope, original, normalizeHmacTokens);
            }
            return Encoding.UTF8.GetString(stream.ToArray());
        }
        catch (JsonException)
        {
            return payload;
        }
    }

    private static void Write(
        Utf8JsonWriter writer,
        JsonElement value,
        bool envelope = false,
        bool original = false,
        bool normalizeHmacTokens = false)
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
                            Write(writer, attribute.Value, normalizeHmacTokens: normalizeHmacTokens);
                        }
                        writer.WriteEndObject();
                        continue;
                    }
                }
                writer.WritePropertyName(property.Name);
                Write(writer, property.Value, normalizeHmacTokens: normalizeHmacTokens);
            }
            writer.WriteEndObject();
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            writer.WriteStartArray();
            foreach (JsonElement child in value.EnumerateArray())
            {
                Write(writer, child, normalizeHmacTokens: normalizeHmacTokens);
            }
            writer.WriteEndArray();
        }
        else if (normalizeHmacTokens && value.ValueKind == JsonValueKind.String
            && value.GetString() is { } text && IsHmacPseudonym(text))
        {
            writer.WriteStringValue("hmac-sha256:redacted");
        }
        else
        {
            value.WriteTo(writer);
        }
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
