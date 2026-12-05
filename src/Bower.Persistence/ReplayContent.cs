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
    /// decoration). Safe to persist in a durable identity record without storing event bodies.
    /// </summary>
    public static string ComputeHash(string payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string normalized = Normalize(payload);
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
                Write(writer, root, envelope, original);
            }
            return Encoding.UTF8.GetString(stream.ToArray());
        }
        catch (JsonException)
        {
            return payload;
        }
    }

    private static void Write(Utf8JsonWriter writer, JsonElement value, bool envelope = false, bool original = false)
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
                            Write(writer, attribute.Value);
                        }
                        writer.WriteEndObject();
                        continue;
                    }
                }
                writer.WritePropertyName(property.Name);
                Write(writer, property.Value);
            }
            writer.WriteEndObject();
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            writer.WriteStartArray();
            foreach (JsonElement child in value.EnumerateArray())
            {
                Write(writer, child);
            }
            writer.WriteEndArray();
        }
        else
        {
            value.WriteTo(writer);
        }
    }
}
