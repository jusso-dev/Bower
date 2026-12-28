using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bower.Integrity;

/// <summary>
/// Deterministic JSON for signing: object keys sorted ordinally, no insignificant
/// whitespace, numbers and strings as System.Text.Json writes them.
/// </summary>
public static class CanonicalJson
{
    public const int MaximumDepth = 64;

    public static byte[] Bytes(JsonNode? node)
    {
        using MemoryStream stream = new();
        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = false }))
        {
            Write(writer, node, depth: 0);
        }

        return stream.ToArray();
    }

    public static string Text(JsonNode? node) => Encoding.UTF8.GetString(Bytes(node));

    private static void Write(Utf8JsonWriter writer, JsonNode? node, int depth)
    {
        if (depth > MaximumDepth)
        {
            throw new InvalidDataException($"Canonical JSON depth exceeds maximum allowed depth ({MaximumDepth}).");
        }

        switch (node)
        {
            case null:
                writer.WriteNullValue();
                break;
            case JsonObject obj:
                KeyValuePair<string, JsonNode?>[] ordered;
                try
                {
                    ordered = [.. obj.OrderBy(item => item.Key, StringComparer.Ordinal)];
                }
                catch (Exception exception) when (exception is InvalidOperationException
                    or ArgumentException
                    or EncoderFallbackException)
                {
                    throw new InvalidDataException(
                        "Canonical JSON object contains invalid property names or duplicate keys.",
                        exception);
                }

                writer.WriteStartObject();
                foreach (KeyValuePair<string, JsonNode?> property in ordered)
                {
                    RequireWellFormedUtf16(property.Key);
                    writer.WritePropertyName(property.Key);
                    Write(writer, property.Value, depth + 1);
                }

                writer.WriteEndObject();
                break;
            case JsonArray array:
                writer.WriteStartArray();
                foreach (JsonNode? item in array)
                {
                    Write(writer, item, depth + 1);
                }

                writer.WriteEndArray();
                break;
            case JsonValue value:
                try
                {
                    if (value.GetValueKind() == JsonValueKind.String)
                    {
                        if (value.TryGetValue(out string? text) && text is not null)
                        {
                            RequireWellFormedUtf16(text);
                        }
                        else if (value.TryGetValue(out char ch) && char.IsSurrogate(ch))
                        {
                            throw new InvalidDataException("Canonical JSON cannot contain unpaired UTF-16 surrogates.");
                        }
                    }

                    value.WriteTo(writer);
                }
                catch (Exception exception) when (exception is InvalidOperationException
                    or ArgumentException
                    or EncoderFallbackException)
                {
                    throw new InvalidDataException(
                        "Canonical JSON contains an invalid value or unpaired UTF-16 surrogate.",
                        exception);
                }

                break;
            default:
                node.WriteTo(writer);
                break;
        }
    }

    private static void RequireWellFormedUtf16(string value)
    {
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

            throw new InvalidDataException("Canonical JSON cannot contain unpaired UTF-16 surrogates.");
        }
    }
}
