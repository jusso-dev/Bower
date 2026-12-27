using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Bower.Persistence;

public static partial class ReplayContent
{
    public const string ExactHashPrefix = "sha256:";
    public const string KeyedHashPrefix = "sha256-cmp-v1:";

    public static bool Equivalent(string left, string right) =>
        string.Equals(Normalize(left), Normalize(right), StringComparison.Ordinal);

    /// <summary>
    /// SHA-256 hash of the canonically normalized payload (excluding collector decoration).
    /// Safe to persist in a durable identity record without storing event bodies.
    /// Set <paramref name="excludeTimeGenerated"/> to <see langword="true"/> only for
    /// collector-generated privacy alerts whose <c>timeGenerated</c> is stamped with collector
    /// clock time when the source event's timestamp was out of window.
    /// </summary>
    public static string ComputeHash(string payload, bool excludeTimeGenerated = false)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string normalized = Normalize(payload, excludeTimeGenerated);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return ExactHashPrefix + Convert.ToHexStringLower(hash);
    }

    /// <summary>
    /// SHA-256 hash of the canonically normalized redacted envelope that remains stable across
    /// privacy HMAC key rotations while still distinguishing different pseudonymized source
    /// values under the same event identity without creating an unkeyed verifier.
    /// Both whole-field HMAC pseudonyms and detector-generated embedded HMAC spans
    /// (<c>hmac-sha256:&lt;keyId&gt;:&lt;64-hex&gt;</c>) are replaced inside the hash preimage
    /// with a keyed HMAC-SHA256 digest (using the separately managed <paramref name="comparisonKey"/>)
    /// of the corresponding pre-redaction value or span from <paramref name="sourcePayload"/>.
    /// Returns a <c>sha256-cmp-v1:</c> prefixed digest when keyed comparison is active so stored
    /// records self-describe their comparison mode; falls back to exact
    /// <see cref="ComputeHash(string, bool)"/> (<c>sha256:</c>) when <paramref name="comparisonKey"/>
    /// is empty so no unkeyed digest of raw PII is ever produced or persisted.
    /// </summary>
    public static string ComputeRotationSafeHash(
        string redactedPayload,
        string? sourcePayload,
        string eventId,
        ReadOnlySpan<byte> comparisonKey,
        bool excludeTimeGenerated = false)
    {
        ArgumentNullException.ThrowIfNull(redactedPayload);
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        if (string.IsNullOrEmpty(sourcePayload) || comparisonKey.IsEmpty)
        {
            return ComputeHash(redactedPayload, excludeTimeGenerated);
        }

        string normalized = NormalizeRotationSafe(redactedPayload, sourcePayload, eventId, comparisonKey, excludeTimeGenerated);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return KeyedHashPrefix + Convert.ToHexStringLower(hash);
    }

    public static bool IsKeyedComparisonHash(string contentHash) =>
        !string.IsNullOrEmpty(contentHash) && contentHash.StartsWith(KeyedHashPrefix, StringComparison.Ordinal);

    internal static bool IsHmacPseudonym(string text)
    {
        const string prefix = "hmac-sha256:";
        if (!text.StartsWith(prefix, StringComparison.Ordinal))
        {
            return false;
        }

        int lastColon = text.LastIndexOf(':');
        if (lastColon < prefix.Length - 1)
        {
            return false;
        }

        // Support both hmac-sha256:<keyId>:<64-hex> and hmac-sha256:<64-hex> (empty keyId).
        if (lastColon == prefix.Length)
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
            if (!char.IsAsciiHexDigit(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static string Normalize(string payload, bool excludeTimeGenerated = false)
    {
        string trimmed = payload.StartsWith('\uFEFF') ? payload[1..] : payload;
        try
        {
            using JsonDocument document = JsonDocument.Parse(trimmed, new JsonDocumentOptions { MaxDepth = 32 });
            JsonElement root = document.RootElement;
            bool envelope = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("schemaVersion", out _)
                && root.TryGetProperty("eventType", out _);
            bool original = envelope && root.TryGetProperty("eventOriginalId", out JsonElement id)
                && id.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(id.GetString());
            using MemoryStream stream = new();
            using (Utf8JsonWriter writer = new(stream))
            {
                Write(
                    writer,
                    root,
                    sourceValue: null,
                    identityScope: null,
                    comparisonKey: ReadOnlySpan<byte>.Empty,
                    path: string.Empty,
                    envelope,
                    original,
                    excludeTimeGenerated);
            }
            return Encoding.UTF8.GetString(stream.ToArray());
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return payload;
        }
    }

    private static string NormalizeRotationSafe(
        string redactedPayload,
        string sourcePayload,
        string eventId,
        ReadOnlySpan<byte> comparisonKey,
        bool excludeTimeGenerated)
    {
        string trimmedRedacted = redactedPayload.StartsWith('\uFEFF') ? redactedPayload[1..] : redactedPayload;
        string trimmedSource = sourcePayload.StartsWith('\uFEFF') ? sourcePayload[1..] : sourcePayload;
        try
        {
            using JsonDocument redactedDoc = JsonDocument.Parse(trimmedRedacted, new JsonDocumentOptions { MaxDepth = 32 });
            using JsonDocument sourceDoc = JsonDocument.Parse(trimmedSource, new JsonDocumentOptions { MaxDepth = 32 });
            JsonElement root = redactedDoc.RootElement;
            bool envelope = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("schemaVersion", out _)
                && root.TryGetProperty("eventType", out _);
            string? originalId = envelope
                && root.TryGetProperty("eventOriginalId", out JsonElement id)
                && id.ValueKind == JsonValueKind.String
                && !string.IsNullOrEmpty(id.GetString())
                ? id.GetString()
                : null;
            bool original = originalId is not null;
            string identityScope = originalId ?? eventId;
            using MemoryStream stream = new();
            using (Utf8JsonWriter writer = new(stream))
            {
                Write(
                    writer,
                    root,
                    sourceDoc.RootElement,
                    identityScope,
                    comparisonKey,
                    path: string.Empty,
                    envelope,
                    original,
                    excludeTimeGenerated);
            }
            return Encoding.UTF8.GetString(stream.ToArray());
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return Normalize(redactedPayload, excludeTimeGenerated);
        }
    }

    private static void Write(
        Utf8JsonWriter writer,
        JsonElement value,
        JsonElement? sourceValue,
        string? identityScope,
        ReadOnlySpan<byte> comparisonKey,
        string path = "",
        bool envelope = false,
        bool original = false,
        bool excludeTimeGenerated = false)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            writer.WriteStartObject();
            foreach (JsonProperty property in value.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
            {
                // Exclude only collector decoration, never unknown source fields.
                if (envelope && (property.Name is "collector" or "security" or "timeObserved"
                    || (excludeTimeGenerated && property.Name == "timeGenerated")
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
                                identityScope,
                                comparisonKey,
                                $"{childPath}.{attribute.Name}");
                        }
                        writer.WriteEndObject();
                        continue;
                    }
                }
                writer.WritePropertyName(property.Name);
                Write(writer, property.Value, childSource, identityScope, comparisonKey, childPath);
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
                Write(writer, child, childSource, identityScope, comparisonKey, $"{path}[{index}]");
                index++;
            }
            writer.WriteEndArray();
        }
        else if (identityScope is not null
            && !comparisonKey.IsEmpty
            && value.ValueKind == JsonValueKind.String
            && value.GetString() is { } text
            && text.Contains("hmac-sha256:", StringComparison.Ordinal)
            && TryGetSourceScalarText(sourceValue, out string? rawText)
            && rawText is not null)
        {
            writer.WriteStringValue(NormalizeHmacString(text, rawText, identityScope, path, comparisonKey));
        }
        else
        {
            value.WriteTo(writer);
        }
    }

    private static string NormalizeHmacString(
        string redactedText,
        string rawSourceText,
        string identityScope,
        string path,
        ReadOnlySpan<byte> comparisonKey)
    {
        if (IsHmacPseudonym(redactedText))
        {
            byte[] preimage = Encoding.UTF8.GetBytes($"{identityScope}\u001f{path}\u001f{rawSourceText}");
            try
            {
                byte[] leafMac = HMACSHA256.HashData(comparisonKey, preimage);
                return "hmac-cmp-v1:" + Convert.ToHexStringLower(leafMac);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(preimage);
            }
        }

        MatchCollection matches;
        try
        {
            matches = EmbeddedHmacTokenRegex().Matches(redactedText);
        }
        catch (RegexMatchTimeoutException)
        {
            return redactedText;
        }

        if (matches.Count == 0)
        {
            return redactedText;
        }

        StringBuilder builder = new(redactedText.Length);
        int rPos = 0;
        int sPos = 0;
        for (int index = 0; index < matches.Count; index++)
        {
            Match match = matches[index];
            string prefix = redactedText[rPos..match.Index];
            if (!TryAdvanceSourcePastPrefix(rawSourceText, prefix, ref sPos))
            {
                return redactedText;
            }

            int rawSpanStart = sPos;
            int afterToken = match.Index + match.Length;
            bool isLast = index == matches.Count - 1;
            string nextLiteral = isLast
                ? redactedText[afterToken..]
                : redactedText[afterToken..matches[index + 1].Index];

            if (!TryFindRawSpanEnd(rawSourceText, rawSpanStart, nextLiteral, isLast, out int rawSpanEnd))
            {
                return redactedText;
            }

            string rawSpan = rawSourceText[rawSpanStart..rawSpanEnd];
            byte[] spanPreimage = Encoding.UTF8.GetBytes($"{identityScope}\u001f{path}\u001fspan:{index}\u001f{rawSpan}");
            byte[] spanMac;
            try
            {
                spanMac = HMACSHA256.HashData(comparisonKey, spanPreimage);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(spanPreimage);
            }

            builder.Append(prefix);
            builder.Append("hmac-cmp-v1:");
            builder.Append(Convert.ToHexStringLower(spanMac));

            rPos = afterToken;
            sPos = rawSpanEnd;
        }

        builder.Append(redactedText[rPos..]);
        return builder.ToString();
    }

    private static bool TryAdvanceSourcePastPrefix(string source, string prefix, ref int sPos)
    {
        if (prefix.Length == 0)
        {
            return true;
        }

        if (source.AsSpan(sPos).StartsWith(prefix, StringComparison.Ordinal))
        {
            sPos += prefix.Length;
            return true;
        }

        int exact = source.IndexOf(prefix, sPos, StringComparison.Ordinal);
        if (exact >= 0)
        {
            sPos = exact + prefix.Length;
            return true;
        }

        // If an earlier non-HMAC redaction (for example [REDACTED] or *** masking) changed
        // part of the prefix, anchor on the trailing literal segment after the last marker.
        int markerEnd = Math.Max(
            LastEndOf(prefix, "[REDACTED]"),
            LastEndOf(prefix, "***"));
        if (markerEnd > 0 && markerEnd < prefix.Length)
        {
            string suffix = prefix[markerEnd..];
            int idx = source.IndexOf(suffix, sPos, StringComparison.Ordinal);
            if (idx >= 0)
            {
                sPos = idx + suffix.Length;
                return true;
            }
        }

        return false;
    }

    private static bool TryFindRawSpanEnd(
        string source,
        int rawSpanStart,
        string nextLiteral,
        bool isLast,
        out int rawSpanEnd)
    {
        if (nextLiteral.Length == 0)
        {
            rawSpanEnd = isLast ? source.Length : rawSpanStart;
            return isLast;
        }

        if (isLast && source.AsSpan(rawSpanStart).EndsWith(nextLiteral, StringComparison.Ordinal))
        {
            rawSpanEnd = source.Length - nextLiteral.Length;
            return true;
        }

        int exact = source.IndexOf(nextLiteral, rawSpanStart, StringComparison.Ordinal);
        if (exact >= 0)
        {
            rawSpanEnd = exact;
            return true;
        }

        // If a later non-HMAC redaction changed the tail of nextLiteral, anchor on the
        // literal prefix before the first redaction marker.
        int markerStart = FirstIndexOfMarker(nextLiteral);
        if (markerStart > 0)
        {
            string anchor = nextLiteral[..markerStart];
            int idx = source.IndexOf(anchor, rawSpanStart, StringComparison.Ordinal);
            if (idx >= 0)
            {
                rawSpanEnd = idx;
                return true;
            }
        }

        rawSpanEnd = 0;
        return false;
    }

    private static int LastEndOf(string text, string marker)
    {
        int idx = text.LastIndexOf(marker, StringComparison.Ordinal);
        return idx >= 0 ? idx + marker.Length : -1;
    }

    private static int FirstIndexOfMarker(string text)
    {
        int redactedIdx = text.IndexOf("[REDACTED]", StringComparison.Ordinal);
        int maskIdx = text.IndexOf("***", StringComparison.Ordinal);
        if (redactedIdx < 0) return maskIdx;
        if (maskIdx < 0) return redactedIdx;
        return Math.Min(redactedIdx, maskIdx);
    }

    [GeneratedRegex(
        @"hmac-sha256:(?:[^:\s]+:)?[0-9a-fA-F]{64}",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex EmbeddedHmacTokenRegex();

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
}
