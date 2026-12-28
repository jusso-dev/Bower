using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Bower.Redaction.Privacy;

namespace Bower.Redaction.Detectors;

/// <summary>
/// Value detector for a privacy profile's custom detector. Runs wherever built-in value
/// detectors run, reports category <c>custom</c> and joins the engine's longest-first
/// overlap resolution (unless its action does not redact; see <see cref="PrivacyEngine"/>).
/// <c>wholeWord</c> is part of the compiled pattern (a non-word character or the start or
/// end of the text on both ends), and a
/// match whose start or end falls inside a UTF-16 surrogate pair is widened to the whole
/// pair.
/// </summary>
public sealed class CustomPatternDetector : ISensitiveDetector
{
    /// <summary>
    /// Longest value (UTF-16 units) custom detectors scan; a longer value fails the
    /// redaction (quarantine) while any custom detector is enabled.
    /// </summary>
    public const int MaximumScannedLength = 65_536;

    /// <summary>Most custom detector matches per event (all custom detectors and values).</summary>
    public const int MaximumMatchesPerEvent = 4_096;

    private const int MaximumWarmUpAttempts = 20;

    private readonly CustomDetectorDefinition definition;
    private readonly string? requiredLiteral;
    private readonly StringComparison literalComparison;

    public CustomPatternDetector(CustomDetectorDefinition definition)
    {
        this.definition = definition ?? throw new ArgumentNullException(nameof(definition));
        requiredLiteral = ExtractRequiredLiteral(definition.Pattern);
        literalComparison = definition.IgnoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    }

    public string Id => definition.Id;

    public string Category => DetectorCategories.Custom;

    public CustomDetectorDefinition Definition => definition;

    internal bool RequiresWholeWord => definition.WholeWord;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches) =>
        Detect(text, matches, int.MaxValue);

    /// <summary>
    /// Appends at most <paramref name="limit"/> matches. Returns false (having stopped
    /// scanning) when the text holds more.
    /// </summary>
    public bool Detect(ReadOnlySpan<char> text, ICollection<DetectionMatch> matches, int limit)
    {
        ArgumentNullException.ThrowIfNull(matches);
        if (text.IsEmpty)
        {
            return true;
        }

        if (requiredLiteral is not null && !text.Contains(requiredLiteral, literalComparison))
        {
            return true;
        }

        if (!definition.WholeWord)
        {
            return DetectUnwrapped(text, matches, limit);
        }

        int wrappedLength = text.Length + 2;
        char[]? rented = wrappedLength <= 512 ? null : ArrayPool<char>.Shared.Rent(wrappedLength);
        Span<char> buffer = rented is null ? stackalloc char[512] : rented;
        try
        {
            buffer[0] = CustomPatternTranslator.WholeWordSentinel;
            text.CopyTo(buffer[1..]);
            buffer[text.Length + 1] = CustomPatternTranslator.WholeWordSentinel;
            return DetectWholeWordPreWrapped(text, buffer[..wrappedLength], matches, limit);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buffer[..wrappedLength]));
            if (rented is not null)
            {
                ArrayPool<char>.Shared.Return(rented);
            }
        }
    }

    /// <summary>Zero-allocation path sharing one sentinel-wrapped span across all whole-word custom detectors.</summary>
    internal bool DetectPreWrapped(
        ReadOnlySpan<char> text,
        ReadOnlySpan<char> wrapped,
        ICollection<DetectionMatch> matches,
        int limit)
    {
        if (text.IsEmpty)
        {
            return true;
        }

        if (requiredLiteral is not null && !text.Contains(requiredLiteral, literalComparison))
        {
            return true;
        }

        return definition.WholeWord
            ? DetectWholeWordPreWrapped(text, wrapped, matches, limit)
            : DetectUnwrapped(text, matches, limit);
    }

    private bool DetectWholeWordPreWrapped(
        ReadOnlySpan<char> text,
        ReadOnlySpan<char> wrapped,
        ICollection<DetectionMatch> matches,
        int limit)
    {
        int found = 0;
        int start = 0;
        while (start < wrapped.Length)
        {
            ValueMatch match = default;
            bool success = false;
            foreach (ValueMatch candidate in definition.Regex.EnumerateMatches(wrapped, start))
            {
                match = candidate;
                success = true;
                break;
            }

            if (!success)
            {
                break;
            }

            if (++found > limit)
            {
                return false;
            }

            // Wrapped offsets: the span is [Index + 1, Index + Length - 1); text offsets are one less.
            int end = match.Index + match.Length - 2;
            Add(text, match.Index, end, matches);
            start = end;
        }

        return true;
    }

    private bool DetectUnwrapped(ReadOnlySpan<char> text, ICollection<DetectionMatch> matches, int limit)
    {
        int found = 0;
        foreach (ValueMatch match in definition.Regex.EnumerateMatches(text))
        {
            if (++found > limit)
            {
                return false;
            }

            Add(text, match.Index, match.Index + match.Length, matches);
        }

        return true;
    }

    /// <summary>
    /// True when this detector alone finds at least one match (profile tests). The
    /// non-backtracking engine builds its automaton lazily and keeps what it built when a
    /// match times out, so a cold first match is retried: the outcome then depends on the
    /// pattern and sample only, never on machine speed.
    /// Running every sample at load also warms the automaton used at runtime.
    /// </summary>
    /// <exception cref="RegexMatchTimeoutException">Still timing out after warm-up retries.</exception>
    public bool Matches(string sample)
    {
        ArgumentNullException.ThrowIfNull(sample);
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                List<DetectionMatch> found = [];
                Detect(sample, found, int.MaxValue);
                return found.Count > 0;
            }
            catch (RegexMatchTimeoutException) when (attempt < MaximumWarmUpAttempts)
            {
            }
        }
    }

    private void Add(ReadOnlySpan<char> text, int start, int end, ICollection<DetectionMatch> matches)
    {
        // Widen outward so a surrogate pair is never split (redact the whole character).
        if (start > 0 && start < text.Length && char.IsHighSurrogate(text[start - 1]) && char.IsLowSurrogate(text[start]))
        {
            start--;
        }

        if (end > 0 && end < text.Length && char.IsHighSurrogate(text[end - 1]) && char.IsLowSurrogate(text[end]))
        {
            end++;
        }

        matches.Add(new DetectionMatch(Id, DetectorCategories.Custom, start, end - start, Validated: true));
    }

    /// <summary>
    /// Extracts a sound, mandatory literal substring (length >= 2) from a regex pattern with no
    /// alternation, or null when no safe literal can be guaranteed. Every match of the regex is
    /// mathematically guaranteed to contain the returned literal.
    /// </summary>
    private static string? ExtractRequiredLiteral(string pattern)
    {
        if (pattern.Contains('|', StringComparison.Ordinal))
        {
            return null;
        }

        string? best = null;
        int depth = 0;
        bool inClass = false;
        StringBuilder current = new();
        for (int i = 0; i < pattern.Length; i++)
        {
            char c = pattern[i];
            if (inClass)
            {
                if (c == '\\' && i + 1 < pattern.Length)
                {
                    i++;
                }
                else if (c == ']')
                {
                    inClass = false;
                }

                continue;
            }

            if (c == '[')
            {
                Flush();
                inClass = true;
                continue;
            }

            if (c == '(')
            {
                Flush();
                depth++;
                continue;
            }

            if (c == ')')
            {
                Flush();
                if (depth > 0)
                {
                    depth--;
                }

                continue;
            }

            if (depth > 0)
            {
                continue;
            }

            if (c == '{')
            {
                Flush();
                while (i < pattern.Length && pattern[i] != '}')
                {
                    i++;
                }

                continue;
            }

            if (c is '^' or '$' or '.' or '*' or '+' or '?' or '}')
            {
                Flush();
                continue;
            }

            char literal;
            if (c == '\\')
            {
                if (i + 1 >= pattern.Length)
                {
                    Flush();
                    break;
                }

                char next = pattern[i + 1];
                if (char.IsAsciiLetter(next))
                {
                    Flush();
                    i++;
                    continue;
                }

                literal = next;
                i++;
            }
            else
            {
                literal = c;
            }

            bool optional = i + 1 < pattern.Length && (
                pattern[i + 1] is '?' or '*'
                || (pattern[i + 1] == '{' && i + 2 < pattern.Length && pattern[i + 2] == '0'));
            if (optional)
            {
                Flush();
                continue;
            }

            current.Append(literal);
        }

        Flush();
        return best is { Length: >= 2 } ? best : null;

        void Flush()
        {
            if (current.Length > (best?.Length ?? 0))
            {
                best = current.ToString();
            }

            current.Clear();
        }
    }
}
