using System.Buffers;
using Bower.Redaction.Privacy;

namespace Bower.Redaction.Detectors;

/// <summary>
/// Decides whether one candidate window of digit groups is a structured identifier.
/// <paramref name="digits"/> holds the window's digits folded to ASCII and
/// <paramref name="layout"/> the digit count of each group in order.
/// </summary>
internal delegate bool DigitWindowRule(ReadOnlySpan<char> digits, ReadOnlySpan<int> layout, bool grouped, out string? subKind);

/// <summary>
/// Linear scanner for structured numbers (TFN, Medicare, IHI, ABN, ACN, payment cards) written
/// as digit groups. Producers write these with many separators and next to letters, so the
/// scanner accepts what a regex with <c>\b</c> anchors and a space-or-hyphen class missed:
/// <list type="bullet">
/// <item>Groups joined by any run of <see cref="IsJoiner"/> characters (spaces, hyphens,
/// zero-width characters) or by one <see cref="IsGroupingSeparator"/> (dot, slash, underscore,
/// middle dot).</item>
/// <item>Any Unicode decimal digit, folded to ASCII before the checksum.</item>
/// <item>Digits next to a letter: a JSON exponent (<c>123456782e0</c>), an id prefix or suffix.</item>
/// </list>
/// The checksum remains the main false-positive control. Three rules keep the wider net off
/// ordinary data: a grouped window must use the identifier's exact layout
/// (<see cref="FitsLayout"/>) and must not continue through a grouping separator into another
/// number (IP addresses, versions, <c>1.234.567.890</c>); and a single group touching a
/// letter is skipped when it sits inside a hexadecimal token such as a hash
/// (<see cref="IsHexToken"/>).
/// </summary>
internal static class DigitGroupScanner
{
    /// <summary>Most digits in any supported identifier (a 19-digit card number).</summary>
    public const int MaximumDigits = 19;

    /// <summary>Shortest hexadecimal token treated as a hash or trace id.</summary>
    public const int MinimumHexToken = 16;

    /// <summary>Fewest hex letters such a token needs; a number with an exponent has one.</summary>
    public const int MinimumHexLetters = 4;

    /// <summary>
    /// Joins separate JSON array elements for one scan (see <c>PrivacyEngine</c>). Groups joined
    /// by it count as grouped, so each detector's grouped layouts apply, but a window is never
    /// rejected for continuing into a neighbouring element.
    /// </summary>
    public const char ElementSeparator = '\u001F';

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdefABCDEF");

    private static readonly SearchValues<char> Joiners = SearchValues.Create(
        " \t\u00A0\u202F-\u200B\u200C\u200D\u2060\uFEFF");

    /// <summary>Space, tab, no-break spaces, hyphen and the zero-width characters.</summary>
    public static bool IsJoiner(char character) => Joiners.Contains(character);

    /// <summary>Dot, slash, underscore and middle dot: also used by decimals, versions and addresses.</summary>
    public static bool IsGroupingSeparator(char character) => character is '.' or '/' or '_' or '·';

    /// <summary>
    /// Adds the longest accepted window at each position, without overlaps, as a match of
    /// <paramref name="id"/>. Every window holds between <paramref name="minimumDigits"/> and
    /// <paramref name="maximumDigits"/> digits. Work is linear in the text length: gaps are
    /// classified once, and a window spans at most <see cref="MaximumDigits"/> groups, so each
    /// digit is read by at most that many windows.
    /// </summary>
    public static void Detect(
        ReadOnlySpan<char> text,
        int minimumDigits,
        int maximumDigits,
        DigitWindowRule rule,
        ICollection<DetectionMatch> matches,
        string id,
        string category)
    {
        if (!ContainsDigit(text))
        {
            return;
        }

        List<(int Start, int End)> groups = FindGroups(text);
        // gaps[i] joins groups[i] and groups[i + 1]; each gap is read once.
        Gap[] gaps = new Gap[Math.Max(0, groups.Count - 1)];
        for (int index = 0; index < gaps.Length; index++)
        {
            gaps[index] = Classify(text, groups[index].End, groups[index + 1].Start);
        }

        List<(int Start, int End)>? hexTokens = null;
        Span<char> digits = stackalloc char[MaximumDigits];
        Span<int> layout = stackalloc int[MaximumDigits];
        int first = 0;
        while (first < groups.Count)
        {
            int bestLast = -1;
            string? bestSubKind = null;
            int count = 0;
            int groupCount = 0;
            bool grouped = false;
            for (int last = first; last < groups.Count; last++)
            {
                if (last > first)
                {
                    Gap gap = gaps[last - 1];
                    if (gap == Gap.None)
                    {
                        break;
                    }

                    grouped |= gap is Gap.Grouping or Gap.Element;
                }

                (int start, int end) = groups[last];
                if (count + (end - start) > maximumDigits)
                {
                    break;
                }

                foreach (char character in text[start..end])
                {
                    digits[count++] = char.IsAsciiDigit(character)
                        ? character
                        : (char)('0' + (int)char.GetNumericValue(character));
                }

                layout[groupCount++] = end - start;
                if (count >= minimumDigits
                    && rule(digits[..count], layout[..groupCount], grouped, out string? subKind)
                    && Stands(text, groups, gaps, first, last, grouped, ref hexTokens))
                {
                    bestLast = last;
                    bestSubKind = subKind;
                }
            }

            if (bestLast < 0)
            {
                first++;
                continue;
            }

            int matchStart = groups[first].Start;
            matches.Add(new DetectionMatch(id, category, matchStart, groups[bestLast].End - matchStart, Validated: true, bestSubKind));
            first = bestLast + 1;
        }
    }

    /// <summary>
    /// Layout rule for identifiers with one canonical grouping: a window joined only by joiners
    /// may write adjacent groups together (<see cref="IsCoarseningOf"/>); a grouped window (a dot,
    /// slash, underscore or middle dot, or separate array elements) must match exactly, so a
    /// decimal such as <c>123456.782</c> is not read as a 3-3-3 TFN.
    /// </summary>
    public static bool FitsLayout(ReadOnlySpan<int> layout, ReadOnlySpan<int> canonical, bool grouped) =>
        grouped ? layout.SequenceEqual(canonical) : IsCoarseningOf(layout, canonical);

    /// <summary>
    /// True when <paramref name="layout"/> is <paramref name="canonical"/> with some adjacent
    /// groups written together, for example 3-6 or 9 for the 3-3-3 TFN layout.
    /// </summary>
    public static bool IsCoarseningOf(ReadOnlySpan<int> layout, ReadOnlySpan<int> canonical)
    {
        int part = 0;
        foreach (int length in layout)
        {
            int sum = 0;
            while (sum < length && part < canonical.Length)
            {
                sum += canonical[part++];
            }

            if (sum != length)
            {
                return false;
            }
        }

        return part == canonical.Length;
    }

    /// <summary>
    /// A hexadecimal token: at least <see cref="MinimumHexToken"/> hex digits, at least
    /// <see cref="MinimumHexLetters"/> of them letters.
    /// </summary>
    internal static bool IsHexToken(ReadOnlySpan<char> token)
    {
        if (token.Length < MinimumHexToken || token.ContainsAnyExcept(HexDigits))
        {
            return false;
        }

        int letters = 0;
        foreach (char character in token)
        {
            if (char.IsAsciiLetter(character) && ++letters >= MinimumHexLetters)
            {
                return true;
            }
        }

        return false;
    }

    private enum Gap
    {
        None,
        Joiner,
        Grouping,
        Element
    }

    private static Gap Classify(ReadOnlySpan<char> text, int start, int end)
    {
        int length = end - start;
        if (length == 1 && IsGroupingSeparator(text[start]))
        {
            return Gap.Grouping;
        }

        if (length == 1 && text[start] == ElementSeparator)
        {
            return Gap.Element;
        }

        foreach (char character in text[start..end])
        {
            if (!IsJoiner(character))
            {
                return Gap.None;
            }
        }

        return Gap.Joiner;
    }

    /// <summary>
    /// A grouped window must not continue through a grouping separator into a plain number,
    /// and a single group touching a letter must not sit inside a hexadecimal token.
    /// </summary>
    private static bool Stands(
        ReadOnlySpan<char> text,
        List<(int Start, int End)> groups,
        Gap[] gaps,
        int first,
        int last,
        bool grouped,
        ref List<(int Start, int End)>? hexTokens)
    {
        if (grouped)
        {
            if (first > 0 && ContinuesInto(text, gaps[first - 1], groups[first - 1].End, groups[first - 1]))
            {
                return false;
            }

            if (last + 1 < groups.Count && ContinuesInto(text, gaps[last], groups[last].End, groups[last + 1]))
            {
                return false;
            }
        }

        if (first != last)
        {
            return true;
        }

        (int start, int end) = groups[first];
        bool letterBefore = start > 0 && char.IsAsciiLetter(text[start - 1]);
        bool letterAfter = end < text.Length && char.IsAsciiLetter(text[end]);
        if (!letterBefore && !letterAfter)
        {
            return true;
        }

        hexTokens ??= FindHexTokens(text);
        int low = 0;
        int high = hexTokens.Count;
        while (low < high)
        {
            int middle = low + ((high - low) / 2);
            if (hexTokens[middle].Start <= start)
            {
                low = middle + 1;
            }
            else
            {
                high = middle;
            }
        }

        return !(low > 0 && end <= hexTokens[low - 1].End);
    }

    /// <summary>
    /// True when the window continues through a grouping separator into a neighbouring group:
    /// any digit group after a dot, underscore or middle dot (versions such as v2.123.456.782,
    /// addresses), but after a slash only a plain number, because a path segment such as
    /// <c>/v1/</c> is a word and a card number written as path segments after it still stands.
    /// </summary>
    private static bool ContinuesInto(ReadOnlySpan<char> text, Gap gap, int gapStart, (int Start, int End) neighbour)
    {
        if (gap != Gap.Grouping)
        {
            return false;
        }

        return text[gapStart] != '/'
            || ((neighbour.Start == 0 || !char.IsLetter(text[neighbour.Start - 1]))
                && (neighbour.End == text.Length || !char.IsLetter(text[neighbour.End])));
    }

    private static bool ContainsDigit(ReadOnlySpan<char> text)
    {
        if (text.ContainsAnyInRange('0', '9'))
        {
            return true;
        }

        if (!text.ContainsAnyExceptInRange('\0', '\u007F'))
        {
            return false;
        }

        foreach (char character in text)
        {
            if (char.IsDigit(character))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Maximal runs of Unicode decimal digits, in order.</summary>
    private static List<(int Start, int End)> FindGroups(ReadOnlySpan<char> text)
    {
        List<(int Start, int End)> groups = [];
        int index = 0;
        while (index < text.Length)
        {
            if (!char.IsDigit(text[index]))
            {
                index++;
                continue;
            }

            int start = index;
            while (index < text.Length && char.IsDigit(text[index]))
            {
                index++;
            }

            groups.Add((start, index));
        }

        return groups;
    }

    /// <summary>Maximal ASCII letter-or-digit runs that are hexadecimal tokens, in order.</summary>
    private static List<(int Start, int End)> FindHexTokens(ReadOnlySpan<char> text)
    {
        List<(int Start, int End)> found = [];
        int index = 0;
        while (index < text.Length)
        {
            if (!char.IsAsciiLetterOrDigit(text[index]))
            {
                index++;
                continue;
            }

            int start = index;
            while (index < text.Length && char.IsAsciiLetterOrDigit(text[index]))
            {
                index++;
            }

            if (IsHexToken(text[start..index]))
            {
                found.Add((start, index));
            }
        }

        return found;
    }
}
