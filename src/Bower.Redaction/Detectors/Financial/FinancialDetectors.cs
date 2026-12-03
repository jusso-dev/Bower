using System.Text.RegularExpressions;
using Bower.Redaction.Detectors;
using Bower.Redaction.Privacy;
using Bower.Redaction.Validation;

namespace Bower.Redaction.Detectors.Financial;

/// <summary>
/// Payment card number: 13 to 19 digits, Luhn and a known network prefix required. Groups may
/// be joined by spaces, hyphens or zero-width characters in any layout, or by dots, slashes,
/// underscores or middle dots (or split across array elements) in an exact printed layout, so
/// URL path segments and dotted forms are found while decimals and versions are not.
/// </summary>
public sealed class CreditCardDetector : ISensitiveDetector
{
    // Printed layouts: 16 and 19 digits in fours, Amex 4-6-5, Diners 4-6-4 and 4-4-6,
    // 13-digit Visa 4-4-5.
    private static readonly int[][] GroupedLayouts =
    [
        [4, 4, 4, 4],
        [4, 4, 4, 4, 3],
        [4, 6, 5],
        [4, 6, 4],
        [4, 4, 6],
        [4, 4, 5]
    ];

    public string Id => DetectorIds.CreditCard;
    public string Category => DetectorCategories.Financial;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches) =>
        DigitGroupScanner.Detect(text, 13, 19, IsCard, matches, Id, Category);

    private static bool IsCard(ReadOnlySpan<char> digits, ReadOnlySpan<int> layout, bool grouped, out string? subKind)
    {
        subKind = null;
        if (grouped && !MatchesGroupedLayout(layout))
        {
            return false;
        }

        if (!ChecksumAlgorithms.Luhn(digits))
        {
            return false;
        }

        subKind = ClassifyNetwork(digits);
        return subKind is not null;
    }

    private static bool MatchesGroupedLayout(ReadOnlySpan<int> layout)
    {
        foreach (int[] candidate in GroupedLayouts)
        {
            if (layout.SequenceEqual(candidate))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ClassifyNetwork(ReadOnlySpan<char> digits)
    {
        if (digits[0] == '4' && digits.Length is 13 or 16 or 19)
        {
            return "Visa";
        }

        if (digits.Length == 16)
        {
            int prefix2 = (digits[0] - '0') * 10 + (digits[1] - '0');
            if (prefix2 is >= 51 and <= 55)
            {
                return "Mastercard";
            }

            if (digits.StartsWith("2221", StringComparison.Ordinal) ||
                digits.StartsWith("2720", StringComparison.Ordinal) ||
                (int.TryParse(digits[..4], out int p4) && p4 is >= 2221 and <= 2720))
            {
                return "Mastercard";
            }

            if (digits.StartsWith("6011", StringComparison.Ordinal) ||
                digits.StartsWith("65", StringComparison.Ordinal))
            {
                return "Discover";
            }

            if (digits.StartsWith("35", StringComparison.Ordinal))
            {
                return "JCB";
            }
        }

        if (digits.Length == 15 &&
            (digits.StartsWith("34", StringComparison.Ordinal) ||
             digits.StartsWith("37", StringComparison.Ordinal)))
        {
            return "Amex";
        }

        if (digits.Length is 14 or 16 &&
            (digits.StartsWith("36", StringComparison.Ordinal) ||
             digits.StartsWith("38", StringComparison.Ordinal) ||
             (digits.StartsWith("30", StringComparison.Ordinal) && digits[2] is >= '0' and <= '5')))
        {
            return "Diners";
        }

        return null;
    }
}

public sealed partial class BsbAccountDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.BsbAccount;
    public override string Category => DetectorCategories.Financial;
    protected override Regex Pattern => BsbRegex();

    // BSB (3-3 digits, any common separator) then the account number, separated by a slash,
    // colon or spaces, or by an "account", "acct" or "acc" label. Digit lookarounds instead of
    // \b so a run such as "BSB062000 ACCOUNT12345678" is still found.
    [GeneratedRegex(
        @"(?<![\d.,])(\d{3}[\s\-.,_/\u00B7\u200B-\u200D\u2060\uFEFF]?\d{3})(?:[/\s:]+|\s*(?:account|acct|acc)(?:\s*(?:no\.?|number))?[\s#:.]*)(\d{4,10})(?![\d]|[.,]\d)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BsbRegex();
}

public sealed partial class IbanDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Iban;
    public override string Category => DetectorCategories.Financial;
    protected override Regex Pattern => IbanRegex();
    protected override bool RequiresValidation => true;

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 15 || !HasIbanCandidate(text))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    private static bool HasIbanCandidate(ReadOnlySpan<char> text)
    {
        for (int i = 0; i <= text.Length - 15; i++)
        {
            if (!char.IsAsciiLetter(text[i]) || !char.IsAsciiLetter(text[i + 1])
                || !char.IsAsciiDigit(text[i + 2]) || !char.IsAsciiDigit(text[i + 3]))
            {
                continue;
            }

            if (i > 0 && (char.IsLetterOrDigit(text[i - 1]) || text[i - 1] == '_'))
            {
                continue;
            }

            bool ok = true;
            for (int k = 4; k < 15; k++)
            {
                if (!char.IsAsciiLetterOrDigit(text[i + k]))
                {
                    ok = false;
                    break;
                }
            }

            if (ok)
            {
                return true;
            }
        }

        return false;
    }

    protected override bool Validate(ReadOnlySpan<char> matched)
    {
        Span<char> compact = stackalloc char[34];
        int len = 0;
        foreach (char c in matched)
        {
            if (char.IsWhiteSpace(c))
            {
                continue;
            }

            if (len >= 34)
            {
                return false;
            }

            compact[len++] = char.ToUpperInvariant(c);
        }

        if (len < 15)
        {
            return false;
        }

        // ISO 13616 mod-97 check on rearranged compact[4..len] + compact[0..4] without allocation.
        int total = 0;
        for (int i = 0; i < len; i++)
        {
            char c = compact[(i + 4) % len];
            if (c is >= '0' and <= '9')
            {
                total = ((total * 10) + (c - '0')) % 97;
            }
            else if (c is >= 'A' and <= 'Z')
            {
                int v = c - 'A' + 10;
                total = ((total * 10) + (v / 10)) % 97;
                total = ((total * 10) + (v % 10)) % 97;
            }
            else
            {
                return false;
            }
        }

        return total == 1;
    }

    [GeneratedRegex(@"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IbanRegex();
}

public sealed partial class SwiftBicDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.SwiftBic;
    public override string Category => DetectorCategories.Financial;
    protected override Regex Pattern => SwiftRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 8 || !text.ContainsAnyInRange('A', 'Z'))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    [GeneratedRegex(@"\b([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b", RegexOptions.CultureInvariant)]
    private static partial Regex SwiftRegex();
}

public sealed partial class PayIdDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.PayId;
    public override string Category => DetectorCategories.Financial;
    protected override Regex Pattern => PayIdRegex();

    // PayID is typically email, phone, or ABN — flag explicit PayID labels.
    [GeneratedRegex(
        @"\bPayID[:\s=]+(\S+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PayIdRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 7 || !text.Contains("payid", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string s = text.ToString();
        foreach (Match match in Pattern.Matches(s))
        {
            Group g = match.Groups.Count > 1 ? match.Groups[1] : match.Groups[0];
            matches.Add(new DetectionMatch(Id, Category, g.Index, g.Length, Validated: false));
        }
    }
}
