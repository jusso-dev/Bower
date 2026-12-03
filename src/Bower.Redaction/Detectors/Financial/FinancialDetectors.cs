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

            if (digits.StartsWith("2221") ||
                digits.StartsWith("2720") ||
                (int.TryParse(digits[..4], out int p4) && p4 is >= 2221 and <= 2720))
            {
                return "Mastercard";
            }

            if (digits.StartsWith("6011") ||
                digits.StartsWith("65"))
            {
                return "Discover";
            }

            if (digits.StartsWith("35"))
            {
                return "JCB";
            }
        }

        if (digits.Length == 15 &&
            (digits.StartsWith("34") ||
             digits.StartsWith("37")))
        {
            return "Amex";
        }

        if (digits.Length is 14 or 16 &&
            (digits.StartsWith("36") ||
             digits.StartsWith("38") ||
             (digits.StartsWith("30") && digits[2] is >= '0' and <= '5')))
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

    protected override bool Validate(ReadOnlySpan<char> matched)
    {
        string compact = string.Concat(matched.ToString().Where(c => !char.IsWhiteSpace(c))).ToUpperInvariant();
        if (compact.Length is < 15 or > 34)
        {
            return false;
        }

        // ISO 13616 mod-97 check
        string rearranged = compact[4..] + compact[..4];
        int total = 0;
        foreach (char c in rearranged)
        {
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
        if (!MayMatch(text))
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
