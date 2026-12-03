using System.Text.RegularExpressions;
using Bower.Redaction.Privacy;
using Bower.Redaction.Validation;

namespace Bower.Redaction.Detectors.Financial;

public sealed partial class CreditCardDetector : ISensitiveDetector
{
    public string Id => DetectorIds.CreditCard;
    public string Category => DetectorCategories.Financial;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 13 || !HasCardDigitRun(text))
        {
            return;
        }

        Span<char> digits = stackalloc char[19];
        foreach (ValueMatch match in CardRegex().EnumerateMatches(text))
        {
            ReadOnlySpan<char> slice = text.Slice(match.Index, match.Length);
            int count = 0;
            for (int i = 0; i < slice.Length; i++)
            {
                char c = slice[i];
                if (char.IsAsciiDigit(c))
                {
                    if (count == 19)
                    {
                        count = 20;
                        break;
                    }

                    digits[count++] = c;
                }
            }

            if (count is < 13 or > 19)
            {
                continue;
            }

            ReadOnlySpan<char> card = digits[..count];
            if (!ChecksumAlgorithms.Luhn(card))
            {
                continue;
            }

            string? network = ClassifyNetwork(card);
            if (network is null)
            {
                continue;
            }

            matches.Add(new DetectionMatch(
                Id,
                Category,
                match.Index,
                match.Length,
                Validated: true,
                SubKind: network));
        }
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
             digits.StartsWith("300", StringComparison.Ordinal)))
        {
            return "Diners";
        }

        return null;
    }

    private static bool HasCardDigitRun(ReadOnlySpan<char> text)
    {
        int digits = 0;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (char.IsAsciiDigit(c))
            {
                if (++digits >= 13)
                {
                    return true;
                }
            }
            else if (c is not (' ' or '-'))
            {
                digits = 0;
            }
        }

        return false;
    }

    [GeneratedRegex(@"\b(?:\d[ -]*?){13,19}\b", RegexOptions.CultureInvariant)]
    private static partial Regex CardRegex();
}

public sealed partial class BsbAccountDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.BsbAccount;
    public override string Category => DetectorCategories.Financial;
    protected override Regex Pattern => BsbRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 11 || !HasBsbCandidate(text))
        {
            return;
        }

        base.Detect(text, path, matches);
    }

    private static bool HasBsbCandidate(ReadOnlySpan<char> text)
    {
        for (int i = 0; i <= text.Length - 11; i++)
        {
            if (!char.IsAsciiDigit(text[i]) || (i > 0 && (char.IsLetterOrDigit(text[i - 1]) || text[i - 1] == '_')))
            {
                continue;
            }

            int p = i;
            if (!char.IsAsciiDigit(text[p + 1]) || !char.IsAsciiDigit(text[p + 2])) continue;
            p += 3;
            if (p < text.Length && (text[p] == '-' || char.IsWhiteSpace(text[p]))) p++;
            if (p + 3 >= text.Length || !char.IsAsciiDigit(text[p]) || !char.IsAsciiDigit(text[p + 1]) || !char.IsAsciiDigit(text[p + 2])) continue;
            char sep = text[p + 3];
            if (sep is '/' or ':' or 'a' or 'A' || char.IsWhiteSpace(sep))
            {
                return true;
            }
        }

        return false;
    }

    [GeneratedRegex(
        @"\b(\d{3}[-\s]?\d{3})(?:[/\s:]+|[\s]*account[\s#:]*)(\d{4,10})\b",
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
