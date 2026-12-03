using System.Text.RegularExpressions;
using Bower.Redaction.Privacy;
using Bower.Redaction.Validation;

namespace Bower.Redaction.Detectors.Australian;

public sealed partial class TfnDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Tfn;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => TfnRegex();
    protected override bool RequiresValidation => true;

    protected override bool Validate(ReadOnlySpan<char> matched)
    {
        string digits = ChecksumAlgorithms.DigitsOnly(matched);
        return ChecksumAlgorithms.IsValidTfn(digits);
    }

    // 8–9 digits with optional spaces/hyphens; context labels increase confidence but checksum is required.
    [GeneratedRegex(
        @"\b(?:TFN|Tax\s*File\s*Number)?[:\s#-]*(\d{3}[\s-]?\d{3}[\s-]?\d{2,3})\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TfnRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 8 || !HasTfnCandidate(text))
        {
            return;
        }

        Span<char> digits = stackalloc char[9];
        foreach (ValueMatch match in TfnRegex().EnumerateMatches(text))
        {
            ReadOnlySpan<char> span = text.Slice(match.Index, match.Length);
            int digitOffset = 0;
            while (digitOffset < span.Length && !char.IsAsciiDigit(span[digitOffset]))
            {
                digitOffset++;
            }

            int digitCount = 0;
            ReadOnlySpan<char> group = span[digitOffset..];
            for (int i = 0; i < group.Length; i++)
            {
                char c = group[i];
                if (char.IsAsciiDigit(c))
                {
                    if (digitCount == 9)
                    {
                        digitCount = 10;
                        break;
                    }

                    digits[digitCount++] = c;
                }
            }

            if (digitCount is not (8 or 9) || !ChecksumAlgorithms.IsValidTfn(digits[..digitCount]))
            {
                continue;
            }

            matches.Add(new DetectionMatch(
                Id,
                Category,
                match.Index + digitOffset,
                group.Length,
                Validated: true));
        }
    }

    internal static bool IsWordChar(char c) => char.IsLetterOrDigit(c) || c == '_';

    private static bool HasTfnCandidate(ReadOnlySpan<char> text)
    {
        int pos = 0;
        while (pos <= text.Length - 8)
        {
            int rel = text[pos..].IndexOfAnyInRange('0', '9');
            if (rel < 0)
            {
                return false;
            }

            int i = pos + rel;
            if (i > text.Length - 8)
            {
                return false;
            }

            if (i == 0 || !char.IsAsciiDigit(text[i - 1]))
            {
                int p = i;
                if (MatchDigits(text, ref p, 3))
                {
                    SkipOptionalSep(text, ref p, allowHyphen: true);
                    if (MatchDigits(text, ref p, 3))
                    {
                        SkipOptionalSep(text, ref p, allowHyphen: true);
                        if (MatchDigits(text, ref p, 2))
                        {
                            if (p < text.Length && char.IsAsciiDigit(text[p])) p++;
                            if (p == text.Length || !IsWordChar(text[p]))
                            {
                                return true;
                            }
                        }
                    }
                }
            }

            // Skip past the contiguous digit run starting at i.
            pos = i + 1;
            while (pos < text.Length && char.IsAsciiDigit(text[pos]))
            {
                pos++;
            }
        }

        return false;
    }

    internal static bool MatchDigits(ReadOnlySpan<char> text, ref int pos, int count)
    {
        if (pos + count > text.Length)
        {
            return false;
        }

        for (int k = 0; k < count; k++)
        {
            if (!char.IsAsciiDigit(text[pos + k]))
            {
                return false;
            }
        }

        pos += count;
        return true;
    }

    internal static void SkipOptionalSep(ReadOnlySpan<char> text, ref int pos, bool allowHyphen)
    {
        if (pos < text.Length && (char.IsWhiteSpace(text[pos]) || (allowHyphen && text[pos] == '-')))
        {
            pos++;
        }
    }
}

public sealed partial class CrnDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Crn;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => CrnRegex();

    [GeneratedRegex(
        @"\b(?:CRN|Customer\s*Reference\s*Number|Centrelink)?[:\s#-]*(\d{3}[\s-]?\d{3}[\s-]?\d{3}[A-Za-z])\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CrnRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 10 || !HasDigitFollowedByAsciiLetter(text))
        {
            return;
        }

        foreach (ValueMatch match in CrnRegex().EnumerateMatches(text))
        {
            ReadOnlySpan<char> span = text.Slice(match.Index, match.Length);
            int digitOffset = 0;
            while (digitOffset < span.Length && !char.IsAsciiDigit(span[digitOffset]))
            {
                digitOffset++;
            }

            // Services Australia publishes no CRN check-character algorithm, so a CRN is a
            // pattern match only and must not claim checksum validation.
            matches.Add(new DetectionMatch(Id, Category, match.Index + digitOffset, span.Length - digitOffset, Validated: false));
        }
    }

    private static bool HasDigitFollowedByAsciiLetter(ReadOnlySpan<char> text)
    {
        for (int i = 8; i < text.Length - 1; i++)
        {
            if (char.IsAsciiDigit(text[i]) && char.IsAsciiLetter(text[i + 1]))
            {
                return true;
            }
        }

        return false;
    }
}

public sealed partial class MedicareDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Medicare;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => MedicareRegex();
    protected override bool RequiresValidation => true;

    [GeneratedRegex(@"\b(\d{4}[\s-]?\d{5}[\s-]?\d)\b", RegexOptions.CultureInvariant)]
    private static partial Regex MedicareRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 10 || !HasMedicareCandidate(text))
        {
            return;
        }

        Span<char> digits = stackalloc char[10];
        foreach (ValueMatch match in MedicareRegex().EnumerateMatches(text))
        {
            ReadOnlySpan<char> span = text.Slice(match.Index, match.Length);
            int count = ExtractAsciiDigits(span, digits);
            if (count != 10 || !ChecksumAlgorithms.IsValidMedicare(digits))
            {
                continue;
            }

            matches.Add(new DetectionMatch(Id, Category, match.Index, match.Length, Validated: true));
        }
    }

    internal static int ExtractAsciiDigits(ReadOnlySpan<char> span, Span<char> destination)
    {
        int count = 0;
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (char.IsAsciiDigit(c))
            {
                if (count == destination.Length)
                {
                    return -1;
                }

                destination[count++] = c;
            }
        }

        return count;
    }

    private static bool HasMedicareCandidate(ReadOnlySpan<char> text)
    {
        int pos = 0;
        while (pos <= text.Length - 10)
        {
            int rel = text[pos..].IndexOfAnyInRange('2', '6');
            if (rel < 0)
            {
                return false;
            }

            int i = pos + rel;
            if (i > text.Length - 10)
            {
                return false;
            }

            if (i == 0 || !TfnDetector.IsWordChar(text[i - 1]))
            {
                int p = i + 1;
                if (TfnDetector.MatchDigits(text, ref p, 3))
                {
                    TfnDetector.SkipOptionalSep(text, ref p, allowHyphen: true);
                    if (TfnDetector.MatchDigits(text, ref p, 5))
                    {
                        TfnDetector.SkipOptionalSep(text, ref p, allowHyphen: true);
                        if (TfnDetector.MatchDigits(text, ref p, 1)
                            && (p == text.Length || !TfnDetector.IsWordChar(text[p])))
                        {
                            return true;
                        }
                    }
                }
            }

            pos = i + 1;
        }

        return false;
    }
}

public sealed partial class IhiDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Ihi;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => IhiRegex();

    [GeneratedRegex(@"\b(800360\d{10})\b", RegexOptions.CultureInvariant)]
    private static partial Regex IhiRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 16 || !text.Contains("800360", StringComparison.Ordinal))
        {
            return;
        }

        foreach (ValueMatch match in IhiRegex().EnumerateMatches(text))
        {
            if (!ChecksumAlgorithms.IsValidIhi(text.Slice(match.Index, match.Length)))
            {
                continue;
            }

            matches.Add(new DetectionMatch(Id, Category, match.Index, match.Length, Validated: true));
        }
    }
}

public sealed partial class PassportDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Passport;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => PassportRegex();

    // Common AU passport: letter + 7 digits, or 1–2 letters + 7 digits.
    [GeneratedRegex(
        @"\b(?:passport(?:\s*no(?:\.|mber)?)?|australian\s*passport)[:\s#-]*([A-Z]{1,2}\d{7})\b|\b([A-Z]\d{7})\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PassportRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        // Both bare and prefixed forms require the word "passport" somewhere in the text.
        if (text.Length < 16 || !text.Contains("passport", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string s = text.ToString();
        foreach (Match match in Pattern.Matches(s))
        {
            Group g = match.Groups[1].Success ? match.Groups[1]
                : match.Groups[2].Success ? match.Groups[2]
                : match.Groups[0];
            matches.Add(new DetectionMatch(Id, Category, g.Index, g.Length, Validated: false));
        }
    }
}

public sealed partial class AbnDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Abn;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => AbnRegex();

    [GeneratedRegex(@"\b(\d{2}[\s]?\d{3}[\s]?\d{3}[\s]?\d{3})\b", RegexOptions.CultureInvariant)]
    private static partial Regex AbnRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 11 || !HasAbnCandidate(text))
        {
            return;
        }

        Span<char> digits = stackalloc char[11];
        foreach (ValueMatch match in AbnRegex().EnumerateMatches(text))
        {
            int count = MedicareDetector.ExtractAsciiDigits(text.Slice(match.Index, match.Length), digits);
            if (count != 11 || !ChecksumAlgorithms.IsValidAbn(digits))
            {
                continue;
            }

            matches.Add(new DetectionMatch(Id, Category, match.Index, match.Length, Validated: true));
        }
    }

    private static bool HasAbnCandidate(ReadOnlySpan<char> text)
    {
        int pos = 0;
        while (pos <= text.Length - 11)
        {
            int rel = text[pos..].IndexOfAnyInRange('0', '9');
            if (rel < 0)
            {
                return false;
            }

            int i = pos + rel;
            if (i > text.Length - 11)
            {
                return false;
            }

            if (i == 0 || !TfnDetector.IsWordChar(text[i - 1]))
            {
                int p = i;
                if (TfnDetector.MatchDigits(text, ref p, 2))
                {
                    TfnDetector.SkipOptionalSep(text, ref p, allowHyphen: false);
                    if (TfnDetector.MatchDigits(text, ref p, 3))
                    {
                        TfnDetector.SkipOptionalSep(text, ref p, allowHyphen: false);
                        if (TfnDetector.MatchDigits(text, ref p, 3))
                        {
                            TfnDetector.SkipOptionalSep(text, ref p, allowHyphen: false);
                            if (TfnDetector.MatchDigits(text, ref p, 3)
                                && (p == text.Length || !TfnDetector.IsWordChar(text[p])))
                            {
                                return true;
                            }
                        }
                    }
                }
            }

            pos = i + 1;
            while (pos < text.Length && char.IsAsciiDigit(text[pos]))
            {
                pos++;
            }
        }

        return false;
    }
}

public sealed partial class AcnDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Acn;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => AcnRegex();

    [GeneratedRegex(@"\b(\d{3}[\s]?\d{3}[\s]?\d{3})\b", RegexOptions.CultureInvariant)]
    private static partial Regex AcnRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 9 || !HasAcnCandidate(text))
        {
            return;
        }

        Span<char> digits = stackalloc char[9];
        foreach (ValueMatch match in AcnRegex().EnumerateMatches(text))
        {
            int count = MedicareDetector.ExtractAsciiDigits(text.Slice(match.Index, match.Length), digits);
            if (count != 9 || !ChecksumAlgorithms.IsValidAcn(digits))
            {
                continue;
            }

            matches.Add(new DetectionMatch(Id, Category, match.Index, match.Length, Validated: true));
        }
    }

    private static bool HasAcnCandidate(ReadOnlySpan<char> text)
    {
        int pos = 0;
        while (pos <= text.Length - 9)
        {
            int rel = text[pos..].IndexOfAnyInRange('0', '9');
            if (rel < 0)
            {
                return false;
            }

            int i = pos + rel;
            if (i > text.Length - 9)
            {
                return false;
            }

            if (i == 0 || !TfnDetector.IsWordChar(text[i - 1]))
            {
                int p = i;
                if (TfnDetector.MatchDigits(text, ref p, 3))
                {
                    TfnDetector.SkipOptionalSep(text, ref p, allowHyphen: false);
                    if (TfnDetector.MatchDigits(text, ref p, 3))
                    {
                        TfnDetector.SkipOptionalSep(text, ref p, allowHyphen: false);
                        if (TfnDetector.MatchDigits(text, ref p, 3)
                            && (p == text.Length || !TfnDetector.IsWordChar(text[p])))
                        {
                            return true;
                        }
                    }
                }
            }

            pos = i + 1;
            while (pos < text.Length && char.IsAsciiDigit(text[pos]))
            {
                pos++;
            }
        }

        return false;
    }
}

public sealed partial class DvaDetector : RegexDetectorBase
{
    private static readonly System.Buffers.SearchValues<char> StateLetters =
        System.Buffers.SearchValues.Create("NQVSTWnqvstw");

    public override string Id => DetectorIds.Dva;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => DvaRegex();

    // State letter + 1–8 digits + optional war code letter.
    [GeneratedRegex(
        @"\b(?:DVA|Veterans'?\s*Affairs)?[:\s#-]*([NQVSTW][A-Z]?\d{4,8}[A-Z]?)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DvaRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 6 || !HasDvaCandidate(text) || !MayMatch(text))
        {
            return;
        }

        string s = text.ToString();
        bool contextual = s.Contains("DVA", StringComparison.OrdinalIgnoreCase)
            || s.Contains("Veteran", StringComparison.OrdinalIgnoreCase);

        foreach (Match match in Pattern.Matches(s))
        {
            Group g = match.Groups.Count > 1 && match.Groups[1].Success
                ? match.Groups[1]
                : match.Groups[0];

            if (!contextual && g.Length < 6)
            {
                continue;
            }

            matches.Add(new DetectionMatch(Id, Category, g.Index, g.Length, Validated: false));
        }
    }

    private static bool HasDvaCandidate(ReadOnlySpan<char> text)
    {
        int pos = 0;
        while (pos <= text.Length - 5)
        {
            int rel = text[pos..].IndexOfAny(StateLetters);
            if (rel < 0)
            {
                return false;
            }

            int idx = pos + rel;
            int p = idx + 1;
            if (p < text.Length && char.IsAsciiLetter(text[p]))
            {
                p++;
            }

            if (TfnDetector.MatchDigits(text, ref p, 4))
            {
                return true;
            }

            pos = idx + 1;
        }

        return false;
    }
}

/// <summary>
/// State-specific Australian driver licence format detectors.
/// Each state pattern is independently configurable via policy detector id suffix.
/// </summary>
public sealed partial class DriverLicenceDetector : ISensitiveDetector
{
    private static readonly System.Buffers.SearchValues<string> ContextKeywords =
        System.Buffers.SearchValues.Create(["licence", "license", "driver", "DLN"], StringComparison.OrdinalIgnoreCase);

    public string Id => DetectorIds.DriverLicence;
    public string Category => DetectorCategories.Australian;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 10 || !text.ContainsAny(ContextKeywords))
        {
            return;
        }

        foreach (ValueMatch match in LicenceRegex().EnumerateMatches(text))
        {
            matches.Add(new DetectionMatch(
                Id,
                Category,
                match.Index,
                match.Length,
                Validated: false,
                SubKind: InferState(text.Slice(match.Index, match.Length))));
        }
    }

    private static string InferState(ReadOnlySpan<char> value)
    {
        // Zero-allocation span classifier matching the exact heuristic format buckets:
        //   8 digits -> NSW/VIC/QLD-like
        //   6-7 digits -> SA/TAS/WA-like
        //   2 ASCII letters + 6 digits -> ACT-like
        //   10 digits -> NT-like
        int total = 0;
        int leadingLetters = 0;
        int digits = 0;
        bool other = false;
        foreach (char c in value)
        {
            if (char.IsWhiteSpace(c))
            {
                continue;
            }

            total++;
            if (digits == 0 && char.IsAsciiLetter(c))
            {
                leadingLetters++;
            }
            else if (char.IsAsciiDigit(c))
            {
                digits++;
            }
            else
            {
                other = true;
                break;
            }
        }

        if (other)
        {
            return "unknown";
        }

        if (leadingLetters == 0)
        {
            return digits switch
            {
                8 => "NSW/VIC/QLD-like",
                6 or 7 => "SA/TAS/WA-like",
                10 => "NT-like",
                _ => "unknown"
            };
        }

        return leadingLetters == 2 && digits == 6 && total == 8
            ? "ACT-like"
            : "unknown";
    }

    // Broad licence token after contextual keywords only (context gated in Detect).
    [GeneratedRegex(
        @"\b([A-Z]{0,2}\d{6,10}[A-Z]?)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LicenceRegex();
}
