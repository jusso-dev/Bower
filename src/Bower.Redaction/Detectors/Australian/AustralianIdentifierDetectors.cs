using System.Text.RegularExpressions;
using Bower.Redaction.Detectors;
using Bower.Redaction.Privacy;
using Bower.Redaction.Validation;

namespace Bower.Redaction.Detectors.Australian;

/// <summary>
/// Tax File Number: 8 or 9 digits in the 3-3-3 (or 3-3-2) layout, checksum required. Written
/// with any separator <see cref="DigitGroupScanner"/> accepts, so dots, zero-width joiners,
/// fullwidth digits, an adjacent letter or a JSON exponent do not hide it.
/// </summary>
public sealed class TfnDetector : ISensitiveDetector
{
    private static readonly int[] NineDigits = [3, 3, 3];
    private static readonly int[] EightDigits = [3, 3, 2];

    public string Id => DetectorIds.Tfn;
    public string Category => DetectorCategories.Australian;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches) =>
        DigitGroupScanner.Detect(text, 8, 9, IsTfn, matches, Id, Category);

    private static bool IsTfn(ReadOnlySpan<char> digits, ReadOnlySpan<int> layout, bool grouped, out string? subKind)
    {
        subKind = null;
        return DigitGroupScanner.FitsLayout(layout, digits.Length == 9 ? NineDigits : EightDigits, grouped)
            && ChecksumAlgorithms.IsValidTfn(digits);
    }
}

public sealed partial class CrnDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Crn;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => CrnRegex();

    // Services Australia publishes no CRN check-character algorithm, so a CRN is a pattern
    // match only and must not claim checksum validation. Groups take the same separators as
    // the checksum identifiers (dot, slash, underscore, middle dot, zero-width characters).
    [GeneratedRegex(
        @"(?<![\p{Nd}A-Za-z])\d{3}[\s\-./_\u00B7\u200B-\u200D\u2060\uFEFF]?\d{3}[\s\-./_\u00B7\u200B-\u200D\u2060\uFEFF]?\d{3}[A-Za-z](?![A-Za-z0-9])",
        RegexOptions.CultureInvariant)]
    private static partial Regex CrnRegex();

    public override void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
    {
        if (text.Length < 10)
        {
            return;
        }

        foreach (ValueMatch match in CrnRegex().EnumerateMatches(text))
        {
            matches.Add(new DetectionMatch(Id, Category, match.Index, match.Length, Validated: false));
        }
    }
}

/// <summary>Medicare card number: 10 digits in the 4-5-1 layout, checksum required.</summary>
public sealed class MedicareDetector : ISensitiveDetector
{
    private static readonly int[] Layout = [4, 5, 1];

    public string Id => DetectorIds.Medicare;
    public string Category => DetectorCategories.Australian;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches) =>
        DigitGroupScanner.Detect(text, 10, 10, IsMedicare, matches, Id, Category);

    private static bool IsMedicare(ReadOnlySpan<char> digits, ReadOnlySpan<int> layout, bool grouped, out string? subKind)
    {
        subKind = null;
        return DigitGroupScanner.FitsLayout(layout, Layout, grouped) && ChecksumAlgorithms.IsValidMedicare(digits);
    }
}

/// <summary>
/// Individual Healthcare Identifier: 16 digits starting 800360, Luhn required, written whole
/// or in the 4-4-4-4 display layout.
/// </summary>
public sealed class IhiDetector : ISensitiveDetector
{
    private static readonly int[] Layout = [4, 4, 4, 4];

    public string Id => DetectorIds.Ihi;
    public string Category => DetectorCategories.Australian;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches) =>
        DigitGroupScanner.Detect(text, 16, 16, IsIhi, matches, Id, Category);

    private static bool IsIhi(ReadOnlySpan<char> digits, ReadOnlySpan<int> layout, bool grouped, out string? subKind)
    {
        subKind = null;
        return DigitGroupScanner.FitsLayout(layout, Layout, grouped) && ChecksumAlgorithms.IsValidIhi(digits);
    }
}

public sealed partial class PassportDetector : RegexDetectorBase
{
    public override string Id => DetectorIds.Passport;
    public override string Category => DetectorCategories.Australian;
    protected override Regex Pattern => PassportRegex();

    // Common AU passport: letter + 7 digits, or 1–2 letters + 7 digits.
    [GeneratedRegex(
        @"\b(?:passport(?:\s*n(?:o\.?|umber))?|australian\s*passport)[:\s#-]*([A-Z]{1,2}\d{7})\b|\b([A-Z]\d{7})\b",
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

/// <summary>Australian Business Number: 11 digits in the 2-3-3-3 layout, checksum required.</summary>
public sealed class AbnDetector : ISensitiveDetector
{
    private static readonly int[] Layout = [2, 3, 3, 3];

    public string Id => DetectorIds.Abn;
    public string Category => DetectorCategories.Australian;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches) =>
        DigitGroupScanner.Detect(text, 11, 11, IsAbn, matches, Id, Category);

    private static bool IsAbn(ReadOnlySpan<char> digits, ReadOnlySpan<int> layout, bool grouped, out string? subKind)
    {
        subKind = null;
        return DigitGroupScanner.FitsLayout(layout, Layout, grouped) && ChecksumAlgorithms.IsValidAbn(digits);
    }
}

/// <summary>Australian Company Number: 9 digits in the 3-3-3 layout, checksum required.</summary>
public sealed class AcnDetector : ISensitiveDetector
{
    private static readonly int[] Layout = [3, 3, 3];

    public string Id => DetectorIds.Acn;
    public string Category => DetectorCategories.Australian;

    public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches) =>
        DigitGroupScanner.Detect(text, 9, 9, IsAcn, matches, Id, Category);

    private static bool IsAcn(ReadOnlySpan<char> digits, ReadOnlySpan<int> layout, bool grouped, out string? subKind)
    {
        subKind = null;
        return DigitGroupScanner.FitsLayout(layout, Layout, grouped) && ChecksumAlgorithms.IsValidAcn(digits);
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

            if (MatchFourAsciiDigits(text, p))
            {
                return true;
            }

            pos = idx + 1;
        }

        return false;
    }

    private static bool MatchFourAsciiDigits(ReadOnlySpan<char> text, int pos) =>
        pos + 4 <= text.Length
        && char.IsAsciiDigit(text[pos])
        && char.IsAsciiDigit(text[pos + 1])
        && char.IsAsciiDigit(text[pos + 2])
        && char.IsAsciiDigit(text[pos + 3]);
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
