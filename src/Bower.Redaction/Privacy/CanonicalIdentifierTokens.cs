using System.Buffers;
using System.Collections.Frozen;

namespace Bower.Redaction.Privacy;

/// <summary>
/// Canonical identifier tokens: a UUID in 8-4-4-4-12 form or a 32-hex-digit dashless GUID
/// (either case, any version), bounded by the start or end of the value or by a character
/// that is not an ASCII letter, digit, hyphen or underscore. A structured number detector
/// (Australian identifiers, card, bank account, IBAN and SWIFT numbers) cannot claim a span
/// that lies wholly inside one: random identifiers pass those checksums by chance (about 1
/// in 450 UUIDv4 for the TFN check), and no person writes a TFN, card number or IBAN as a
/// UUID. Every other detector, including secrets and custom detectors, still scans the token.
/// </summary>
public static class CanonicalIdentifierTokens
{
    private const int GuidLength = 32;
    private const int UuidLength = 36;

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdefABCDEF");

    /// <summary>Detectors whose matches are dropped inside a canonical identifier token.</summary>
    public static FrozenSet<string> StructuredNumberDetectorIds { get; } = new[]
    {
        DetectorIds.Tfn,
        DetectorIds.Crn,
        DetectorIds.Medicare,
        DetectorIds.Ihi,
        DetectorIds.Passport,
        DetectorIds.DriverLicence,
        DetectorIds.Abn,
        DetectorIds.Acn,
        DetectorIds.Dva,
        DetectorIds.CreditCard,
        DetectorIds.BsbAccount,
        DetectorIds.Iban,
        DetectorIds.SwiftBic
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>True when <paramref name="token"/> is exactly a canonical UUID or dashless GUID.</summary>
    public static bool IsCanonicalIdentifier(ReadOnlySpan<char> token)
    {
        if (token.Length == GuidLength)
        {
            return !token.ContainsAnyExcept(HexDigits);
        }

        if (token.Length != UuidLength)
        {
            return false;
        }

        for (int index = 0; index < UuidLength; index++)
        {
            bool valid = index is 8 or 13 or 18 or 23 ? token[index] == '-' : char.IsAsciiHexDigit(token[index]);
            if (!valid)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Removes matches at or after <paramref name="from"/> that lie wholly inside a canonical
    /// UUID or 32-hex GUID by expanding outward from each match at most 36 characters (O(1)
    /// per match, zero heap allocations, no full-string scan).
    /// </summary>
    internal static void RemoveContainedLocal(ReadOnlySpan<char> text, List<DetectionMatch> matches, int from)
    {
        if (from >= matches.Count)
        {
            return;
        }

        int kept = from;
        for (int index = from; index < matches.Count; index++)
        {
            DetectionMatch match = matches[index];
            if (!IsMatchInsideCanonicalIdentifier(text, match.Start, match.End))
            {
                matches[kept++] = match;
            }
        }

        if (kept < matches.Count)
        {
            matches.RemoveRange(kept, matches.Count - kept);
        }
    }

    private static bool IsMatchInsideCanonicalIdentifier(ReadOnlySpan<char> text, int matchStart, int matchEnd)
    {
        if (matchEnd - matchStart > UuidLength)
        {
            return false;
        }

        // Every character inside a canonical UUID/GUID is a token character.
        for (int i = matchStart; i < matchEnd; i++)
        {
            if (!IsTokenCharacter(text[i]))
            {
                return false;
            }
        }

        int tokenStart = matchStart;
        while (tokenStart > 0 && IsTokenCharacter(text[tokenStart - 1]))
        {
            tokenStart--;
            if (matchEnd - tokenStart > UuidLength)
            {
                return false;
            }
        }

        int tokenEnd = matchEnd;
        while (tokenEnd < text.Length && IsTokenCharacter(text[tokenEnd]))
        {
            tokenEnd++;
            if (tokenEnd - tokenStart > UuidLength)
            {
                return false;
            }
        }

        return IsCanonicalIdentifier(text[tokenStart..tokenEnd]);
    }

    private static bool IsTokenCharacter(char character) =>
        char.IsAsciiLetterOrDigit(character) || character is '-' or '_';
}
