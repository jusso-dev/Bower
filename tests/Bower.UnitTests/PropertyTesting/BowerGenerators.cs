using System.Globalization;
using System.Text;
using Bower.Redaction.Validation;

namespace Bower.UnitTests.PropertyTesting;

/// <summary>Domain-specific generators targeting Bower's recurring bug classes.</summary>
internal static class BowerGenerators
{
    private const string Hex = "0123456789abcdef";

    /// <summary>Valid 9-digit Australian TFN passing <see cref="ChecksumAlgorithms.IsValidTfn"/>.</summary>
    public static Gen<string> ValidTfn() =>
        new(
            r =>
            {
                int[] weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
                char[] digits = new char[9];
                while (true)
                {
                    int sum = 0;
                    for (int i = 0; i < 8; i++)
                    {
                        int d = r.NextInt(i == 0 ? 1 : 0, 10);
                        digits[i] = (char)('0' + d);
                        sum += d * weights[i];
                    }

                    // Solve (sum + 10 * d8) % 11 == 0  =>  d8 == sum % 11
                    int last = sum % 11;
                    if (last <= 9)
                    {
                        digits[8] = (char)('0' + last);
                        string candidate = new(digits);
                        if (ChecksumAlgorithms.IsValidTfn(candidate))
                        {
                            return candidate;
                        }
                    }
                }
            },
            static _ => []);

    /// <summary>Valid 16-digit Visa PAN passing Luhn.</summary>
    public static Gen<string> ValidVisaPan() =>
        new(
            r =>
            {
                char[] digits = new char[16];
                digits[0] = '4';
                for (int i = 1; i < 15; i++)
                {
                    digits[i] = (char)('0' + r.NextInt(0, 10));
                }

                for (int check = 0; check <= 9; check++)
                {
                    digits[15] = (char)('0' + check);
                    string candidate = new(digits);
                    if (ChecksumAlgorithms.Luhn(candidate))
                    {
                        return candidate;
                    }
                }

                throw new InvalidOperationException("Unreachable Luhn check digit.");
            },
            static _ => []);

    /// <summary>
    /// Canonical UUID or 32-hex token deliberately stuffed with TFN-valid / Luhn-valid digit runs
    /// (regression generator for commit 01e0010).
    /// </summary>
    public static Gen<string> ChecksumValidUuid() =>
        new(
            r =>
            {
                string tfn = ValidTfn().Generate(r);
                string hexTail = new(Enumerable.Range(0, 23).Select(_ => Hex[r.NextInt(0, 16)]).ToArray());
                // Embed the 9-digit TFN inside the 12-hex trailing node segment of a canonical UUID.
                string raw = hexTail[..20] + tfn + hexTail[20..23];
                return r.NextBool()
                    ? $"{raw[..8]}-{raw[8..12]}-{raw[12..16]}-{raw[16..20]}-{raw[20..32]}"
                    : raw;
            },
            static _ => []);

    /// <summary>
    /// Hostile UTF-16 strings combining ASCII, astral surrogate pairs (emoji), lone high/low
    /// surrogates, XML-forbidden control chars (0x00-0x1F), U+FFFD, CRLF, and multibyte UTF-8.
    /// </summary>
    public static Gen<string> HostileString(int minLength = 0, int maxLength = 40) =>
        new(
            r =>
            {
                int target = r.NextInt(minLength, maxLength + 1);
                StringBuilder sb = new(target + 4);
                while (sb.Length < target)
                {
                    switch (r.NextInt(0, 8))
                    {
                        case 0:
                            sb.Append((char)r.NextInt('a', 'z' + 1));
                            break;
                        case 1:
                            sb.Append((char)r.NextInt('0', '9' + 1));
                            break;
                        case 2:
                            sb.Append("\U0001F600"); // Astral surrogate pair
                            break;
                        case 3:
                            sb.Append((char)r.NextInt(0xD800, 0xDC00)); // Lone high surrogate
                            break;
                        case 4:
                            sb.Append((char)r.NextInt(0xDC00, 0xE000)); // Lone low surrogate
                            break;
                        case 5:
                            sb.Append((char)r.NextInt(0, 0x20)); // Control char incl. NUL/CR/LF
                            break;
                        case 6:
                            sb.Append('\uFFFD');
                            break;
                        default:
                            sb.Append(r.Pick<char>(['é', '中', '-', '_', '/', '?', '#', '@', '"', '\\']));
                            break;
                    }
                }

                return sb.ToString();
            },
            s => Gen.ShrinkString(s, minLength));

    /// <summary>
    /// 64-bit integers that wrap into <c>[minValid, maxValid]</c> when narrowed unchecked to
    /// 32-bit <see cref="int"/> (regression generator for commit 2a0c921).
    /// </summary>
    public static Gen<long> WrappingInt64(int minValid, int maxValid) =>
        new(
            r =>
            {
                long valid = r.NextLong(minValid, (long)maxValid + 1);
                long k = r.NextBool() ? r.NextLong(1, 5) : -r.NextLong(1, 5);
                return (k * (1L << 32)) + valid;
            },
            static _ => []);

    /// <summary>Splits <paramref name="data"/> into random 1..maxChunk byte fragments.</summary>
    public static List<byte[]> PartitionBytes(PropertyRandom r, byte[] data, int maxChunk = 32)
    {
        List<byte[]> chunks = [];
        int offset = 0;
        while (offset < data.Length)
        {
            int take = Math.Min(data.Length - offset, r.NextInt(1, Math.Max(2, maxChunk + 1)));
            chunks.Add(data[offset..(offset + take)]);
            offset += take;
        }

        return chunks;
    }

    public static string IsoUtc(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
}
