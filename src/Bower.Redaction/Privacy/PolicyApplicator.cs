using System.Security.Cryptography;
using System.Text;

namespace Bower.Redaction.Privacy;

/// <summary>Applies <see cref="PrivacyAction"/> to a matched substring. Never logs originals.</summary>
public sealed class PolicyApplicator
{
    private readonly PrivacyPolicy policy;
    private readonly KeyedFieldHasher? hmacHasher;

    public PolicyApplicator(PrivacyPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Validate();
        this.policy = policy;
        hmacHasher = policy.HmacKey is { Length: >= 32 } key
            ? new KeyedFieldHasher(key)
            : null;
        if (hmacHasher is null && policy.UsesAction(PrivacyAction.Hmac))
        {
            // Fail closed: an unkeyed fallback would silently weaken pseudonymisation.
            throw new InvalidOperationException(
                "Privacy policy uses the Hmac action but no HMAC key of at least 32 bytes is configured.");
        }

        if (policy.EncryptionKey is not { Length: 32 } && policy.UsesAction(PrivacyAction.Encrypt))
        {
            // Fail closed: an unkeyed Encrypt policy must not silently remove values while reporting Encrypted.
            throw new InvalidOperationException(
                "Privacy policy uses the Encrypt action but no 32-byte AES-256 encryption key is configured.");
        }
    }

    /// <summary>Zero-allocation hot-path splice directly into <paramref name="builder"/>.</summary>
    internal void AppendApplied(StringBuilder builder, ReadOnlySpan<char> span, string detectorId, PrivacyAction action)
    {
        switch (action)
        {
            case PrivacyAction.Allow:
            case PrivacyAction.AlertOnly:
                builder.Append(span);
                break;
            case PrivacyAction.Remove:
                break;
            case PrivacyAction.Replace:
                builder.Append(policy.ReplacementText);
                break;
            case PrivacyAction.Mask:
                AppendMasked(builder, span, detectorId);
                break;
            case PrivacyAction.Sha256:
                builder.Append(Sha256(span.ToString()));
                break;
            case PrivacyAction.Hmac:
                if (span.IsWhiteSpace())
                {
                    builder.Append(span);
                }
                else
                {
                    builder.Append(RequireHmacHasher().Hash(span.ToString(), policy.HmacKeyId));
                }

                break;
            case PrivacyAction.Encrypt:
                builder.Append(Encrypt(span.ToString()));
                break;
            default:
                builder.Append(policy.ReplacementText);
                break;
        }
    }

    private static void AppendMasked(StringBuilder builder, ReadOnlySpan<char> value, string detectorId)
    {
        if (detectorId == DetectorIds.Email)
        {
            int at = value.IndexOf('@');
            if (at > 0)
            {
                int head = char.IsHighSurrogate(value[0]) ? 0 : 1;
                if (head > 0)
                {
                    builder.Append(value[0]);
                }

                builder.Append("***");
                builder.Append(value[at..]);
                return;
            }
        }

        if (detectorId == DetectorIds.CreditCard)
        {
            Span<char> last4 = stackalloc char[4];
            int count = ExtractLast4Digits(value, last4);
            if (count >= 4)
            {
                builder.Append("****-****-****-");
                builder.Append(last4);
                return;
            }
        }

        if (detectorId is DetectorIds.Tfn or DetectorIds.Medicare
            or DetectorIds.Ihi or DetectorIds.Crn or DetectorIds.Abn or DetectorIds.Acn
            or DetectorIds.BsbAccount)
        {
            Span<char> last4 = stackalloc char[4];
            int count = ExtractLast4Digits(value, last4);
            if (count >= 4)
            {
                if (count > 4)
                {
                    builder.Append('*', count - 4);
                }

                builder.Append(last4);
                return;
            }
        }

        if (value.Length <= 4)
        {
            builder.Append("****");
            return;
        }

        int prefix = char.IsHighSurrogate(value[1]) ? 1 : 2;
        int suffix = char.IsLowSurrogate(value[^2]) ? 1 : 2;
        builder.Append(value[..prefix]);
        builder.Append('*', value.Length - prefix - suffix);
        builder.Append(value[(value.Length - suffix)..]);
    }

    private static int ExtractLast4Digits(ReadOnlySpan<char> value, Span<char> last4)
    {
        int total = 0;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            char digit;
            if (c is >= '0' and <= '9')
            {
                digit = c;
            }
            else if (char.IsDigit(c))
            {
                digit = (char)('0' + (int)char.GetNumericValue(c));
            }
            else
            {
                continue;
            }

            if (total < 4)
            {
                last4[total] = digit;
            }
            else
            {
                last4[0] = last4[1];
                last4[1] = last4[2];
                last4[2] = last4[3];
                last4[3] = digit;
            }

            total++;
        }

        return total;
    }

    /// <summary>Applies an action to a whole field value (field rules and length limits).</summary>
    public string? ApplyToValue(string value, PrivacyAction action, int? maxLength = null)
    {
        return action switch
        {
            PrivacyAction.Allow or PrivacyAction.AlertOnly => value,
            PrivacyAction.Remove => null,
            PrivacyAction.Replace => policy.ReplacementText,
            PrivacyAction.Mask => Mask(value, string.Empty),
            PrivacyAction.Sha256 => Sha256(value),
            PrivacyAction.Hmac => string.IsNullOrWhiteSpace(value) ? value : RequireHmacHasher().Hash(value, policy.HmacKeyId),
            PrivacyAction.Encrypt => Encrypt(value),
            PrivacyAction.Truncate => Truncate(value, maxLength ?? policy.MaximumFieldLength),
            _ => policy.ReplacementText
        };
    }

    internal static string Truncate(string value, int maxLength)
    {
        if (maxLength <= 0)
        {
            return string.Empty;
        }

        if (value.Length <= maxLength)
        {
            return value;
        }

        // Never split a surrogate pair.
        int cut = maxLength;
        if (cut > 0 && char.IsHighSurrogate(value[cut - 1]))
        {
            cut--;
        }

        return value[..cut];
    }

    public static string ActionLabel(PrivacyAction action) => action switch
    {
        PrivacyAction.Allow => "Allow",
        PrivacyAction.Remove => "Removed",
        PrivacyAction.Replace => "Replaced",
        PrivacyAction.Mask => "Masked",
        PrivacyAction.Sha256 => "SHA256",
        PrivacyAction.Hmac => "HMAC",
        PrivacyAction.Encrypt => "Encrypted",
        PrivacyAction.AlertOnly => "AlertOnly",
        PrivacyAction.Truncate => "Truncated",
        _ => action.ToString()
    };

    private static string Sha256(string value)
    {
        byte[] input = Encoding.UTF8.GetBytes(value);
        try
        {
            byte[] digest = SHA256.HashData(input);
            return "sha256:" + Convert.ToHexStringLower(digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private KeyedFieldHasher RequireHmacHasher() =>
        hmacHasher ?? throw new InvalidOperationException(
            "Privacy policy uses the Hmac action but no HMAC key of at least 32 bytes is configured.");

    private string Encrypt(string value)
    {
        if (policy.EncryptionKey is not { Length: 32 } key)
        {
            throw new InvalidOperationException(
                "Privacy policy uses the Encrypt action but no 32-byte AES-256 encryption key is configured.");
        }

        byte[] plaintext = Encoding.UTF8.GetBytes(value);
        try
        {
            byte[] nonce = new byte[12];
            RandomNumberGenerator.Fill(nonce);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];
            using AesGcm aes = new(key, tag.Length);
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
            return "enc:aesgcm:" +
                   Convert.ToBase64String(nonce) + ":" +
                   Convert.ToBase64String(tag) + ":" +
                   Convert.ToBase64String(ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Masks in UTF-16 units without splitting surrogate pairs; delegates to <see cref="AppendMasked"/>
    /// so span-level and whole-field masking share one implementation.
    /// </summary>
    private static string Mask(string value, string detectorId)
    {
        StringBuilder builder = new(Math.Max(value.Length, 19));
        AppendMasked(builder, value.AsSpan(), detectorId);
        return builder.ToString();
    }
}
