using System.Security.Cryptography;
using System.Text;

namespace Bower.Redaction;

public sealed class KeyedFieldHasher
{
    private readonly byte[] key;

    public KeyedFieldHasher(ReadOnlySpan<byte> key)
    {
        if (key.Length < 32)
        {
            throw new ArgumentException("Key must contain at least 32 bytes.", nameof(key));
        }

        this.key = key.ToArray();
    }

    public string Hash(string value, string? keyId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (!string.IsNullOrEmpty(keyId)
            && (keyId.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == ':')
                || HasUnpairedSurrogate(keyId)))
        {
            throw new ArgumentException("HMAC key id must not contain colons, whitespace, control or unpaired surrogate characters.", nameof(keyId));
        }

        byte[] input = Encoding.UTF8.GetBytes(value);
        try
        {
            byte[] digest = HMACSHA256.HashData(key, input);
            return string.IsNullOrEmpty(keyId)
                ? $"hmac-sha256:{Convert.ToHexStringLower(digest)}"
                : $"hmac-sha256:{keyId}:{Convert.ToHexStringLower(digest)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    internal static bool HasUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            if (char.IsHighSurrogate(value[index]))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(value[index]))
            {
                return true;
            }
        }

        return false;
    }
}
