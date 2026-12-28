using System.Security.Cryptography;
using System.Text;

namespace Bower.Integrity;

/// <summary>A detached ECDSA P-256 / SHA-256 signature over canonical bytes.</summary>
public sealed record DetachedSignature(string Algorithm, string KeyId, string Value)
{
    public const string EcdsaP256Sha256 = "ES256";
}

/// <summary>
/// Signs and verifies Bower artefacts (packs, evidence bundles) with ECDSA P-256 keys in
/// PEM form. Private keys never leave the signer; verification needs only public keys.
/// </summary>
public static class DetachedSigner
{
    private const int MaximumPemFileBytes = 64 * 1024;
    private const int P256SignatureBytes = 64;
    private const int MaximumSignatureBase64Length = 128;
    private const int KeyIdLength = 16;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    public static DetachedSignature Sign(ReadOnlySpan<byte> content, string privateKeyPem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privateKeyPem);
        if (privateKeyPem.Length > MaximumPemFileBytes)
        {
            throw new ArgumentException($"Private key PEM exceeds {MaximumPemFileBytes} characters.", nameof(privateKeyPem));
        }

        using ECDsa key = ECDsa.Create();
        key.ImportFromPem(privateKeyPem);
        RequireP256(key);
        byte[] signature = key.SignData(content, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return new DetachedSignature(DetachedSignature.EcdsaP256Sha256, KeyId(key), Convert.ToBase64String(signature));
    }

    /// <summary>True only when a trusted key with the signature's key id verifies the content.</summary>
    public static bool Verify(
        ReadOnlySpan<byte> content,
        DetachedSignature signature,
        IEnumerable<string> trustedPublicKeyPems)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(trustedPublicKeyPems);
        if (!string.Equals(signature.Algorithm, DetachedSignature.EcdsaP256Sha256, StringComparison.Ordinal))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(signature.KeyId)
            || signature.KeyId.Length != KeyIdLength
            || !signature.KeyId.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f')))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(signature.Value)
            || signature.Value.Length > MaximumSignatureBase64Length
            || signature.Value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return false;
        }

        byte[] value;
        try
        {
            value = Convert.FromBase64String(signature.Value);
        }
        catch (FormatException)
        {
            return false;
        }

        if (value.Length != P256SignatureBytes)
        {
            return false;
        }

        foreach (string pem in trustedPublicKeyPems)
        {
            if (string.IsNullOrWhiteSpace(pem) || pem.Length > MaximumPemFileBytes)
            {
                continue;
            }

            using ECDsa key = ECDsa.Create();
            try
            {
                key.ImportFromPem(pem);
            }
            catch (Exception exception) when (exception is ArgumentException or CryptographicException)
            {
                continue;
            }

            if (!IsP256(key)
                || !string.Equals(KeyId(key), signature.KeyId, StringComparison.Ordinal))
            {
                continue;
            }

            if (key.VerifyData(content, value, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Creates a new P-256 key pair as PKCS#8 private and SPKI public PEM.</summary>
    public static (string PrivateKeyPem, string PublicKeyPem, string KeyId) GenerateKeyPair()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem(), KeyId(key));
    }

    /// <summary>Stable key id: first 16 hex characters of SHA-256 over the SPKI bytes.</summary>
    public static string KeyId(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()))[..16];
    }

    public static string KeyIdFromPublicKeyPem(string publicKeyPem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(publicKeyPem);
        if (publicKeyPem.Length > MaximumPemFileBytes)
        {
            throw new ArgumentException($"Public key PEM exceeds {MaximumPemFileBytes} characters.", nameof(publicKeyPem));
        }

        using ECDsa key = ECDsa.Create();
        key.ImportFromPem(publicKeyPem);
        RequireP256(key);
        return KeyId(key);
    }

    /// <summary>
    /// Loads an optional ECDSA P-256 private key PEM from <paramref name="path"/>, verifying it can
    /// sign before startup. Returns null when <paramref name="path"/> is blank; throws an
    /// <see cref="InvalidOperationException"/> naming only <paramref name="settingName"/> on failure.
    /// </summary>
    public static string? LoadOptionalPrivateKey(string? path, string settingName)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            string pem = ReadBoundedPemText(path);
            _ = Sign([], pem);
            return pem;
        }
        catch (Exception exception) when (exception is IOException
            or InvalidDataException
            or UnauthorizedAccessException
            or ArgumentException
            or NotSupportedException
            or CryptographicException)
        {
            throw new InvalidOperationException(
                $"{settingName} must name a readable ECDSA P-256 private key PEM file.");
        }
    }

    /// <summary>
    /// Loads and validates every trusted ECDSA P-256 public key PEM path. Fails closed (returns
    /// an empty list and sets <paramref name="failureType"/>) if any configured file is unreadable
    /// or not a NIST P-256 key.
    /// </summary>
    public static List<string> LoadTrustedPublicKeys(IEnumerable<string> paths, out string? failureType)
    {
        ArgumentNullException.ThrowIfNull(paths);
        failureType = null;
        List<string> keys = [];
        foreach (string path in paths)
        {
            try
            {
                string pem = ReadBoundedPemText(path);
                using ECDsa key = ECDsa.Create();
                key.ImportFromPem(pem);
                RequireP256(key);
                keys.Add(pem);
            }
            catch (Exception exception) when (exception is IOException
                or InvalidDataException
                or UnauthorizedAccessException
                or ArgumentException
                or NotSupportedException
                or CryptographicException)
            {
                failureType = exception.GetType().Name;
                return [];
            }
        }

        return keys;
    }

    private static string ReadBoundedPemText(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (path.Any(char.IsControl) || HasUnpairedSurrogate(path))
        {
            throw new ArgumentException("PEM key file path contains invalid control or surrogate characters.", nameof(path));
        }

        byte[] buffer = new byte[MaximumPemFileBytes + 3 + 1];
        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            int offset = total >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF ? 3 : 0;
            if (total - offset > MaximumPemFileBytes)
            {
                throw new InvalidDataException($"PEM key file exceeds {MaximumPemFileBytes} bytes.");
            }

            try
            {
                return StrictUtf8.GetString(buffer, offset, total - offset);
            }
            catch (DecoderFallbackException exception)
            {
                throw new InvalidDataException("PEM key file is not valid UTF-8.", exception);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static bool HasUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(current))
            {
                return true;
            }
        }

        return false;
    }

    private static void RequireP256(ECDsa key)
    {
        if (!IsP256(key))
        {
            throw new CryptographicException("Signing keys must be ECDSA P-256.");
        }
    }

    public static bool IsP256(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeySize != 256)
        {
            return false;
        }

        ECParameters parameters = key.ExportParameters(includePrivateParameters: false);
        return parameters.Curve.IsNamed
            && string.Equals(
                parameters.Curve.Oid?.Value,
                ECCurve.NamedCurves.nistP256.Oid.Value,
                StringComparison.Ordinal);
    }
}

public static class Sha256Hex
{
    public static string Of(ReadOnlySpan<byte> content) =>
        Convert.ToHexStringLower(SHA256.HashData(content));

    public static string Of(string content)
    {
        ArgumentNullException.ThrowIfNull(content);
        return Of(Encoding.UTF8.GetBytes(content));
    }
}
