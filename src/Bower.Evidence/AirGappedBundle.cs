using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Bower.Integrity;

namespace Bower.Evidence;

/// <summary>
/// Signed manifest of an air-gapped export bundle (<c>.bowerbundle</c>). Every bundle chains
/// to its predecessor via <see cref="BundleSequence"/> and <see cref="PreviousBundleHash"/>,
/// and binds the already-redacted NDJSON payload via <see cref="EventsSha256"/>.
/// </summary>
public sealed record AirGappedBundleManifest(
    string Kind,
    string BundleId,
    string CollectorId,
    string MachineName,
    string Environment,
    string Version,
    string PolicyHash,
    string PrivacyProfileHash,
    long BundleSequence,
    string PreviousBundleHash,
    long FromLedgerSequence,
    long ToLedgerSequence,
    string LedgerHeadHash,
    long EventCount,
    long QueueDepth,
    long DeadLettered,
    string EventsSha256,
    bool Encrypted,
    string CreatedAt)
{
    public const string CurrentKind = "bower.airgapped.bundle.v1";
    public const string GenesisBundleHash = "genesis";
}

/// <summary>
/// Metadata-only offline site status report extracted from an air-gapped bundle and posted
/// to <c>POST /api/fleet/offline-import</c>. Contains zero event payloads, preserving the
/// management-plane metadata-only invariant (ISM-1985).
/// </summary>
public sealed record OfflineSiteReportDocument(
    string Kind,
    string BundleId,
    string CollectorId,
    string MachineName,
    string Environment,
    string Version,
    string PolicyHash,
    string PrivacyProfileHash,
    long BundleSequence,
    string PreviousBundleHash,
    string BundleHash,
    long LedgerSequence,
    string LedgerHeadHash,
    long EventCount,
    long QueueDepth,
    long DeadLettered,
    string ExportedAt)
{
    public const string CurrentKind = "bower.offline.report.v1";
}

/// <summary>Signed metadata-only offline site status report.</summary>
public sealed record SignedOfflineSiteReport(
    OfflineSiteReportDocument Report,
    DetachedSignature Signature);

/// <summary>Result of creating an air-gapped export bundle.</summary>
public sealed record AirGappedExportResult(
    string BundlePath,
    string BundleId,
    long BundleSequence,
    string BundleHash,
    long FromLedgerSequence,
    long ToLedgerSequence,
    long EventCount,
    bool Encrypted);

/// <summary>Result of verifying an air-gapped export bundle.</summary>
public sealed record AirGappedBundleVerification(
    bool Valid,
    string? Error,
    AirGappedBundleManifest? Manifest,
    string? BundleHash,
    SignedOfflineSiteReport? OfflineReport);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, WriteIndented = true, NumberHandling = JsonNumberHandling.Strict)]
[JsonSerializable(typeof(AirGappedBundleManifest))]
[JsonSerializable(typeof(DetachedSignature))]
[JsonSerializable(typeof(OfflineSiteReportDocument))]
[JsonSerializable(typeof(SignedOfflineSiteReport))]
public sealed partial class AirGappedBundleJsonContext : JsonSerializerContext;

/// <summary>
/// Creates, verifies and reads signed, hash-chained air-gapped export bundles
/// (<c>.bowerbundle</c>) with optional AES-256-GCM payload encryption.
/// </summary>
public static class AirGappedBundle
{
    private const string ManifestEntry = "manifest.json";
    private const string ManifestSigEntry = "manifest.sig";
    private const string PlainEventsEntry = "events.ndjson";
    private const string EncryptedEventsEntry = "events.ndjson.enc";
    private const string StatusReportEntry = "status-report.json";
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const int AesKeyBytes = 32;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly JsonDocumentOptions StrictMetadataJsonOptions = new()
    {
        AllowDuplicateProperties = false,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 32
    };

    public static AirGappedExportResult Create(
        string outputPath,
        AirGappedBundleManifest manifestTemplate,
        IEnumerable<string> redactedEventJsonLines,
        string signingPrivateKeyPem,
        byte[]? encryptionKey = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        if (BoundedResponseReader.ContainsControlCharacter(outputPath) || BoundedResponseReader.ContainsUnpairedSurrogate(outputPath))
        {
            throw new ArgumentException("Bundle output path contains invalid control or unpaired surrogate characters.", nameof(outputPath));
        }
        ArgumentNullException.ThrowIfNull(manifestTemplate);
        ArgumentNullException.ThrowIfNull(redactedEventJsonLines);
        ArgumentException.ThrowIfNullOrWhiteSpace(signingPrivateKeyPem);
        if (encryptionKey is not null && encryptionKey.Length != AesKeyBytes)
        {
            throw new ArgumentException($"Encryption key must be exactly {AesKeyBytes} bytes (AES-256-GCM).", nameof(encryptionKey));
        }

        if (!HasValidManifestFields(manifestTemplate)
            || manifestTemplate.BundleSequence < 1
            || manifestTemplate.FromLedgerSequence < 0
            || manifestTemplate.ToLedgerSequence < manifestTemplate.FromLedgerSequence
            || manifestTemplate.QueueDepth < 0
            || manifestTemplate.DeadLettered < 0)
        {
            throw new ArgumentException("Bundle manifest contains invalid identity or sequence bounds.", nameof(manifestTemplate));
        }

        StringBuilder ndjson = new();
        long count = 0;
        foreach (string line in redactedEventJsonLines)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            // Normalize to single-line NDJSON so line counts stay exact.
            ndjson.Append(line.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal));
            ndjson.Append('\n');
            count++;
        }

        byte[] plainBytes = StrictUtf8.GetBytes(ndjson.ToString());
        try
        {
            string eventsSha256 = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(plainBytes));
            bool encrypted = encryptionKey is not null;

            AirGappedBundleManifest manifest = manifestTemplate with
            {
                Kind = AirGappedBundleManifest.CurrentKind,
                EventCount = count,
                EventsSha256 = eventsSha256,
                Encrypted = encrypted
            };

            byte[] manifestCanonical = CanonicalJson.Bytes(
                JsonSerializer.SerializeToNode(manifest, AirGappedBundleJsonContext.Default.AirGappedBundleManifest)!);
            string bundleHash = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(manifestCanonical));
            DetachedSignature manifestSignature = DetachedSigner.Sign(manifestCanonical, signingPrivateKeyPem);

            OfflineSiteReportDocument reportDoc = new(
                OfflineSiteReportDocument.CurrentKind,
                manifest.BundleId,
                manifest.CollectorId,
                manifest.MachineName,
                manifest.Environment,
                manifest.Version,
                manifest.PolicyHash,
                manifest.PrivacyProfileHash,
                manifest.BundleSequence,
                manifest.PreviousBundleHash,
                bundleHash,
                manifest.ToLedgerSequence,
                manifest.LedgerHeadHash,
                manifest.EventCount,
                manifest.QueueDepth,
                manifest.DeadLettered,
                manifest.CreatedAt);
            byte[] reportCanonical = CanonicalJson.Bytes(
                JsonSerializer.SerializeToNode(reportDoc, AirGappedBundleJsonContext.Default.OfflineSiteReportDocument)!);
            DetachedSignature reportSignature = DetachedSigner.Sign(reportCanonical, signingPrivateKeyPem);
            SignedOfflineSiteReport signedReport = new(reportDoc, reportSignature);

            byte[] payloadBytes = encrypted
                ? EncryptPayload(plainBytes, encryptionKey!, manifestCanonical)
                : plainBytes;

            string fullOutput = Path.GetFullPath(outputPath);
            string? directory = Path.GetDirectoryName(fullOutput);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            string tempPath = fullOutput + $".{Guid.NewGuid():N}.tmp";
            try
            {
                using (FileStream fs = CreatePrivateBundleStream(tempPath))
                using (ZipArchive zip = new(fs, ZipArchiveMode.Create, leaveOpen: false))
                {
                    WriteEntry(zip, ManifestEntry, JsonSerializer.SerializeToUtf8Bytes(manifest, AirGappedBundleJsonContext.Default.AirGappedBundleManifest));
                    WriteEntry(zip, ManifestSigEntry, JsonSerializer.SerializeToUtf8Bytes(manifestSignature, AirGappedBundleJsonContext.Default.DetachedSignature));
                    WriteEntry(zip, encrypted ? EncryptedEventsEntry : PlainEventsEntry, payloadBytes);
                    WriteEntry(zip, StatusReportEntry, JsonSerializer.SerializeToUtf8Bytes(signedReport, AirGappedBundleJsonContext.Default.SignedOfflineSiteReport));
                }

                File.Move(tempPath, fullOutput, overwrite: true);
            }
            finally
            {
                try
                {
                    if (File.Exists(tempPath))
                    {
                        File.Delete(tempPath);
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    // Best-effort temp cleanup must not mask the original export error.
                }
            }

            return new AirGappedExportResult(
                fullOutput,
                manifest.BundleId,
                manifest.BundleSequence,
                bundleHash,
                manifest.FromLedgerSequence,
                manifest.ToLedgerSequence,
                manifest.EventCount,
                encrypted);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private static FileStream CreatePrivateBundleStream(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        }

        // Create with 0600 atomically on Unix so security event bundles are owner-only from creation.
        return new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        });
    }

    private const int MaximumBundleEntries = 16;
    private const long MaximumBundleFileBytes = 100L * 1_048_576;
    private const int MaximumMetadataEntryBytes = 1_048_576;
    private const int MaximumPayloadEntryBytes = 100 * 1_048_576;
    private const int MaximumKeyFileBytes = 4_096;

    public static AirGappedBundleVerification Verify(
        string bundlePath,
        IEnumerable<string> trustedPublicKeyPems,
        long? expectedSequence = null,
        string? expectedPreviousBundleHash = null,
        byte[]? decryptionKey = null)
    {
        AirGappedBundleVerification result = VerifyCore(
            bundlePath,
            trustedPublicKeyPems,
            expectedSequence,
            expectedPreviousBundleHash,
            decryptionKey,
            out byte[]? plainBytes);
        if (plainBytes is not null)
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }

        return result;
    }

    private static AirGappedBundleVerification VerifyCore(
        string bundlePath,
        IEnumerable<string> trustedPublicKeyPems,
        long? expectedSequence,
        string? expectedPreviousBundleHash,
        byte[]? decryptionKey,
        out byte[]? verifiedPlainBytes)
    {
        verifiedPlainBytes = null;
        ArgumentException.ThrowIfNullOrWhiteSpace(bundlePath);
        if (BoundedResponseReader.ContainsControlCharacter(bundlePath) || BoundedResponseReader.ContainsUnpairedSurrogate(bundlePath))
        {
            throw new ArgumentException("Bundle path contains invalid control or unpaired surrogate characters.", nameof(bundlePath));
        }
        ArgumentNullException.ThrowIfNull(trustedPublicKeyPems);
        string[] keys = trustedPublicKeyPems.ToArray();
        if (keys.Length == 0)
        {
            return Invalid("At least one trusted public key is required.");
        }

        try
        {
            FileStream bundleStream;
            try
            {
                bundleStream = new FileStream(bundlePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            }
            catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
            {
                return Invalid("Bundle file does not exist.");
            }

            using (bundleStream)
            {
                if (bundleStream.Length > MaximumBundleFileBytes)
                {
                    return Invalid("Bundle file exceeds allowed size.");
                }

                using ZipArchive zip = new(bundleStream, ZipArchiveMode.Read);
                if (zip.Entries.Count > MaximumBundleEntries)
                {
                    return Invalid("Bundle contains too many archive entries.");
                }

                HashSet<string> entryNames = new(StringComparer.OrdinalIgnoreCase);
                foreach (ZipArchiveEntry entry in zip.Entries)
                {
                    if (!entryNames.Add(entry.FullName))
                    {
                        return Invalid("Bundle contains duplicate archive entries.");
                    }
                }

                byte[]? manifestBytes = ReadEntry(zip, ManifestEntry, MaximumMetadataEntryBytes + 3);
                byte[]? sigBytes = ReadEntry(zip, ManifestSigEntry, MaximumMetadataEntryBytes + 3);
                byte[]? reportBytes = ReadEntry(zip, StatusReportEntry, MaximumMetadataEntryBytes + 3);
                if (manifestBytes is null || sigBytes is null || reportBytes is null)
                {
                    return Invalid("Bundle is missing manifest.json, manifest.sig or status-report.json.");
                }

                ReadOnlyMemory<byte> manifestMemory = TrimUtf8BomMemory(manifestBytes);
                ReadOnlyMemory<byte> sigMemory = TrimUtf8BomMemory(sigBytes);
                ReadOnlyMemory<byte> reportMemory = TrimUtf8BomMemory(reportBytes);
                if (manifestMemory.Length > MaximumMetadataEntryBytes
                    || sigMemory.Length > MaximumMetadataEntryBytes
                    || reportMemory.Length > MaximumMetadataEntryBytes)
                {
                    return Invalid("Bundle metadata entry exceeds allowed uncompressed size.");
                }
                ValidateStrictJsonObject(manifestMemory, ManifestEntry);
                ValidateStrictJsonObject(sigMemory, ManifestSigEntry);
                ValidateStrictJsonObject(reportMemory, StatusReportEntry);

                AirGappedBundleManifest? manifest = JsonSerializer.Deserialize(
                    manifestMemory.Span, AirGappedBundleJsonContext.Default.AirGappedBundleManifest);
                DetachedSignature? signature = JsonSerializer.Deserialize(
                    sigMemory.Span, AirGappedBundleJsonContext.Default.DetachedSignature);
                SignedOfflineSiteReport? signedReport = JsonSerializer.Deserialize(
                    reportMemory.Span, AirGappedBundleJsonContext.Default.SignedOfflineSiteReport);
                if (manifest is null || signature is null || signedReport is null)
                {
                    return Invalid("Bundle metadata could not be parsed.");
                }

                if (!string.Equals(manifest.Kind, AirGappedBundleManifest.CurrentKind, StringComparison.Ordinal))
                {
                    return Invalid("Unsupported bundle manifest kind.");
                }

                if (!HasValidManifestFields(manifest)
                    || manifest.BundleSequence < 1
                    || manifest.EventCount < 0
                    || manifest.FromLedgerSequence < 0
                    || manifest.ToLedgerSequence < manifest.FromLedgerSequence
                    || manifest.QueueDepth < 0
                    || manifest.DeadLettered < 0)
                {
                    return Invalid("Bundle manifest contains invalid identity or sequence bounds.");
                }

                string expectedPayloadEntry = manifest.Encrypted ? EncryptedEventsEntry : PlainEventsEntry;
                if (entryNames.Count != 4
                    || !entryNames.Contains(ManifestEntry)
                    || !entryNames.Contains(ManifestSigEntry)
                    || !entryNames.Contains(StatusReportEntry)
                    || !entryNames.Contains(expectedPayloadEntry))
                {
                    return Invalid("Bundle contains unexpected or missing archive entries.");
                }

                byte[] manifestCanonical = CanonicalJson.Bytes(
                    JsonSerializer.SerializeToNode(manifest, AirGappedBundleJsonContext.Default.AirGappedBundleManifest)!);
                if (!DetachedSigner.Verify(manifestCanonical, signature, keys))
                {
                    return Invalid("Bundle manifest signature verification failed.");
                }

                string bundleHash = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(manifestCanonical));
                OfflineSiteReportDocument report = signedReport.Report;
                if (!VerifyOfflineSiteReport(signedReport, keys)
                    || !string.Equals(report.BundleHash, bundleHash, StringComparison.Ordinal)
                    || !string.Equals(report.BundleId, manifest.BundleId, StringComparison.Ordinal)
                    || !string.Equals(report.CollectorId, manifest.CollectorId, StringComparison.Ordinal)
                    || !string.Equals(report.MachineName, manifest.MachineName, StringComparison.Ordinal)
                    || !string.Equals(report.Environment, manifest.Environment, StringComparison.Ordinal)
                    || !string.Equals(report.Version, manifest.Version, StringComparison.Ordinal)
                    || !string.Equals(report.PolicyHash, manifest.PolicyHash, StringComparison.Ordinal)
                    || !string.Equals(report.PrivacyProfileHash, manifest.PrivacyProfileHash, StringComparison.Ordinal)
                    || report.BundleSequence != manifest.BundleSequence
                    || !string.Equals(report.PreviousBundleHash, manifest.PreviousBundleHash, StringComparison.Ordinal)
                    || report.LedgerSequence != manifest.ToLedgerSequence
                    || !string.Equals(report.LedgerHeadHash, manifest.LedgerHeadHash, StringComparison.Ordinal)
                    || report.EventCount != manifest.EventCount
                    || report.QueueDepth != manifest.QueueDepth
                    || report.DeadLettered != manifest.DeadLettered
                    || !string.Equals(report.ExportedAt, manifest.CreatedAt, StringComparison.Ordinal))
                {
                    return Invalid("Bundle offline status report signature or binding verification failed.");
                }

                if (expectedSequence is { } seq && manifest.BundleSequence != seq)
                {
                    return Invalid($"Expected bundle sequence {seq}, found {manifest.BundleSequence}.");
                }

                if (expectedPreviousBundleHash is { } prev
                    && !string.Equals(manifest.PreviousBundleHash, prev, StringComparison.Ordinal))
                {
                    return Invalid("Bundle previousBundleHash does not match the expected chain hash.");
                }

                byte[]? rawPayload = ReadEntry(zip, expectedPayloadEntry, MaximumPayloadEntryBytes);
                if (rawPayload is null)
                {
                    return Invalid("Bundle event payload entry is missing.");
                }

                byte[] plainBytes;
                if (manifest.Encrypted)
                {
                    if (decryptionKey is null || decryptionKey.Length != AesKeyBytes)
                    {
                        return Invalid("Bundle is encrypted; provide a 32-byte --decrypt-key-file.");
                    }

                    plainBytes = DecryptPayload(rawPayload, decryptionKey, manifestCanonical);
                }
                else
                {
                    plainBytes = rawPayload;
                }

                bool transferred = false;
                try
                {
                    string actualEventsHash = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(plainBytes));
                    if (!string.Equals(actualEventsHash, manifest.EventsSha256, StringComparison.Ordinal))
                    {
                        return Invalid("Event payload digest does not match signed manifest.");
                    }

                    long actualLines = CountNonEmptyLines(plainBytes);
                    if (actualLines != manifest.EventCount)
                    {
                        return Invalid($"Event count mismatch: manifest declares {manifest.EventCount}, payload has {actualLines}.");
                    }

                    verifiedPlainBytes = plainBytes;
                    transferred = true;
                    return new AirGappedBundleVerification(true, null, manifest, bundleHash, signedReport);
                }
                finally
                {
                    if (!transferred)
                    {
                        CryptographicOperations.ZeroMemory(plainBytes);
                    }
                }
            }
        }
        catch (Exception exception) when (exception is InvalidDataException or JsonException or CryptographicException or IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return Invalid($"Bundle verification failed ({exception.GetType().Name}).");
        }
    }

    public static IReadOnlyList<string> ReadVerifiedEvents(
        string bundlePath,
        IEnumerable<string> trustedPublicKeyPems,
        byte[]? decryptionKey = null)
    {
        (AirGappedBundleVerification verification, IReadOnlyList<string>? events) =
            VerifyAndReadEvents(bundlePath, trustedPublicKeyPems, decryptionKey);
        if (!verification.Valid || events is null)
        {
            throw new InvalidDataException(verification.Error ?? "Bundle verification failed.");
        }

        return events;
    }

    /// <summary>Verifies and extracts events from the same open archive handle in a single pass.</summary>
    public static (AirGappedBundleVerification Verification, IReadOnlyList<string>? Events) VerifyAndReadEvents(
        string bundlePath,
        IEnumerable<string> trustedPublicKeyPems,
        byte[]? decryptionKey = null)
    {
        AirGappedBundleVerification verification = VerifyCore(
            bundlePath,
            trustedPublicKeyPems,
            expectedSequence: null,
            expectedPreviousBundleHash: null,
            decryptionKey: decryptionKey,
            out byte[]? plain);
        if (!verification.Valid || verification.Manifest is null || plain is null)
        {
            if (plain is not null)
            {
                CryptographicOperations.ZeroMemory(plain);
            }

            return (verification, null);
        }

        List<string> lines = [];
        try
        {
            using MemoryStream stream = new(plain);
            using StreamReader reader = new(stream, StrictUtf8);
            while (reader.ReadLine() is { } line)
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    lines.Add(line);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        return (verification, lines);
    }

    public static bool VerifyOfflineSiteReport(
        SignedOfflineSiteReport signedReport,
        IEnumerable<string> trustedPublicKeyPems)
    {
        ArgumentNullException.ThrowIfNull(signedReport);
        ArgumentNullException.ThrowIfNull(trustedPublicKeyPems);
        if (signedReport.Report is null
            || signedReport.Signature is null
            || !string.Equals(signedReport.Report.Kind, OfflineSiteReportDocument.CurrentKind, StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            byte[] canonical = CanonicalJson.Bytes(
                JsonSerializer.SerializeToNode(signedReport.Report, AirGappedBundleJsonContext.Default.OfflineSiteReportDocument)!);
            return DetachedSigner.Verify(canonical, signedReport.Signature, trustedPublicKeyPems);
        }
        catch (Exception exception) when (exception is InvalidDataException or ArgumentException)
        {
            return false;
        }
    }

    public static byte[] ReadEncryptionKeyFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (BoundedResponseReader.ContainsControlCharacter(path) || BoundedResponseReader.ContainsUnpairedSurrogate(path))
        {
            throw new ArgumentException("Encryption key file path contains invalid control or unpaired surrogate characters.", nameof(path));
        }

        byte[] buffer = new byte[MaximumKeyFileBytes + 3 + 1];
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

            if (total == AesKeyBytes)
            {
                return buffer.AsSpan(0, total).ToArray();
            }

            int offset = total >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF ? 3 : 0;
            if (total - offset > MaximumKeyFileBytes)
            {
                throw new ArgumentException($"Encryption key file exceeds {MaximumKeyFileBytes} bytes.", nameof(path));
            }

            string text;
            try
            {
                text = StrictUtf8.GetString(buffer, offset, total - offset).Trim();
            }
            catch (DecoderFallbackException exception)
            {
                throw new ArgumentException("Encryption key file must contain 32 raw bytes, 64 hex chars, or 32-byte base64.", exception);
            }

            if (text.Length == 64 && text.All(char.IsAsciiHexDigit))
            {
                return Convert.FromHexString(text);
            }

            try
            {
                byte[] decoded = Convert.FromBase64String(text);
                if (decoded.Length == AesKeyBytes)
                {
                    return decoded;
                }

                CryptographicOperations.ZeroMemory(decoded);
            }
            catch (FormatException)
            {
            }

            throw new ArgumentException("Encryption key file must contain 32 raw bytes, 64 hex chars, or 32-byte base64.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static byte[] EncryptPayload(byte[] plaintext, byte[] key, byte[] associatedData)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagBytes];
        using AesGcm aes = new(key, TagBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        byte[] combined = new byte[NonceBytes + TagBytes + ciphertext.Length];
        Buffer.BlockCopy(nonce, 0, combined, 0, NonceBytes);
        Buffer.BlockCopy(tag, 0, combined, NonceBytes, TagBytes);
        Buffer.BlockCopy(ciphertext, 0, combined, NonceBytes + TagBytes, ciphertext.Length);
        return combined;
    }

    private static byte[] DecryptPayload(byte[] combined, byte[] key, byte[] associatedData)
    {
        if (combined.Length < NonceBytes + TagBytes)
        {
            throw new CryptographicException("Encrypted payload is truncated.");
        }

        ReadOnlySpan<byte> span = combined;
        ReadOnlySpan<byte> nonce = span[..NonceBytes];
        ReadOnlySpan<byte> tag = span[NonceBytes..(NonceBytes + TagBytes)];
        ReadOnlySpan<byte> ciphertext = span[(NonceBytes + TagBytes)..];
        byte[] plaintext = new byte[ciphertext.Length];
        try
        {
            using AesGcm aes = new(key, TagBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static void WriteEntry(ZipArchive zip, string name, byte[] bytes)
    {
        ZipArchiveEntry entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        using Stream stream = entry.Open();
        stream.Write(bytes);
    }

    private static byte[]? ReadEntry(ZipArchive zip, string name, int maxBytes)
    {
        ZipArchiveEntry? entry = zip.GetEntry(name);
        if (entry is null)
        {
            return null;
        }

        using Stream stream = entry.Open();
        using MemoryStream memory = new();
        byte[] chunk = new byte[16 * 1024];
        long total = 0;
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException($"Bundle entry '{name}' exceeds allowed uncompressed size.");
            }

            memory.Write(chunk, 0, read);
        }

        return memory.ToArray();
    }

    private static long CountNonEmptyLines(byte[] utf8Bytes)
    {
        long count = 0;
        using MemoryStream stream = new(utf8Bytes);
        using StreamReader reader = new(stream, StrictUtf8);
        while (reader.ReadLine() is { } line)
        {
            if (!string.IsNullOrWhiteSpace(line))
            {
                count++;
            }
        }

        return count;
    }

    private static ReadOnlyMemory<byte> TrimUtf8BomMemory(byte[] bytes) =>
        bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes.AsMemory(3)
            : bytes.AsMemory();

    private static void ValidateStrictJsonObject(ReadOnlyMemory<byte> utf8Bytes, string entryName)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(utf8Bytes, StrictMetadataJsonOptions);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException($"Bundle entry '{entryName}' must be a JSON object.");
            }

            ValidateElementCaseInsensitiveAndSurrogates(document.RootElement, entryName);
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or ArgumentException)
        {
            throw new InvalidDataException($"Bundle entry '{entryName}' is not valid JSON.", exception);
        }
    }

    private static void ValidateElementCaseInsensitiveAndSurrogates(JsonElement element, string entryName)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                HashSet<string> keys = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (BoundedResponseReader.ContainsUnpairedSurrogate(property.Name))
                    {
                        throw new InvalidDataException($"Bundle entry '{entryName}' contains an unpaired UTF-16 surrogate.");
                    }

                    if (!keys.Add(property.Name))
                    {
                        throw new InvalidDataException($"Bundle entry '{entryName}' contains duplicate keys.");
                    }

                    ValidateElementCaseInsensitiveAndSurrogates(property.Value, entryName);
                }

                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    ValidateElementCaseInsensitiveAndSurrogates(item, entryName);
                }

                break;
            case JsonValueKind.String:
                if (BoundedResponseReader.ContainsUnpairedSurrogate(element.GetString()))
                {
                    throw new InvalidDataException($"Bundle entry '{entryName}' contains an unpaired UTF-16 surrogate.");
                }

                break;
        }
    }

    private static bool HasValidManifestFields(AirGappedBundleManifest manifest)
    {
        if (string.IsNullOrWhiteSpace(manifest.BundleId) || string.IsNullOrWhiteSpace(manifest.CollectorId))
        {
            return false;
        }

        string?[] fields =
        [
            manifest.BundleId,
            manifest.CollectorId,
            manifest.MachineName,
            manifest.Environment,
            manifest.Version,
            manifest.PolicyHash,
            manifest.PrivacyProfileHash,
            manifest.PreviousBundleHash,
            manifest.LedgerHeadHash,
            manifest.CreatedAt
        ];
        foreach (string? value in fields)
        {
            if (value is not null
                && (BoundedResponseReader.ContainsControlCharacter(value)
                    || BoundedResponseReader.ContainsUnpairedSurrogate(value)))
            {
                return false;
            }
        }

        return true;
    }

    private static AirGappedBundleVerification Invalid(string error) =>
        new(false, error, null, null, null);
}
