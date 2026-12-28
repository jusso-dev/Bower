using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Bower.Abstractions;
using Bower.Dcr;
using Bower.Detection;
using Bower.Integrity;
using Bower.Packs.Yaml;
using Bower.Pipeline;
using Bower.PolicyEngine;
using Bower.Redaction.Privacy;
using YamlDotNet.Core;

namespace Bower.Packs;

/// <summary>A verified pack: signature checked, every file hash matched, content parsed.</summary>
public sealed record LoadedPack(
    PackManifest Manifest,
    string SignedByKeyId,
    IReadOnlyList<LoadedPolicy> Policies,
    string? PrivacyProfileYaml,
    IReadOnlyList<DetectionRule> Detections,
    IReadOnlyList<CustomLogParserConfiguration> Parsers,
    IReadOnlyList<string> SampleLines,
    string? DcrTemplateJson)
{
    /// <summary>Pack path of each parser, parallel to <see cref="Parsers"/> (manifest order).</summary>
    public IReadOnlyList<string> ParserPaths { get; init; } = [];
}

/// <summary>Builds, signs, verifies and loads <c>.bowerpack</c> archives.</summary>
public static partial class PackArchive
{
    public const string ManifestEntry = "manifest.json";
    public const string SignatureEntry = "manifest.sig";
    private const string ContentPrefix = "content/";
    private const int MaximumEntries = 500;
    private const long MaximumFileBytes = 1_048_576;
    private const long MaximumArchiveBytes = 50L * 1_048_576;


    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Validates a source directory and writes a signed archive. Returns its path.</summary>
    public static string Build(
        string sourceDirectory,
        string privateKeyPem,
        string outputDirectory,
        TimeProvider? clock = null)
    {
        string root = Path.GetFullPath(sourceDirectory);
        PackSource source = ReadSource(Path.Combine(root, "pack.yaml"));
        ValidateSource(source);

        List<(string Path, string Role, byte[] Content)> files = [];
        HashSet<string> seenPaths = new(StringComparer.Ordinal);
        void Add(string relative, string role)
        {
            string full = SafeJoin(root, relative);
            string normalised = NormaliseRelative(relative);
            if (string.IsNullOrWhiteSpace(normalised) || !seenPaths.Add(normalised))
            {
                throw new InvalidDataException($"Duplicate or invalid pack file path: {relative}");
            }

            if (files.Count >= MaximumEntries - 2)
            {
                throw new InvalidDataException($"Pack exceeds maximum file count ({MaximumEntries - 2}).");
            }

            byte[]? content;
            try
            {
                content = HttpGuardHelpers.ReadBoundedFileBytes(full, (int)MaximumFileBytes);
            }
            catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
            {
                throw new FileNotFoundException($"Pack file not found: {relative}", full, exception);
            }

            if (content is null)
            {
                throw new InvalidDataException($"Pack file exceeds 1 MiB: {relative}");
            }

            files.Add((normalised, role, content));
        }

        source.Policies.ForEach(path => Add(path, PackRoles.Policy));
        if (source.PrivacyProfile is not null)
        {
            Add(source.PrivacyProfile, PackRoles.PrivacyProfile);
        }

        source.Parsers.ForEach(path => Add(path, PackRoles.Parser));
        source.Detections.ForEach(path => Add(path, PackRoles.Detection));
        source.Samples.ForEach(path => Add(path, PackRoles.Sample));
        if (source.Dcr)
        {
            files.Add(("dcr/bower-dcr.json", PackRoles.Dcr,
                Encoding.UTF8.GetBytes(DcrTemplateGenerator.Generate(new DcrTemplateOptions()).ToJsonString(
                    new JsonSerializerOptions { WriteIndented = true }))));
        }

        // Parse everything and run the samples so a broken pack cannot be signed. Parsers
        // take manifest (ordinal path) order, as at load, so a sample's parser index means
        // the same parser at build and at test time.
        ParsedContent parsed = ParseContent(files.Select(item => (item.Path, item.Role, item.Content)).ToArray());
        int[] parserOrder = [.. Enumerable.Range(0, parsed.Parsers.Count).OrderBy(index => parsed.ParserPaths[index], StringComparer.Ordinal)];
        LoadedPack candidate = new(
            null!, "unsigned", parsed.Policies, parsed.PrivacyProfile, parsed.Detections,
            [.. parserOrder.Select(index => parsed.Parsers[index])], parsed.Samples, parsed.Dcr)
        {
            ParserPaths = [.. parserOrder.Select(index => parsed.ParserPaths[index])]
        };
        PackSampleResult[] failures = PackTester
            .Run(candidate, TestPrivacyPolicy(parsed.PrivacyProfile), clock)
            .Where(result => !result.Passed)
            .ToArray();
        if (failures.Length > 0)
        {
            throw new InvalidDataException(
                "Pack samples failed: " + string.Join("; ", failures.Select(item => $"{item.Name}: {string.Join(" ", item.Problems)}")));
        }

        PackFile[] packFiles = files
            .OrderBy(item => item.Path, StringComparer.Ordinal)
            .Select(item => new PackFile(item.Path, item.Role, Sha256Hex.Of(item.Content), item.Content.LongLength))
            .ToArray();
        PackManifest manifest = new(
            "bower.security/v1",
            PackManifest.CurrentKind,
            source.Metadata.Id,
            source.Metadata.Version,
            source.Metadata.Name,
            source.Metadata.Description,
            source.Metadata.Owner,
            (clock ?? TimeProvider.System).GetUtcNow(),
            packFiles,
            parsed.Policies
                .Select(policy => new PackPolicyEntry(
                    policy.Policy.Metadata.Id,
                    policy.Policy.Metadata.Version,
                    policy.Hash,
                    policy.Policy.Match.EventTypes))
                .ToArray(),
            PackHash(packFiles));

        byte[] manifestBytes = CanonicalJson.Bytes(JsonSerializer.SerializeToNode(manifest, PackJsonContext.Default.PackManifest));
        DetachedSignature signature = DetachedSigner.Sign(manifestBytes, privateKeyPem);

        Directory.CreateDirectory(outputDirectory);
        string output = Path.Combine(outputDirectory, $"{source.Metadata.Id}-{source.Metadata.Version}.bowerpack");
        string tempOutput = Path.Combine(outputDirectory, $".{source.Metadata.Id}-{source.Metadata.Version}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (FileStream stream = new(tempOutput, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (ZipArchive zip = new(stream, ZipArchiveMode.Create))
            {
                WriteEntry(zip, ManifestEntry, manifestBytes);
                WriteEntry(zip, SignatureEntry, JsonSerializer.SerializeToUtf8Bytes(signature, PackJsonContext.Default.DetachedSignature));
                foreach ((string path, _, byte[] content) in files.OrderBy(item => item.Path, StringComparer.Ordinal))
                {
                    WriteEntry(zip, ContentPrefix + path, content);
                }
            }

            File.Move(tempOutput, output, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempOutput))
                {
                    File.Delete(tempOutput);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // Best-effort cleanup of incomplete temporary archive.
            }

            throw;
        }

        return output;
    }

    /// <summary>Verifies signature and hashes, then parses the content. Throws on any failure.</summary>
    public static LoadedPack Load(string archivePath, IReadOnlyCollection<string> trustedPublicKeyPems)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        ArgumentNullException.ThrowIfNull(trustedPublicKeyPems);
        if (trustedPublicKeyPems.Count == 0)
        {
            throw new PackVerificationException("No trusted public keys configured; refusing to load an unverified pack.");
        }

        FileStream archiveStream;
        try
        {
            archiveStream = new FileStream(archivePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new PackVerificationException("Pack archive is missing or exceeds 50 MiB.");
        }

        using (archiveStream)
        {
            if (archiveStream.Length > MaximumArchiveBytes)
            {
                throw new PackVerificationException("Pack archive is missing or exceeds 50 MiB.");
            }

            try
            {
                using ZipArchive zip = new(archiveStream, ZipArchiveMode.Read);
                return LoadVerifiedArchive(zip, trustedPublicKeyPems);
            }
            catch (InvalidDataException)
            {
                throw new PackVerificationException("Pack archive is not a valid ZIP file.");
            }
        }
    }

    private static LoadedPack LoadVerifiedArchive(ZipArchive zip, IReadOnlyCollection<string> trustedPublicKeyPems)
    {
        if (zip.Entries.Count > MaximumEntries)
        {
            throw new PackVerificationException("Pack archive has too many entries.");
        }

        // Validate every entry name and reject duplicates before decompressing anything.
        Dictionary<string, ZipArchiveEntry> archiveEntries = new(StringComparer.Ordinal);
        foreach (ZipArchiveEntry entry in zip.Entries)
        {
            if (entry.FullName.EndsWith('/'))
            {
                continue;
            }

            if (entry.Length > MaximumFileBytes
                || !SafeEntryName().IsMatch(entry.FullName)
                || entry.FullName.Split('/').Any(segment => segment is ".." or "."))
            {
                throw new PackVerificationException($"Pack entry '{entry.FullName}' is not allowed.");
            }

            if (!archiveEntries.TryAdd(entry.FullName, entry))
            {
                throw new PackVerificationException($"Pack contains a duplicate entry: {entry.FullName}");
            }
        }

        // Verify manifest and signature before decompressing any content entries, enforcing
        // streaming decompression bounds rather than trusting ZIP header lengths.
        long remainingBytes = MaximumArchiveBytes;
        if (!archiveEntries.TryGetValue(ManifestEntry, out ZipArchiveEntry? manifestEntry)
            || !archiveEntries.TryGetValue(SignatureEntry, out ZipArchiveEntry? signatureEntry))
        {
            throw new PackVerificationException("Pack is missing its manifest or signature.");
        }

        byte[] manifestBytes = ReadBoundedEntry(manifestEntry, ref remainingBytes);
        byte[] signatureBytes = ReadBoundedEntry(signatureEntry, ref remainingBytes);

        DetachedSignature signature;
        PackManifest manifest;
        try
        {
            using (JsonDocument signatureDoc = JsonDocument.Parse(
                signatureBytes,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 }))
            {
                if (signatureDoc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    throw new PackVerificationException("Pack signature is unreadable.");
                }

                HashSet<string> sigKeys = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in signatureDoc.RootElement.EnumerateObject())
                {
                    if (!sigKeys.Add(property.Name))
                    {
                        throw new PackVerificationException("Pack manifest or signature is not valid JSON.");
                    }
                }
            }

            using (JsonDocument manifestDoc = JsonDocument.Parse(
                manifestBytes,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 }))
            {
                if (manifestDoc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    throw new PackVerificationException("Pack manifest is unreadable.");
                }

                HashSet<string> manifestKeys = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in manifestDoc.RootElement.EnumerateObject())
                {
                    if (!manifestKeys.Add(property.Name))
                    {
                        throw new PackVerificationException("Pack manifest or signature is not valid JSON.");
                    }
                }
            }

            signature = JsonSerializer.Deserialize(signatureBytes, PackJsonContext.Default.DetachedSignature)
                ?? throw new PackVerificationException("Pack signature is unreadable.");
            manifest = JsonSerializer.Deserialize(manifestBytes, PackJsonContext.Default.PackManifest)
                ?? throw new PackVerificationException("Pack manifest is unreadable.");
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new PackVerificationException("Pack manifest or signature is not valid JSON.");
        }

        byte[] canonical;
        try
        {
            canonical = CanonicalJson.Bytes(JsonSerializer.SerializeToNode(manifest, PackJsonContext.Default.PackManifest));
        }
        catch (Exception exception) when (exception is InvalidDataException or ArgumentException)
        {
            throw new PackVerificationException("Pack manifest or signature is not valid JSON.");
        }
        if (!canonical.AsSpan().SequenceEqual(manifestBytes)
            || !DetachedSigner.Verify(canonical, signature, trustedPublicKeyPems))
        {
            throw new PackVerificationException("Pack signature is invalid or not from a trusted key.");
        }

        if (!string.Equals(manifest.ApiVersion, "bower.security/v1", StringComparison.Ordinal)
            || !string.Equals(manifest.Kind, PackManifest.CurrentKind, StringComparison.Ordinal)
            || manifest.Files is null)
        {
            throw new PackVerificationException("Pack manifest header or file list is invalid.");
        }

        if (!string.Equals(PackHash(manifest.Files), manifest.PackHash, StringComparison.Ordinal))
        {
            throw new PackVerificationException("Pack hash does not match its file list.");
        }

        HashSet<string> listed = new(StringComparer.Ordinal);
        foreach (PackFile file in manifest.Files)
        {
            if (file is null || string.IsNullOrWhiteSpace(file.Path) || !listed.Add(ContentPrefix + file.Path))
            {
                throw new PackVerificationException("Pack manifest contains an invalid or duplicate file entry.");
            }
        }

        foreach (string name in archiveEntries.Keys.Where(name => name is not ManifestEntry and not SignatureEntry))
        {
            if (!listed.Contains(name))
            {
                throw new PackVerificationException($"Pack contains an unlisted file: {name}");
            }
        }

        List<(string Path, string Role, byte[] Content)> files = [];
        foreach (PackFile file in manifest.Files)
        {
            if (!archiveEntries.TryGetValue(ContentPrefix + file.Path, out ZipArchiveEntry? entry))
            {
                throw new PackVerificationException($"Pack file '{file.Path}' is missing or modified.");
            }

            byte[] content = ReadBoundedEntry(entry, ref remainingBytes);
            if (content.LongLength != file.Bytes
                || !string.Equals(Sha256Hex.Of(content), file.Sha256, StringComparison.Ordinal))
            {
                throw new PackVerificationException($"Pack file '{file.Path}' is missing or modified.");
            }

            files.Add((file.Path, file.Role, content));
        }

        ParsedContent parsed;
        try
        {
            parsed = ParseContent(files);
        }
        catch (InvalidDataException exception)
        {
            throw new PackVerificationException($"Pack content is invalid: {exception.Message}");
        }

        return new LoadedPack(
            manifest,
            signature.KeyId,
            parsed.Policies,
            parsed.PrivacyProfile,
            parsed.Detections,
            parsed.Parsers,
            parsed.Samples,
            parsed.Dcr)
        {
            ParserPaths = parsed.ParserPaths
        };
    }

    internal static string PackHash(IReadOnlyList<PackFile> files) =>
        "sha256:" + Sha256Hex.Of(string.Join('\n', files
            .OrderBy(file => file.Path, StringComparer.Ordinal)
            .Select(file => $"{file.Path}\u001f{file.Role}\u001f{file.Sha256}")));

    private static byte[] ReadBoundedEntry(ZipArchiveEntry entry, ref long remainingTotalBytes)
    {
        long maxBytes = Math.Min(MaximumFileBytes, remainingTotalBytes);
        using Stream stream = entry.Open();
        using MemoryStream buffer = new();
        byte[] chunk = new byte[16 * 1024];
        long readTotal = 0;
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            readTotal += read;
            if (readTotal > maxBytes)
            {
                throw new PackVerificationException($"Pack entry '{entry.FullName}' exceeds allowed uncompressed size.");
            }

            buffer.Write(chunk, 0, read);
        }

        remainingTotalBytes -= readTotal;
        return buffer.ToArray();
    }

    private sealed record ParsedContent(
        IReadOnlyList<LoadedPolicy> Policies,
        string? PrivacyProfile,
        IReadOnlyList<DetectionRule> Detections,
        IReadOnlyList<CustomLogParserConfiguration> Parsers,
        IReadOnlyList<string> Samples,
        string? Dcr,
        IReadOnlyList<string> ParserPaths);

    private static ParsedContent ParseContent(IReadOnlyList<(string Path, string Role, byte[] Content)> files)
    {
        List<LoadedPolicy> policies = [];
        List<DetectionRule> detections = [];
        List<CustomLogParserConfiguration> parsers = [];
        List<string> parserPaths = [];
        List<string> samples = [];
        string? privacy = null;
        string? dcr = null;
        foreach ((string path, string role, byte[] content) in files)
        {
            ReadOnlySpan<byte> contentSpan = content;
            if (contentSpan.Length >= 3 && contentSpan[0] == 0xEF && contentSpan[1] == 0xBB && contentSpan[2] == 0xBF)
            {
                contentSpan = contentSpan[3..];
            }

            string text;
            try
            {
                text = StrictUtf8.GetString(contentSpan);
            }
            catch (DecoderFallbackException exception)
            {
                throw new InvalidDataException($"Pack file '{path}' is not valid UTF-8.", exception);
            }

            switch (role)
            {
                case PackRoles.Policy:
                    policies.Add(PolicyLoader.LoadYaml(text, path));
                    break;
                case PackRoles.PrivacyProfile:
                    if (privacy is not null)
                    {
                        throw new InvalidDataException("Pack cannot contain more than one privacy profile.");
                    }

                    // Structural validation only: keys are supplied by the host at load time.
                    ValidatePrivacyProfile(text);
                    privacy = text;
                    break;
                case PackRoles.Detection:
                    detections.Add(SigmaRuleLoader.LoadYaml(text, path));
                    break;
                case PackRoles.Parser:
                    CustomLogParserConfiguration configuration;
                    try
                    {
                        using (JsonDocument parserDoc = JsonDocument.Parse(
                            text,
                            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 }))
                        {
                            if (parserDoc.RootElement.ValueKind != JsonValueKind.Object)
                            {
                                throw new InvalidDataException($"Parser '{path}' must be a JSON object.");
                            }

                            HashSet<string> parserKeys = new(StringComparer.OrdinalIgnoreCase);
                            foreach (JsonProperty property in parserDoc.RootElement.EnumerateObject())
                            {
                                if (!parserKeys.Add(property.Name))
                                {
                                    throw new InvalidDataException($"Parser '{path}' contains duplicate JSON properties.");
                                }
                            }
                        }

                        configuration =
                            JsonSerializer.Deserialize(text, PackJsonContext.Default.CustomLogParserConfiguration)
                            ?? throw new InvalidDataException($"Parser '{path}' is empty.");
                    }
                    catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
                    {
                        throw new InvalidDataException($"Parser '{path}' is not valid JSON.", exception);
                    }

                    IReadOnlyList<string> issues = CustomLogParser.ValidateConfiguration(configuration);
                    if (issues.Count > 0)
                    {
                        throw new InvalidDataException($"Parser '{path}' is invalid: {string.Join(" ", issues)}");
                    }

                    parsers.Add(configuration);
                    parserPaths.Add(path);
                    break;
                case PackRoles.Sample:
                    samples.AddRange(text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case PackRoles.Dcr:
                    if (dcr is not null)
                    {
                        throw new InvalidDataException("Pack cannot contain more than one DCR template.");
                    }

                    JsonNode? dcrNode;
                    try
                    {
                        dcrNode = JsonNode.Parse(
                            text,
                            documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 });
                    }
                    catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
                    {
                        throw new InvalidDataException($"DCR template '{path}' is not valid JSON.", exception);
                    }

                    if (dcrNode is not JsonObject)
                    {
                        throw new InvalidDataException("DCR template must be a JSON object.");
                    }

                    dcr = text;
                    break;
                default:
                    throw new InvalidDataException($"Unknown pack file role '{role}'.");
            }
        }

        if (policies.Count == 0)
        {
            throw new InvalidDataException("A pack must contain at least one policy.");
        }

        if (parsers.Count > 64 || detections.Count > 64
            || detections.Select(rule => rule.Id).Distinct(StringComparer.Ordinal).Count() != detections.Count)
        {
            throw new InvalidDataException("Pack has duplicate detection identities or exceeds 64 parsers/detections.");
        }

        return new ParsedContent(policies, privacy, detections, parsers, samples, dcr, parserPaths);
    }

    /// <summary>Privacy policy for sample tests: the pack's profile with a throwaway HMAC key.</summary>
    public static PrivacyPolicy TestPrivacyPolicy(string? profileYaml)
    {
        if (profileYaml is null)
        {
            return PrivacyPolicy.CreateDefault();
        }

        byte[] key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        bool retained = false;
        try
        {
            PrivacyPolicy policy = PrivacyProfileLoader.Load(profileYaml, key, "test").Policy;
            retained = ReferenceEquals(policy.HmacKey, key);
            return policy;
        }
        finally
        {
            if (!retained)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    private static void ValidatePrivacyProfile(string yaml)
    {
        try
        {
            // A throwaway key lets profiles that use Hmac validate structurally.
            PrivacyProfileLoader.Load(yaml, new byte[32], "validation");
        }
        catch (InvalidOperationException exception)
        {
            throw new InvalidDataException(exception.Message, exception);
        }
    }

    private static PackSource ReadSource(string path)
    {
        byte[]? bytes;
        try
        {
            bytes = HttpGuardHelpers.ReadBoundedFileBytes(path, (int)MaximumFileBytes + 3);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new FileNotFoundException("pack.yaml not found.", path, exception);
        }

        if (bytes is null)
        {
            throw new InvalidDataException("pack.yaml exceeds 1 MiB.");
        }

        ReadOnlySpan<byte> span = bytes;
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            span = span[3..];
        }

        if (span.Length > MaximumFileBytes)
        {
            throw new InvalidDataException("pack.yaml exceeds 1 MiB.");
        }

        string yaml;
        try
        {
            yaml = StrictUtf8.GetString(span);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException("pack.yaml is not valid UTF-8.", exception);
        }

        try
        {
            return PackSourceYamlReader.Read(yaml)
                ?? throw new InvalidDataException("pack.yaml is empty.");
        }
        catch (YamlException exception)
        {
            throw new InvalidDataException($"pack.yaml is invalid at line {exception.Start.Line}: {exception.Message}", exception);
        }
    }

    private static void ValidateSource(PackSource source)
    {
        if (source.ApiVersion != "bower.security/v1" || source.Kind != "Pack")
        {
            throw new InvalidDataException("pack.yaml must be apiVersion bower.security/v1, kind Pack.");
        }

        if (source.Metadata is null)
        {
            throw new InvalidDataException("pack.yaml metadata is required.");
        }

        if (string.IsNullOrWhiteSpace(source.Metadata.Id) || !PackId().IsMatch(source.Metadata.Id))
        {
            throw new InvalidDataException("Pack id must be lowercase letters, digits and hyphens (3-64).");
        }

        if (string.IsNullOrWhiteSpace(source.Metadata.Version) || !SemVer().IsMatch(source.Metadata.Version))
        {
            throw new InvalidDataException("Pack version must be semantic (for example 1.2.0).");
        }

        if (string.IsNullOrWhiteSpace(source.Metadata.Name)
            || source.Metadata.Name.Any(char.IsControl)
            || HasUnpairedSurrogate(source.Metadata.Name))
        {
            throw new InvalidDataException("Pack metadata.name is required and cannot contain control characters.");
        }

        if (string.IsNullOrWhiteSpace(source.Metadata.Owner)
            || source.Metadata.Owner.Any(char.IsControl)
            || HasUnpairedSurrogate(source.Metadata.Owner))
        {
            throw new InvalidDataException("Pack metadata.owner is required and cannot contain control characters.");
        }

        if (source.Metadata.Description is not null
            && (source.Metadata.Description.Contains('\0') || HasUnpairedSurrogate(source.Metadata.Description)))
        {
            throw new InvalidDataException("Pack metadata.description cannot contain NUL bytes or unpaired surrogates.");
        }

        ValidateFilePathList(source.Policies, "policies");
        ValidateFilePathList(source.Parsers, "parsers");
        ValidateFilePathList(source.Detections, "detections");
        ValidateFilePathList(source.Samples, "samples");
        if (source.PrivacyProfile is not null && string.IsNullOrWhiteSpace(source.PrivacyProfile))
        {
            throw new InvalidDataException("Pack privacyProfile path must not be blank.");
        }
    }

    private static void ValidateFilePathList(List<string>? paths, string fieldName)
    {
        if (paths is null)
        {
            throw new InvalidDataException($"Pack '{fieldName}' must not be null.");
        }

        if (paths.Any(path => string.IsNullOrWhiteSpace(path)))
        {
            throw new InvalidDataException($"Pack '{fieldName}' must not contain empty paths.");
        }
    }

    private static string SafeJoin(string root, string relative)
    {
        if (string.IsNullOrWhiteSpace(relative) || relative.Any(char.IsControl))
        {
            throw new InvalidDataException($"Pack path is invalid: {relative}");
        }

        string prefix = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string full = Path.GetFullPath(Path.Combine(root, relative));
        StringComparison comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        if (!full.StartsWith(prefix, comparison))
        {
            throw new InvalidDataException($"Pack path escapes the pack directory: {relative}");
        }

        return full;
    }

    private static string NormaliseRelative(string relative) =>
        relative.Replace('\\', '/').TrimStart('.', '/');

    private static void WriteEntry(ZipArchive zip, string name, byte[] content)
    {
        ZipArchiveEntry entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        // Fixed timestamp keeps archives reproducible for identical content.
        entry.LastWriteTime = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using Stream stream = entry.Open();
        stream.Write(content);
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

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]\z", RegexOptions.CultureInvariant)]
    private static partial Regex PackId();

    [GeneratedRegex(@"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex SemVer();

    [GeneratedRegex(@"^(manifest\.json|manifest\.sig|content/[A-Za-z0-9_.\-/]+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeEntryName();
}

public sealed class PackVerificationException(string message) : Exception(message);

/// <summary>
/// Source-generated metadata for pack manifests, signatures and parsers (Native AOT). The
/// options match the former reflection options exactly: defaults, case-insensitive
/// property names and enums as their declared names (integers still accepted on read), so
/// canonical manifest bytes and therefore existing signatures are unchanged.
/// </summary>
[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(PackManifest))]
[JsonSerializable(typeof(DetachedSignature))]
[JsonSerializable(typeof(CustomLogParserConfiguration))]
internal sealed partial class PackJsonContext : JsonSerializerContext;
