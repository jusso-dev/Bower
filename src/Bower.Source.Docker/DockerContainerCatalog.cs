using System.Text.Json;

namespace Bower.Source.Docker;

/// <summary>A container that opted in to Bower collection.</summary>
public sealed record DockerContainer(
    string Id,
    string Name,
    string Image,
    string Directory,
    IReadOnlyDictionary<string, string> Labels)
{
    public string ShortId => Id.Length <= 12 ? Id : Id[..12];

    public string LogPath => Path.Combine(Directory, $"{Id}-json.log");
}

public sealed record DockerCatalogOptions
{
    /// <summary>Docker's container state directory, mounted read-only.</summary>
    public required string Root { get; init; }

    /// <summary>Only containers with this label set to "true" are collected.</summary>
    public string OptInLabel { get; init; } = "bower.collect";

    public int MaximumContainers { get; init; } = 500;
}

/// <summary>
/// Discovers opted-in containers from Docker's on-disk metadata. Read-only: no Docker
/// API or socket access, so the sidecar cannot start, stop or exec containers.
/// </summary>
public static class DockerContainerCatalog
{
    private const int MaximumMetadataBytes = 1_048_576;

    public static DockerCatalogResult Discover(DockerCatalogOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Root);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.OptInLabel);
        if (options.OptInLabel.Any(char.IsControl) || HasUnpairedSurrogate(options.OptInLabel))
        {
            throw new ArgumentException("Opt-in label cannot contain control or unpaired surrogate characters.", nameof(options));
        }

        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaximumContainers, 0);
        if (!System.IO.Directory.Exists(options.Root))
        {
            throw new DirectoryNotFoundException(
                $"Docker container directory not found: {options.Root}. Mount it read-only.");
        }

        string[] directories;
        try
        {
            directories = System.IO.Directory.GetDirectories(options.Root);
        }
        catch (UnauthorizedAccessException exception)
        {
            throw new UnauthorizedAccessException(
                $"Cannot list {options.Root}. Run the sidecar with cap_add DAC_READ_SEARCH and " +
                "without no-new-privileges, or as root.",
                exception);
        }

        List<DockerContainer> containers = [];
        int skipped = 0;
        foreach (string directory in directories.Order(StringComparer.Ordinal))
        {
            string id = Path.GetFileName(directory);
            if (!IsContainerId(id))
            {
                continue;
            }

            DockerContainer? container = TryRead(directory, id, options.OptInLabel, out bool unsupported);
            if (unsupported)
            {
                skipped++;
            }

            if (container is null)
            {
                continue;
            }

            if (containers.Count >= options.MaximumContainers)
            {
                skipped++;
                continue;
            }

            containers.Add(container);
        }

        return new DockerCatalogResult(containers, skipped);
    }

    internal static bool IsContainerId(string value) =>
        value.Length == 64 && value.All(char.IsAsciiHexDigitLower);

    private static DockerContainer? TryRead(
        string directory,
        string id,
        string optInLabel,
        out bool unsupported)
    {
        unsupported = false;
        JsonElement? config = ReadJson(Path.Combine(directory, "config.v2.json"), out _);
        if (config is not { } root || root.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        try
        {
            Dictionary<string, string> labels = new(StringComparer.Ordinal);
            if (root.TryGetProperty("Config", out JsonElement settings)
                && settings.ValueKind == JsonValueKind.Object
                && settings.TryGetProperty("Labels", out JsonElement labelElement)
                && labelElement.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty label in labelElement.EnumerateObject())
                {
                    if (label.Value.ValueKind == JsonValueKind.String && labels.Count < 256)
                    {
                        if (SafeGetString(label.Value) is { } labelValue)
                        {
                            labels[label.Name] = labelValue;
                        }
                    }
                }
            }

            if (!labels.TryGetValue(optInLabel, out string? optIn)
                || !string.Equals(optIn, "true", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            // Only the json-file driver writes files Bower can tail. If hostconfig.json is
            // present on disk but malformed or unreadable, fail closed instead of assuming json-file.
            JsonElement? hostConfig = ReadJson(Path.Combine(directory, "hostconfig.json"), out bool hostConfigMissing);
            if (!hostConfigMissing && hostConfig is not { ValueKind: JsonValueKind.Object })
            {
                return null;
            }

            string? driver = hostConfig is { ValueKind: JsonValueKind.Object } host
                && host.TryGetProperty("LogConfig", out JsonElement logConfig)
                && logConfig.ValueKind == JsonValueKind.Object
                && logConfig.TryGetProperty("Type", out JsonElement type)
                && type.ValueKind == JsonValueKind.String
                    ? SafeGetString(type)
                    : null;
            if (driver is not null && !string.Equals(driver, "json-file", StringComparison.Ordinal))
            {
                unsupported = true;
                return null;
            }

            string? rawName = ReadString(root, "Name")?.TrimStart('/').Trim();
            string name = string.IsNullOrWhiteSpace(rawName) || rawName.Any(char.IsControl) || HasUnpairedSurrogate(rawName)
                ? id[..12]
                : rawName;
            string? rawImage = settings.ValueKind == JsonValueKind.Object
                ? ReadString(settings, "Image")?.Trim()
                : null;
            string image = string.IsNullOrWhiteSpace(rawImage) || rawImage.Any(char.IsControl) || HasUnpairedSurrogate(rawImage)
                ? "unknown"
                : rawImage;
            return new DockerContainer(id, Bound(name, 128), Bound(image, 256), directory, labels);
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static JsonElement? ReadJson(string path, out bool missing)
    {
        missing = false;
        const int maximumRawBytes = MaximumMetadataBytes + 3;
        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.CanSeek && stream.Length > maximumRawBytes)
            {
                return null;
            }

            byte[]? bytes = ReadBoundedBytes(stream, maximumRawBytes);
            if (bytes is null)
            {
                return null;
            }

            ReadOnlyMemory<byte> payload = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
                ? bytes.AsMemory(3)
                : bytes;
            if (payload.Length > MaximumMetadataBytes)
            {
                return null;
            }

            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
            return document.RootElement.Clone();
        }
        catch (FileNotFoundException)
        {
            missing = true;
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            missing = true;
            return null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            // Docker rewrites metadata atomically, but tolerate a racing, missing or unreadable file.
            return null;
        }
    }

    private static byte[]? ReadBoundedBytes(Stream stream, int maximumBytes)
    {
        using MemoryStream buffer = new();
        byte[] chunk = new byte[8192];
        int total = 0;
        while (true)
        {
            int read = stream.Read(chunk, 0, chunk.Length);
            if (read == 0)
            {
                return buffer.ToArray();
            }

            total += read;
            if (total > maximumBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }
    }

    private static string? ReadString(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? SafeGetString(value)
            : null;

    private static string? SafeGetString(JsonElement element)
    {
        try
        {
            return element.GetString();
        }
        catch (InvalidOperationException)
        {
            return null;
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

    private static string Bound(string value, int length)
    {
        if (value.Length <= length)
        {
            return value;
        }

        int cut = length;
        if (cut > 0 && char.IsHighSurrogate(value[cut - 1]))
        {
            cut--;
        }

        return value[..cut];
    }
}

public sealed record DockerCatalogResult(IReadOnlyList<DockerContainer> Containers, int Skipped);
