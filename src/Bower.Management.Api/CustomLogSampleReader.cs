using System.Text;
using Bower.Pipeline;

namespace Bower.Management.Api;

public static class CustomLogSampleReader
{
    public static async Task<string> ReadAsync(
        CustomLogInput input,
        string? configuredRoots,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        bool hasSample = !string.IsNullOrWhiteSpace(input.Sample);
        bool hasPath = !string.IsNullOrWhiteSpace(input.Path);
        if (hasSample == hasPath)
        {
            throw new CustomLogInputException("Provide exactly one sample or server path.");
        }

        if (hasSample)
        {
            return input.Sample!;
        }

        string[] roots = (configuredRoots ?? string.Empty)
            .Split(
                Path.PathSeparator,
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(Path.GetFullPath)
            .ToArray();
        if (roots.Length == 0)
        {
            throw new CustomLogInputException(
                "Server path input is disabled. Configure BOWER_CUSTOM_LOG_ROOTS.");
        }

        if (input.Path!.Contains('\0', StringComparison.Ordinal))
        {
            throw new CustomLogInputException("Server path is invalid.");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(input.Path!);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CustomLogInputException("Server path is invalid.");
        }
        string? root = roots.FirstOrDefault(candidate => IsWithinRoot(fullPath, candidate));
        if (root is null)
        {
            throw new UnauthorizedAccessException(
                "Server path is outside configured custom-log roots.");
        }
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException("Custom-log sample file was not found.");
        }

        RejectSymbolicLinks(root, fullPath);
        await using FileStream stream = new(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        // Re-check after opening to narrow the window for a link swapped in after the first
        // check. A swap and swap-back between the checks is still possible; roots should
        // be directories only trusted operators can write to.
        RejectSymbolicLinks(root, fullPath);
        if (stream.CanSeek && stream.Length > CustomLogParser.MaximumSampleBytes)
        {
            throw new InvalidDataException(
                $"Sample cannot exceed {CustomLogParser.MaximumSampleBytes} bytes.");
        }

        using StreamReader reader = new(stream, detectEncodingFromByteOrderMarks: true);
        StringBuilder sample = new();
        char[] buffer = new char[4096];
        int totalBytes = 0;
        while (true)
        {
            int read = await reader.ReadAsync(buffer.AsMemory(), cancellationToken);
            if (read == 0)
            {
                break;
            }
            totalBytes += Encoding.UTF8.GetByteCount(buffer, 0, read);
            if (totalBytes > CustomLogParser.MaximumSampleBytes)
            {
                throw new InvalidDataException(
                    $"Sample cannot exceed {CustomLogParser.MaximumSampleBytes} bytes.");
            }
            sample.Append(buffer, 0, read);
        }
        return sample.ToString();
    }

    private static bool IsWithinRoot(string path, string root)
    {
        string normalizedRoot = Path.TrimEndingDirectorySeparator(root)
            + Path.DirectorySeparatorChar;
        StringComparison comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        return path.StartsWith(normalizedRoot, comparison);
    }

    private static void RejectSymbolicLinks(string root, string path)
    {
        string relative = Path.GetRelativePath(root, path);
        string current = root;
        foreach (string segment in relative.Split(
            Path.DirectorySeparatorChar,
            StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, segment);
            FileSystemInfo entry = Directory.Exists(current)
                ? new DirectoryInfo(current)
                : new FileInfo(current);
            if (entry.LinkTarget is not null || (entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException(
                    "Symbolic links are not allowed in custom-log sample paths.");
            }
        }
    }
}

/// <summary>Validation failure whose message is authored by Bower and safe to return.</summary>
public sealed class CustomLogInputException(string message) : InvalidOperationException(message);
