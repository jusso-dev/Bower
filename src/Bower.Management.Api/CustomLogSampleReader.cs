using System.Text;
using Bower.Abstractions;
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

        string[] rawRoots = (configuredRoots ?? string.Empty)
            .Split(
                Path.PathSeparator,
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (rawRoots.Length == 0)
        {
            throw new CustomLogInputException(
                "Server path input is disabled. Configure BOWER_CUSTOM_LOG_ROOTS.");
        }

        string[] roots = new string[rawRoots.Length];
        for (int index = 0; index < rawRoots.Length; index++)
        {
            string candidate = rawRoots[index];
            if (HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(candidate))
            {
                throw new CustomLogInputException("Configured custom-log roots are invalid.");
            }

            try
            {
                roots[index] = Path.GetFullPath(candidate);
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
                throw new CustomLogInputException("Configured custom-log roots are invalid.");
            }
        }

        if (input.Path!.Any(char.IsControl) || HttpDurableIngestClient.HasUnpairedSurrogate(input.Path!))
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
        if (stream.CanSeek && stream.Length > CustomLogParser.MaximumSampleBytes + 3)
        {
            throw new InvalidDataException(
                $"Sample cannot exceed {CustomLogParser.MaximumSampleBytes} bytes.");
        }

        byte[]? rawBytes = await HttpGuardHelpers.ReadBoundedAsync(
            stream,
            CustomLogParser.MaximumSampleBytes + 3,
            cancellationToken,
            bufferSize: 4096);
        if (rawBytes is null)
        {
            throw new InvalidDataException(
                $"Sample cannot exceed {CustomLogParser.MaximumSampleBytes} bytes.");
        }

        ReadOnlySpan<byte> payload = rawBytes;
        if (payload.Length >= 3 && payload[0] == 0xEF && payload[1] == 0xBB && payload[2] == 0xBF)
        {
            payload = payload[3..];
        }

        if (payload.Length > CustomLogParser.MaximumSampleBytes)
        {
            throw new InvalidDataException(
                $"Sample cannot exceed {CustomLogParser.MaximumSampleBytes} bytes.");
        }

        try
        {
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(payload);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException("Sample file must contain valid UTF-8 text.", exception);
        }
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
