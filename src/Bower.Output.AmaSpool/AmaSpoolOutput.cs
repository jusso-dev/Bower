using System.Globalization;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;

namespace Bower.Output.AmaSpool;

public sealed class AmaSpoolOutput : IOutputAdapter
{
    private const int SequenceDigits = 20;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly AmaSpoolOptions options;
    private readonly string filePrefix;
    private long sequence;

    public AmaSpoolOutput(AmaSpoolOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        this.options = options;
        filePrefix = $"{Sanitize(options.CollectorId)}-{Sanitize(options.StreamName)}-";
        Directory.CreateDirectory(options.ActiveDirectory);
        Directory.CreateDirectory(options.ReadyDirectory);
        SetDirectoryPermissions(options.ActiveDirectory);
        SetDirectoryPermissions(options.ReadyDirectory);

        // Continue numbering after every file a previous process left behind, so a restart
        // never reuses the name of a ready file AMA has not consumed yet (File.Move would
        // fail on every retry) or of a leftover temporary file (CreateNew would).
        sequence = Math.Max(
            HighestSequence(options.ReadyDirectory, ".jsonl"),
            HighestSequence(options.ActiveDirectory, ".tmp"));
        RemoveStaleTemporaryFiles();
    }

    public string Id => options.Id;

    public async Task<DeliveryResult> DeliverAsync(
        IReadOnlyList<QueuedEvent> events,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        if (events.Count == 0)
        {
            return new DeliveryResult([], [], null);
        }

        List<string> acknowledged = [];
        List<DeliveryFailure> failures = [];
        List<QueuedEvent> currentFile = [];
        long currentBytes = 0;

        try
        {
            foreach (QueuedEvent item in events)
            {
                int? payloadBytes = TryValidateSingleLineJson(item.Payload);
                if (payloadBytes is not { } validBytes)
                {
                    failures.Add(new DeliveryFailure(
                        item.EventId,
                        "payload-invalid-json",
                        false,
                        null));
                    continue;
                }

                int recordBytes = validBytes + 1;
                if (recordBytes > options.MaximumFileBytes)
                {
                    failures.Add(new DeliveryFailure(
                        item.EventId,
                        "record-exceeds-ama-file-limit",
                        false,
                        null));
                    continue;
                }

                if (currentFile.Count > 0 && currentBytes + recordBytes > options.MaximumFileBytes)
                {
                    await WriteFileAsync(currentFile, cancellationToken);
                    acknowledged.AddRange(currentFile.Select(value => value.EventId));
                    currentFile.Clear();
                    currentBytes = 0;
                }

                currentFile.Add(item);
                currentBytes += recordBytes;
            }

            if (currentFile.Count > 0)
            {
                await WriteFileAsync(currentFile, cancellationToken);
                acknowledged.AddRange(currentFile.Select(value => value.EventId));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested && acknowledged.Count > 0)
        {
            // A deadline can interrupt a later file after earlier files were durably
            // published. Return those known acknowledgements so the worker does not
            // re-spool them under fresh sequence numbers. Only unfinished events retry.
            HashSet<string> settled = new(acknowledged.Concat(failures.Select(item => item.EventId)), StringComparer.Ordinal);
            failures.AddRange(events.Where(item => !settled.Contains(item.EventId)).Select(item =>
                new DeliveryFailure(item.EventId, "destination-ama-cancelled", true, null)));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            if (acknowledged.Count == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                throw;
            }

            // Earlier files are already in ReadyDirectory for AMA to collect. Preserve their
            // acknowledgements and retry only the events whose file did not publish.
            string failureCode = cancellationToken.IsCancellationRequested
                ? "destination-ama-cancelled"
                : "destination-ama-io-error";
            HashSet<string> settled = new(acknowledged.Concat(failures.Select(item => item.EventId)), StringComparer.Ordinal);
            failures.AddRange(events.Where(item => !settled.Contains(item.EventId)).Select(item =>
                new DeliveryFailure(item.EventId, failureCode, true, null)));
        }

        string? acknowledgement = acknowledged.Count == 0
            ? null
            : $"ama-spool:{options.CollectorId}:{Volatile.Read(ref sequence)}";
        return new DeliveryResult(acknowledged, failures, acknowledgement);
    }

    private async Task WriteFileAsync(
        IReadOnlyList<QueuedEvent> events,
        CancellationToken cancellationToken)
    {
        long fileSequence = Interlocked.Increment(ref sequence);
        string stem = string.Create(CultureInfo.InvariantCulture, $"{filePrefix}{fileSequence:D20}");
        string temporaryPath = Path.Combine(options.ActiveDirectory, $"{stem}.tmp");
        string readyPath = Path.Combine(options.ReadyDirectory, $"{stem}.jsonl");

        FileStreamOptions streamOptions = new()
        {
            Access = FileAccess.Write,
            Mode = FileMode.CreateNew,
            Share = FileShare.None,
            // No WriteThrough: it made every 4 KiB buffer flush a synchronous disk write.
            // Durability comes from the single fsync (Flush(true)) before the atomic rename,
            // so a ready file is still complete and on disk before it is acknowledged.
            Options = FileOptions.Asynchronous,
            BufferSize = 64 * 1024
        };
        if (!OperatingSystem.IsWindows())
        {
            streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        FileStream stream = new(temporaryPath, streamOptions);
        byte[] buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(128 * 1024);
        try
        {
            await using (stream)
            {
                int buffered = 0;
                foreach (QueuedEvent item in events)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int needed = Encoding.UTF8.GetByteCount(item.Payload) + 1;
                    if (needed > buffer.Length)
                    {
                        if (buffered > 0)
                        {
                            await stream.WriteAsync(buffer.AsMemory(0, buffered), cancellationToken);
                            buffered = 0;
                        }

                        byte[] large = System.Buffers.ArrayPool<byte>.Shared.Rent(needed);
                        try
                        {
                            int written = Encoding.UTF8.GetBytes(item.Payload, large);
                            large[written] = (byte)'\n';
                            await stream.WriteAsync(large.AsMemory(0, written + 1), cancellationToken);
                        }
                        finally
                        {
                            System.Buffers.ArrayPool<byte>.Shared.Return(large, clearArray: true);
                        }

                        continue;
                    }

                    if (buffered + needed > buffer.Length)
                    {
                        await stream.WriteAsync(buffer.AsMemory(0, buffered), cancellationToken);
                        buffered = 0;
                    }

                    buffered += Encoding.UTF8.GetBytes(item.Payload, buffer.AsSpan(buffered));
                    buffer[buffered++] = (byte)'\n';
                }

                if (buffered > 0)
                {
                    await stream.WriteAsync(buffer.AsMemory(0, buffered), cancellationToken);
                }

                stream.Flush(true);
            }

            File.Move(temporaryPath, readyPath);
        }
        catch
        {
            // The events stay unacknowledged and are retried under a new sequence number;
            // never leave a partial temporary file behind.
            TryDelete(temporaryPath);
            throw;
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }

        // The rename is durable only once the ready directory itself is on disk.
        DirectorySync.Flush(options.ReadyDirectory, "AMA ready directory");
    }

    /// <summary>Highest sequence among this output's files with the given extension.</summary>
    private long HighestSequence(string directory, string extension)
    {
        long highest = 0;
        foreach (string path in Directory.EnumerateFiles(directory, $"{filePrefix}*"))
        {
            if (TryParseSequence(Path.GetFileName(path), extension, out long value) && value > highest)
            {
                highest = value;
            }
        }

        return highest;
    }

    private bool TryParseSequence(string fileName, string extension, out long value)
    {
        value = 0;
        if (fileName.Length != filePrefix.Length + SequenceDigits + extension.Length
            || !fileName.StartsWith(filePrefix, StringComparison.Ordinal)
            || !fileName.EndsWith(extension, StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> digits = fileName.AsSpan(filePrefix.Length, SequenceDigits);
        return long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    /// <summary>
    /// Temporary files left by a crash hold events that were never acknowledged (the
    /// acknowledgement follows the rename), so the queue redelivers them; the files only
    /// waste space.
    /// </summary>
    private void RemoveStaleTemporaryFiles()
    {
        foreach (string path in Directory.EnumerateFiles(options.ActiveDirectory, $"{filePrefix}*"))
        {
            if (TryParseSequence(Path.GetFileName(path), ".tmp", out _))
            {
                TryDelete(path);
            }
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Best effort: numbering never reuses the name.
        }
    }

    private static string Sanitize(string value)
    {
        char[] safe = value
            .Select(character => char.IsLetterOrDigit(character) || character is '-' or '_'
                ? character
                : '_')
            .ToArray();
        return new string(safe);
    }

    private static int? TryValidateSingleLineJson(string payload)
    {
        if (string.IsNullOrEmpty(payload) || payload.AsSpan().IndexOfAny('\n', '\r') >= 0)
        {
            return null;
        }

        byte[] utf8;
        try
        {
            utf8 = StrictUtf8.GetBytes(payload);
        }
        catch (EncoderFallbackException)
        {
            return null;
        }

        try
        {
            Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = 64 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
                {
                    _ = reader.GetString();
                }
            }

            using JsonDocument document = JsonDocument.Parse(
                utf8,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 });
            return document.RootElement.ValueKind == JsonValueKind.Object ? utf8.Length : null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static void SetDirectoryPermissions(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}

public sealed record AmaSpoolOptions
{
    public required string Id { get; init; }

    public required string CollectorId { get; init; }

    public required string StreamName { get; init; }

    public required string ActiveDirectory { get; init; }

    public required string ReadyDirectory { get; init; }

    public long MaximumFileBytes { get; init; } = 10 * 1024 * 1024;

    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(Id);
        ArgumentException.ThrowIfNullOrWhiteSpace(CollectorId);
        ArgumentException.ThrowIfNullOrWhiteSpace(StreamName);
        if (Id.Length > 128 || CollectorId.Length > 128 || StreamName.Length > 128
            || Id.Any(char.IsControl) || CollectorId.Any(char.IsControl) || StreamName.Any(char.IsControl))
        {
            throw new ArgumentException("AMA spool identifiers must be at most 128 characters and must not contain control characters.");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(ActiveDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(ReadyDirectory);
        if (ActiveDirectory.Any(char.IsControl) || ReadyDirectory.Any(char.IsControl))
        {
            throw new ArgumentException("Spool directories must not contain control characters.");
        }

        try
        {
            UTF8Encoding strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            _ = strictUtf8.GetByteCount(Id);
            _ = strictUtf8.GetByteCount(CollectorId);
            _ = strictUtf8.GetByteCount(StreamName);
            _ = strictUtf8.GetByteCount(ActiveDirectory);
            _ = strictUtf8.GetByteCount(ReadyDirectory);
        }
        catch (EncoderFallbackException exception)
        {
            throw new ArgumentException("AMA spool options must not contain unpaired UTF-16 surrogates.", exception);
        }

        // "/a/b" and "/a/b/" are the same directory; Windows and default macOS filesystems are case-insensitive.
        StringComparison pathComparison = OperatingSystem.IsLinux()
            ? StringComparison.Ordinal
            : StringComparison.OrdinalIgnoreCase;
        if (string.Equals(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(ActiveDirectory)),
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(ReadyDirectory)),
                pathComparison))
        {
            throw new ArgumentException("Active and ready directories must differ.");
        }

        if (MaximumFileBytes is < 1_024 or > 1_073_741_824)
        {
            throw new ArgumentOutOfRangeException(nameof(MaximumFileBytes));
        }
    }
}
