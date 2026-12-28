using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using System.Threading.Channels;

namespace Bower.Collector;

/// <summary>
/// Coordinates zero-downtime hot reload triggers for <see cref="PolicyBundleHolder"/>:
/// SIGHUP on Unix hosts and optional debounced file watching (<c>BOWER_POLICY_WATCH=true</c>).
/// Rapid bursts coalesce into a single serialized reload without closing the queue,
/// dropping active connections or interrupting delivery workers.
/// </summary>
public sealed partial class ConfigHotReloadService(
    PolicyBundleHolder holder,
    CollectorSettings settings,
    ILogger<ConfigHotReloadService> logger,
    TimeProvider? clock = null) : BackgroundService
{
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly Channel<string> triggers = Channel.CreateBounded<string>(new BoundedChannelOptions(1)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.DropOldest
    });
    private readonly Lock resourceLock = new();
    private readonly List<FileSystemWatcher> watchers = [];
    private PosixSignalRegistration? sighup;
    private string? lastWatchedFingerprint;

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        lock (resourceLock)
        {
            sighup = RegisterSighup();
            if (settings.PolicyWatchEnabled)
            {
                Volatile.Write(ref lastWatchedFingerprint, CaptureWatchedFingerprint());
                StartWatchers(watchers);
            }
        }

        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        Task? pollTask = settings.PolicyWatchEnabled ? PollWatchedMetadataAsync(linked.Token) : null;
        try
        {
            await foreach (string trigger in triggers.Reader.ReadAllAsync(stoppingToken))
            {
                string effectiveTrigger = trigger;
                if (string.Equals(trigger, "watch", StringComparison.Ordinal))
                {
                    // Debounce bursts from atomic saves / multi-file deployments.
                    await Task.Delay(settings.PolicyWatchDebounce, time, stoppingToken);
                    while (triggers.Reader.TryRead(out string? coalesced))
                    {
                        if (string.Equals(coalesced, "sighup", StringComparison.Ordinal))
                        {
                            effectiveTrigger = "sighup";
                        }
                    }

                    Volatile.Write(ref lastWatchedFingerprint, CaptureWatchedFingerprint());
                }

                try
                {
                    await holder.ReloadAsync(effectiveTrigger, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception exception)
                {
                    LogTriggerFailure(logger, effectiveTrigger, exception.GetType().Name);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
        finally
        {
            await linked.CancelAsync();
            if (pollTask is not null)
            {
                try
                {
                    await pollTask;
                }
                catch (OperationCanceledException)
                {
                }
            }

            DisposeResources();
        }
    }

    public override void Dispose()
    {
        DisposeResources();
        base.Dispose();
    }

    private void DisposeResources()
    {
        lock (resourceLock)
        {
            sighup?.Dispose();
            sighup = null;
            foreach (FileSystemWatcher watcher in watchers)
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }

            watchers.Clear();
        }
    }

    private async Task PollWatchedMetadataAsync(CancellationToken stoppingToken)
    {
        TimeSpan interval = settings.PolicyWatchDebounce > TimeSpan.FromMilliseconds(250)
            ? settings.PolicyWatchDebounce
            : TimeSpan.FromMilliseconds(250);
        using PeriodicTimer timer = new(interval, time);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            string current = CaptureWatchedFingerprint();
            if (!string.Equals(current, Volatile.Read(ref lastWatchedFingerprint), StringComparison.Ordinal))
            {
                Volatile.Write(ref lastWatchedFingerprint, current);
                triggers.Writer.TryWrite("watch");
            }
        }
    }

    internal string CaptureWatchedFingerprint()
    {
        StringBuilder sb = new();
        if (Directory.Exists(settings.PolicyDirectory))
        {
            try
            {
                string canonicalDir = ResolveCanonicalPath(settings.PolicyDirectory);
                sb.Append("dir|").Append(canonicalDir).Append('\n');

                foreach (string file in Directory.GetFiles(settings.PolicyDirectory).Order(StringComparer.Ordinal))
                {
                    AppendFileStat(sb, file);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.PrivacyProfilePath))
        {
            AppendFileStat(sb, Path.GetFullPath(settings.PrivacyProfilePath));
        }

        if (!string.IsNullOrWhiteSpace(settings.PrivacyHmacKeyFile))
        {
            AppendFileStat(sb, Path.GetFullPath(settings.PrivacyHmacKeyFile));
        }

        foreach (string packPath in settings.Packs.Order(StringComparer.Ordinal))
        {
            AppendFileStat(sb, Path.GetFullPath(packPath));
        }

        foreach (string keyPath in settings.PackTrustedKeyFiles.Order(StringComparer.Ordinal))
        {
            AppendFileStat(sb, Path.GetFullPath(keyPath));
        }

        return sb.ToString();
    }

    private static void AppendFileStat(StringBuilder sb, string path)
    {
        try
        {
            string full = Path.GetFullPath(path);
            string canonical = ResolveCanonicalPath(full);
            FileInfo effective = new(canonical);
            if (!effective.Exists)
            {
                sb.Append(path).Append(string.Equals(canonical, full, StringComparison.Ordinal) ? "|missing\n" : "|broken-link\n");
                return;
            }

            sb.Append(path)
                .Append('|').Append(canonical)
                .Append('|').Append(effective.Length)
                .Append('|').Append(effective.LastWriteTimeUtc.Ticks)
                .Append('\n');
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            sb.Append(path).Append("|io-error\n");
        }
    }

    /// <summary>
    /// Resolves both leaf and intermediate directory symlinks (for example Kubernetes ConfigMap
    /// mounts where <c>auth.yaml -&gt; ..data/auth.yaml</c> and <c>..data -&gt; ..timestamp</c>)
    /// with a bounded hop budget so cyclic links fail closed.
    /// </summary>
    private static string ResolveCanonicalPath(string path)
    {
        const int maxSymlinkHops = 32;
        string full = Path.GetFullPath(path);
        int hops = 0;
        while (hops < maxSymlinkHops)
        {
            string? root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root))
            {
                return full;
            }

            string remainder = full[root.Length..];
            string[] segments = remainder.Split(
                [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                StringSplitOptions.RemoveEmptyEntries);
            string current = root;
            bool expanded = false;
            for (int index = 0; index < segments.Length; index++)
            {
                string next = Path.Combine(current, segments[index]);
                string? target = ReadLinkTarget(next);
                if (target is not null)
                {
                    hops++;
                    string resolvedSegment = Path.IsPathRooted(target)
                        ? target
                        : Path.Combine(current, target);
                    string tail = index + 1 < segments.Length
                        ? Path.Combine(segments[(index + 1)..])
                        : string.Empty;
                    full = Path.GetFullPath(tail.Length == 0 ? resolvedSegment : Path.Combine(resolvedSegment, tail));
                    expanded = true;
                    break;
                }

                current = next;
            }

            if (!expanded)
            {
                return current;
            }
        }

        return full;
    }

    private static string? ReadLinkTarget(string path)
    {
        try
        {
            FileInfo file = new(path);
            if (file.LinkTarget is { Length: > 0 } fileTarget)
            {
                return fileTarget;
            }

            DirectoryInfo directory = new(path);
            return directory.LinkTarget is { Length: > 0 } dirTarget ? dirTarget : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
        {
            return null;
        }
    }

    private PosixSignalRegistration? RegisterSighup()
    {
        if (OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            return PosixSignalRegistration.Create(PosixSignal.SIGHUP, context =>
            {
                context.Cancel = true;
                triggers.Writer.TryWrite("sighup");
            });
        }
        catch (PlatformNotSupportedException)
        {
            return null;
        }
    }

    private void StartWatchers(List<FileSystemWatcher> targetWatchers)
    {
        HashSet<string> watchedKeys = new(StringComparer.Ordinal);
        if (Directory.Exists(settings.PolicyDirectory))
        {
            AddWatcher(targetWatchers, watchedKeys, Path.GetFullPath(settings.PolicyDirectory), "*");
        }

        if (!string.IsNullOrWhiteSpace(settings.PrivacyProfilePath))
        {
            WatchFile(targetWatchers, watchedKeys, settings.PrivacyProfilePath);
        }

        if (!string.IsNullOrWhiteSpace(settings.PrivacyHmacKeyFile))
        {
            WatchFile(targetWatchers, watchedKeys, settings.PrivacyHmacKeyFile);
        }

        foreach (string packPath in settings.Packs)
        {
            WatchFile(targetWatchers, watchedKeys, packPath);
        }

        foreach (string keyPath in settings.PackTrustedKeyFiles)
        {
            WatchFile(targetWatchers, watchedKeys, keyPath);
        }

        LogWatchStarted(logger, targetWatchers.Count, (int)settings.PolicyWatchDebounce.TotalMilliseconds);
    }

    private void WatchFile(List<FileSystemWatcher> targetWatchers, HashSet<string> watchedKeys, string path)
    {
        string full = Path.GetFullPath(path);
        if (Path.GetDirectoryName(full) is { } dir && Directory.Exists(dir))
        {
            AddWatcher(targetWatchers, watchedKeys, dir, Path.GetFileName(full));
        }
    }

    private void AddWatcher(
        List<FileSystemWatcher> targetWatchers,
        HashSet<string> watchedKeys,
        string directory,
        string filter)
    {
        string key = $"{directory}\u001f{filter}";
        if (!watchedKeys.Add(key))
        {
            return;
        }

        FileSystemWatcher? watcher = null;
        try
        {
            watcher = new FileSystemWatcher(directory, filter)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.CreationTime | NotifyFilters.Size,
                IncludeSubdirectories = false
            };
            FileSystemEventHandler onChanged = (_, _) => triggers.Writer.TryWrite("watch");
            RenamedEventHandler onRenamed = (_, _) => triggers.Writer.TryWrite("watch");
            ErrorEventHandler onError = (_, _) => triggers.Writer.TryWrite("watch");
            watcher.Changed += onChanged;
            watcher.Created += onChanged;
            watcher.Deleted += onChanged;
            watcher.Renamed += onRenamed;
            watcher.Error += onError;
            watcher.EnableRaisingEvents = true;
            targetWatchers.Add(watcher);
            watcher = null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            // Fall back to metadata polling (for example when Linux inotify instances are exhausted).
            LogWatcherUnavailable(logger, exception.GetType().Name);
        }
        finally
        {
            watcher?.Dispose();
        }
    }

    [LoggerMessage(
        EventId = 1704,
        Level = LogLevel.Information,
        Message = "Policy file watch enabled on {WatcherCount} target(s) with {DebounceMilliseconds} ms debounce.")]
    private static partial void LogWatchStarted(ILogger logger, int watcherCount, int debounceMilliseconds);

    [LoggerMessage(
        EventId = 1705,
        Level = LogLevel.Warning,
        Message = "Hot reload trigger ({Trigger}) failed with {ExceptionType}; the previous policy bundle stays active.")]
    private static partial void LogTriggerFailure(ILogger logger, string trigger, string exceptionType);

    [LoggerMessage(
        EventId = 1706,
        Level = LogLevel.Warning,
        Message = "Policy filesystem watcher could not start ({ExceptionType}); metadata polling remains active.")]
    private static partial void LogWatcherUnavailable(ILogger logger, string exceptionType);
}
