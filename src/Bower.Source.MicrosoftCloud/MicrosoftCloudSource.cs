using Bower.Abstractions;

namespace Bower.Source.MicrosoftCloud;

/// <summary>What happened to one record handed to the collector.</summary>
public enum MicrosoftCloudSubmitOutcome
{
    /// <summary>Durably enqueued. Only then can the cursor move past the page.</summary>
    Queued,
    Duplicate,
    Suppressed,

    /// <summary>The pack parser's filter did not select the record: counted and dropped.</summary>
    NotSelected,

    /// <summary>Policy rejected or quarantined the event.</summary>
    Rejected,

    /// <summary>The record does not satisfy the pack parser's field types.</summary>
    Invalid,
    TooLarge,

    /// <summary>Queue at capacity or ingest gated: stop and read the same page again later.</summary>
    Unavailable
}

/// <summary>Collector side of the source: pack parser, redaction, policy and durable enqueue.</summary>
public interface IMicrosoftCloudSink
{
    ValueTask<MicrosoftCloudSubmitOutcome> SubmitAsync(
        MicrosoftCloudInputOptions input,
        string record,
        CancellationToken cancellationToken);
}

/// <summary>Per-input counters since start. Metadata only: no record content, URL or token, ever.</summary>
/// <param name="State"><c>starting</c>, <c>running</c>, <c>idle</c> (caught up), <c>backpressure</c>, <c>stopped</c> or a failure code.</param>
/// <param name="Committed">Window kinds: every record before this time is durably handled.</param>
/// <param name="CompletedDate">Snapshot kinds: the last UTC day whose snapshot finished.</param>
/// <param name="OutOfScope">API items the kind never turns into records (for example compliant devices): dropped in memory.</param>
/// <param name="Gaps">Windows that had to start later than the cursor because the API keeps no older data.</param>
/// <param name="PageRestarts">Stored page links the API refused (expired); the window was read again from its first page.</param>
public sealed record MicrosoftCloudInputStatus(
    string Id,
    string SourceKind,
    string State,
    DateTimeOffset? Committed,
    string? CompletedDate,
    long Pages,
    long Items,
    long Queued,
    long Duplicates,
    long Suppressed,
    long NotSelected,
    long Rejected,
    long ParserErrors,
    long TooLarge,
    long OutOfScope,
    long Backpressure,
    long Gaps,
    long PageRestarts,
    long Retries,
    long Throttled,
    long Failures,
    DateTimeOffset? LastPollAt,
    DateTimeOffset? LastRecordAt);

/// <param name="Records">Records handed to the sink.</param>
/// <param name="Backpressure">The queue could not take a record; the page is read again next time.</param>
/// <param name="More">A limit stopped the poll or a backlog remains; poll again without waiting.</param>
public sealed record MicrosoftCloudPollResult(int Records, bool Backpressure, bool More);

/// <summary>
/// Pull source for Microsoft cloud admin and audit APIs (Intune and, later, Power Platform
/// and Entra provisioning). Each input reads one API for one tenant, and every record goes
/// through its route's signed pack parser, then redaction, policy and the durable queue.
/// This is not a log shipper: there is no collect-everything form and no default route.
/// <para>
/// The cursor moves past a page only once every record in it is durably enqueued or
/// definitively dropped, and is committed after each page. A full queue stops the poll and
/// keeps the page; nothing is dropped for backpressure. A crash between enqueue and commit
/// re-reads that page; deterministic event ids make the queue drop the copies as duplicates.
/// Windows trail now by a settle delay and start an overlap before the committed bound, so
/// late-arriving records are read; the overlap's re-reads deduplicate the same way.
/// </para>
/// </summary>
public sealed class MicrosoftCloudSource : IAsyncDisposable
{
    private readonly MicrosoftCloudSourceConfiguration configuration;
    private readonly IMicrosoftCloudSink sink;
    private readonly ISourceCursorStore cursors;
    private readonly MicrosoftCloudHttp http;
    private readonly TimeProvider clock;
    private readonly Dictionary<string, Input> inputs;
    private readonly CancellationTokenSource stopping = new();
    private readonly List<Task> running = [];
    private readonly Lock disposeGate = new();
    private Task? disposeTask;
    private int started;
    private int disposed;

    public MicrosoftCloudSource(
        MicrosoftCloudSourceConfiguration configuration,
        IMicrosoftCloudSink sink,
        ISourceCursorStore cursors,
        MicrosoftCloudHttp http,
        TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(cursors);
        ArgumentNullException.ThrowIfNull(http);
        this.configuration = configuration;
        this.sink = sink;
        this.cursors = cursors;
        this.http = http;
        this.clock = clock ?? TimeProvider.System;
        inputs = configuration.Inputs.ToDictionary(
            input => input.Id,
            input => new Input(input, MicrosoftCloudReader.For(input.SourceKind)),
            StringComparer.Ordinal);
    }

    /// <summary>Pages read in one poll before it yields (the cursor is committed after each).</summary>
    public const int MaximumPagesPerPoll = 100;

    /// <summary>Wait after a backpressure stop before the page is read again.</summary>
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Longest wait between failed polls (permission, throttling, outage).</summary>
    public TimeSpan MaximumBackoff { get; init; } = TimeSpan.FromMinutes(30);

    /// <summary>An HTTP client this source owns and disposes with itself (the production client).</summary>
    public IDisposable? OwnedClient { get; init; }

    /// <summary>Busy queue database (for example during a retention batch): treated as backpressure.</summary>
    public Func<Exception, bool> IsTransientStorageFailure { get; init; } = static _ => false;

    /// <summary>Starts one poll loop per input. Failures are retried with backoff and reported in <see cref="Snapshot"/>.</summary>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (disposeGate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            if (Interlocked.Exchange(ref started, 1) != 0)
            {
                throw new InvalidOperationException("Microsoft cloud source is already started.");
            }

            CancellationToken token = stopping.Token;
            lock (running)
            {
                foreach (Input input in inputs.Values)
                {
                    running.Add(Task.Run(() => RunAsync(input, token), CancellationToken.None));
                }
            }
        }

        return Task.CompletedTask;
    }

    public IReadOnlyList<MicrosoftCloudInputStatus> Snapshot() =>
        [.. inputs.Values.Select(input => input.Snapshot(http.Counters(input.Options.Id)))];

    /// <summary>
    /// One poll of one input: resume the open window or snapshot, hand each record to the
    /// sink and commit after every completed page. Throws <see cref="MicrosoftCloudException"/>
    /// on an API, cursor or response failure; pages committed before it stay committed.
    /// </summary>
    public async Task<MicrosoftCloudPollResult> PollOnceAsync(string inputId, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        Input input = inputs[inputId];
        await input.Gate.WaitAsync(cancellationToken);
        if (Volatile.Read(ref disposed) != 0)
        {
            // Disposal took the gate after this call checked: never poll a stopped source.
            input.Gate.Release();
            throw new ObjectDisposedException(nameof(MicrosoftCloudSource));
        }

        try
        {
            return await PollAsync(input, cancellationToken);
        }
        catch (MicrosoftCloudException exception)
        {
            input.State = exception.Code;
            Interlocked.Increment(ref input.Counters.Failures);
            throw;
        }
        finally
        {
            input.Gate.Release();
        }
    }

    public ValueTask DisposeAsync()
    {
        Task pending;
        lock (disposeGate)
        {
            if (disposeTask is null)
            {
                Volatile.Write(ref disposed, 1);
                disposeTask = DisposeCoreAsync();
            }

            pending = disposeTask;
        }

        return new ValueTask(pending);
    }

    private async Task DisposeCoreAsync()
    {
        try
        {
            await stopping.CancelAsync();
            Task[] loops;
            lock (running)
            {
                loops = [.. running];
            }

            try
            {
                await Task.WhenAll(loops);
            }
            catch (OperationCanceledException)
            {
                // Stopping.
            }

            foreach (Input input in inputs.Values)
            {
                // Wait for any poll still holding the gate (a direct PollOnceAsync), then leave the
                // semaphore undisposed: it holds no unmanaged handle unless a wait handle was
                // requested, and disposing it would race a late Release.
                await input.Gate.WaitAsync(CancellationToken.None);
                input.State = "stopped";
            }
        }
        finally
        {
            OwnedClient?.Dispose();
            stopping.Dispose();
        }
    }

    private async Task RunAsync(Input input, CancellationToken cancellationToken)
    {
        TimeSpan interval = TimeSpan.FromSeconds(configuration.PollIntervalSeconds);
        int failures = 0;
        while (!cancellationToken.IsCancellationRequested)
        {
            TimeSpan wait;
            try
            {
                MicrosoftCloudPollResult result = await PollOnceAsync(input.Options.Id, cancellationToken);
                failures = 0;
                wait = result.Backpressure ? RetryDelay : result.More ? TimeSpan.Zero : interval;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception) when (IsTransientStorageFailure(exception))
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                input.State = "backpressure";
                Interlocked.Increment(ref input.Counters.Backpressure);
                failures = 0;
                wait = RetryDelay;
            }
            catch (Exception exception)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                // Keep the cursor, back off and retry. The state carries the code; nothing else
                // is reported, so a body, URL or token can never reach status or logs.
                if (exception is not MicrosoftCloudException)
                {
                    input.State = MicrosoftCloudFailures.SourceFailed;
                    Interlocked.Increment(ref input.Counters.Failures);
                }

                failures = Math.Min(failures + 1, 16);
                TimeSpan first = TimeSpan.FromSeconds(30);
                wait = TimeSpan.FromTicks(Math.Min(first.Ticks << Math.Min(failures - 1, 10), MaximumBackoff.Ticks));
            }

            try
            {
                await Task.Delay(wait, clock, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task<MicrosoftCloudPollResult> PollAsync(Input input, CancellationToken cancellationToken)
    {
        MicrosoftCloudInputOptions options = input.Options;
        DateTimeOffset now = clock.GetUtcNow();
        Interlocked.Exchange(ref input.LastPollTicks, now.UtcTicks);
        SourceCursorSnapshot? snapshot = await cursors.ReadAsync(options.SourceId, cancellationToken);
        MicrosoftCloudCursor cursor;
        if (snapshot is null)
        {
            cursor = new MicrosoftCloudCursor(MicrosoftCloudCursor.CurrentSchemaVersion, options.SourceKind);
        }
        else
        {
            cursor = MicrosoftCloudCursor.Deserialize(snapshot.Value, options.SourceKind)
                ?? throw new MicrosoftCloudException(MicrosoftCloudFailures.CursorInvalid);
        }

        long version = snapshot?.Version ?? 0;
        input.Observe(cursor);
        MicrosoftCloudCursor opened = Open(input, cursor, now, out MicrosoftCloudSpan? span, out bool gap);
        if (span is null)
        {
            input.State = "idle";
            return new MicrosoftCloudPollResult(0, false, false);
        }

        if (opened != cursor)
        {
            // Store a new window before reading it, so a failure or backpressure resumes this
            // exact window (and a gap is counted once, when the window is first opened).
            cursor = opened;
            version = await CommitAsync(input, cursor, version, cancellationToken);
            if (gap)
            {
                Interlocked.Increment(ref input.Counters.Gaps);
            }
        }

        input.State = "running";
        if (input.Reader is PowerPlatformActivityReader activityReader)
        {
            return await PollActivityFeedAsync(input, activityReader, cursor, version, span, cancellationToken);
        }

        int submitted = 0;
        int pages = 0;
        bool restarted = false;
        HashSet<string> visited = new(StringComparer.Ordinal);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            MicrosoftCloudPage page;
            try
            {
                page = await input.Reader.ReadPageAsync(http, options, span, cursor.Page, cancellationToken);
            }
            catch (MicrosoftCloudException exception) when (
                exception.Code == MicrosoftCloudFailures.RequestRefused && cursor.Page is not null && !restarted)
            {
                // A stored page link expired (skip tokens do). Restart the same window or
                // snapshot from its first page once per poll; records already queued
                // deduplicate. A second refusal in the same poll fails it, so the loop backs off.
                restarted = true;
                Interlocked.Increment(ref input.Counters.PageRestarts);
                cursor = cursor with { Page = null };
                version = await CommitAsync(input, cursor, version, cancellationToken);
                visited.Clear();
                continue;
            }

            if (page.Next is not null && !visited.Add(page.Next))
            {
                // A next link the API already returned in this poll: a cycle that would never end.
                throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
            }

            Interlocked.Increment(ref input.Counters.Pages);
            Interlocked.Add(ref input.Counters.Items, page.Items);
            Interlocked.Add(ref input.Counters.OutOfScope, page.OutOfScope);
            foreach (string record in page.Records)
            {
                MicrosoftCloudSubmitOutcome outcome = await sink.SubmitAsync(options, record, cancellationToken);
                if (outcome == MicrosoftCloudSubmitOutcome.Unavailable)
                {
                    // Keep the page: what was queued from it deduplicates when it is read again.
                    input.State = "backpressure";
                    Interlocked.Increment(ref input.Counters.Backpressure);
                    return new MicrosoftCloudPollResult(submitted, true, false);
                }

                submitted++;
                input.Count(outcome, clock.GetUtcNow());
            }

            cursor = page.Next is null ? Close(cursor) : cursor with { Page = page.Next };
            // Not cancellable: every record on this page is already durably handled.
            version = await CommitAsync(input, cursor, version, CancellationToken.None);
            input.Observe(cursor);
            if (page.Next is null)
            {
                // A window ended. Poll again at once only while the backlog exceeds one interval,
                // so a caught-up input never spins on second-long windows.
                DateTimeOffset settled = clock.GetUtcNow() - TimeSpan.FromSeconds(options.SettleDelaySeconds);
                bool more = !input.Reader.IsSnapshot
                    && settled - span.End > TimeSpan.FromSeconds(configuration.PollIntervalSeconds);
                return new MicrosoftCloudPollResult(submitted, false, more);
            }

            // Pages with nothing in scope (for example all compliant devices) still count,
            // so one poll is bounded in requests as well as records.
            if (submitted >= options.MaxRecordsPerPoll || ++pages >= MaximumPagesPerPoll)
            {
                return new MicrosoftCloudPollResult(submitted, false, true);
            }
        }
    }

    private async Task<MicrosoftCloudPollResult> PollActivityFeedAsync(
        Input input,
        PowerPlatformActivityReader reader,
        MicrosoftCloudCursor cursor,
        long version,
        MicrosoftCloudSpan span,
        CancellationToken cancellationToken)
    {
        MicrosoftCloudInputOptions options = input.Options;
        if (!input.SubscriptionVerified)
        {
            await reader.EnsureSubscriptionAsync(http, options, cancellationToken);
            input.SubscriptionVerified = true;
        }

        int submitted = 0;
        int requests = 0;
        bool restarted = false;
        bool startedSubscription = false;
        HashSet<string> visited = new(StringComparer.Ordinal);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (cursor.PendingBlobs is { Count: > 0 } blobs)
            {
                string blobUri = blobs[0];
                int startOffset = cursor.BlobOffset ?? 0;
                IReadOnlyList<string?> records;
                try
                {
                    records = await reader.ReadBlobAsync(http, options, blobUri, cancellationToken);
                }
                catch (MicrosoftCloudException exception) when (
                    exception.Code == MicrosoftCloudFailures.RequestRefused && !restarted)
                {
                    restarted = true;
                    Interlocked.Increment(ref input.Counters.PageRestarts);
                    cursor = cursor with { Page = null, PendingBlobs = null, BlobOffset = null };
                    version = await CommitAsync(input, cursor, version, cancellationToken);
                    visited.Clear();
                    continue;
                }

                Interlocked.Increment(ref input.Counters.Pages);
                requests++;
                for (int index = startOffset; index < records.Count; index++)
                {
                    Interlocked.Increment(ref input.Counters.Items);
                    string? record = records[index];
                    if (record is null)
                    {
                        Interlocked.Increment(ref input.Counters.OutOfScope);
                        continue;
                    }

                    MicrosoftCloudSubmitOutcome outcome = await sink.SubmitAsync(options, record, cancellationToken);
                    if (outcome == MicrosoftCloudSubmitOutcome.Unavailable)
                    {
                        if (index > startOffset)
                        {
                            cursor = cursor with { BlobOffset = index };
                            version = await CommitAsync(input, cursor, version, CancellationToken.None);
                            input.Observe(cursor);
                        }

                        input.State = "backpressure";
                        Interlocked.Increment(ref input.Counters.Backpressure);
                        return new MicrosoftCloudPollResult(submitted, true, false);
                    }

                    submitted++;
                    input.Count(outcome, clock.GetUtcNow());
                    if (submitted >= options.MaxRecordsPerPoll && index + 1 < records.Count)
                    {
                        cursor = cursor with { BlobOffset = index + 1 };
                        version = await CommitAsync(input, cursor, version, CancellationToken.None);
                        input.Observe(cursor);
                        return new MicrosoftCloudPollResult(submitted, false, true);
                    }
                }

                IReadOnlyList<string>? remaining = blobs.Count > 1 ? [.. blobs.Skip(1)] : null;
                if (remaining is not null)
                {
                    cursor = cursor with { PendingBlobs = remaining, BlobOffset = null };
                    version = await CommitAsync(input, cursor, version, CancellationToken.None);
                    input.Observe(cursor);
                }
                else if (cursor.Page is not null)
                {
                    cursor = cursor with { PendingBlobs = null, BlobOffset = null };
                    version = await CommitAsync(input, cursor, version, CancellationToken.None);
                    input.Observe(cursor);
                }
                else
                {
                    cursor = Close(cursor);
                    version = await CommitAsync(input, cursor, version, CancellationToken.None);
                    input.Observe(cursor);
                    DateTimeOffset settled = clock.GetUtcNow() - TimeSpan.FromSeconds(options.SettleDelaySeconds);
                    bool more = settled - span.End > TimeSpan.FromSeconds(configuration.PollIntervalSeconds);
                    return new MicrosoftCloudPollResult(submitted, false, more);
                }

                if (submitted >= options.MaxRecordsPerPoll || requests >= MaximumPagesPerPoll)
                {
                    return new MicrosoftCloudPollResult(submitted, false, true);
                }

                continue;
            }

            (IReadOnlyList<string> contentUris, string? nextPageUri) listing;
            try
            {
                listing = await reader.ReadListingPageAsync(http, options, span, cursor.Page, cancellationToken);
            }
            catch (MicrosoftCloudException exception) when (exception.Code == MicrosoftCloudFailures.SubscriptionMissing)
            {
                input.SubscriptionVerified = false;
                if (options.StartSubscription && !startedSubscription)
                {
                    startedSubscription = true;
                    await reader.StartSubscriptionAsync(http, options, cancellationToken);
                    input.SubscriptionVerified = true;
                    continue;
                }

                throw;
            }
            catch (MicrosoftCloudException exception) when (
                exception.Code == MicrosoftCloudFailures.RequestRefused && cursor.Page is not null && !restarted)
            {
                restarted = true;
                Interlocked.Increment(ref input.Counters.PageRestarts);
                cursor = cursor with { Page = null, PendingBlobs = null, BlobOffset = null };
                version = await CommitAsync(input, cursor, version, cancellationToken);
                visited.Clear();
                continue;
            }

            if (listing.nextPageUri is not null && !visited.Add(listing.nextPageUri))
            {
                throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
            }

            Interlocked.Increment(ref input.Counters.Pages);
            requests++;
            if (listing.contentUris.Count > 0)
            {
                cursor = cursor with { Page = listing.nextPageUri, PendingBlobs = listing.contentUris, BlobOffset = 0 };
                version = await CommitAsync(input, cursor, version, cancellationToken);
                input.Observe(cursor);
            }
            else if (listing.nextPageUri is not null)
            {
                cursor = cursor with { Page = listing.nextPageUri, PendingBlobs = null, BlobOffset = null };
                version = await CommitAsync(input, cursor, version, cancellationToken);
                input.Observe(cursor);
            }
            else
            {
                cursor = Close(cursor);
                version = await CommitAsync(input, cursor, version, cancellationToken);
                input.Observe(cursor);
                DateTimeOffset settled = clock.GetUtcNow() - TimeSpan.FromSeconds(options.SettleDelaySeconds);
                bool more = settled - span.End > TimeSpan.FromSeconds(configuration.PollIntervalSeconds);
                return new MicrosoftCloudPollResult(submitted, false, more);
            }

            if (requests >= MaximumPagesPerPoll)
            {
                return new MicrosoftCloudPollResult(submitted, false, true);
            }
        }
    }

    /// <summary>The open window or snapshot, or a new one when one is due; null span when caught up.</summary>
    private static MicrosoftCloudCursor Open(Input input, MicrosoftCloudCursor cursor, DateTimeOffset now, out MicrosoftCloudSpan? span, out bool gap)
    {
        gap = false;
        MicrosoftCloudInputOptions options = input.Options;
        MicrosoftCloudReader reader = input.Reader;
        if (reader.IsSnapshot)
        {
            if (cursor.SnapshotDate is { } open)
            {
                span = new MicrosoftCloudSpan(cursor.SnapshotAt!.Value, cursor.SnapshotAt.Value, open);
                return cursor;
            }

            string today = now.UtcDateTime.ToString("yyyy'-'MM'-'dd", System.Globalization.CultureInfo.InvariantCulture);
            // Ordinal order of yyyy-MM-dd is date order: a clock stepped back across midnight
            // never re-runs a day that already completed.
            if (cursor.CompletedDate is not null && string.CompareOrdinal(today, cursor.CompletedDate) <= 0)
            {
                span = null;
                return cursor;
            }

            span = new MicrosoftCloudSpan(now, now, today);
            return cursor with { SnapshotDate = today, SnapshotAt = now, Page = null };
        }

        if (cursor.WindowStart is { } start && cursor.WindowEnd is { } end)
        {
            span = new MicrosoftCloudSpan(start, end);
            return cursor;
        }

        DateTimeOffset floor = now - reader.MaximumLookback;
        DateTimeOffset lower = cursor.Committed is { } committed
            ? committed - TimeSpan.FromSeconds(options.OverlapSeconds)
            : now - TimeSpan.FromHours(options.StartLookbackHours);
        if (lower < floor)
        {
            // The API keeps no older data. Only a committed bound before the floor loses
            // records; an overlap reaching past it does not.
            gap = cursor.Committed < floor;
            lower = floor;
        }

        DateTimeOffset upper = now - TimeSpan.FromSeconds(options.SettleDelaySeconds);
        if (upper - lower > reader.MaximumWindow)
        {
            upper = lower + reader.MaximumWindow;
        }

        // Nothing new to read until the settled bound passes the committed one.
        if (upper <= lower || (cursor.Committed is { } done && upper <= done))
        {
            span = null;
            gap = false;
            return cursor;
        }

        span = new MicrosoftCloudSpan(lower, upper);
        return cursor with { WindowStart = lower, WindowEnd = upper, Page = null, PendingBlobs = null, BlobOffset = null };
    }

    private static MicrosoftCloudCursor Close(MicrosoftCloudCursor cursor) =>
        cursor.SnapshotDate is { } date
            ? cursor with { CompletedDate = date, SnapshotDate = null, SnapshotAt = null, Page = null, PendingBlobs = null, BlobOffset = null }
            : cursor with
            {
                Committed = cursor.Committed is { } committed && committed > cursor.WindowEnd ? committed : cursor.WindowEnd,
                WindowStart = null,
                WindowEnd = null,
                Page = null,
                PendingBlobs = null,
                BlobOffset = null
            };

    private async Task<long> CommitAsync(Input input, MicrosoftCloudCursor cursor, long version, CancellationToken cancellationToken)
    {
        bool advanced = await cursors.TryAdvanceAsync(
            input.Options.SourceId, version, cursor.Serialize(), clock.GetUtcNow(), cancellationToken);
        if (!advanced)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.CursorConflict);
        }

        return version + 1;
    }

    private sealed class Input(MicrosoftCloudInputOptions options, MicrosoftCloudReader reader)
    {
        public MicrosoftCloudInputOptions Options { get; } = options;

        public MicrosoftCloudReader Reader { get; } = reader;

        public SemaphoreSlim Gate { get; } = new(1, 1);

        public Counters Counters { get; } = new();

        public volatile string State = "starting";

        public bool SubscriptionVerified;

        public long LastPollTicks;

        public long LastRecordTicks;

        private long committedTicks;
        private volatile string? completedDate;

        public void Observe(MicrosoftCloudCursor cursor)
        {
            Interlocked.Exchange(ref committedTicks, cursor.Committed?.UtcTicks ?? 0);
            completedDate = cursor.CompletedDate;
        }

        public void Count(MicrosoftCloudSubmitOutcome outcome, DateTimeOffset at)
        {
            Interlocked.Exchange(ref LastRecordTicks, at.UtcTicks);
            switch (outcome)
            {
                case MicrosoftCloudSubmitOutcome.Queued: Interlocked.Increment(ref Counters.Queued); break;
                case MicrosoftCloudSubmitOutcome.Duplicate: Interlocked.Increment(ref Counters.Duplicates); break;
                case MicrosoftCloudSubmitOutcome.Suppressed: Interlocked.Increment(ref Counters.Suppressed); break;
                case MicrosoftCloudSubmitOutcome.NotSelected: Interlocked.Increment(ref Counters.NotSelected); break;
                case MicrosoftCloudSubmitOutcome.Invalid: Interlocked.Increment(ref Counters.ParserErrors); break;
                case MicrosoftCloudSubmitOutcome.TooLarge: Interlocked.Increment(ref Counters.TooLarge); break;
                default: Interlocked.Increment(ref Counters.Rejected); break;
            }
        }

        public MicrosoftCloudInputStatus Snapshot(MicrosoftCloudRetryCounters retries)
        {
            long committed = Interlocked.Read(ref committedTicks);
            long poll = Interlocked.Read(ref LastPollTicks);
            long record = Interlocked.Read(ref LastRecordTicks);
            return new MicrosoftCloudInputStatus(
                Options.Id,
                Options.SourceKind,
                State,
                committed == 0 ? null : new DateTimeOffset(committed, TimeSpan.Zero),
                completedDate,
                Interlocked.Read(ref Counters.Pages),
                Interlocked.Read(ref Counters.Items),
                Interlocked.Read(ref Counters.Queued),
                Interlocked.Read(ref Counters.Duplicates),
                Interlocked.Read(ref Counters.Suppressed),
                Interlocked.Read(ref Counters.NotSelected),
                Interlocked.Read(ref Counters.Rejected),
                Interlocked.Read(ref Counters.ParserErrors),
                Interlocked.Read(ref Counters.TooLarge),
                Interlocked.Read(ref Counters.OutOfScope),
                Interlocked.Read(ref Counters.Backpressure),
                Interlocked.Read(ref Counters.Gaps),
                Interlocked.Read(ref Counters.PageRestarts),
                Interlocked.Read(ref retries.Retries),
                Interlocked.Read(ref retries.Throttled),
                Interlocked.Read(ref Counters.Failures),
                poll == 0 ? null : new DateTimeOffset(poll, TimeSpan.Zero),
                record == 0 ? null : new DateTimeOffset(record, TimeSpan.Zero));
        }
    }

    private sealed class Counters
    {
        public long Pages;
        public long Items;
        public long Queued;
        public long Duplicates;
        public long Suppressed;
        public long NotSelected;
        public long Rejected;
        public long ParserErrors;
        public long TooLarge;
        public long OutOfScope;
        public long Backpressure;
        public long Gaps;
        public long PageRestarts;
        public long Failures;
    }
}
