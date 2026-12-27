using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Agent.Cloud.Gcp;
using Bower.Source.File;
using Bower.Source.MicrosoftCloud;
using Bower.Source.Syslog;

namespace Bower.UnitTests;

public sealed class SourceAdapterLifecycleAndClockHardeningTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task FileTailSource_ConcurrentDisposeAsync_AllCallersAwaitTeardown()
    {
        using TemporaryDirectory directory = new();
        string root = FileTailPaths.Canonical(directory.Path);
        string logPath = Path.Combine(root, "auth.log");
        File.WriteAllText(logPath, FileTailSourceTests.Line("2026-12-28T00:00:00Z Failed password for alice from 192.0.2.10"));

        string configJson = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "FileTailSource",
              "pollIntervalMilliseconds": 100,
              "allowedRoots": [{{JsonSerializer.Serialize(root)}}],
              "inputs": [
                {
                  "id": "auth",
                  "path": {{JsonSerializer.Serialize(logPath)}},
                  "startAt": "beginning",
                  "route": { "pack": "linux-authlog-ssh", "parser": 0 }
                }
              ]
            }
            """;
        FileTailSourceConfiguration config = FileTailSourceConfigurationLoader.Parse(configJson);

        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        BlockingFileTailSink sink = new(entered, release);
        FileTailSource source = new(config, sink, new FileTailSourceTests.MemoryCursors());

        await source.StartAsync(Cancellation);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);

        Task first = source.DisposeAsync().AsTask();
        Task second = source.DisposeAsync().AsTask();

        await Task.Delay(50, Cancellation);
        Assert.False(first.IsCompleted);
        Assert.False(second.IsCompleted);

        release.TrySetResult();
        await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5), Cancellation);

        Assert.Equal("stopped", Assert.Single(source.Snapshot()).State);
    }

    [Fact]
    public async Task SyslogSource_ConcurrentDisposeAsyncAndClockDrivenStopTimeout()
    {
        ManualTimeProvider clock = new(TestEvents.Now);
        const string configJson = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SyslogSource",
              "listeners": [
                {
                  "id": "tcp-in",
                  "protocol": "tcp",
                  "address": "127.0.0.1",
                  "port": 0,
                  "allowedSenders": ["127.0.0.1"],
                  "routes": [{ "pack": "linux-syslog-security", "parser": 0 }]
                }
              ]
            }
            """;
        SyslogSource source = new(
            SyslogSourceConfigurationLoader.Parse(configJson),
            new SyslogSourceTests.FakeSink(),
            clock)
        {
            DrainTimeout = TimeSpan.FromMinutes(10),
            StopTimeout = TimeSpan.FromSeconds(30)
        };

        await source.StartAsync(Cancellation);
        IPEndPoint endpoint = source.Endpoints["tcp-in"];

        using TcpClient client = new();
        await client.ConnectAsync(endpoint.Address, endpoint.Port, Cancellation);
        await Polling.UntilAsync(
            () => Assert.Single(source.Snapshot()).ActiveConnections == 1,
            Cancellation);

        Task first = source.DisposeAsync().AsTask();
        Task second = source.DisposeAsync().AsTask();

        // Both callers stay pending while StopTimeout (30 s on the fake clock) has not elapsed.
        await Polling.UntilAsync(() => clock.ActiveTimers >= 2, Cancellation);
        clock.Advance(TimeSpan.FromSeconds(29));
        await Task.Delay(30, Cancellation);
        Assert.False(first.IsCompleted);
        Assert.False(second.IsCompleted);

        // Advancing past StopTimeout triggers forced cancellation and completes both callers.
        clock.Advance(TimeSpan.FromSeconds(1));
        await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        Assert.Equal(0, Assert.Single(source.Snapshot()).ActiveConnections);
    }

    [Fact]
    public async Task MicrosoftCloudSource_ConcurrentDisposeAsync_AllCallersAwaitActivePoll()
    {
        MicrosoftCloudInputOptions input = new(
            "intune-dispose",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));
        MicrosoftCloudSourceConfiguration config = new(
            "bower.security/v1",
            "MicrosoftCloudSource",
            [input],
            60);

        string pageJson = """
            {
              "value": [
                {
                  "id": "audit-1",
                  "activityDateTime": "2026-07-26T01:00:00Z",
                  "activity": "Patch Device",
                  "activityResult": "Success",
                  "category": "Device",
                  "actor": { "userPrincipalName": "admin@example.test" }
                }
              ]
            }
            """;
        using HttpClient client = new(new LambdaHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(pageJson, Encoding.UTF8, "application/json")
            })));
        MicrosoftCloudHttp http = new(client, new FixedMicrosoftTokenProvider("synthetic-ms-token"), new FakeClock(TestEvents.Now));

        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        BlockingMicrosoftCloudSink sink = new(entered, release);
        TrackingDisposable owned = new();
        MicrosoftCloudSource source = new(config, sink, new FileTailSourceTests.MemoryCursors(), http, new FakeClock(TestEvents.Now))
        {
            OwnedClient = owned
        };

        Task<MicrosoftCloudPollResult> poll = source.PollOnceAsync(input.Id, Cancellation);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);

        Task first = source.DisposeAsync().AsTask();
        Task second = source.DisposeAsync().AsTask();

        await Task.Delay(50, Cancellation);
        Assert.False(first.IsCompleted);
        Assert.False(second.IsCompleted);
        Assert.Equal(0, owned.DisposeCount);

        release.TrySetResult();
        await poll.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5), Cancellation);

        Assert.Equal(1, owned.DisposeCount);
        Assert.Equal("stopped", Assert.Single(source.Snapshot()).State);
    }

    [Fact]
    public async Task MicrosoftCloudHttp_DrivesAttemptTimeoutFromClockAndRetriesCleanly()
    {
        ManualTimeProvider clock = new(TestEvents.Now);
        int calls = 0;
        TaskCompletionSource firstEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);

        using HttpClient client = new(new LambdaHandler(async (_, ct) =>
        {
            int attempt = Interlocked.Increment(ref calls);
            if (attempt == 1)
            {
                firstEntered.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"value":[]}""", Encoding.UTF8, "application/json")
            };
        }))
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        MicrosoftCloudHttp http = new(client, new FixedMicrosoftTokenProvider("synthetic-ms-token"), clock, () => 1.0)
        {
            BaseDelay = TimeSpan.FromSeconds(2),
            MaximumAttempts = 2
        };

        MicrosoftCloudInputOptions input = new(
            "intune-timeout",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        Task<MicrosoftCloudResponse> pending = http.SendAsync(
            HttpMethod.Get,
            new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
            input,
            "https://graph.microsoft.com/.default",
            "graph.microsoft.com",
            Cancellation);

        await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);

        // Request timeout (10 s) is driven by clock: 9 s does not cancel it, 10 s does.
        clock.Advance(TimeSpan.FromSeconds(9));
        await Task.Delay(20, Cancellation);
        Assert.False(pending.IsCompleted);
        Assert.Equal(1, calls);

        clock.Advance(TimeSpan.FromSeconds(1));

        // Attempt timer is disposed before retry backoff (2 s) begins, so only one timer is active.
        await Polling.UntilAsync(() => clock.ActiveTimers == 1 && !pending.IsCompleted, Cancellation);
        clock.Advance(TimeSpan.FromSeconds(2));

        using MicrosoftCloudResponse response = await pending.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        Assert.Equal(JsonValueKind.Object, response.Document.RootElement.ValueKind);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task PubSubMessageSource_EnforcesPostBomLimitAndClockDrivenTimeout()
    {
        ManualTimeProvider clock = new(TestEvents.Now);
        byte[] baseJson = Encoding.UTF8.GetBytes("""{"receivedMessages":[]}""");
        byte[] exactBom = [0xEF, 0xBB, 0xBF, .. baseJson, .. Enumerable.Repeat((byte)' ', 256 - baseJson.Length)];
        byte[] overBom = [.. exactBom, (byte)' '];

        int call = 0;
        TaskCompletionSource stallEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using HttpClient client = new(new LambdaHandler(async (_, ct) =>
        {
            int index = Interlocked.Increment(ref call);
            if (index == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(exactBom) };
            }

            if (index == 2)
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(overBom) };
            }

            stallEntered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/"),
            Timeout = TimeSpan.FromSeconds(15)
        };

        PubSubMessageSource source = new(
            client,
            new FixedGoogleTokenSource("synthetic-google-token"),
            "projects/test-project/subscriptions/security-sub",
            clock)
        {
            MaximumResponseBytes = 256
        };

        // Exact post-BOM limit succeeds; 1 byte over fails closed.
        Assert.Empty(await source.ReceiveAsync(10, Cancellation));
        await Assert.ThrowsAsync<InvalidDataException>(() => source.ReceiveAsync(10, Cancellation));

        // Request timeout (15 s) is driven by clock.
        Task<IReadOnlyList<Bower.Agent.Cloud.CloudMessage>> stalled = source.ReceiveAsync(10, Cancellation);
        await stallEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        await Polling.UntilAsync(() => clock.ActiveTimers == 1, Cancellation);

        clock.Advance(TimeSpan.FromSeconds(14));
        await Task.Delay(20, Cancellation);
        Assert.False(stalled.IsCompleted);

        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stalled.WaitAsync(TimeSpan.FromSeconds(5), Cancellation));
    }

    private sealed class BlockingFileTailSink(TaskCompletionSource entered, TaskCompletionSource release) : IFileTailSink
    {
        public async ValueTask<FileTailSubmitOutcome> SubmitAsync(
            FileTailInputOptions input,
            string record,
            CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken.None);
            return FileTailSubmitOutcome.Queued;
        }
    }

    private sealed class BlockingMicrosoftCloudSink(TaskCompletionSource entered, TaskCompletionSource release) : IMicrosoftCloudSink
    {
        public async ValueTask<MicrosoftCloudSubmitOutcome> SubmitAsync(
            MicrosoftCloudInputOptions input,
            string record,
            CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken.None);
            return MicrosoftCloudSubmitOutcome.Queued;
        }
    }

    private sealed class FixedMicrosoftTokenProvider(string token) : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(token);
    }

    private sealed class FixedGoogleTokenSource(string token) : IGoogleAccessTokenSource
    {
        public Task<string> GetAccessTokenAsync(CancellationToken cancellationToken) => Task.FromResult(token);
    }

    private sealed class LambdaHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }

    private sealed class TrackingDisposable : IDisposable
    {
        private int count;

        public int DisposeCount => Volatile.Read(ref count);

        public void Dispose() => Interlocked.Increment(ref count);
    }
}
