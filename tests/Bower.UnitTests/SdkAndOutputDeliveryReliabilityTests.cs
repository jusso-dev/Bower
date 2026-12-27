using System.Net;
using System.Text;
using Azure.Core;
using Bower.Abstractions;
using Bower.DevSinks;
using Bower.Output.AzureLogsIngestion;
using Bower.Output.Http;
using Bower.Sdk;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Bower.UnitTests;

public sealed class SdkAndOutputDeliveryReliabilityTests
{
    [Fact]
    public async Task SdkDelivery_StalledErrorBodyPreservesRetryableStatusAndBoundsLargeSuccessBody()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        int requests = 0;
        TaskCompletionSource releaseStall = new(TaskCreationOptions.RunContinuationsAsynchronously);
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        await using WebApplication server = builder.Build();
        server.Urls.Add("http://127.0.0.1:0");
        server.MapGet("/ping", () => Results.Ok());
        server.MapPost("/v1/events", async context =>
        {
            int attempt = Interlocked.Increment(ref requests);
            if (attempt == 1)
            {
                context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                context.Response.Headers.RetryAfter = "0";
                context.Response.ContentType = "application/json";
                await context.Response.Body.WriteAsync("{\"error\":"u8.ToArray(), context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
                // Stall the 429 error body; client must preserve the 429 status and retry.
                try
                {
                    await releaseStall.Task.WaitAsync(TimeSpan.FromSeconds(5), context.RequestAborted);
                }
                catch (Exception exception) when (exception is OperationCanceledException or TimeoutException)
                {
                }

                return;
            }

            releaseStall.TrySetResult();
            context.Response.StatusCode = StatusCodes.Status202Accepted;
            context.Response.ContentType = "application/json";
            await context.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("{\"queued\":true,\"pad\":\"" + new string('x', 80 * 1024) + "\"}"), context.RequestAborted);
        });
        await server.StartAsync(ct);

        // Warm up Kestrel before starting the timed request so parallel test CPU contention
        // cannot cause a cold-accept timeout before the handler runs.
        using (HttpClient warmup = new() { BaseAddress = new Uri(server.Urls.Single()) })
        {
            using HttpResponseMessage ping = await warmup.GetAsync("/ping", ct);
            ping.EnsureSuccessStatusCode();
        }

        try
        {
            ServiceCollection services = new();
            services.AddBower(options =>
            {
                options.Application.Name = "sdk-tail-test";
                options.Application.Environment = "test";
                options.LocalCollector.Endpoint = server.Urls.Single();
                options.LocalCollector.RequestTimeout = TimeSpan.FromMilliseconds(800);
                options.RetryDelay = TimeSpan.FromMilliseconds(10);
                options.MaximumSendAttempts = 3;
            });

            await using ServiceProvider provider = services.BuildServiceProvider();
            IBowerTelemetry client = provider.GetRequiredService<IBowerTelemetry>();
            IBowerTelemetryDiagnostics diagnostics = (IBowerTelemetryDiagnostics)client;

            EmitResult emitted = await client.AuthenticationFailedAsync(new AuthenticationFailedEvent
            {
                Username = "alice",
                FailureReason = "invalid_password",
                CorrelationId = "corr-tail-1"
            }, ct);
            Assert.True(emitted.AcceptedForDelivery);

            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(10);
            while (diagnostics.DeliveryStatus.Pending > 0 && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(20, ct);
            }

            DeliveryStatus status = diagnostics.DeliveryStatus;
            Assert.Equal(1, status.Delivered);
            Assert.Equal(0, status.Failed);
            Assert.Equal(1, status.Retries);
            Assert.Equal("collector-http-429", status.LastFailureCode);
            Assert.Equal(2, requests);
        }
        finally
        {
            releaseStall.TrySetResult();
        }
    }

    [Fact]
    public async Task SdkDelivery_ConcurrentDisposeAsync_BothCallersAwaitFlushCompletion()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);

        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        await using WebApplication server = builder.Build();
        server.Urls.Add("http://127.0.0.1:0");
        server.MapPost("/v1/events", async context =>
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(context.RequestAborted);
            context.Response.StatusCode = StatusCodes.Status202Accepted;
        });
        await server.StartAsync(ct);

        ServiceCollection services = new();
        services.AddBower(options =>
        {
            options.Application.Name = "sdk-dispose-test";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = server.Urls.Single();
            options.ShutdownFlushTimeout = TimeSpan.FromSeconds(5);
        });

        ServiceProvider provider = services.BuildServiceProvider();
        IBowerTelemetry client = provider.GetRequiredService<IBowerTelemetry>();
        IBowerTelemetryDiagnostics diagnostics = (IBowerTelemetryDiagnostics)client;
        IAsyncDisposable disposable = (IAsyncDisposable)client;

        await client.AuthenticationFailedAsync(new AuthenticationFailedEvent
        {
            Username = "bob",
            FailureReason = "locked_out",
            CorrelationId = "corr-dispose-1"
        }, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        Task firstDispose = disposable.DisposeAsync().AsTask();
        Task secondDispose = disposable.DisposeAsync().AsTask();

        // Neither concurrent DisposeAsync may return while the in-flight flush is still pending.
        await Task.Delay(50, ct);
        Assert.False(firstDispose.IsCompleted);
        Assert.False(secondDispose.IsCompleted);

        release.TrySetResult();
        await Task.WhenAll(firstDispose, secondDispose).WaitAsync(TimeSpan.FromSeconds(5), ct);

        Assert.Equal(1, diagnostics.DeliveryStatus.Delivered);
        Assert.Equal(0, diagnostics.DeliveryStatus.Pending);
        await provider.DisposeAsync();
    }

    [Fact]
    public async Task HttpOutput_EnforcesPostBomResponseBoundsForSplunkHec()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] okJson = """{"text":"Success","code":0}"""u8.ToArray();
        byte[] exactBom = [0xEF, 0xBB, 0xBF, .. okJson, .. Enumerable.Repeat((byte)' ', HttpOutput.MaximumResponseBytes - okJson.Length)];
        byte[] overBom = [.. exactBom, (byte)' '];

        int call = 0;
        using HttpMessageHandler handler = new LambdaHttpHandler(_ =>
        {
            int index = Interlocked.Increment(ref call);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(index == 1 ? exactBom : overBom)
            };
        });

        using HttpOutput output = new(
            new HttpOutputOptions
            {
                Id = "hec-bom",
                Endpoint = new Uri("https://splunk.example.test:8088/services/collector/event"),
                Format = HttpOutputFormat.SplunkHec,
                HecHost = "collector-01"
            },
            "synthetic-hec-token",
            handler);

        QueuedEvent first = new(
            "evt-hec-bom-1",
            "sha256:evt-hec-bom-1",
            """{"eventId":"evt-hec-bom-1","timeGenerated":"2026-12-28T04:00:00Z"}""",
            DateTimeOffset.UtcNow);
        DeliveryResult accepted = await output.DeliverAsync([first], ct);
        Assert.Equal(["evt-hec-bom-1"], accepted.AcknowledgedEventIds);
        Assert.Empty(accepted.Failures);

        QueuedEvent second = new(
            "evt-hec-bom-2",
            "sha256:evt-hec-bom-2",
            """{"eventId":"evt-hec-bom-2","timeGenerated":"2026-12-28T04:00:01Z"}""",
            DateTimeOffset.UtcNow);
        DeliveryResult rejected = await output.DeliverAsync([second], ct);
        Assert.Empty(rejected.AcknowledgedEventIds);
        DeliveryFailure failure = Assert.Single(rejected.Failures);
        Assert.Equal("destination-http-response-invalid", failure.Code);
    }

    [Fact]
    public void AzureLogsIngestionOptions_RejectsUnpairedSurrogates()
    {
        string highSurrogate = ((char)0xD800).ToString();
        string lowSurrogate = ((char)0xDC00).ToString();
        AzureLogsIngestionOptions valid = new()
        {
            Id = "azure-1",
            Endpoint = new Uri("https://dce.australiaeast-1.ingest.monitor.azure.com"),
            DcrImmutableId = "dcr-00000000000000000000000000000000",
            StreamName = "Custom-BowerSecurity"
        };

        Assert.Throws<ArgumentException>(() => new AzureLogsIngestionOutput(
            valid with { Id = $"azure-{highSurrogate}" }, new StaticTokenCredential()));
        Assert.Throws<ArgumentException>(() => new AzureLogsIngestionOutput(
            valid with { DcrImmutableId = $"dcr-{lowSurrogate}" }, new StaticTokenCredential()));
        Assert.Throws<ArgumentException>(() => new AzureLogsIngestionOutput(
            valid with { StreamName = $"Custom-{highSurrogate}" }, new StaticTokenCredential()));
        Assert.Throws<ArgumentException>(() => new AzureLogsIngestionOutput(
            valid with { Endpoint = new Uri($"https://dce.example.test/{lowSurrogate}") }, new StaticTokenCredential()));
    }

    [Fact]
    public void DevSinkStore_ReadEventId_StripsUtf8Bom()
    {
        byte[] bomJson = [0xEF, 0xBB, 0xBF, .. """{"eventId":"evt-devsink-bom-1","eventType":"auth"}"""u8];
        Assert.Equal("evt-devsink-bom-1", DevSinkStore.ReadEventId(bomJson));
    }

    private sealed class LambdaHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private sealed class StaticTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-token", DateTimeOffset.UtcNow.AddMinutes(5));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}
