using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Bower.Management.Api;
using Microsoft.Extensions.Configuration;

namespace Bower.UnitTests;

public sealed class ManagementApiSurrogateAndBomHardeningTests
{
    [Fact]
    public void CollectorEnrolment_ReturnsMalformedForEscapedLoneSurrogatesInAssertionJson()
    {
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);
        string dummySig = Base64Url.EncodeToString(new byte[64]);

        foreach (string badPayload in new[]
        {
            """{"kind":"\uD800","collectorId":"edge-01","credentialId":"0123456789abcdef","issuedAt":"2026-12-27T12:00:00Z","expiresAt":"2026-12-27T12:05:00Z","nonce":"0123456789abcdef0123456789abcdef"}""",
            """{"\uD800":"x","kind":"bower.collector.assertion.v1","collectorId":"edge-01","credentialId":"0123456789abcdef","issuedAt":"2026-12-27T12:00:00Z","expiresAt":"2026-12-27T12:05:00Z"}"""
        })
        {
            string assertion = $"bwc1.{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(badPayload))}.{dummySig}";
            string? refusal = CollectorEnrolment.TryReadAssertion(assertion, now, out CollectorAssertion? parsed);
            Assert.Equal(CredentialRefusals.Malformed, refusal);
            Assert.Null(parsed);
        }
    }

    [Fact]
    public async Task DurableIngestClient_MapsEscapedLoneSurrogateResponsesToUnavailable()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

        using (HttpClient listHttp = new(new StaticJsonHandler(
            HttpStatusCode.OK,
            """{"queueName":"\uD800","activeMessages":0,"deadLetterMessages":0,"scheduledMessages":0,"reasonCounts":[],"items":[]}""")))
        using (HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"),
            audience: null,
            credential: null,
            httpClient: listHttp))
        {
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => client.GetDeadLettersAsync(10, ct));
        }

        using (HttpClient replayHttp = new(new StaticJsonHandler(
            HttpStatusCode.OK,
            """{"\uD800":1,"replayed":0,"skipped":0,"replayedSequenceNumbers":[]}""")))
        using (HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"),
            audience: null,
            credential: null,
            httpClient: replayHttp))
        {
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => client.ReplayDeadLettersAsync(
                new DurableIngestReplayRequest([1], null, 1, "Synthetic audit justification"),
                now,
                ct));
        }
    }

    [Fact]
    public async Task AlertNotificationAndSetupCanary_AcceptExactLimitBomFiles_AndRejectOverLimit()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();

        // AlertNotificationOptions accepts an exact 4096-byte secret password with a 3-byte UTF-8 BOM.
        string exactPassword = new('p', 4096);
        string exactBomPasswordPath = Path.Combine(directory.Path, "smtp-exact-bom.pw");
        File.WriteAllBytes(exactBomPasswordPath, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(exactPassword)]);

        string overLimitPasswordPath = Path.Combine(directory.Path, "smtp-over.pw");
        File.WriteAllBytes(overLimitPasswordPath, Encoding.ASCII.GetBytes(exactPassword + "x"));

        IConfiguration okConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                [AlertNotificationOptions.EmailUsernameSetting] = "alerts",
                [AlertNotificationOptions.EmailPasswordFileSetting] = exactBomPasswordPath
            })
            .Build();
        AlertNotificationOptions loaded = AlertNotificationOptions.FromConfiguration(okConfig);
        Assert.Equal(exactPassword, loaded.EmailPassword);

        IConfiguration overConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                [AlertNotificationOptions.EmailUsernameSetting] = "alerts",
                [AlertNotificationOptions.EmailPasswordFileSetting] = overLimitPasswordPath
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(overConfig));

        // SetupCanaryOptions.ReadBoundedFileAsync accepts an exact-limit token with a 3-byte UTF-8 BOM and rejects limit + 1.
        string exactToken = new('t', SetupCanaryOptions.MaximumTokenBytes);
        string exactBomTokenPath = Path.Combine(directory.Path, "canary-exact-bom.token");
        File.WriteAllBytes(exactBomTokenPath, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(exactToken)]);

        string overTokenPath = Path.Combine(directory.Path, "canary-over.token");
        File.WriteAllBytes(overTokenPath, Encoding.ASCII.GetBytes(exactToken + "x"));

        string readToken = await SetupCanaryOptions.ReadBoundedFileAsync(
            exactBomTokenPath,
            SetupCanaryOptions.MaximumTokenBytes,
            ct);
        Assert.Equal(exactToken, readToken);

        await Assert.ThrowsAsync<InvalidDataException>(() => SetupCanaryOptions.ReadBoundedFileAsync(
            overTokenPath,
            SetupCanaryOptions.MaximumTokenBytes,
            ct));
    }

    private sealed class StaticJsonHandler(HttpStatusCode statusCode, string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = new(statusCode)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes(json))
            };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return Task.FromResult(response);
        }
    }
}
