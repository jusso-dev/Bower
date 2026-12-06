using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Bower.UnitTests;

[Collection(SerialHostTests.Name)]
public sealed class KafkaBridgeContractTests
{
    private const string Token = "test-kafka-bridge-token-0123456789abcdef01234567";

    [Fact]
    public void KafkaConnectSample_EnforcesTopicAllowlistTlsFileSecretsAndCommitOn202()
    {
        string path = Path.Combine(RepositoryRoot(), "examples", "kafka-bridge", "kafka-connect-http-sink.json");
        Assert.True(File.Exists(path), $"Missing sample Kafka Connect config at {path}");

        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(path));
        JsonElement config = doc.RootElement.GetProperty("config");

        Assert.False(config.TryGetProperty("topics.regex", out _), "Wildcard topics.regex must not be configured.");
        string topics = config.GetProperty("topics").GetString() ?? string.Empty;
        string[] topicList = topics.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.NotEmpty(topicList);
        Assert.All(topicList, topic =>
        {
            Assert.DoesNotContain("*", topic, StringComparison.Ordinal);
            Assert.DoesNotContain("?", topic, StringComparison.Ordinal);
        });

        Assert.Equal("SASL_SSL", config.GetProperty("consumer.override.security.protocol").GetString());
        Assert.Equal("false", config.GetProperty("consumer.override.enable.auto.commit").GetString());
        Assert.StartsWith("https://", config.GetProperty("http.api.url").GetString(), StringComparison.Ordinal);
        Assert.False(config.TryGetProperty("expected.status.codes", out _), "Confluent HTTP Sink does not support expected.status.codes.");
        Assert.Equal("1", config.GetProperty("batch.max.size").GetString());
        Assert.Equal("json", config.GetProperty("request.body.format").GetString());
        Assert.Equal("false", config.GetProperty("batch.json.as.array").GetString());
        Assert.Equal("fail", config.GetProperty("behavior.on.error").GetString());
        Assert.Equal("none", config.GetProperty("errors.tolerance").GetString());
        Assert.Equal("false", config.GetProperty("errors.log.include.messages").GetString());
        Assert.Contains("${file:", config.GetProperty("headers").GetString(), StringComparison.Ordinal);
        Assert.Contains("${file:", config.GetProperty("consumer.override.sasl.jaas.config").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task BridgedKafkaEvent_CrashBeforeOffsetCommit_DeduplicatesAndRejectsConflicts()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartCollectorAsync(directory, cancellation);
        using HttpClient client = app.GetTestClient();

        string deterministicId = DeriveKafkaEventId("security.auth.events", "topic-uuid-1", partition: 1, offset: 42);
        SecurityEventEnvelope bridged = BuildKafkaEnvelope(deterministicId, "security.auth.events", "topic-uuid-1", 1, 42, "192.0.2.25");

        // 1. Initial delivery succeeds with 202 (collector durably queued the event).
        using (HttpResponseMessage first = await SendAsync(client, bridged, cancellation))
        {
            Assert.Equal(HttpStatusCode.Accepted, first.StatusCode);
        }

        // 2. Simulated consumer crash before Kafka offset commit: identical replay returns 200 OK and does not duplicate.
        using (HttpResponseMessage replay = await SendAsync(client, bridged, cancellation))
        {
            Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
        }

        // 3. Mutated payload reusing the same (topic, topicId, partition, offset) identity fails closed with 409 Conflict.
        SecurityEventEnvelope conflicting = BuildKafkaEnvelope(deterministicId, "security.auth.events", "topic-uuid-1", 1, 42, "192.0.2.99");
        using (HttpResponseMessage conflict = await SendAsync(client, conflicting, cancellation))
        {
            Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
            string body = await conflict.Content.ReadAsStringAsync(cancellation);
            Assert.Contains("event-identity-conflict", body, StringComparison.Ordinal);
        }

        // 4. Recreated topic incarnation (new topicId, same partition/offset, different content) derives a distinct identity and succeeds with 202.
        string recreatedId = DeriveKafkaEventId("security.auth.events", "topic-uuid-2", partition: 1, offset: 42);
        SecurityEventEnvelope recreated = BuildKafkaEnvelope(recreatedId, "security.auth.events", "topic-uuid-2", 1, 42, "192.0.2.99");
        using (HttpResponseMessage second = await SendAsync(client, recreated, cancellation))
        {
            Assert.Equal(HttpStatusCode.Accepted, second.StatusCode);
        }

        IReadOnlyList<QueuedEvent> leased = await app.Services
            .GetRequiredService<IDurableEventStore>()
            .LeaseAsync(10, TimeSpan.FromMinutes(1), cancellation);
        Assert.Equal(2, leased.Count);
        Assert.Contains(leased, e => e.EventId == deterministicId);
        Assert.Contains(leased, e => e.EventId == recreatedId);
    }

    [Fact]
    public async Task BridgedKafkaEvent_DefaultDenyAndPrePersistenceRedactionStillApply()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartCollectorAsync(directory, cancellation);
        using HttpClient client = app.GetTestClient();

        // Unknown event type from an allowed Kafka topic must stay denied (default deny).
        string unknownId = DeriveKafkaEventId("security.auth.events", "topic-uuid-1", partition: 0, offset: 1);
        SecurityEventEnvelope unknown = BuildKafkaEnvelope(unknownId, "security.auth.events", "topic-uuid-1", 0, 1, "192.0.2.25") with
        {
            EventType = "unapproved_debug_trace"
        };
        using (HttpResponseMessage denied = await SendAsync(client, unknown, cancellation))
        {
            Assert.Equal(HttpStatusCode.UnprocessableEntity, denied.StatusCode);
        }

        // Accepted Kafka event carrying a synthetic secret must be redacted before SQLite persistence.
        string acceptedId = DeriveKafkaEventId("security.auth.events", "topic-uuid-1", partition: 0, offset: 2);
        string syntheticSecret = "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8";
        SecurityEventEnvelope withSecret = BuildKafkaEnvelope(acceptedId, "security.auth.events", "topic-uuid-1", 0, 2, "192.0.2.25") with
        {
            EventOutcomeReason = $"invalid token {syntheticSecret}",
            Attributes = new Dictionary<string, JsonElement>
            {
                ["authorization"] = JsonSerializer.SerializeToElement($"Bearer {syntheticSecret}")
            }
        };
        using (HttpResponseMessage accepted = await SendAsync(client, withSecret, cancellation))
        {
            Assert.Equal(HttpStatusCode.Accepted, accepted.StatusCode);
        }

        IReadOnlyList<QueuedEvent> leased = await app.Services
            .GetRequiredService<IDurableEventStore>()
            .LeaseAsync(10, TimeSpan.FromMinutes(1), cancellation);
        Assert.DoesNotContain(leased, e => e.EventId == unknownId);
        QueuedEvent stored = Assert.Single(leased, e => e.EventId == acceptedId);
        Assert.Contains("secret.api-key", stored.Payload, StringComparison.Ordinal);
        Assert.All(leased, e => Assert.DoesNotContain(syntheticSecret, e.Payload, StringComparison.Ordinal));
    }

    private static string DeriveKafkaEventId(string topic, string topicId, int partition, long offset)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{topic}\0{topicId}\0{partition}\0{offset}"));
        return $"kafka-{Convert.ToHexStringLower(hash)[..32]}";
    }

    private static SecurityEventEnvelope BuildKafkaEnvelope(
        string eventId,
        string topic,
        string topicId,
        int partition,
        long offset,
        string sourceIp)
    {
        SecurityEventEnvelope baseEvent = TestEvents.AuthenticationFailure(
            new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero),
            eventId: eventId);
        return baseEvent with
        {
            EventOriginalId = eventId,
            Source = new SourceContext { IpAddress = sourceIp },
            Labels = new Dictionary<string, string>
            {
                ["kafka.topic"] = topic,
                ["kafka.topicId"] = topicId,
                ["kafka.partition"] = partition.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["kafka.offset"] = offset.ToString(System.Globalization.CultureInfo.InvariantCulture)
            }
        };
    }

    private static async Task<WebApplication> StartCollectorAsync(
        TemporaryDirectory directory,
        CancellationToken cancellationToken)
    {
        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = Path.Combine(AppContext.BaseDirectory, "policies", "default"),
            CollectorId = "collector-kafka-test",
            IngestToken = Token,
            SingleTrustDomain = true
        };
        WebApplication app = CollectorApplication.Build(settings, builder => builder.WebHost.UseTestServer());
        await CollectorApplication.InitializeAsync(app, cancellationToken);
        await app.StartAsync(cancellationToken);
        return app;
    }

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        SecurityEventEnvelope envelope,
        CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, "/v1/events")
        {
            Content = JsonContent.Create(envelope, options: BowerJson.Options)
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        return await client.SendAsync(request, cancellationToken);
    }

    private static string RepositoryRoot()
    {
        DirectoryInfo? current = new(AppContext.BaseDirectory);
        while (current is not null && !File.Exists(Path.Combine(current.FullName, "Bower.sln")))
        {
            current = current.Parent;
        }

        return current?.FullName ?? throw new DirectoryNotFoundException("Could not locate Bower repository root.");
    }
}
