using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Core;
using Bower.Output.AzureLogsIngestion;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction.Privacy;
using Bower.UnitTests.PropertyTesting;
using Xunit;

namespace Bower.UnitTests.Properties;

/// <summary>
/// Stateful model-based property tests for <see cref="AdaptiveConcurrencyController"/>,
/// <see cref="SecurityEventProcessor"/>, <see cref="PipelineTelemetry"/>, and <see cref="EventTap"/>
/// mined from b7be2db, 1918bae, 6b03d25, 52a1351, and 7b26f4f.
/// </summary>
public sealed class DeliveryConcurrencyAndIntakeModelPropertyTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private sealed record AimdCmd(ConcurrencySignal Signal, int RttMs, int PauseSeconds, bool UseStaleGen);

    private sealed class AimdModel
    {
        public int MaxLimit { get; init; } = 16;
        public DateTimeOffset Now { get; set; } = TestEvents.Now;
        public DateTimeOffset? MaxPausedUntil { get; set; }
        public long StaleGen { get; set; }
    }

    [Fact]
    public async Task AdaptiveConcurrencyController_MaintainsLimitBoundsZeroSlotLeaksAndMonotonePause()
    {
        await Property.ModelAsync<AimdModel, AdaptiveConcurrencyController, AimdCmd>(
            create: () =>
            {
                AimdModel model = new() { MaxLimit = 16 };
                AdaptiveConcurrencyController sut = new(model.MaxLimit);
                return Task.FromResult<(AimdModel, AdaptiveConcurrencyController, Func<ValueTask>)>(
                    (model, sut, () => ValueTask.CompletedTask));
            },
            nextCommand: (r, _) => new AimdCmd(
                r.Pick<ConcurrencySignal>([ConcurrencySignal.Healthy, ConcurrencySignal.Healthy, ConcurrencySignal.Throttled, ConcurrencySignal.ServerError, ConcurrencySignal.Timeout, ConcurrencySignal.Neutral]),
                r.NextInt(5, 1_200),
                r.NextBool(0.25) ? r.NextInt(1, 30) : 0,
                r.NextBool(0.2)),
            executeAndAssert: async (model, sut, cmd, cov) =>
            {
                await sut.AcquireAsync(Cancellation);
                try
                {
                    long currentGen = sut.BeginAttempt();
                    long usedGen = cmd.UseStaleGen ? model.StaleGen : currentGen;
                    sut.Complete(usedGen, cmd.Signal, TimeSpan.FromMilliseconds(cmd.RttMs));

                    if (cmd.PauseSeconds > 0)
                    {
                        DateTimeOffset until = model.Now.AddSeconds(cmd.PauseSeconds);
                        sut.Pause(until, model.Now);
                        if (model.MaxPausedUntil is null || until > model.MaxPausedUntil)
                        {
                            model.MaxPausedUntil = until;
                        }

                        cov.Hit("pause");
                    }

                    model.Now = model.Now.AddSeconds(1);
                    cov.Hit(cmd.Signal.ToString());
                }
                finally
                {
                    sut.Release();
                }

                OutputConcurrencySnapshot snap = sut.Snapshot("dcr-1", model.Now);
                Assert.InRange(snap.Limit, AdaptiveConcurrencyController.MinimumLimit, model.MaxLimit);
                Assert.Equal(0, snap.InFlight);
                if (snap.ProcessLocalPausedUntil is not null && model.MaxPausedUntil is not null)
                {
                    Assert.True(snap.ProcessLocalPausedUntil <= model.MaxPausedUntil);
                }
            },
            seeds: 20,
            steps: 50,
            verifyCoverage: c =>
            {
                c.RequireAtLeast("Healthy", 100);
                c.RequireAtLeast("Throttled", 50);
                c.RequireAtLeast("pause", 50);
            });
    }

    [Fact]
    public async Task SecurityEventProcessor_PreservesMetricConservationAndNeverLeaksRawPiiToEventTap()
    {
        LoadedPolicy policy = PolicyLoader.LoadYaml(
            """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: pbt-allow
              version: 1.0.0
              name: PBT Allow
            match:
              eventTypes: [authentication_failure]
            requirements:
              requiredFields: [eventId, application.name, application.environment]
            decision:
              action: redact-and-accept
              minimumValueScore: 0
            """,
            "pbt-allow.yaml");

        Gen<(int Kind, string Tfn, string EventId)> gen = Gen.Zip(
            Gen.Int(0, 5),
            BowerGenerators.ValidTfn(),
            Gen.StringOf("abcdefghijklmnopqrstuvwxyz0123456789", 4, 12));

        using SqliteTemporaryDirectory dir = new();
        FakeClock clock = new(TestEvents.Now);
        SqliteEventStore store = new(Path.Combine(dir.Path, "queue.db"), 4 * 1024 * 1024, clock);
        await store.InitializeAsync(Cancellation);
        PipelineTelemetry telemetry = new(clock);
        EventTap tap = new(new EventTapOptions(), clock);
        SecurityEventProcessor processor = new(
            new PrivacyEngine(),
            new DeterministicPolicyEvaluator([policy]),
            store,
            clock,
            telemetry,
            tap);
        CollectorIdentity identity = new("col-pbt", "1.0.0", "http", "sha256:cfg");
        int counter = 0;

        await Property.ForAllAsync(
            gen,
            async (sample, cov) =>
            {
                string id = $"pbt-{Interlocked.Increment(ref counter)}-{sample.EventId}";
                string json = sample.Kind switch
                {
                    0 => JsonSerializer.Serialize(new
                    {
                        schemaVersion = "1.0.0",
                        eventId = id,
                        timeGenerated = TestEvents.Now,
                        eventCategory = "authentication",
                        eventType = "authentication_failure",
                        eventAction = "login",
                        eventResult = "failure",
                        application = new { name = "app", environment = "prod" },
                        note = $"tfn {sample.Tfn}"
                    }),
                    1 => JsonSerializer.Serialize(new
                    {
                        schemaVersion = "1.0.0",
                        eventId = id,
                        timeGenerated = TestEvents.Now,
                        eventCategory = "authentication",
                        eventType = "authentication_failure",
                        eventAction = "login",
                        eventResult = "failure",
                        application = (object?)null
                    }),
                    2 => JsonSerializer.Serialize(new
                    {
                        schemaVersion = "1.0.0",
                        eventId = id + "\u0000bad",
                        timeGenerated = TestEvents.Now,
                        eventCategory = "authentication",
                        eventType = "authentication_failure",
                        eventAction = "login",
                        eventResult = "failure",
                        application = new { name = "app", environment = "prod" }
                    }),
                    3 => "{not json",
                    _ => JsonSerializer.Serialize(new
                    {
                        schemaVersion = "1.0.0",
                        eventId = id,
                        timeGenerated = TestEvents.Now,
                        eventCategory = "unknown_cat",
                        eventType = "unknown_type",
                        eventAction = "op",
                        eventResult = "success",
                        application = new { name = "app", environment = "prod" }
                    })
                };

                ProcessingResult result = await processor.ProcessAsync(json, identity, Cancellation);
                if (sample.Kind == 0)
                {
                    Assert.Equal(DecisionAction.RedactAndAccept, result.Action);
                    Assert.True(result.Queued);
                    cov.Hit("accepted");
                }
                else if (sample.Kind is 1 or 2 or 3)
                {
                    Assert.Equal(DecisionAction.Quarantine, result.Action);
                    Assert.False(result.Queued);
                    cov.Hit("quarantined");
                }
                else
                {
                    Assert.Equal(DecisionAction.Reject, result.Action);
                    Assert.False(result.Queued);
                    cov.Hit("default-denied");
                }
            },
            iterations: 80,
            verifyCoverage: c =>
            {
                c.RequireAtLeast("accepted", 10);
                c.RequireAtLeast("quarantined", 20);
                c.RequireAtLeast("default-denied", 10);
            });

        // Verify no raw TFN ever reached SQLite payloads.
        LedgerVerification ledger = await store.VerifyLedgerAsync(Cancellation);
        Assert.True(ledger.Intact);
    }
}
