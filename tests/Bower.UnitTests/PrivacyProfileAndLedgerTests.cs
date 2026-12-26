using System.Text.Json.Nodes;
using Bower.Abstractions;
using Bower.Persistence;
using Bower.Redaction.Privacy;
using Microsoft.Data.Sqlite;

namespace Bower.UnitTests;

public sealed class PrivacyProfileAndLedgerTests
{
    private const string PseudonymProfile =
        """
        apiVersion: bower.security/v1
        kind: PrivacyProfile
        metadata:
          id: test
          version: 1.0.0
        fields:
          - path: actor.username
            action: hmac
          - path: request.userAgent
            action: truncate
            maxLength: 10
        maximumFieldLength: 1024
        """;

    [Fact]
    public void Hmac_PseudonymisesDeterministicallyWithKeyId()
    {
        PrivacyEngine engine = new(PrivacyProfileLoader.Load(PseudonymProfile, Key(1), "k2026").Policy);
        string json = """{"actor":{"username":"alice"},"request":{"userAgent":"Mozilla/5.0 something long"}}""";

        string first = engine.RedactJson(json).RedactedJson!;
        string second = engine.RedactJson(json).RedactedJson!;
        JsonNode node = JsonNode.Parse(first)!;

        Assert.Equal(first, second);
        Assert.StartsWith("hmac-sha256:k2026:", node["actor"]!["username"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.DoesNotContain("alice", first, StringComparison.Ordinal);
        Assert.Equal("Mozilla/5.", node["request"]!["userAgent"]!.GetValue<string>());
    }

    [Fact]
    public void Hmac_DiffersAcrossKeysSoPseudonymsAreTenantScoped()
    {
        string json = """{"actor":{"username":"alice"}}""";

        string a = new PrivacyEngine(PrivacyProfileLoader.Load(PseudonymProfile, Key(1)).Policy).RedactJson(json).RedactedJson!;
        string b = new PrivacyEngine(PrivacyProfileLoader.Load(PseudonymProfile, Key(2)).Policy).RedactJson(json).RedactedJson!;

        Assert.NotEqual(a, b);
    }

    [Fact]
    public void Profile_FailsClosedWithoutHmacKey()
    {
        Assert.Throws<InvalidOperationException>(() => PrivacyProfileLoader.Load(PseudonymProfile));
    }

    [Theory]
    [InlineData("detectors:\n  not.a.detector: mask")]
    [InlineData("fields:\n  - path: actor.username\n    action: obliterate")]
    [InlineData("unexpectedKey: true")]
    [InlineData("maximumFieldLength: 10")]
    public void Profile_RejectsUnknownOrUnsafeSettings(string extra)
    {
        string yaml = "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: t\n  version: 1.0.0\n" + extra + "\n";

        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(yaml));
    }

    [Theory]
    [InlineData("apiVersion: bower.security/v1\nkind: PrivacyProfile\n", "Privacy profile metadata is required.")]
    [InlineData("apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata: ~\n", "Privacy profile metadata is required.")]
    [InlineData("apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n", "Privacy profile metadata is required.")]
    [InlineData("apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata: {}\n", "Privacy profile metadata.id is required.")]
    [InlineData("apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: \"  \"\n  version: 1.0.0\n", "Privacy profile metadata.id is required.")]
    [InlineData("apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: t\n  version: \"  \"\n", "Privacy profile metadata.version is required.")]
    [InlineData("detectors: ~", "Privacy profile 'detectors' must not be null.")]
    [InlineData("detectors:\n  au.tfn: ~", "Privacy profile action for 'au.tfn' must not be null.")]
    [InlineData("disabled: ~", "Privacy profile 'disabled' must not be null.")]
    [InlineData("enableOptIn: ~", "Privacy profile 'enableOptIn' must not be null.")]
    [InlineData("fields: ~", "Privacy profile 'fields' must not be null.")]
    [InlineData("fields:\n  - ~", "Privacy profile field rule must not be null.")]
    [InlineData("fields:\n  - path: a", "Field rule 'a' needs an action.")]
    public void Profile_RejectsMissingRequiredValuesWithoutCrashing(string yamlOrExtra, string message)
    {
        // YamlDotNet does not enforce `required`; these used to throw NullReferenceException.
        string yaml = yamlOrExtra.StartsWith("apiVersion:", StringComparison.Ordinal)
            ? yamlOrExtra
            : "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: t\n  version: 1.0.0\n" + yamlOrExtra + "\n";

        InvalidDataException error = Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(yaml));
        Assert.Equal(message, error.Message);
    }

    [Fact]
    public void Profile_RejectsScalarRootExcessFieldRulesAndOversizedKeyFile()
    {
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load("just-a-scalar"));

        string tooDeep = "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: t\n  version: 1.0.0\nfields:\n  - path: "
            + string.Join('.', Enumerable.Repeat("a", 17)) + "\n    action: mask\n";
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(tooDeep));

        string tooMany = "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: t\n  version: 1.0.0\nfields:\n"
            + string.Concat(Enumerable.Range(0, 257).Select(i => $"  - path: f{i}\n    action: mask\n"));
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(tooMany));

        using TemporaryDirectory directory = new();
        string bigKey = Path.Combine(directory.Path, "oversized.key");
        File.WriteAllBytes(bigKey, new byte[4_097]);
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.ReadKeyFile(bigKey));
    }

    [Fact]
    public void MaximumFieldLength_TruncatesEveryLongString()
    {
        PrivacyEngine engine = new(new PrivacyPolicy { MaximumFieldLength = 300 });

        PrivacyScanResult result = engine.RedactJson($$"""{"a":"{{new string('y', 1_000)}}","list":["{{new string('z', 500)}}"]}""");
        JsonNode node = JsonNode.Parse(result.RedactedJson!)!;

        Assert.Equal(300, node["a"]!.GetValue<string>().Length);
        Assert.Equal(300, node["list"]![0]!.GetValue<string>().Length);
        Assert.Contains(result.Findings, finding => finding.DetectorId == DetectorIds.FieldLength);
    }

    [Fact]
    public async Task Ledger_IsIntactThroughNormalLifecycleIncludingPurge()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 10 * 1024 * 1024, clock);
        await store.InitializeAsync(cancellationToken);
        for (int index = 0; index < 5; index++)
        {
            await store.EnqueueAsync(new QueuedEvent($"e{index}", $"f{index}", $$"""{"n":{{index}}}""", clock.UtcNow), cancellationToken);
        }

        var heldLease1 = await store.LeaseAsync(3, TimeSpan.FromMinutes(1), cancellationToken);
        foreach (string id in new[] { "e0", "e1", "e2" })
        {
            await store.MarkDeliveredAsync(id, "ack", LeaseTestClaims.Token(heldLease1, id), cancellationToken);
        }

        clock.Advance(TimeSpan.FromDays(10));
        int purged = await store.PurgeDeliveredAsync(clock.UtcNow.AddDays(-7), 100, cancellationToken);
        LedgerVerification verification = await store.VerifyLedgerAsync(cancellationToken);
        LedgerHead head = await store.GetLedgerHeadAsync(cancellationToken);

        Assert.Equal(3, purged);
        Assert.True(verification.Intact, string.Join("; ", verification.Issues.Select(issue => issue.Code)));
        Assert.Equal(5, head.Sequence);
        Assert.Equal(2, verification.Entries);
    }

    [Fact]
    public async Task Ledger_DetectsModifiedPayloadDeletedRowAndInjectedEvent()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, "queue.db");
        SqliteEventStore store = new(path, 10 * 1024 * 1024, new FakeClock(TestEvents.Now));
        await store.InitializeAsync(cancellationToken);
        foreach (string id in new[] { "a", "b", "c" })
        {
            await store.EnqueueAsync(new QueuedEvent(id, id, $$"""{"id":"{{id}}"}""", TestEvents.Now), cancellationToken);
        }

        await using (SqliteConnection connection = new($"Data Source={path};Pooling=False"))
        {
            await connection.OpenAsync(cancellationToken);
            await using SqliteCommand tamper = connection.CreateCommand();
            tamper.CommandText =
                """
                UPDATE queue_events_v5 SET payload = '{"id":"a","attacker":true}' WHERE event_id = 'a';
                DELETE FROM queue_events_v5 WHERE event_id = 'b';
                INSERT INTO queue_events_v5 (event_id, fingerprint, payload, payload_bytes, received_at, state)
                VALUES ('forged', 'forged', '{}', 2, '2026-01-01T00:00:00Z', 0);
                """;
            await tamper.ExecuteNonQueryAsync(cancellationToken);
        }

        LedgerVerification verification = await store.VerifyLedgerAsync(cancellationToken);
        string[] codes = verification.Issues.Select(issue => issue.Code).ToArray();

        Assert.False(verification.Intact);
        Assert.Contains("payload-modified", codes);
        Assert.Contains("event-missing", codes);
        Assert.Contains("unledgered-event", codes);
    }

    [Fact]
    public async Task Ledger_DetectsRewrittenChain()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, "queue.db");
        SqliteEventStore store = new(path, 10 * 1024 * 1024, new FakeClock(TestEvents.Now));
        await store.InitializeAsync(cancellationToken);
        await store.EnqueueAsync(new QueuedEvent("a", "a", "{}", TestEvents.Now), cancellationToken);
        await store.EnqueueAsync(new QueuedEvent("b", "b", "{}", TestEvents.Now), cancellationToken);

        await using (SqliteConnection connection = new($"Data Source={path};Pooling=False"))
        {
            await connection.OpenAsync(cancellationToken);
            await using SqliteCommand tamper = connection.CreateCommand();
            tamper.CommandText = "UPDATE queue_ledger SET received_at = '2020-01-01T00:00:00Z' WHERE sequence = 1;";
            await tamper.ExecuteNonQueryAsync(cancellationToken);
        }

        Assert.Contains((await store.VerifyLedgerAsync(cancellationToken)).Issues, issue => issue.Code == "chain-broken");
    }

    [Fact]
    public async Task DeadLetters_AreListedWithoutPayloadsAndReplayedByCode()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 10 * 1024 * 1024, clock);
        await store.InitializeAsync(cancellationToken);
        foreach (string id in new[] { "x", "y" })
        {
            await store.EnqueueAsync(new QueuedEvent(id, id, """{"secret-free":true}""", clock.UtcNow), cancellationToken);
        }

        var heldLease2 = await store.LeaseAsync(2, TimeSpan.FromMinutes(1), cancellationToken);
        await store.MarkDeadLetteredAsync("x", "azure-http-400", LeaseTestClaims.Token(heldLease2, "x"), cancellationToken);
        await store.MarkDeadLetteredAsync("y", "preflight-field-too-large", LeaseTestClaims.Token(heldLease2, "y"), cancellationToken);

        IReadOnlyList<DeadLetterRecord> listed = await store.ListDeadLetteredAsync(10, cancellationToken);
        int none = await store.ReplayDeadLetteredAsync(null, null, 10, cancellationToken);
        int replayed = await store.ReplayDeadLetteredAsync("azure-http-", null, 10, cancellationToken);
        QueueSnapshot snapshot = await store.GetSnapshotAsync(cancellationToken);
        IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(10, TimeSpan.FromMinutes(1), cancellationToken);

        Assert.Equal(2, listed.Count);
        Assert.Equal(0, none);
        Assert.Equal(1, replayed);
        Assert.Equal(1, snapshot.DeadLettered);
        QueuedEvent again = Assert.Single(leased);
        Assert.Equal("x", again.EventId);
        Assert.Equal(1, again.DeliveryAttempts);
    }

    [Fact]
    public void ReadKeyFile_AndSourceExpectations_HandleUtf8BomAndPreserveRawBinaryKeys()
    {
        using TemporaryDirectory directory = new();
        byte[] expected = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

        // BOM-prefixed base64 HMAC key file decodes cleanly.
        string bomBase64Path = Path.Combine(directory.Path, "bom.key");
        File.WriteAllBytes(bomBase64Path, [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes(Convert.ToBase64String(expected) + "\r\n")]);
        Assert.Equal(expected, PrivacyProfileLoader.ReadKeyFile(bomBase64Path));

        // Raw 32-byte binary key starting with 0xEF 0xBB 0xBF is preserved unmodified when not valid base64.
        byte[] rawStartingWithBom = [0xEF, 0xBB, 0xBF, .. Enumerable.Range(10, 29).Select(i => (byte)i)];
        string rawPath = Path.Combine(directory.Path, "raw.key");
        File.WriteAllBytes(rawPath, rawStartingWithBom);
        Assert.Equal(rawStartingWithBom, PrivacyProfileLoader.ReadKeyFile(rawPath));

        // BOM-prefixed SourceExpectations JSON loads cleanly.
        string expPath = Path.Combine(directory.Path, "expectations.json");
        const string json = """{"apiVersion":"bower.security/v1","kind":"SourceExpectations","sources":[{"application":"billing","environment":"prod","maximumSilenceMinutes":15}]}""";
        File.WriteAllBytes(expPath, [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes(json)]);
        Bower.Core.SourceExpectations loaded = Bower.Core.SourceExpectationsLoader.LoadFile(expPath);
        Assert.Single(loaded.Sources);
    }

    private static byte[] Key(byte seed) => Enumerable.Repeat(seed, 32).ToArray();
}
