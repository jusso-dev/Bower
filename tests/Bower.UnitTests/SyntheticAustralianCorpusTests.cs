using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Core;
using Bower.Packs;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction;
using Bower.Redaction.Privacy;
using Bower.Redaction.Validation;

namespace Bower.UnitTests;

/// <summary>
/// Offline Phase P4 redaction verification (#136): exercises checksum-valid synthetic
/// Australian identifiers, ACMA fictional phone numbers, secrets, a custom lab detector,
/// near-miss negative controls, and canary fields through <see cref="JsonEventRedactor"/>,
/// <see cref="SecurityEventProcessor"/>, and <see cref="SqliteEventStore"/>.
/// </summary>
public sealed class SyntheticAustralianCorpusTests
{
    private const string CanaryHostname = "collector-lab-canary-01";
    private const string CanaryCorrelation = "corr-canary-keep-intact-001";
    private const string CanaryApp = "bower-synthetic-canary";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private static PrivacyPolicy CreateLabPrivacyPolicy()
    {
        CustomDetectorDefinition labCaseDetector = CustomDetectorDefinition.Create(
            "custom.lab-case-id",
            @"LABCASE-\d{6}",
            PrivacyAction.Remove,
            wholeWord: true,
            description: "Synthetic lab case reference format");

        return new PrivacyPolicy
        {
            DefaultAction = PrivacyAction.Remove,
            EnabledOptInDetectors = new HashSet<string>(StringComparer.Ordinal) { DetectorIds.Address },
            CustomDetectors = [labCaseDetector],
            DetectorActions = new Dictionary<string, PrivacyAction>(StringComparer.Ordinal)
            {
                [labCaseDetector.Id] = PrivacyAction.Remove
            },
            EmitMetadata = true
        };
    }

    [Fact]
    public async Task PositiveControls_Redact100PercentWithZeroDiskLeaksAndPreserveCanaries()
    {
        using SqliteTemporaryDirectory temp = new();
        string dbPath = Path.Combine(temp.Path, "p4-corpus.db");
        SqliteEventStore store = new(dbPath, 16 * 1024 * 1024);
        await store.InitializeAsync(Cancellation);

        PolicyBundle bundle = PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = Path.Combine(RepositoryRoot(), "policies", "default")
        });
        DeterministicPolicyEvaluator evaluator = new(bundle.Policies);
        JsonEventRedactor redactor = new(CreateLabPrivacyPolicy());
        SecurityEventProcessor processor = new(redactor, evaluator, store, TimeProvider.System);
        CollectorIdentity identity = new(CanaryHostname, BowerVersion.Current, "p4-corpus", "sha256:p4");

        // All values are mathematically synthetic or ACMA fictional phone numbers (zero real PII).
        string syntheticAbn = GenerateValidAbn("123456789");
        (string DetectorId, string Value, string RawNeedle)[] positives =
        [
            (DetectorIds.Tfn, GenerateValidTfn(86541408), "865 414 08"),
            (DetectorIds.Medicare, GenerateValidMedicare("2428", "7791", 1), "2428 7791"),
            (DetectorIds.Abn, syntheticAbn, syntheticAbn),
            (DetectorIds.Ihi, GenerateValidIhi("800360123456789"), "8003 6012 3456 789"),
            (DetectorIds.Crn, "314 159 265A", "314 159 265A"),
            (DetectorIds.DriverLicence, "Driver licence 84219304", "84219304"),
            (DetectorIds.PhoneAu, "0491 570 156", "0491 570 156"),
            (DetectorIds.PhoneAu, "+61 491 570 157", "+61 491 570 157"),
            (DetectorIds.PhoneAu, "02 5550 0100", "02 5550 0100"),
            (DetectorIds.PhoneAu, "(02) 5550 0101", "(02) 5550 0101"),
            (DetectorIds.PhoneAu, "+61 2 5550 0102", "+61 2 5550 0102"),
            (DetectorIds.Address, "42 Acacia Avenue", "42 Acacia Avenue"),
            (DetectorIds.BsbAccount, "062-000 account 10000137", "10000137"),
            (DetectorIds.CreditCard, GenerateValidVisa("400000123456789"), "4000-0012-3456-789"),
            (DetectorIds.Aws, "AKIA0123456789ABCDEF", "AKIA0123456789ABCDEF"),
            (DetectorIds.ApiKey, "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8", "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"),
            (DetectorIds.Jwt, BuildSyntheticJwt(), "synthetic-p4-jwt"),
            ("custom.lab-case-id", "Case ref LABCASE-482910 escalated", "LABCASE-482910")
        ];

        List<(string EventId, string DetectorId, string RawNeedle)> seeded = [];
        for (int i = 0; i < positives.Length; i++)
        {
            (string detectorId, string value, string needle) = positives[i];
            string rawNeedle = value.Contains("eyJ", StringComparison.Ordinal) ? value : needle;
            string eventId = $"p4-pos-{i:D3}";
            seeded.Add((eventId, detectorId, rawNeedle));

            SecurityEventEnvelope candidate = TestEvents.AuthenticationFailure(
                new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero),
                eventId: eventId) with
            {
                EventOriginalId = eventId,
                Application = new ApplicationContext
                {
                    Name = CanaryApp,
                    Environment = "lab",
                    Instance = CanaryHostname
                },
                Request = new RequestContext { CorrelationId = CanaryCorrelation },
                EventOutcomeReason = $"Seeded payload: {value}"
            };

            string rawJson = JsonSerializer.Serialize(candidate, BowerJson.Envelope);
            ProcessingResult result = await processor.ProcessAsync(rawJson, identity, Cancellation);
            Assert.True(result.Queued, $"Expected positive control {detectorId} to be queued after redaction.");
        }

        // Verify 100% positive detection, intact canaries, and zero raw seeded values in queued payloads or SQLite/WAL on disk.
        IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(100, TimeSpan.FromMinutes(1), Cancellation);
        Assert.True(leased.Count >= positives.Length);

        foreach ((string eventId, string detectorId, string needle) in seeded)
        {
            QueuedEvent stored = Assert.Single(leased, row => row.EventId == eventId);
            Assert.DoesNotContain(needle, stored.Payload, StringComparison.Ordinal);

            // Canary fields must survive untouched.
            Assert.Contains(CanaryApp, stored.Payload, StringComparison.Ordinal);
            Assert.Contains(CanaryHostname, stored.Payload, StringComparison.Ordinal);
            Assert.Contains(CanaryCorrelation, stored.Payload, StringComparison.Ordinal);

            using JsonDocument doc = JsonDocument.Parse(stored.Payload);
            JsonElement detected = doc.RootElement.GetProperty("privacy").GetProperty("detected");
            List<string> detectedIds = [.. detected.EnumerateArray().Select(e => e.GetString() ?? string.Empty)];
            Assert.Contains(
                detectedIds,
                found => MatchesExpectedDetector(detectorId, found));

            Assert.All(leased, row => Assert.DoesNotContain(needle, row.Payload, StringComparison.Ordinal));
        }

        // Scan transient WAL/SHM files first, then the main DB file so a mid-scan checkpoint
        // still lands in p4-corpus.db even if SQLite unlinks -wal/-shm between enumeration and open.
        string[] diskFiles = [$"{dbPath}-wal", $"{dbPath}-shm", dbPath];
        foreach (string file in diskFiles)
        {
            bool isTransient = !string.Equals(file, dbPath, StringComparison.Ordinal);
            byte[]? bytes = ReadDiskSnapshot(file, isTransient);
            if (bytes is null)
            {
                continue;
            }

            foreach ((_, _, string needle) in seeded)
            {
                byte[] needleBytes = Encoding.UTF8.GetBytes(needle);
                Assert.True(
                    bytes.AsSpan().IndexOf(needleBytes) < 0,
                    $"Raw seeded value '{needle}' leaked to on-disk SQLite file '{Path.GetFileName(file)}'.");
            }
        }
    }

    private static byte[]? ReadDiskSnapshot(string path, bool isTransient)
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using MemoryStream ms = new();
                fs.CopyTo(ms);
                return ms.ToArray();
            }
            catch (FileNotFoundException) when (isTransient)
            {
                return null;
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(25);
            }
        }

        return null;
    }

    [Fact]
    public void NearMissNegativeControls_HaveZeroFalsePositives()
    {
        JsonEventRedactor redactor = new(CreateLabPrivacyPolicy());

        string syntheticAbn = GenerateValidAbn("123456789");
        string badAbn = syntheticAbn[..^1] + (syntheticAbn[^1] == '9' ? '8' : '9');
        Assert.False(ChecksumAlgorithms.IsValidAbn(ChecksumAlgorithms.DigitsOnly(badAbn)));

        (string Name, string Value)[] negatives =
        [
            ("bad-checksum-tfn", "865 414 089"),
            ("bad-checksum-medicare", "2428 7791 9 1"),
            ("bad-checksum-abn", badAbn),
            ("bad-checksum-ihi", "8003 6012 3456 7890"),
            ("bad-checksum-visa", "4000-0012-3456-7891"),
            ("short-au-landline", "02 555 010"),
            ("prefixed-eleven-digits", "102 5550 0100"),
            ("benign-order-id", "ORD-10042"),
            ("benign-semver", "release-1.4.2-rc.1"),
            ("benign-ticket", "ticket-ref-2048"),
            ("benign-canary", $"{CanaryHostname} {CanaryCorrelation}")
        ];

        int falsePositives = 0;
        foreach ((string name, string value) in negatives)
        {
            SecurityEventEnvelope envelope = TestEvents.AuthenticationFailure(
                new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero),
                eventId: $"p4-neg-{name}") with
            {
                EventOutcomeReason = $"Benign diagnostic text: {value}"
            };

            string json = JsonSerializer.Serialize(envelope, BowerJson.Envelope);
            RedactionResult redacted = redactor.Redact(json);
            Assert.True(redacted.Succeeded);
            if (redacted.PrivacyDetected is { Count: > 0 } detected)
            {
                falsePositives++;
                Assert.Fail($"Near-miss negative control '{name}' ('{value}') triggered unexpected detectors: {string.Join(", ", detected)}");
            }

            Assert.Contains(value, redacted.RedactedJson ?? string.Empty, StringComparison.Ordinal);
        }

        double falsePositiveRate = (double)falsePositives / negatives.Length;
        Assert.True(falsePositiveRate < 0.01, $"Near-miss false positive rate {falsePositiveRate:P2} exceeded 1% target.");
    }

    [Fact]
    public void PythonCorpusGenerator_MatchesCSharpChecksumAlgorithms()
    {
        string script = Path.Combine(RepositoryRoot(), "tests", "data", "generate_synthetic_corpus.py");
        Assert.True(File.Exists(script), $"Missing synthetic corpus generator at {script}");

        // Verify the generator script runs if python3 is present on PATH (Linux/macOS CI).
        // Count 6 exercises every ACMA fictional mobile, landline, and synthetic street template.
        ProcessStartInfo psi = new("python3", $"\"{script}\" --seed 20261206 --count 6")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };

        using Process? process = TryStartPython(psi);
        if (process is null)
        {
            return;
        }

        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(10_000), "Synthetic corpus generator timed out.");
        Assert.True(process.ExitCode == 0, $"Generator exited with {process.ExitCode}: {stderr}");

        JsonEventRedactor redactor = new(CreateLabPrivacyPolicy());
        using JsonDocument doc = JsonDocument.Parse(stdout);
        Assert.True(doc.RootElement.GetProperty("synthetic").GetBoolean());
        foreach (JsonElement pos in doc.RootElement.GetProperty("positives").EnumerateArray())
        {
            string det = pos.GetProperty("detectorId").GetString()!;
            string value = pos.GetProperty("value").GetString()!;
            string rawNeedle = pos.GetProperty("rawNeedle").GetString()!;
            string digits = ChecksumAlgorithms.DigitsOnly(value);
            switch (det)
            {
                case DetectorIds.Tfn:
                    Assert.True(ChecksumAlgorithms.IsValidTfn(digits));
                    break;
                case DetectorIds.Medicare:
                    Assert.True(ChecksumAlgorithms.IsValidMedicare(digits));
                    break;
                case DetectorIds.Abn:
                    Assert.True(ChecksumAlgorithms.IsValidAbn(digits));
                    break;
                case DetectorIds.Ihi:
                    Assert.True(ChecksumAlgorithms.IsValidIhi(digits));
                    break;
                case DetectorIds.CreditCard:
                    Assert.True(ChecksumAlgorithms.Luhn(digits));
                    break;
            }

            SecurityEventEnvelope envelope = TestEvents.AuthenticationFailure(
                new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero),
                eventId: $"p4-py-pos-{det}") with
            {
                EventOutcomeReason = $"Synthetic generator value: {value}"
            };
            RedactionResult redacted = redactor.Redact(JsonSerializer.Serialize(envelope, BowerJson.Envelope));
            Assert.True(redacted.Succeeded);
            Assert.DoesNotContain(rawNeedle, redacted.RedactedJson ?? string.Empty, StringComparison.Ordinal);
            Assert.NotNull(redacted.PrivacyDetected);
            Assert.Contains(
                redacted.PrivacyDetected,
                found => MatchesExpectedDetector(det, found));
        }

        foreach (JsonElement neg in doc.RootElement.GetProperty("negatives").EnumerateArray())
        {
            string control = neg.GetProperty("control").GetString()!;
            string value = neg.GetProperty("value").GetString()!;
            SecurityEventEnvelope envelope = TestEvents.AuthenticationFailure(
                new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero),
                eventId: $"p4-py-neg-{control}") with
            {
                EventOutcomeReason = $"Synthetic negative control: {value}"
            };
            RedactionResult redacted = redactor.Redact(JsonSerializer.Serialize(envelope, BowerJson.Envelope));
            Assert.True(redacted.Succeeded);
            Assert.True(
                redacted.PrivacyDetected is null or { Count: 0 },
                $"Python negative control '{control}' ('{value}') triggered unexpected detectors: {string.Join(", ", redacted.PrivacyDetected ?? [])}");
        }
    }

    private static bool MatchesExpectedDetector(string expectedDetectorId, string actualDetectorId)
    {
        if (actualDetectorId.Equals(expectedDetectorId, StringComparison.Ordinal)
            || actualDetectorId.StartsWith(expectedDetectorId + ":", StringComparison.Ordinal))
        {
            return true;
        }

        // Standard eyJ... JWTs are matched by EntraTokenDetector ahead of JwtDetector in DetectorCatalog.
        return expectedDetectorId.Equals(DetectorIds.Jwt, StringComparison.Ordinal)
            && (actualDetectorId.Equals(DetectorIds.Entra, StringComparison.Ordinal)
                || actualDetectorId.StartsWith(DetectorIds.Entra + ":", StringComparison.Ordinal));
    }

    private static Process? TryStartPython(ProcessStartInfo psi)
    {
        try
        {
            return Process.Start(psi);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string GenerateValidTfn(int prefix8)
    {
        string s = prefix8.ToString("D8", System.Globalization.CultureInfo.InvariantCulture);
        for (int d = 0; d <= 9; d++)
        {
            string candidate = s + d;
            if (ChecksumAlgorithms.IsValidTfn(candidate))
            {
                return $"{candidate[..3]} {candidate[3..6]} {candidate[6..]}";
            }
        }

        throw new InvalidOperationException("Could not compute valid synthetic TFN.");
    }

    private static string GenerateValidMedicare(string first4, string next4, int issue)
    {
        string body = first4 + next4;
        for (int check = 0; check <= 9; check++)
        {
            string candidate = $"{body}{check}{issue}";
            if (ChecksumAlgorithms.IsValidMedicare(candidate))
            {
                return $"{candidate[..4]} {candidate[4..9]} {candidate[9]}";
            }
        }

        throw new InvalidOperationException("Could not compute valid synthetic Medicare number.");
    }

    private static string GenerateValidAbn(string tail9)
    {
        for (int first = 1; first <= 9; first++)
        {
            for (int second = 0; second <= 9; second++)
            {
                string candidate = $"{first}{second}{tail9}";
                if (ChecksumAlgorithms.IsValidAbn(candidate))
                {
                    return $"{candidate[..2]} {candidate[2..5]} {candidate[5..8]} {candidate[8..]}";
                }
            }
        }

        throw new InvalidOperationException("Could not compute valid synthetic ABN.");
    }

    private static string GenerateValidIhi(string prefix15)
    {
        for (int check = 0; check <= 9; check++)
        {
            string candidate = prefix15 + check;
            if (ChecksumAlgorithms.IsValidIhi(candidate))
            {
                return $"{candidate[..4]} {candidate[4..8]} {candidate[8..12]} {candidate[12..]}";
            }
        }

        throw new InvalidOperationException("Could not compute valid synthetic IHI.");
    }

    private static string GenerateValidVisa(string prefix15)
    {
        for (int check = 0; check <= 9; check++)
        {
            string candidate = prefix15 + check;
            if (ChecksumAlgorithms.Luhn(candidate))
            {
                return $"{candidate[..4]}-{candidate[4..8]}-{candidate[8..12]}-{candidate[12..]}";
            }
        }

        throw new InvalidOperationException("Could not compute valid synthetic Visa number.");
    }

    private static string BuildSyntheticJwt()
    {
        static string Base64Url(string json) =>
            Convert.ToBase64String(Encoding.UTF8.GetBytes(json))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        string header = Base64Url("""{"alg":"HS256","typ":"JWT"}""");
        string payload = Base64Url("""{"sub":"synthetic-p4-jwt","iss":"example.gov.au"}""");
        return $"{header}.{payload}.synthetic_signature_0123456789abcdef";
    }

    private static string RepositoryRoot() => TestRepository.Root();
}
