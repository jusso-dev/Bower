using System.Net.Http.Json;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Persistence;

namespace Bower.Cli.Commands;

internal static class EvidenceCommands
{
    /// <summary>
    /// bower evidence run --collector-url URL [--workspace-id ID] [--workspace-resource-id RID]
    ///   [--table NAME] [--credential MODE] [--timeout-minutes N] [--signing-key FILE] [--out FILE]
    ///   [--probe-profile generic|parser:PACK:INDEX]
    /// Reads the ingest token from BOWER_INGEST_TOKEN. Without --workspace-id the bundle is simulated.
    /// The default generic probe posts a canary to /v1/events; a parser profile posts a trusted
    /// synthetic fixture through that signed pack parser's intake instead.
    /// </summary>
    public static async Task<int> RunAsync(string[] args)
    {
        TimeSpan timeout = TimeSpan.FromMinutes(TimeoutMinutes(args));
        string probeProfile = CliOptions.Get(args, "--probe-profile") ?? ProbeProfiles.Generic;
        if (probeProfile != ProbeProfiles.Generic)
        {
            ProbeProfiles.ResolveParser(probeProfile);
        }

        string? outputPath = CliOptions.Get(args, "--out") is { } rawOut
            ? CliOptions.ValidatePath(rawOut, "--out")
            : null;
        Uri collectorUri = CliOptions.ValidateEndpointUrl(CliOptions.Required(args, "--collector-url"), "--collector-url");
        string? key = CliOptions.Get(args, "--signing-key") is { } keyPath
            ? CliOptions.ReadBoundedText(keyPath, CliOptions.MaximumPemKeyBytes, "Signing key", clearBuffer: true)
            : null;
        string? workspaceId = CliOptions.Get(args, "--workspace-id");
        using HttpClient collectorHttp = CliOptions.CreateHttpClient(collectorUri, TimeSpan.FromSeconds(30));
        using HttpClient azureHttp = CliOptions.CreateHttpClient(null, TimeSpan.FromSeconds(30));
        Azure.Core.TokenCredential? credential = workspaceId is null && CliOptions.Get(args, "--workspace-resource-id") is null
            ? null
            : VerifierCredential.Create(CliOptions.Get(args, "--credential"), CliOptions.Get(args, "--client-id"));
        HttpCanarySender sender = new(collectorHttp);
        EvidenceRunner runner = new(
            sender,
            workspaceId is null || credential is null ? null : new LogAnalyticsQueryClient(azureHttp, credential),
            credential is null ? null : new ArmReader(azureHttp, credential),
            parserSender: sender);
        EvidenceBundle bundle = await runner.RunAsync(
            new EvidenceOptions
            {
                CollectorUrl = collectorUri,
                IngestToken = CliOptions.ReadIngestToken(),
                WorkspaceId = workspaceId,
                WorkspaceResourceId = CliOptions.Get(args, "--workspace-resource-id"),
                Table = CliOptions.Get(args, "--table") ?? "BowerSecurity_CL",
                Timeout = timeout,
                ProbeProfile = probeProfile
            },
            CancellationToken.None);

        SignedEvidence signed = EvidenceRunner.Sign(bundle, key);
        string json = JsonSerializer.Serialize(signed, CliJsonContext.Default.SignedEvidence);
        string output = outputPath ?? $"bower-evidence-{bundle.GeneratedAt:yyyyMMddTHHmmssZ}.json";
        File.WriteAllText(output, json);

        Console.WriteLine($"Mode:     {bundle.Mode}");
        string decisionText = string.IsNullOrEmpty(bundle.Canary.CollectorDecision)
            ? "no decision"
            : CliOptions.SanitiseStatusText(bundle.Canary.CollectorDecision);
        Console.WriteLine($"Canary:   {bundle.Canary.EventId} -> collector HTTP {bundle.Canary.CollectorStatus} ({decisionText})");
        if (bundle.Probe is { } probe)
        {
            Console.WriteLine($"Probe:    {probe.Profile} pack {probe.PackVersion ?? "unknown"} ({probe.ParserStatus ?? "unknown"}) -> {probe.Outcome}");
        }

        if (bundle.Arrival.Found)
        {
            Console.WriteLine($"Arrival:  found in {bundle.Arrival.Table} after {bundle.Arrival.LatencySeconds} s ({bundle.Arrival.Attempts} queries)");
        }
        else
        {
            string queryError = string.IsNullOrEmpty(bundle.Arrival.QueryError)
                ? bundle.Mode
                : CliOptions.SanitiseStatusText(bundle.Arrival.QueryError);
            Console.WriteLine($"Arrival:  not proven ({queryError})");
        }

        foreach (ControlRecord control in bundle.Controls)
        {
            Console.WriteLine($"  {control.Id,-16} {control.Status,-14} {control.Requirement}");
        }

        Console.WriteLine($"Signed:   {(signed.Signature is null ? "no (pass --signing-key)" : signed.Signature.KeyId)}");
        Console.WriteLine($"Bundle:   {output}");
        return bundle.Mode == EvidenceModes.Verified ? 0 : 2;
    }

    /// <summary>Longest arrival wait <c>evidence run</c> accepts: one day.</summary>
    public const int MaximumTimeoutMinutes = 1_440;

    /// <summary><c>--timeout-minutes N</c> (default 15); must be 1 to <see cref="MaximumTimeoutMinutes"/>.</summary>
    public static int TimeoutMinutes(string[] args)
    {
        int minutes = CliOptions.Int(args, "--timeout-minutes", 15);
        return minutes is >= 1 and <= MaximumTimeoutMinutes
            ? minutes
            : throw new ArgumentException($"--timeout-minutes must be between 1 and {MaximumTimeoutMinutes}.");
    }

    /// <summary>bower evidence verify FILE --trusted-key PUBLIC.pem</summary>
    public static int Verify(string[] args)
    {
        string file = CliOptions.Positional(args) ?? throw new ArgumentException("Provide an evidence bundle file.");
        SignedEvidence evidence = EvidenceRunner.Parse(CliOptions.ReadBoundedText(file, CliOptions.MaximumEvidenceBytes, "Evidence bundle"));
        string[] keys = CliOptions.All(args, "--trusted-key")
            .Select(path => CliOptions.ReadBoundedText(path, CliOptions.MaximumPemKeyBytes, "Trusted key"))
            .ToArray();
        bool valid = EvidenceRunner.Verify(evidence, keys);
        string mode = EvidenceRunner.ModeOf(evidence);
        Console.WriteLine(valid
            ? $"Signature valid (key {evidence.Signature!.KeyId}). Mode: {mode}."
            : "Signature INVALID or from an untrusted key.");
        return valid ? 0 : 1;
    }
}

internal static class QueueCommands
{
    internal static Task<SqliteEventStore> OpenStoreAsync(string[] args) => OpenAsync(args);

    private static async Task<SqliteEventStore> OpenAsync(string[] args)
    {
        string path = CliOptions.Get(args, "--database") is { } explicitPath
            ? CliOptions.ValidatePath(explicitPath, "--database")
            : Path.Combine(Directory.GetCurrentDirectory(), "data", "bower.db");
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"Queue database not found: {path}");
        }

        SqliteEventStore store = new(path, 10L * 1024 * 1024 * 1024);
        await store.InitializeAsync();
        return store;
    }

    /// <summary>bower queue dead-letters --database FILE [--max N]: metadata only.</summary>
    public static async Task<int> DeadLettersAsync(string[] args)
    {
        int max = ParsePositiveMax(args, 100);
        SqliteEventStore store = await OpenAsync(args);
        IReadOnlyList<DeadLetterRecord> records = await store.ListDeadLetteredAsync(max);
        Console.WriteLine(JsonSerializer.Serialize(records, CliJsonContext.Default.IReadOnlyListDeadLetterRecord));
        return 0;
    }

    /// <summary>bower queue replay --database FILE (--code PREFIX | --event ID ...) [--max N]</summary>
    public static async Task<int> ReplayAsync(string[] args)
    {
        string? code = CliOptions.Get(args, "--code");
        IReadOnlyList<string> events = CliOptions.All(args, "--event");
        if (code is not null
            && (string.IsNullOrWhiteSpace(code)
                || CliOptions.ContainsControlCharacter(code)
                || CliOptions.ContainsUnpairedSurrogate(code)))
        {
            throw new ArgumentException("--code must not be blank or contain control or invalid surrogate characters.");
        }

        if (events.Any(item => string.IsNullOrWhiteSpace(item)
                || CliOptions.ContainsControlCharacter(item)
                || CliOptions.ContainsUnpairedSurrogate(item)))
        {
            throw new ArgumentException("--event must not be blank or contain control or invalid surrogate characters.");
        }

        if (code is null && events.Count == 0)
        {
            throw new ArgumentException("Choose what to replay with --code PREFIX or --event ID.");
        }

        int max = ParsePositiveMax(args, 1000);
        SqliteEventStore store = await OpenAsync(args);
        int replayed = await store.ReplayDeadLetteredAsync(code, events, max);
        Console.WriteLine($"Returned {replayed} dead-lettered event(s) to the queue.");
        return 0;
    }

    internal static int ParsePositiveMax(string[] args, int fallback)
    {
        int max = CliOptions.Int(args, "--max", fallback);
        return max is >= 1 and <= 100_000
            ? max
            : throw new ArgumentException("--max must be between 1 and 100000.");
    }

    /// <summary>bower queue verify --database FILE [--expect-head SEQUENCE:HASH]</summary>
    public static Task<int> VerifyAsync(string[] args) => VerifyAsync(args, Console.Out);

    internal static async Task<int> VerifyAsync(string[] args, TextWriter output)
    {
        LedgerHead? expectedHead = CliOptions.Get(args, "--expect-head") is { } expected
            ? ParseExpectedHead(expected)
            : null;
        SqliteEventStore store = await OpenAsync(args);
        LedgerVerification result = await store.VerifyLedgerAsync();
        output.WriteLine($"Ledger entries: {result.Entries}; head {result.HeadSequence}:{result.HeadHash}");
        foreach (LedgerIssue issue in result.Issues.Take(50))
        {
            output.WriteLine($"  {issue.Code,-18} seq {issue.Sequence,-8} {issue.EventId} {issue.Detail}");
        }

        bool headOk = true;
        if (expectedHead is not null)
        {
            if (result.HeadSequence < expectedHead.Sequence)
            {
                headOk = false;
            }
            else if (result.HeadSequence == expectedHead.Sequence)
            {
                headOk = string.Equals(expectedHead.Hash, result.HeadHash, StringComparison.Ordinal);
            }
            else
            {
                string? hashAtExpected = await store.GetLedgerHashAtAsync(expectedHead.Sequence);
                headOk = hashAtExpected is null
                    || string.Equals(hashAtExpected, expectedHead.Hash, StringComparison.Ordinal);
            }

            if (!headOk)
            {
                output.WriteLine("  head-regression    The ledger is behind or differs from the witnessed head.");
            }
        }

        output.WriteLine(result.Intact && headOk ? "Ledger intact." : "Ledger verification FAILED.");
        return result.Intact && headOk ? 0 : 1;
    }

    internal static LedgerHead ParseExpectedHead(string value)
    {
        string[] parts = value.Split(':', 2);
        return parts.Length == 2
            && long.TryParse(parts[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long sequence)
            && parts[1].Length == 64
            && parts[1].All(char.IsAsciiHexDigitLower)
                ? new LedgerHead(sequence, parts[1])
                : throw new ArgumentException("--expect-head must be SEQUENCE:HASH (64 lower-case hex digits).");
    }

    /// <summary>
    /// bower queue backup --database FILE --output BACKUP [--collector-id ID]: consistent online
    /// copy plus BACKUP.manifest.json (metadata only). Never initializes or migrates the source.
    /// A damaged queue is still copied; the command then warns and exits 3.
    /// </summary>
    public static async Task<int> BackupAsync(string[] args)
    {
        string databasePath = CliOptions.ValidatePath(CliOptions.Required(args, "--database"), "--database");
        string outputPath = CliOptions.ValidatePath(CliOptions.Required(args, "--output"), "--output");
        QueueBackupManifest manifest = await QueueBackup.CreateAsync(
            databasePath,
            outputPath,
            CliOptions.Get(args, "--collector-id"));
        Console.WriteLine(QueueBackup.ToJson(manifest));
        if (manifest.Damaged)
        {
            Console.Error.WriteLine(
                "WARNING: the queue FAILED its integrity or ledger check. The backup was written and marked " +
                "damaged; keep it and the original files. Restoring it requires --allow-damaged.");
            return 3;
        }
        return 0;
    }

    /// <summary>
    /// bower queue restore --backup BACKUP --database FILE [--allow-damaged]: verifies the
    /// manifest, refuses to overwrite an existing queue or WAL, and checks the restored copy
    /// before renaming it.
    /// </summary>
    public static async Task<int> RestoreAsync(string[] args)
    {
        string backupPath = CliOptions.ValidatePath(CliOptions.Required(args, "--backup"), "--backup");
        string databasePath = CliOptions.ValidatePath(CliOptions.Required(args, "--database"), "--database");
        QueueRestoreResult result = await QueueBackup.RestoreAsync(
            backupPath,
            databasePath,
            allowDamaged: CliOptions.Has(args, "--allow-damaged"));
        Console.WriteLine(QueueBackup.ToJson(result));
        Console.Error.WriteLine(result.RestoredDamagedBackup
            ? "Restored a DAMAGED backup as requested. Verify the queue before delivery resumes."
            : "Restored. Unsettled rows will be delivered again (at least once); source cursors resume from the backup point.");
        return 0;
    }
}

internal static class TokenCommands
{
    /// <summary>bower token generate [--id PRODUCER]</summary>
    public static int Generate(string[] args)
    {
        string? producer = CliOptions.Get(args, "--id");
        if (producer is not null
            && (string.IsNullOrWhiteSpace(producer)
                || producer.Length > 64
                || CliOptions.ContainsControlOrWhitespaceCharacter(producer)
                || CliOptions.ContainsUnpairedSurrogate(producer)))
        {
            throw new ArgumentException("--id must be 1 to 64 characters without whitespace or control characters.");
        }

        byte[] bytes = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        byte[]? tokenUtf8 = null;
        try
        {
            string token = Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            if (producer is not null)
            {
                tokenUtf8 = System.Text.Encoding.UTF8.GetBytes(token);
                string digest = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(tokenUtf8));
                Console.Error.WriteLine($"Give this token to producer '{producer}' (shown once):");
                Console.WriteLine(token);
                Console.Error.WriteLine("Add this line to the collector's BOWER_INGEST_TOKENS_FILE (remove it to revoke):");
                Console.Error.WriteLine($"{producer} sha256:{digest}");
            }
            else
            {
                Console.WriteLine(token);
            }
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            if (tokenUtf8 is not null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(tokenUtf8);
            }
        }

        return 0;
    }
}

internal static class CanaryCommands
{
    public static Task<int> EmitAsync(string[] args) =>
        EmitAsync(args, handler: null, Console.Out, readEnv: null);

    internal static async Task<int> EmitAsync(
        string[] args,
        HttpMessageHandler? handler,
        TextWriter output,
        Func<string, string?>? readEnv,
        TimeProvider? clock = null)
    {
        string endpoint = CliOptions.Get(args, "--endpoint") ?? "http://127.0.0.1:4319";
        string canaryId = $"bower-canary-{Guid.CreateVersion7()}";
        SecurityEventEnvelope canary = new()
        {
            SchemaVersion = SecurityEventEnvelope.CurrentSchemaVersion,
            EventId = Guid.CreateVersion7().ToString(),
            EventOriginalId = canaryId,
            TimeGenerated = (clock ?? TimeProvider.System).GetUtcNow(),
            EventCategory = SecurityEventCategories.Authentication,
            EventType = SecurityEventTypes.AuthenticationFailure,
            EventAction = "authentication.attempt",
            EventResult = EventResult.Failure,
            EventOutcomeReason = "SyntheticInvalidPassword",
            Application = new ApplicationContext
            {
                Name = "BowerCanary",
                Environment = "test",
                Instance = Environment.MachineName
            },
            Actor = new ActorContext { Username = "synthetic-canary", Type = ActorType.System },
            Source = new SourceContext { IpAddress = "192.0.2.1" },
            Request = new RequestContext { CorrelationId = canaryId },
            Labels = new Dictionary<string, string> { ["evidenceType"] = "test" }
        };

        string? token = CliOptions.ReadIngestToken(readEnv);
        Uri endpointUri = CliOptions.ValidateEndpointUrl(endpoint, "--endpoint");
        using HttpClient client = new(handler ?? CliOptions.CreateDefaultHandler(endpointUri), disposeHandler: handler is null)
        {
            BaseAddress = endpointUri,
            Timeout = TimeSpan.FromSeconds(30)
        };
        using HttpRequestMessage request = new(HttpMethod.Post, "v1/events")
        {
            Content = JsonContent.Create(canary, BowerJson.Envelope)
        };
        if (!string.IsNullOrWhiteSpace(token))
        {
            request.Headers.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        }

        using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        const int maximumCanaryResponseBytes = 256 * 1024;
        byte[]? responseBytes = null;
        try
        {
            responseBytes = await CliOptions.ReadBoundedWithTimeoutAsync(
                response.Content,
                maximumCanaryResponseBytes + 3,
                TimeSpan.FromSeconds(30),
                clock: clock);
        }
        catch (Exception exception) when (!response.IsSuccessStatusCode
            && (exception is IOException or HttpRequestException || CliFailures.IsHttpTimeout(exception)))
        {
            // Preserve non-2xx exit code if the error body stalls or resets.
        }

        if (responseBytes is null || CliOptions.StripUtf8Bom(responseBytes).Length > maximumCanaryResponseBytes)
        {
            output.WriteLine(response.IsSuccessStatusCode
                ? "{\"error\":\"response-too-large\"}"
                : $"{{\"error\":\"http-{(int)response.StatusCode}\"}}");
            return 2;
        }

        if (!CliOptions.TryDecodeStrictUtf8WithoutBom(responseBytes, out string result))
        {
            if (response.IsSuccessStatusCode)
            {
                throw new InvalidDataException("Collector response contains invalid UTF-8 bytes.");
            }

            output.WriteLine($"{{\"error\":\"http-{(int)response.StatusCode}\"}}");
            return 2;
        }

        output.WriteLine(result);
        return response.IsSuccessStatusCode ? 0 : 2;
    }
}
