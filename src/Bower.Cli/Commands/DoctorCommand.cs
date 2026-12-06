using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Dcr;
using Bower.Evidence;
using Bower.Output.AmaSyslog;
using Bower.Packs;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction.Privacy;
using Bower.Source.WindowsEventLog;

namespace Bower.Cli.Commands;

/// <summary>
/// bower doctor: checks a Bower deployment for problems Azure would otherwise handle
/// silently (truncation, dropped rows, schema drift, out-of-region data) and for local
/// misconfiguration. Exit code 1 when any check fails.
/// </summary>
internal static class DoctorCommand
{
    internal sealed record Check(string Status, string Area, string Detail);

    private static readonly TimeSpan CollectorTimeout = TimeSpan.FromSeconds(10);

    private static readonly string[] AustralianRegions = ["australiaeast", "australiasoutheast", "australiacentral", "australiacentral2"];

    public static async Task<int> RunAsync(string[] args)
    {
        List<Check> checks = [];
        void Pass(string area, string detail) => checks.Add(new("PASS", area, detail));
        void Warn(string area, string detail) => checks.Add(new("WARN", area, detail));
        void Fail(string area, string detail) => checks.Add(new("FAIL", area, detail));

        // Policies.
        string policyDirectory = CliOptions.Get(args, "--policy-directory") ?? Path.Combine("policies", "default");
        List<LoadedPolicy> policies = [];
        try
        {
            if (Directory.Exists(policyDirectory))
            {
                policies.AddRange(PolicyLoader.LoadDirectory(policyDirectory));
                Pass("policies", $"{policies.Count} policies load strictly from {policyDirectory}.");
            }
            else
            {
                Warn("policies", $"Policy directory {policyDirectory} not found (fine if packs supply policies).");
            }
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException)
        {
            Fail("policies", exception.Message);
        }

        // Packs.
        string[] trusted = CliOptions.All(args, "--trusted-key").Select(File.ReadAllText).ToArray();
        string? packProfile = null;
        foreach (string pack in CliOptions.All(args, "--pack"))
        {
            try
            {
                LoadedPack loaded = PackArchive.Load(pack, trusted);
                policies.AddRange(loaded.Policies);
                packProfile ??= loaded.PrivacyProfileYaml;
                Pass("pack", $"{loaded.Manifest.Id}@{loaded.Manifest.Version} signature and hashes verified (key {loaded.SignedByKeyId}).");
            }
            catch (Exception exception) when (exception is PackVerificationException or InvalidDataException or IOException)
            {
                Fail("pack", $"{Path.GetFileName(pack)}: {exception.Message}");
            }
        }

        string[] duplicates = policies.GroupBy(policy => policy.Policy.Metadata.Id).Where(group => group.Count() > 1).Select(group => group.Key).ToArray();
        if (duplicates.Length > 0)
        {
            Fail("policies", $"Duplicate policy ids across directory and packs: {string.Join(", ", duplicates)}.");
        }

        // Privacy profile.
        PrivacyPolicy privacy = PrivacyPolicy.CreateDefault();
        string? profileYaml = CliOptions.Get(args, "--privacy-profile") is { } profilePath ? File.ReadAllText(profilePath) : packProfile;
        if (profileYaml is not null)
        {
            try
            {
                byte[]? key = CliOptions.Get(args, "--hmac-key-file") is { } keyFile ? PrivacyProfileLoader.ReadKeyFile(keyFile) : null;
                privacy = PrivacyProfileLoader.Load(profileYaml, key).Policy;
                Pass("privacy", $"Privacy profile loads; {privacy.FieldRules.Count} field rule(s), max field length {privacy.MaximumFieldLength}.");
            }
            catch (Exception exception) when (exception is InvalidDataException or InvalidOperationException or IOException)
            {
                Fail("privacy", exception.Message);
            }
        }
        else
        {
            Pass("privacy", "Default Australian privacy policy (TFN masked, secrets removed).");
        }

        // Schema and preflight against the Logs Ingestion API limits.
        SentinelSchema schema = SentinelSchema.Default;
        IReadOnlyList<DcrFinding> lint = DcrDrift.LintSchema(schema);
        if (lint.Count == 0)
        {
            Pass("schema", $"{schema.TableName}: {schema.TableColumns.Count} columns, names valid, TimeGenerated present.");
        }

        lint.ToList().ForEach(finding => Fail("schema", finding.Detail));
        PrivacyScanResult sample = new PrivacyEngine(privacy).RedactJson(SampleEnvelope());
        if (sample.Succeeded && JsonNode.Parse(sample.RedactedJson!) is JsonObject record)
        {
            IReadOnlyList<PreflightIssue> issues = IngestionPreflight.Check(record, schema);
            if (issues.Count == 0)
            {
                Pass("preflight", "Representative event passes Logs Ingestion API size, type and field checks after redaction.");
            }

            issues.ToList().ForEach(issue => Fail("preflight", $"{issue.Field}: {issue.Detail}"));
        }

        if (privacy.MaximumFieldLength * 2 > IngestionPreflight.MaximumFieldBytes)
        {
            Warn("preflight", $"maximumFieldLength {privacy.MaximumFieldLength} could exceed Azure's 64 KB field limit for non-ASCII text.");
        }

        // Region placement (sovereignty).
        foreach (string endpoint in CliOptions.All(args, "--ingestion-endpoint"))
        {
            string host = new Uri(endpoint).Host.ToLowerInvariant();
            string? region = AustralianRegions.FirstOrDefault(name => host.Contains(name, StringComparison.Ordinal));
            if (region is not null)
            {
                Pass("region", $"Ingestion endpoint is in {region}.");
            }
            else
            {
                Warn("region", $"Ingestion endpoint {host} is not recognisably in an Australian region.");
            }
        }

        // Live collector.
        if (CliOptions.Get(args, "--collector-url") is { } collectorUrl)
        {
            await CheckCollectorAsync(collectorUrl, CollectorTimeout, Pass, Warn, Fail);
        }

        // Local syslog output (BOWER_OUTPUT=ama-syslog): the socket the collector will write to.
        if (CliOptions.Get(args, "--syslog-socket") is { } syslogSocket)
        {
            CheckSyslogSocket(syslogSocket, Pass, Fail);
        }

        // Windows Event Collector (WEC) host readiness checks.
        IReadOnlyList<string> wecSubscriptions = CliOptions.All(args, "--wec-subscription");
        string? wecChannel = CliOptions.Get(args, "--wec-channel");
        if (wecSubscriptions.Count > 0 || wecChannel is not null)
        {
            await CheckWecHostAsync(
                wecSubscriptions,
                wecChannel ?? "ForwardedEvents",
                new WindowsWecHostProbe(),
                DateTimeOffset.UtcNow,
                Pass,
                Warn,
                Fail);
        }

        // Local queue ledger.
        if (CliOptions.Get(args, "--database") is { } database)
        {
            if (!File.Exists(database))
            {
                Fail("ledger", $"Queue database does not exist: {database}");
            }
            else
            {
                SqliteEventStore store = await QueueCommands.OpenStoreAsync(args);
                LedgerVerification ledger = await store.VerifyLedgerAsync();
                if (ledger.Intact)
                {
                    Pass("ledger", $"Queue ledger intact ({ledger.Entries} entries, head {ledger.HeadSequence}).");
                }
                else
                {
                    Fail("ledger", $"Queue ledger has {ledger.Issues.Count} issue(s); run 'bower queue verify'.");
                }

                QueueSnapshot snapshot = await store.GetSnapshotAsync();
                if (snapshot.DeadLettered > 0)
                {
                    Warn("queue", $"{snapshot.DeadLettered} dead-lettered event(s); inspect with 'bower queue dead-letters'.");
                }
            }
        }

        // Live Azure resources (read-only).
        string? ruleId = CliOptions.Get(args, "--dcr-resource-id");
        string? workspaceId = CliOptions.Get(args, "--workspace-resource-id");
        if (ruleId is not null || workspaceId is not null)
        {
            ArmReader arm = AzureResources.CreateReader(CliOptions.Get(args, "--credential"));
            if (ruleId is not null)
            {
                JsonObject? rule = await AzureResources.GetRuleAsync(arm, ruleId);
                if (rule is null)
                {
                    Fail("dcr", "DCR not found or not readable with this credential.");
                }
                else
                {
                    Report("dcr", DcrDrift.CompareRule(rule.ToJsonString(), schema), Pass, Warn, Fail);
                    CheckRegion("dcr", rule["location"]?.GetValue<string>(), Pass, Warn);
                }
            }

            if (workspaceId is not null)
            {
                JsonObject? workspace = await AzureResources.GetWorkspaceAsync(arm, workspaceId);
                CheckRegion("workspace", workspace?["location"]?.GetValue<string>(), Pass, Warn);
                JsonObject? table = await AzureResources.GetTableAsync(arm, workspaceId, schema.TableName);
                if (table is null)
                {
                    Fail("table", $"{schema.TableName} not found; deploy with 'bower dcr generate'.");
                }
                else
                {
                    Report("table", DcrDrift.CompareTable(table.ToJsonString(), schema), Pass, Warn, Fail);
                }
            }
        }

        if (CliOptions.Has(args, "--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(checks, CliJsonContext.Default.ListCheck));
        }
        else
        {
            foreach (Check check in checks)
            {
                Console.WriteLine($"{check.Status,-5} {check.Area,-10} {check.Detail}");
            }

            int failed = checks.Count(check => check.Status == "FAIL");
            int warned = checks.Count(check => check.Status == "WARN");
            Console.WriteLine($"{checks.Count} checks: {failed} failed, {warned} warnings.");
        }

        return checks.Any(check => check.Status == "FAIL") ? 1 : 0;
    }

    /// <summary>
    /// Checks a live collector's /health and /v1/status. Unreachable collectors and HTTP
    /// timeouts are FAIL checks, never a crash.
    /// </summary>
    internal static async Task CheckCollectorAsync(
        string collectorUrl,
        TimeSpan timeout,
        Action<string, string> pass,
        Action<string, string> warn,
        Action<string, string> fail)
    {
        using HttpClient http = new() { BaseAddress = new Uri(collectorUrl.EndsWith('/') ? collectorUrl : collectorUrl + "/"), Timeout = timeout };
        try
        {
            using HttpResponseMessage health = await http.GetAsync("health");
            if (!health.IsSuccessStatusCode)
            {
                fail("collector", $"/health returned HTTP {(int)health.StatusCode}.");
                return;
            }

            pass("collector", $"{http.BaseAddress!.Host} is reachable.");
            using HttpRequestMessage request = new(HttpMethod.Get, "v1/status");
            if (Environment.GetEnvironmentVariable("BOWER_INGEST_TOKEN") is { Length: > 0 } token)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }

            using HttpResponseMessage response = await http.SendAsync(request);
            if (!response.IsSuccessStatusCode)
            {
                warn("collector", $"/v1/status returned HTTP {(int)response.StatusCode} (set BOWER_INGEST_TOKEN for details).");
                return;
            }

            JsonObject? status = JsonNode.Parse(await response.Content.ReadAsStringAsync()) as JsonObject;
            long dead = status?["queue"]?["deadLettered"]?.GetValue<long>() ?? 0;
            if (dead > 0)
            {
                warn("collector", $"{dead} dead-lettered event(s) on the collector.");
            }

            string? policyHash = status?["policy"]?["hash"]?.GetValue<string>();
            pass("collector", $"Running policy bundle {policyHash ?? "unknown"}.");
        }
        catch (HttpRequestException exception)
        {
            fail("collector", $"Unreachable: {exception.Message}");
        }
        catch (TaskCanceledException exception) when (CliFailures.IsHttpTimeout(exception))
        {
            fail("collector", $"Unreachable: {exception.Message}");
        }
    }

    /// <summary>
    /// The syslog output's socket: path exists, is a socket and accepts a connection (no
    /// message is sent). A collector with an unusable socket starts and queues events, so
    /// this is where the operator finds out before delivery does.
    /// </summary>
    internal static void CheckSyslogSocket(string path, Action<string, string> pass, Action<string, string> fail)
    {
        if (OperatingSystem.IsWindows())
        {
            fail("ama-syslog", "BOWER_OUTPUT=ama-syslog runs on Linux only; use azure-logs-ingestion on Windows.");
            return;
        }

        if (AmaSyslogOutputOptions.SocketPathProblem(path) is { } problem)
        {
            fail("ama-syslog", $"{path} {problem}.");
            return;
        }

        // File.Exists follows /dev/log's symbolic link and is false for a dangling one.
        if (!File.Exists(path))
        {
            fail("ama-syslog", $"{path} does not exist. Is the syslog daemon running? In a container, mount the host's /dev/log.");
            return;
        }

        // Connecting to a path that is not a socket fails with ConnectionRefused on Linux and
        // macOS, the same as a socket nobody listens on, so both are reported together.
        if (AmaSyslogOutput.Probe(path) is { } error)
        {
            fail("ama-syslog", $"{path} is not a listening syslog socket ({error}).");
            return;
        }

        pass("ama-syslog", $"{path} is a socket and accepts connections.");
    }

    internal static async Task CheckWecHostAsync(
        IReadOnlyList<string> subscriptions,
        string channelName,
        IWecHostProbe probe,
        DateTimeOffset now,
        Action<string, string> pass,
        Action<string, string> warn,
        Action<string, string> fail,
        CancellationToken cancellationToken = default)
    {
        WecHostSnapshot snapshot = await probe.ProbeAsync(subscriptions, channelName, cancellationToken);
        foreach (WecDoctorFinding finding in WecDoctorEvaluator.Evaluate(snapshot, now))
        {
            (finding.Status switch
            {
                "FAIL" => fail,
                "WARN" => warn,
                _ => pass
            })(finding.Area, finding.Detail);
        }
    }

    private static void Report(
        string area,
        IReadOnlyList<DcrFinding> findings,
        Action<string, string> pass,
        Action<string, string> warn,
        Action<string, string> fail)
    {
        if (findings.Count == 0)
        {
            pass(area, "Matches Bower's schema.");
        }

        foreach (DcrFinding finding in findings)
        {
            (finding.Level switch
            {
                FindingLevel.Error => fail,
                FindingLevel.Warning => warn,
                _ => pass
            })(area, $"{finding.Code}: {finding.Detail}");
        }
    }

    private static void CheckRegion(string area, string? location, Action<string, string> pass, Action<string, string> warn)
    {
        string normalised = (location ?? string.Empty).Replace(" ", string.Empty, StringComparison.Ordinal).ToLowerInvariant();
        if (AustralianRegions.Contains(normalised))
        {
            pass(area, $"Located in {normalised}.");
        }
        else
        {
            warn(area, $"Located in '{location ?? "unknown"}', outside Australia.");
        }

        if (area == "workspace" && normalised is not "australiaeast" and not "")
        {
            warn(area, "The Sentinel data lake is only available in Australia East.");
        }
    }

    private static string SampleEnvelope() =>
        JsonSerializer.Serialize(new SecurityEventEnvelope
        {
            SchemaVersion = SecurityEventEnvelope.CurrentSchemaVersion,
            EventId = "doctor-sample",
            TimeGenerated = DateTimeOffset.UtcNow,
            EventCategory = SecurityEventCategories.Authentication,
            EventType = SecurityEventTypes.AuthenticationFailure,
            EventAction = "authentication.attempt",
            EventResult = EventResult.Failure,
            EventOutcomeReason = new string('x', 2_000),
            Application = new ApplicationContext { Name = "doctor", Environment = "test" },
            Actor = new ActorContext { Username = "doctor" },
            Source = new SourceContext { IpAddress = "192.0.2.1" },
            Request = new RequestContext { CorrelationId = "doctor" }
        }, BowerJson.Envelope);
}
