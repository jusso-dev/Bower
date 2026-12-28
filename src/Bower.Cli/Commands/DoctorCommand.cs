using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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
using Microsoft.Data.Sqlite;

namespace Bower.Cli.Commands;

/// <summary>
/// bower doctor: checks a Bower deployment for problems Azure would otherwise handle
/// silently (truncation, dropped rows, schema drift, out-of-region data) and for local
/// misconfiguration. Exit code 1 when any check fails.
/// </summary>
internal static class DoctorCommand
{
    internal sealed record Check(string Status, string Area, string Detail);

    private const int MaximumTokenFileBytes = 4096;
    private const int MaximumHealthResponseBytes = 64 * 1024;
    private const int MaximumStatusResponseBytes = 1024 * 1024;
    private static readonly TimeSpan CollectorTimeout = TimeSpan.FromSeconds(10);

    private static readonly string[] AustralianRegions = ["australiaeast", "australiasoutheast", "australiacentral", "australiacentral2"];

    public static Task<int> RunAsync(string[] args) => RunAsync(args, Console.Out);

    internal static async Task<int> RunAsync(string[] args, TextWriter output)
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
            if (CliOptions.ContainsControlCharacter(policyDirectory) || CliOptions.ContainsUnpairedSurrogate(policyDirectory))
            {
                Fail("policies", "Policy directory path must not contain control characters or unpaired surrogates.");
            }
            else if (Directory.Exists(policyDirectory))
            {
                policies.AddRange(PolicyLoader.LoadDirectory(policyDirectory));
                Pass("policies", $"{policies.Count} policies load strictly from {policyDirectory}.");
            }
            else
            {
                Warn("policies", $"Policy directory {policyDirectory} not found (fine if packs supply policies).");
            }
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Fail("policies", exception.Message);
        }

        // Packs.
        List<string> trustedKeys = [];
        foreach (string keyPath in CliOptions.All(args, "--trusted-key"))
        {
            try
            {
                trustedKeys.Add(CliOptions.ReadBoundedText(keyPath, CliOptions.MaximumPemKeyBytes, "Trusted key"));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException or NotSupportedException)
            {
                Fail("pack", $"Trusted key {Path.GetFileName(keyPath)} could not be read: {exception.Message}");
            }
        }

        string[] trusted = [.. trustedKeys];
        string? packProfile = null;
        List<LoadedPack> loadedPacks = [];
        foreach (string pack in CliOptions.All(args, "--pack"))
        {
            try
            {
                LoadedPack loaded = PackArchive.Load(pack, trusted);
                loadedPacks.Add(loaded);
                policies.AddRange(loaded.Policies);
                packProfile ??= loaded.PrivacyProfileYaml;
                Pass("pack", $"{loaded.Manifest.Id}@{loaded.Manifest.Version} signature and hashes verified (key {loaded.SignedByKeyId}).");
            }
            catch (Exception exception) when (exception is PackVerificationException or InvalidDataException or IOException or UnauthorizedAccessException or JsonException or ArgumentException or NotSupportedException or InvalidOperationException)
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
        byte[]? hmacKey = null;
        string? profilePath = CliOptions.Get(args, "--privacy-profile");
        if (profilePath is not null || packProfile is not null)
        {
            try
            {
                string profileYaml = profilePath is not null
                    ? CliOptions.ReadBoundedText(profilePath, CliOptions.MaximumPrivacyProfileBytes, "Privacy profile")
                    : packProfile!;
                hmacKey = CliOptions.Get(args, "--hmac-key-file") is { } keyFile ? PrivacyProfileLoader.ReadKeyFile(keyFile) : null;
                privacy = PrivacyProfileLoader.Load(profileYaml, hmacKey).Policy;
                Pass("privacy", $"Privacy profile loads; {privacy.FieldRules.Count} field rule(s), max field length {privacy.MaximumFieldLength}.");
            }
            catch (Exception exception) when (exception is InvalidDataException or InvalidOperationException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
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
        try
        {
            PrivacyScanResult sample = new PrivacyEngine(privacy).RedactJson(SampleEnvelope());
            if (!sample.Succeeded || sample.RedactedJson is null)
            {
                Fail("preflight", $"Representative event failed redaction ({sample.FailureCode ?? "unknown"}).");
            }
            else
            {
                JsonObject? record = null;
                try
                {
                    record = JsonNode.Parse(
                        sample.RedactedJson,
                        documentOptions: new JsonDocumentOptions { MaxDepth = 64, AllowDuplicateProperties = false }) as JsonObject;
                }
                catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
                {
                    Fail("preflight", "Representative event could not be parsed after redaction.");
                }

                if (record is not null)
                {
                    IReadOnlyList<PreflightIssue> issues = IngestionPreflight.Check(record, schema);
                    if (issues.Count == 0)
                    {
                        Pass("preflight", "Representative event passes Logs Ingestion API size, type and field checks after redaction.");
                    }

                    issues.ToList().ForEach(issue => Fail("preflight", $"{issue.Field}: {issue.Detail}"));
                }
                else if (!checks.Any(check => check.Area == "preflight" && check.Status == "FAIL"))
                {
                    Fail("preflight", "Representative event did not produce a JSON object after redaction.");
                }
            }
        }
        finally
        {
            if (hmacKey is not null)
            {
                CryptographicOperations.ZeroMemory(hmacKey);
            }
        }

        if ((long)privacy.MaximumFieldLength * 2 > IngestionPreflight.MaximumFieldBytes)
        {
            Warn("preflight", $"maximumFieldLength {privacy.MaximumFieldLength} could exceed Azure's 64 KB field limit for non-ASCII text.");
        }

        // Region placement (sovereignty).
        foreach (string endpoint in CliOptions.All(args, "--ingestion-endpoint"))
        {
            if (CliOptions.ContainsControlCharacter(endpoint)
                || CliOptions.ContainsUnpairedSurrogate(endpoint)
                || !Uri.TryCreate(endpoint, UriKind.Absolute, out Uri? uri)
                || uri.Scheme != Uri.UriSchemeHttps
                || string.IsNullOrEmpty(uri.Host)
                || !string.IsNullOrEmpty(uri.UserInfo)
                || !string.IsNullOrEmpty(uri.Query)
                || !string.IsNullOrEmpty(uri.Fragment))
            {
                Fail("region", "Ingestion endpoint must be an HTTPS URL without credentials, query strings or fragments.");
                continue;
            }

            string host = uri.Host.ToLowerInvariant();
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

        // Native mutual-TLS WEF endpoint configuration and client CA bundle readiness (#213).
        if (CliOptions.Get(args, "--wef-config") is { } wefConfigPath)
        {
            CheckWefConfig(wefConfigPath, loadedPacks, Pass, Fail);
        }

        if (CliOptions.Get(args, "--wef-ca-bundle") is { } wefCaBundlePath)
        {
            CheckWefCaBundle(wefCaBundlePath, DateTimeOffset.UtcNow, Pass, Warn, Fail);
        }

        // Local queue ledger.
        if (CliOptions.Get(args, "--database") is { } database)
        {
            if (CliOptions.ContainsControlCharacter(database) || CliOptions.ContainsUnpairedSurrogate(database))
            {
                Fail("ledger", "Queue database path must not contain control characters or unpaired surrogates.");
            }
            else if (!File.Exists(database))
            {
                Fail("ledger", $"Queue database does not exist: {database}");
            }
            else
            {
                try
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
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SqliteException or InvalidDataException or ArgumentException or NotSupportedException)
                {
                    Fail("ledger", $"Queue database could not be verified: {exception.Message}");
                }
            }
        }

        // Live Azure resources (read-only).
        string? ruleId = CliOptions.Get(args, "--dcr-resource-id");
        string? workspaceId = CliOptions.Get(args, "--workspace-resource-id");
        if (ruleId is not null || workspaceId is not null)
        {
            try
            {
                using HttpClient armHttp = CliOptions.CreateHttpClient(null, AzureResources.HttpTimeout);
                ArmReader arm = AzureResources.CreateReader(armHttp, CliOptions.Get(args, "--credential"));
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
                        CheckRegion("dcr", TryGetString(rule["location"]), Pass, Warn);
                    }
                }

                if (workspaceId is not null)
                {
                    JsonObject? workspace = await AzureResources.GetWorkspaceAsync(arm, workspaceId);
                    CheckRegion("workspace", TryGetString(workspace?["location"]), Pass, Warn);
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
            catch (Exception exception) when (exception is HttpRequestException
                or IOException
                or InvalidOperationException
                or InvalidDataException
                or JsonException
                or ArgumentException
                || CliFailures.IsHttpTimeout(exception))
            {
                Fail("azure", exception.Message);
            }
        }

        if (CliOptions.Has(args, "--json"))
        {
            output.WriteLine(JsonSerializer.Serialize(checks, CliJsonContext.Default.ListCheck));
        }
        else
        {
            foreach (Check check in checks)
            {
                output.WriteLine($"{check.Status,-5} {check.Area,-10} {check.Detail}");
            }

            int failed = checks.Count(check => check.Status == "FAIL");
            int warned = checks.Count(check => check.Status == "WARN");
            output.WriteLine($"{checks.Count} checks: {failed} failed, {warned} warnings.");
        }

        return checks.Any(check => check.Status == "FAIL") ? 1 : 0;
    }

    /// <summary>
    /// Checks a live collector's /health and /v1/status. Unreachable collectors and HTTP
    /// timeouts are FAIL checks, never a crash.
    /// </summary>
    internal static Task CheckCollectorAsync(
        string collectorUrl,
        TimeSpan timeout,
        Action<string, string> pass,
        Action<string, string> warn,
        Action<string, string> fail) =>
        CheckCollectorAsync(collectorUrl, timeout, pass, warn, fail, handler: null, readEnv: null);

    internal static async Task CheckCollectorAsync(
        string collectorUrl,
        TimeSpan timeout,
        Action<string, string> pass,
        Action<string, string> warn,
        Action<string, string> fail,
        HttpMessageHandler? handler,
        Func<string, string?>? readEnv)
    {
        readEnv ??= Environment.GetEnvironmentVariable;
        Uri baseAddress;
        try
        {
            baseAddress = CliOptions.ValidateEndpointUrl(collectorUrl, "--collector-url");
        }
        catch (ArgumentException)
        {
            fail("collector", "Collector URL is not a valid HTTP(S) URL (credentials, query strings and fragments are not allowed).");
            return;
        }

        using HttpClient http = new(handler ?? CliOptions.CreateDefaultHandler(baseAddress), disposeHandler: handler is null)
        {
            BaseAddress = baseAddress,
            Timeout = timeout
        };
        try
        {
            using HttpResponseMessage health = await http.GetAsync("health", HttpCompletionOption.ResponseHeadersRead);
            if (!health.IsSuccessStatusCode)
            {
                await CliOptions.DrainBestEffortWithTimeoutAsync(health.Content, MaximumHealthResponseBytes, timeout);
                fail("collector", $"/health returned HTTP {(int)health.StatusCode}.");
                return;
            }

            (string? healthBody, bool healthOversized, bool healthInvalidUtf8) = await ReadBoundedTextAsync(health, MaximumHealthResponseBytes, timeout);

            if (healthOversized)
            {
                warn("collector", "/health response exceeded the 64 KiB limit.");
            }
            else if (healthInvalidUtf8)
            {
                warn("collector", "/health returned invalid UTF-8.");
            }
            else
            {
                string? healthStatus = TryParseHealthStatus(healthBody);
                if (healthStatus is not null && !string.Equals(healthStatus, "healthy", StringComparison.OrdinalIgnoreCase))
                {
                    warn("collector", $"{baseAddress.Host} reported /health status '{CliOptions.SanitiseStatusText(healthStatus)}'.");
                }
                else
                {
                    pass("collector", $"{baseAddress.Host} is reachable.");
                }
            }

            using HttpRequestMessage request = new(HttpMethod.Get, "v1/status");
            if (ReadToken(readEnv, "BOWER_INGEST_TOKEN", "BOWER_INGEST_TOKEN_FILE", warn) is { Length: > 0 } token)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }

            using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
            if (!response.IsSuccessStatusCode)
            {
                await CliOptions.DrainBestEffortWithTimeoutAsync(response.Content, MaximumHealthResponseBytes, timeout);
                warn("collector", $"/v1/status returned HTTP {(int)response.StatusCode} (set BOWER_INGEST_TOKEN or BOWER_INGEST_TOKEN_FILE for details).");
                return;
            }

            (string? statusBody, bool statusOversized, bool statusInvalidUtf8) = await ReadBoundedTextAsync(response, MaximumStatusResponseBytes, timeout);

            if (statusOversized)
            {
                warn("collector", "/v1/status response exceeded the 1 MiB limit.");
                return;
            }

            if (statusInvalidUtf8 || statusBody is null)
            {
                warn("collector", "/v1/status returned invalid UTF-8.");
                return;
            }

            JsonObject? status;
            try
            {
                status = JsonNode.Parse(statusBody, documentOptions: new JsonDocumentOptions { MaxDepth = 64, AllowDuplicateProperties = false }) as JsonObject;
            }
            catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
            {
                warn("collector", "/v1/status returned unreadable JSON.");
                return;
            }

            if (status is null)
            {
                warn("collector", "/v1/status returned a non-object JSON payload.");
                return;
            }

            if (TryGetBool(status["intakePaused"]) == true)
            {
                warn("collector", "Collector intake is paused.");
            }

            if (status["storage"] is JsonObject storage && TryGetString(storage["state"]) is { } storageState
                && !string.Equals(storageState, "ok", StringComparison.OrdinalIgnoreCase))
            {
                string safeStorageState = CliOptions.SanitiseStatusText(storageState);
                if (string.Equals(storageState, "full", StringComparison.OrdinalIgnoreCase))
                {
                    fail("collector", $"Collector storage state is '{safeStorageState}'.");
                }
                else
                {
                    warn("collector", $"Collector storage state is '{safeStorageState}'.");
                }
            }

            if (status["recovery"] is JsonObject recovery && TryGetBool(recovery["ledgerIntact"]) == false)
            {
                fail("collector", "Collector reported a queue ledger integrity failure.");
            }

            long dead = status["queue"] is JsonObject queue ? TryGetLong(queue["deadLettered"]) ?? 0 : 0;
            if (dead > 0)
            {
                warn("collector", $"{dead} dead-lettered event(s) on the collector.");
            }

            if (status["sources"] is JsonArray sources)
            {
                int overdue = 0;
                foreach (JsonNode? entry in sources)
                {
                    string? state = entry is JsonObject sourceObj ? TryGetString(sourceObj["state"]) : null;
                    if (string.Equals(state, "silent", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(state, "never-seen", StringComparison.OrdinalIgnoreCase))
                    {
                        overdue++;
                    }
                }

                if (overdue > 0)
                {
                    warn("collector", $"{overdue} expected source(s) are silent or never seen.");
                }
            }

            if (status["wefEndpoint"] is JsonArray wefClients)
            {
                long accepted = 0;
                long malformed = 0;
                long oversized = 0;
                long backpressure = 0;
                foreach (JsonNode? entry in wefClients)
                {
                    if (entry is not JsonObject client)
                    {
                        continue;
                    }

                    accepted = SaturatingAdd(accepted, Math.Max(0, TryGetLong(client["eventsAccepted"]) ?? 0));
                    malformed = SaturatingAdd(malformed, Math.Max(0, TryGetLong(client["eventsMalformed"]) ?? 0));
                    oversized = SaturatingAdd(oversized, Math.Max(0, TryGetLong(client["eventsOversized"]) ?? 0));
                    backpressure = SaturatingAdd(backpressure, Math.Max(0, TryGetLong(client["backpressure"]) ?? 0));
                }

                if (malformed > 0 || oversized > 0 || backpressure > 0)
                {
                    warn("wef", $"Native WEF endpoint reports {malformed} malformed, {oversized} oversized and {backpressure} backpressure event(s) across {wefClients.Count} client(s).");
                }
                else
                {
                    pass("wef", $"Native WEF endpoint active ({wefClients.Count} client(s), {accepted} event(s) accepted).");
                }
            }

            string? policyHash = status["policy"] is JsonObject policy ? TryGetString(policy["hash"]) : null;
            string safePolicyHash = string.IsNullOrEmpty(policyHash) ? "unknown" : CliOptions.SanitiseStatusText(policyHash);
            pass("collector", $"Running policy bundle {safePolicyHash}.");
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            fail("collector", $"Unreachable: {exception.Message}");
        }
        catch (OperationCanceledException exception) when (CliFailures.IsHttpTimeout(exception))
        {
            fail("collector", $"Unreachable: {exception.Message}");
        }
    }

    private static long SaturatingAdd(long total, long delta) =>
        delta > long.MaxValue - total ? long.MaxValue : total + delta;

    private static async Task<(string? Text, bool ExceededLimit, bool InvalidUtf8)> ReadBoundedTextAsync(
        HttpResponseMessage response,
        int maximumBytes,
        TimeSpan timeout)
    {
        int readLimit = maximumBytes <= int.MaxValue - 3 ? maximumBytes + 3 : int.MaxValue;
        byte[]? bytes = await CliOptions.ReadBoundedWithTimeoutAsync(response.Content, readLimit, timeout);
        if (bytes is null || CliOptions.StripUtf8Bom(bytes).Length > maximumBytes)
        {
            return (null, true, false);
        }

        return CliOptions.TryDecodeStrictUtf8WithoutBom(bytes, out string text)
            ? (text, false, false)
            : (null, false, true);
    }

    private static string? TryParseHealthStatus(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(body, documentOptions: new JsonDocumentOptions { MaxDepth = 64, AllowDuplicateProperties = false }) is JsonObject obj
                ? TryGetString(obj["status"])
                : null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static string? ReadToken(
        Func<string, string?> readEnv,
        string envName,
        string fileEnvName,
        Action<string, string> warn)
    {
        string? file = readEnv(fileEnvName);
        if (!string.IsNullOrWhiteSpace(file))
        {
            try
            {
                string trimmed = CliOptions.ReadBoundedText(file.Trim(), MaximumTokenFileBytes, fileEnvName, clearBuffer: true).Trim();
                if (trimmed.Length == 0)
                {
                    return null;
                }

                if (CliOptions.ContainsInvalidTokenCharacter(trimmed))
                {
                    warn("collector", $"{fileEnvName} contains invalid non-ASCII, whitespace or control characters.");
                    return null;
                }

                return trimmed;
            }
            catch (FileNotFoundException)
            {
                warn("collector", $"{fileEnvName} does not exist.");
                return null;
            }
            catch (InvalidDataException exception)
            {
                warn("collector", exception.Message);
                return null;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                warn("collector", $"{fileEnvName} could not be read: {exception.Message}");
                return null;
            }
        }

        string? direct = readEnv(envName);
        if (string.IsNullOrWhiteSpace(direct))
        {
            return null;
        }

        string trimmedDirect = direct.Trim();
        if (trimmedDirect.Length > MaximumTokenFileBytes)
        {
            warn("collector", $"{envName} exceeds the {MaximumTokenFileBytes}-byte limit.");
            return null;
        }

        if (CliOptions.ContainsInvalidTokenCharacter(trimmedDirect))
        {
            warn("collector", $"{envName} contains invalid non-ASCII, whitespace or control characters.");
            return null;
        }

        return trimmedDirect;
    }

    private static string? TryGetString(JsonNode? node)
    {
        if (node is not JsonValue value)
        {
            return null;
        }

        try
        {
            return value.TryGetValue(out string? text) ? text : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static bool? TryGetBool(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue(out bool flag) ? flag : null;

    private static long? TryGetLong(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue(out long number) ? number : null;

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

    internal static void CheckWefConfig(
        string path,
        IReadOnlyList<LoadedPack> loadedPacks,
        Action<string, string> pass,
        Action<string, string> fail)
    {
        WindowsEventLogSourceConfiguration configuration;
        try
        {
            configuration = WindowsEventLogSourceConfigurationLoader.LoadFile(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or ArgumentException or InvalidOperationException)
        {
            fail("wef", $"Native WEF config {Path.GetFileName(path)} is invalid: {exception.Message}");
            return;
        }

        if (loadedPacks.Count > 0)
        {
            HashSet<(string Pack, int Parser)> available = [];
            foreach (LoadedPack pack in loadedPacks)
            {
                for (int index = 0; index < pack.Parsers.Count; index++)
                {
                    available.Add((pack.Manifest.Id, index));
                }
            }

            List<string> missing = [];
            foreach (WindowsEventSubscriptionOptions subscription in configuration.Subscriptions)
            {
                if (!available.Contains((subscription.Pack, subscription.Parser)))
                {
                    missing.Add($"{subscription.Id} -> {subscription.Pack}:{subscription.Parser}");
                }
            }

            if (missing.Count > 0)
            {
                fail("wef", $"Native WEF subscriptions reference parsers not in loaded packs: {string.Join(", ", missing)}.");
                return;
            }
        }

        pass("wef", $"Native WEF config loads cleanly with {configuration.Subscriptions.Count} subscription(s).");
    }

    internal static void CheckWefCaBundle(
        string path,
        DateTimeOffset now,
        Action<string, string> pass,
        Action<string, string> warn,
        Action<string, string> fail)
    {
        X509Certificate2Collection roots;
        try
        {
            roots = HttpGuardHelpers.ReadCaBundle(path, "BOWER_WEF_CLIENT_CA_BUNDLE");
        }
        catch (InvalidOperationException exception)
        {
            fail("wef", exception.Message);
            return;
        }

        try
        {
            if (roots.Count == 0)
            {
                fail("wef", "WEF client CA bundle does not contain any certificates.");
                return;
            }

            int expired = 0;
            int expiringSoon = 0;
            int nonCa = 0;
            DateTimeOffset soonThreshold = now.AddDays(30);
            foreach (X509Certificate2 cert in roots)
            {
                DateTimeOffset notAfter = new(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                DateTimeOffset notBefore = new(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
                if (notAfter <= now || notBefore > now)
                {
                    expired++;
                }
                else if (notAfter <= soonThreshold)
                {
                    expiringSoon++;
                }

                if (cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(constraints => !constraints.CertificateAuthority))
                {
                    nonCa++;
                }
            }

            if (expired > 0)
            {
                fail("wef", $"WEF client CA bundle contains {expired} expired or not-yet-valid certificate(s) out of {roots.Count}.");
                return;
            }

            if (nonCa > 0)
            {
                warn("wef", $"WEF client CA bundle contains {nonCa} non-CA (end-entity) certificate(s) out of {roots.Count}.");
            }

            if (expiringSoon > 0)
            {
                warn("wef", $"WEF client CA bundle has {expiringSoon} certificate(s) expiring within 30 days ({roots.Count} total).");
            }

            pass("wef", $"WEF client CA bundle holds {roots.Count} valid CA certificate(s).");
        }
        finally
        {
            foreach (X509Certificate2 cert in roots)
            {
                cert.Dispose();
            }
        }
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
            string safeLocation = string.IsNullOrEmpty(location) ? "unknown" : CliOptions.SanitiseStatusText(location);
            warn(area, $"Located in '{safeLocation}', outside Australia.");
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
