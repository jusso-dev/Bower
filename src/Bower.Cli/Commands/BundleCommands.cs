using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Evidence;
using Bower.Persistence;

namespace Bower.Cli.Commands;

internal static class BundleCommands
{
    /// <summary>
    /// bower export bundle --database FILE --out FILE --signing-key PRIVATE.pem
    ///   [--collector-id ID] [--environment ENV] [--policy-hash HASH] [--privacy-profile-hash HASH]
    ///   [--encrypt-key-file FILE] [--max-events N]
    /// </summary>
    public static async Task<int> ExportAsync(string[] args)
    {
        string outPath = CliOptions.ValidatePath(CliOptions.Required(args, "--out"), "--out");
        string signingKeyPath = CliOptions.ValidatePath(CliOptions.Required(args, "--signing-key"), "--signing-key");
        string? encFile = CliOptions.Get(args, "--encrypt-key-file") is { } rawEncFile
            ? CliOptions.ValidatePath(rawEncFile, "--encrypt-key-file")
            : null;
        int maxEvents = CliOptions.Int(args, "--max-events", 50_000);
        if (maxEvents is < 1 or > 100_000)
        {
            throw new ArgumentException("--max-events must be between 1 and 100000.");
        }

        string collectorId = ValidateMetadataOption(CliOptions.Get(args, "--collector-id"), "--collector-id", Environment.MachineName);
        string environment = ValidateMetadataOption(CliOptions.Get(args, "--environment"), "--environment", "air-gapped");
        string policyHash = ValidateMetadataOption(CliOptions.Get(args, "--policy-hash"), "--policy-hash", "local");
        string privacyProfileHash = ValidateMetadataOption(CliOptions.Get(args, "--privacy-profile-hash"), "--privacy-profile-hash", "default");

        SqliteEventStore store = await QueueCommands.OpenStoreAsync(args);
        string signingKeyPem = CliOptions.ReadBoundedText(signingKeyPath, CliOptions.MaximumPemKeyBytes, "Signing key", clearBuffer: true);
        byte[]? encryptionKey = encFile is not null
            ? AirGappedBundle.ReadEncryptionKeyFile(encFile)
            : null;
        try
        {
            ExportBundleCursor? last = await store.GetLastExportBundleAsync();
            long afterSequence = last?.ToLedgerSequence ?? 0;
            long nextBundleSequence = (last?.BundleSequence ?? 0) + 1;
            string previousBundleHash = last?.BundleHash ?? AirGappedBundleManifest.GenesisBundleHash;

            IReadOnlyList<LedgerEvent> events = await store.ReadLedgerEventsAsync(afterSequence, maxEvents);
            QueueSnapshot snapshot = await store.GetSnapshotAsync();
            LedgerHead head = await store.GetLedgerHeadAsync();
            long fromSequence = events.Count > 0 ? events[0].Sequence : afterSequence;
            long toSequence = events.Count > 0 ? events[^1].Sequence : afterSequence;
            string headHash = events.Count > 0 ? events[^1].ChainHash : head.Hash;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            string bundleId = $"bundle-{Guid.CreateVersion7():N}";

            AirGappedBundleManifest manifest = new(
                AirGappedBundleManifest.CurrentKind,
                bundleId,
                collectorId,
                Environment.MachineName,
                environment,
                BowerVersion.Current,
                policyHash,
                privacyProfileHash,
                nextBundleSequence,
                previousBundleHash,
                fromSequence,
                toSequence,
                headHash,
                events.Count,
                snapshot.Queued + snapshot.Retrying + snapshot.Uploading,
                snapshot.DeadLettered,
                string.Empty,
                encryptionKey is not null,
                now.ToString("O", CultureInfo.InvariantCulture));

            AirGappedExportResult result = AirGappedBundle.Create(
                outPath,
                manifest,
                events.Select(item => item.Payload),
                signingKeyPem,
                encryptionKey);

            await store.RecordExportBundleAsync(new ExportBundleCursor(
                result.BundleSequence,
                result.BundleId,
                result.FromLedgerSequence,
                result.ToLedgerSequence,
                result.BundleHash,
                now));

            Console.WriteLine(JsonSerializer.Serialize(
                new BundleExportOutput(
                    result.BundleId,
                    result.BundleSequence,
                    result.BundleHash,
                    result.FromLedgerSequence,
                    result.ToLedgerSequence,
                    result.EventCount,
                    result.Encrypted),
                CliJsonContext.Default.BundleExportOutput));
            return 0;
        }
        finally
        {
            if (encryptionKey is not null)
            {
                CryptographicOperations.ZeroMemory(encryptionKey);
            }
        }
    }

    /// <summary>
    /// bower verify bundle --bundle FILE --trusted-key PUBLIC.pem
    ///   [--expect-sequence N] [--expect-previous-hash HASH] [--decrypt-key-file FILE]
    /// </summary>
    public static int Verify(string[] args)
    {
        string bundlePath = CliOptions.ValidatePath(CliOptions.Required(args, "--bundle"), "--bundle");
        IReadOnlyList<string> trustedKeyPaths = CliOptions.All(args, "--trusted-key");
        if (trustedKeyPaths.Count == 0)
        {
            throw new ArgumentException("At least one --trusted-key PUBLIC.pem is required.");
        }

        foreach (string path in trustedKeyPaths)
        {
            CliOptions.ValidatePath(path, "--trusted-key");
        }

        long? expectedSeq = null;
        if (CliOptions.Has(args, "--expect-sequence"))
        {
            string rawSeq = CliOptions.Required(args, "--expect-sequence");
            if (!long.TryParse(rawSeq, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedSeq) || parsedSeq < 1)
            {
                throw new ArgumentException("--expect-sequence must be a positive integer.");
            }

            expectedSeq = parsedSeq;
        }
        string? expectedPrev = CliOptions.Get(args, "--expect-previous-hash");
        if (expectedPrev is not null
            && (string.IsNullOrWhiteSpace(expectedPrev)
                || CliOptions.ContainsControlCharacter(expectedPrev)
                || CliOptions.ContainsUnpairedSurrogate(expectedPrev)))
        {
            throw new ArgumentException("--expect-previous-hash must not be blank or contain control or invalid surrogate characters.");
        }
        string? decFile = CliOptions.Get(args, "--decrypt-key-file") is { } rawDecFile
            ? CliOptions.ValidatePath(rawDecFile, "--decrypt-key-file")
            : null;
        string[] keys = trustedKeyPaths
            .Select(path => CliOptions.ReadBoundedText(path, CliOptions.MaximumPemKeyBytes, "Trusted key"))
            .ToArray();
        byte[]? decryptionKey = decFile is not null
            ? AirGappedBundle.ReadEncryptionKeyFile(decFile)
            : null;
        AirGappedBundleVerification verification;
        try
        {
            verification = AirGappedBundle.Verify(
                bundlePath, keys, expectedSeq, expectedPrev, decryptionKey);
        }
        finally
        {
            if (decryptionKey is not null)
            {
                CryptographicOperations.ZeroMemory(decryptionKey);
            }
        }
        Console.WriteLine(JsonSerializer.Serialize(
            new BundleVerifyOutput(
                verification.Valid,
                verification.Error,
                verification.Manifest?.BundleId,
                verification.Manifest?.CollectorId,
                verification.Manifest?.BundleSequence,
                verification.BundleHash,
                verification.Manifest?.EventCount,
                verification.Manifest?.Encrypted),
            CliJsonContext.Default.BundleVerifyOutput));
        return verification.Valid ? 0 : 3;
    }

    /// <summary>
    /// bower import bundle --bundle FILE --trusted-key PUBLIC.pem
    ///   [--collector-url URL] [--management-url URL] [--decrypt-key-file FILE] [--dry-run]
    /// Verifies the bundle first. Submits already-redacted events only to --collector-url, and
    /// submits only the signed metadata-only status report to --management-url.
    /// </summary>
    public static Task<int> ImportAsync(string[] args) => ImportAsync(args, null, Console.Out, Console.Error, null);

    internal static Task<int> ImportAsync(
        string[] args,
        HttpMessageHandler? handler,
        TextWriter output,
        TextWriter error) =>
        ImportAsync(args, handler, output, error, null);

    internal static async Task<int> ImportAsync(
        string[] args,
        HttpMessageHandler? handler,
        TextWriter output,
        TextWriter error,
        Func<string, string?>? readEnv)
    {
        string bundlePath = CliOptions.ValidatePath(CliOptions.Required(args, "--bundle"), "--bundle");
        IReadOnlyList<string> trustedKeyPaths = CliOptions.All(args, "--trusted-key");
        if (trustedKeyPaths.Count == 0)
        {
            throw new ArgumentException("At least one --trusted-key PUBLIC.pem is required.");
        }

        foreach (string path in trustedKeyPaths)
        {
            CliOptions.ValidatePath(path, "--trusted-key");
        }

        bool dryRun = CliOptions.Has(args, "--dry-run");
        string? collectorUrl = CliOptions.Get(args, "--collector-url");
        string? managementUrl = CliOptions.Get(args, "--management-url");
        Uri? collectorBase = string.IsNullOrWhiteSpace(collectorUrl)
            ? null
            : CliOptions.ValidateEndpointUrl(collectorUrl, "--collector-url");
        Uri? managementBase = string.IsNullOrWhiteSpace(managementUrl)
            ? null
            : CliOptions.ValidateEndpointUrl(managementUrl, "--management-url");
        string? decFile = CliOptions.Get(args, "--decrypt-key-file") is { } rawDecFile
            ? CliOptions.ValidatePath(rawDecFile, "--decrypt-key-file")
            : null;
        string[] keys = trustedKeyPaths
            .Select(path => CliOptions.ReadBoundedText(path, CliOptions.MaximumPemKeyBytes, "Trusted key"))
            .ToArray();
        byte[]? decryptionKey = decFile is not null
            ? AirGappedBundle.ReadEncryptionKeyFile(decFile)
            : null;

        AirGappedBundleVerification verification;
        IReadOnlyList<string>? verifiedEvents;
        try
        {
            (verification, verifiedEvents) = AirGappedBundle.VerifyAndReadEvents(bundlePath, keys, decryptionKey);
        }
        finally
        {
            if (decryptionKey is not null)
            {
                CryptographicOperations.ZeroMemory(decryptionKey);
            }
        }

        if (!verification.Valid || verification.Manifest is null || verification.OfflineReport is null || verifiedEvents is null)
        {
            output.WriteLine(JsonSerializer.Serialize(
                new BundleVerifyOutput(false, verification.Error, null, null, null, null, null, null),
                CliJsonContext.Default.BundleVerifyOutput));
            error.WriteLine($"Bundle failed verification: {verification.Error}");
            return 3;
        }

        IReadOnlyList<string> events = verifiedEvents;
        SortedDictionary<string, long> collectorResponses = new(StringComparer.Ordinal);
        string? managementStatus = null;
        bool anyHttpFailure = false;

        TimeSpan requestTimeout = TimeSpan.FromSeconds(30);
        if (!dryRun && collectorBase is not null)
        {
            using HttpClient client = new(handler ?? CliOptions.CreateDefaultHandler(collectorBase), disposeHandler: handler is null)
            {
                BaseAddress = collectorBase,
                Timeout = requestTimeout
            };
            if (CliOptions.ReadBearerToken("BOWER_INGEST_TOKEN", "BOWER_INGEST_TOKEN_FILE", CliOptions.MaximumTokenFileBytes, readEnv) is { Length: > 0 } token)
            {
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }

            foreach (string payload in events)
            {
                using StringContent content = new(payload, Encoding.UTF8, "application/json");
                using HttpRequestMessage post = new(HttpMethod.Post, "v1/events") { Content = content };
                string code;
                try
                {
                    using HttpResponseMessage response = await client.SendAsync(post, HttpCompletionOption.ResponseHeadersRead);
                    await CliOptions.DrainBestEffortWithTimeoutAsync(response.Content, 16 * 1024, requestTimeout);
                    code = ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture);
                    if (!response.IsSuccessStatusCode)
                    {
                        anyHttpFailure = true;
                    }
                }
                catch (Exception exception) when (exception is HttpRequestException or IOException || CliFailures.IsHttpTimeout(exception))
                {
                    code = "unreachable";
                    anyHttpFailure = true;
                }

                collectorResponses[code] = collectorResponses.GetValueOrDefault(code) + 1;
                if (IsCollectorStopOutcome(code))
                {
                    break;
                }
            }
        }

        if (!dryRun && managementBase is not null)
        {
            using HttpClient mgmt = new(handler ?? CliOptions.CreateDefaultHandler(managementBase), disposeHandler: handler is null)
            {
                BaseAddress = managementBase,
                Timeout = requestTimeout
            };
            if (CliOptions.ReadBearerToken("BOWER_MANAGEMENT_TOKEN", "BOWER_MANAGEMENT_TOKEN_FILE", CliOptions.MaximumManagementTokenBytes, readEnv) is { Length: > 0 } mgmtToken)
            {
                mgmt.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", mgmtToken);
            }

            string reportJson = JsonSerializer.Serialize(
                verification.OfflineReport, AirGappedBundleJsonContext.Default.SignedOfflineSiteReport);
            using StringContent content = new(reportJson, Encoding.UTF8, "application/json");
            using HttpRequestMessage post = new(HttpMethod.Post, "api/fleet/offline-import") { Content = content };
            try
            {
                using HttpResponseMessage response = await mgmt.SendAsync(post, HttpCompletionOption.ResponseHeadersRead);
                await CliOptions.DrainBestEffortWithTimeoutAsync(response.Content, 16 * 1024, requestTimeout);
                managementStatus = ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture);
                if (!response.IsSuccessStatusCode)
                {
                    anyHttpFailure = true;
                }
            }
            catch (Exception exception) when (exception is HttpRequestException or IOException || CliFailures.IsHttpTimeout(exception))
            {
                managementStatus = "unreachable";
                anyHttpFailure = true;
            }
        }

        output.WriteLine(JsonSerializer.Serialize(
            new BundleImportOutput(
                verification.Manifest.BundleId,
                verification.Manifest.BundleSequence,
                events.Count,
                dryRun,
                collectorResponses,
                managementStatus),
            CliJsonContext.Default.BundleImportOutput));
        return anyHttpFailure ? 1 : 0;
    }

    private static string ValidateMetadataOption(string? value, string optionName, string fallback)
    {
        if (value is null)
        {
            return fallback;
        }

        if (string.IsNullOrWhiteSpace(value)
            || value.Length > 128
            || CliOptions.ContainsControlCharacter(value)
            || CliOptions.ContainsUnpairedSurrogate(value))
        {
            throw new ArgumentException($"{optionName} must be 1 to 128 valid characters without control characters.");
        }

        return value;
    }

    private static bool IsCollectorStopOutcome(string code) =>
        code is "unreachable" or "401" or "403" or "429" || code.StartsWith('5');
}
