using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bower.Abstractions;
using Bower.Redaction.Detectors;
using Bower.Redaction.Detectors.Australian;
using Bower.Redaction.Detectors.Classification;
using Bower.Redaction.Detectors.Crypto;
using Bower.Redaction.Detectors.Financial;
using Bower.Redaction.Detectors.Identity;
using Bower.Redaction.Detectors.Secrets;

namespace Bower.Redaction.Privacy;

/// <summary>
/// High-performance privacy &amp; secret protection engine.
/// Operates after parse / before persistence and normalisation.
/// Deterministic: regex, checksum, structure — no AI at runtime.
/// </summary>
public sealed partial class PrivacyEngine : IEventRedactor
{
    public const int MaximumPayloadBytes = 1_048_576;

    [Flags]
    private enum DetectorGate : byte
    {
        None = 0,
        NeedsAt = 1 << 0,
        NeedsDot = 1 << 1,
        NeedsPlus = 1 << 2,
        NeedsComma = 1 << 3,
        NeedsUpper = 1 << 4,
        NeedsEq = 1 << 5,
        NeedsDigitLetter = 1 << 6,
        NeedsIbanPrefix = 1 << 7
    }

    private readonly record struct CompiledDetector(
        ISensitiveDetector Detector,
        CustomPatternDetector? Custom,
        PrivacyAction Action,
        bool IsNonRedacting,
        bool IsAlertOnly,
        bool IsStructuredNumber,
        DetectorGate RequiredFlags,
        byte MinLength,
        byte MinDigits,
        byte MinRunDigits);

    private readonly PrivacyPolicy policy;
    private readonly ISensitiveDetector[] detectors;
    private readonly CompiledDetector[] activeDetectors;
    private readonly bool hasWholeWordCustomDetectors;
    private readonly bool fieldNameEnabled;
    private readonly PrivacyAction fieldNameAction;
    private readonly IFieldNameDetector fieldNameDetector;
    private readonly PolicyApplicator applicator;

    public PrivacyEngine(
        PrivacyPolicy? policy = null,
        IEnumerable<ISensitiveDetector>? detectors = null,
        IFieldNameDetector? fieldNameDetector = null)
    {
        this.policy = policy ?? PrivacyPolicy.CreateDefault();
        applicator = new PolicyApplicator(this.policy);
        // Defaults follow the policy: built-ins plus its custom detectors, and the
        // field-name detector extended with its secret field names. Explicit detectors
        // are used as given.
        this.detectors = (detectors ?? DetectorCatalog.CreateValueDetectors(this.policy)).ToArray();
        this.fieldNameDetector = fieldNameDetector ?? DetectorCatalog.CreateFieldNameDetector(this.policy);
        fieldNameEnabled = this.policy.IsDetectorEnabled(this.fieldNameDetector.Id);
        fieldNameAction = this.policy.ResolveAction(this.fieldNameDetector.Id);

        List<CompiledDetector> compiled = new(this.detectors.Length);
        bool wholeWordCustom = false;
        foreach (ISensitiveDetector detector in this.detectors)
        {
            if (!this.policy.IsDetectorEnabled(detector.Id))
            {
                continue;
            }

            PrivacyAction action = this.policy.ResolveAction(detector.Id);
            CustomPatternDetector? custom = detector as CustomPatternDetector;
            if (custom?.RequiresWholeWord == true)
            {
                wholeWordCustom = true;
            }

            (DetectorGate requiredFlags, byte minLength, byte minDigits, byte minRunDigits) = ResolvePreconditions(detector);
            compiled.Add(new CompiledDetector(
                detector,
                custom,
                action,
                IsNonRedacting(action),
                action == PrivacyAction.AlertOnly,
                CanonicalIdentifierTokens.StructuredNumberDetectorIds.Contains(detector.Id),
                requiredFlags,
                minLength,
                minDigits,
                minRunDigits));
        }

        activeDetectors = compiled.ToArray();
        hasWholeWordCustomDetectors = wholeWordCustom;
    }

    private static (DetectorGate Flags, byte MinLength, byte MinDigits, byte MinRunDigits) ResolvePreconditions(ISensitiveDetector detector) =>
        detector switch
        {
            TfnDetector => (DetectorGate.None, 8, 8, 0),
            CrnDetector => (DetectorGate.NeedsDigitLetter, 10, 9, 0),
            MedicareDetector => (DetectorGate.None, 10, 10, 0),
            IhiDetector => (DetectorGate.None, 16, 16, 0),
            PassportDetector => (DetectorGate.None, 16, 7, 7),
            DriverLicenceDetector => (DetectorGate.None, 10, 6, 6),
            AbnDetector => (DetectorGate.None, 11, 11, 0),
            AcnDetector => (DetectorGate.None, 9, 9, 0),
            DvaDetector => (DetectorGate.None, 6, 4, 4),
            CreditCardDetector => (DetectorGate.None, 13, 13, 0),
            BsbAccountDetector => (DetectorGate.None, 11, 10, 0),
            IbanDetector => (DetectorGate.NeedsIbanPrefix, 15, 2, 2),
            SwiftBicDetector => (DetectorGate.NeedsUpper, 8, 0, 0),
            PayIdDetector => (DetectorGate.None, 7, 0, 0),
            EmailDetector => (DetectorGate.NeedsAt | DetectorGate.NeedsDot, 6, 0, 0),
            PhoneAuDetector => (DetectorGate.None, 10, 10, 8),
            PhoneInternationalDetector => (DetectorGate.NeedsPlus, 8, 7, 7),
            DateOfBirthDetector => (DetectorGate.None, 10, 4, 0),
            AddressDetector => (DetectorGate.None, 7, 1, 0),
            GpsCoordinateDetector => (DetectorGate.NeedsDot | DetectorGate.NeedsComma, 13, 10, 0),
            IpAddressDetector => (DetectorGate.NeedsDot, 7, 4, 0),
            HostnameDetector => (DetectorGate.NeedsDot, 4, 0, 0),
            UsernameDetector => (DetectorGate.None, 8, 0, 0),
            AwsSecretDetector => (DetectorGate.None, 16, 0, 0),
            AzureSecretDetector => (DetectorGate.NeedsEq, 16, 0, 0),
            EntraTokenDetector => (DetectorGate.None, 22, 0, 0),
            GcpSecretDetector => (DetectorGate.None, 6, 0, 0),
            JwtDetector => (DetectorGate.NeedsDot, 26, 0, 0),
            OAuthTokenDetector => (DetectorGate.None, 9, 0, 0),
            ApiKeyDetector => (DetectorGate.None, 12, 0, 0),
            KubernetesSecretDetector => (DetectorGate.None, 7, 0, 0),
            DockerCredentialDetector => (DetectorGate.None, 6, 0, 0),
            DatabaseCredentialDetector => (DetectorGate.None, 9, 0, 0),
            EnvironmentVariableSecretDetector => (DetectorGate.None, 7, 0, 0),
            CryptographicMaterialDetector => (DetectorGate.None, 18, 0, 0),
            SecurityMarkingDetector => (DetectorGate.None, 6, 0, 0),
            _ => (DetectorGate.None, 0, 0, 0)
        };

    private static void ComputeTextProfile(
        ReadOnlySpan<char> span,
        out DetectorGate flags,
        out int digitCount,
        out int maxRunDigits)
    {
        if (span.Length > 256)
        {
            DetectorGate wide = DetectorGate.NeedsDigitLetter | DetectorGate.NeedsIbanPrefix;
            if (span.Contains('@')) wide |= DetectorGate.NeedsAt;
            if (span.Contains('.')) wide |= DetectorGate.NeedsDot;
            if (span.Contains('+')) wide |= DetectorGate.NeedsPlus;
            if (span.Contains(',')) wide |= DetectorGate.NeedsComma;
            if (span.ContainsAnyInRange('A', 'Z')) wide |= DetectorGate.NeedsUpper;
            if (span.Contains('=')) wide |= DetectorGate.NeedsEq;
            flags = wide;
            bool hasDigit = span.ContainsAnyInRange('0', '9') || span.ContainsAnyExceptInRange('\0', '\u007F');
            digitCount = hasDigit ? 16 : 0;
            maxRunDigits = hasDigit ? 16 : 0;
            return;
        }

        DetectorGate mask = DetectorGate.None;
        int digits = 0;
        int runDigits = 0;
        int bestRun = 0;
        int prevKind = 0; // 1 = letter, 2 = digit
        int letterRun = 0;
        int postLetterDigits = 0;
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if ((uint)(c - '0') <= 9u || (c > '\u007F' && char.IsDigit(c)))
            {
                if (digits < 16)
                {
                    digits++;
                }

                if (++runDigits > bestRun)
                {
                    bestRun = runDigits;
                }

                if (letterRun >= 2)
                {
                    if (++postLetterDigits >= 2)
                    {
                        mask |= DetectorGate.NeedsIbanPrefix;
                    }
                }
                else
                {
                    letterRun = 0;
                    postLetterDigits = 0;
                }

                prevKind = 2;
            }
            else if ((uint)(c - 'A') <= 25u || (uint)(c - 'a') <= 25u)
            {
                if (c <= 'Z')
                {
                    mask |= DetectorGate.NeedsUpper;
                }

                if (prevKind == 2)
                {
                    mask |= DetectorGate.NeedsDigitLetter;
                }

                runDigits = 0;
                letterRun = prevKind == 1 ? letterRun + 1 : 1;
                postLetterDigits = 0;
                prevKind = 1;
            }
            else
            {
                if (c != '-' && !char.IsWhiteSpace(c))
                {
                    runDigits = 0;
                    switch (c)
                    {
                        case '@': mask |= DetectorGate.NeedsAt; break;
                        case '.': mask |= DetectorGate.NeedsDot; break;
                        case '+': mask |= DetectorGate.NeedsPlus; break;
                        case ',': mask |= DetectorGate.NeedsComma; break;
                        case '=': mask |= DetectorGate.NeedsEq; break;
                    }
                }

                letterRun = 0;
                postLetterDigits = 0;
                prevKind = 0;
            }
        }

        flags = mask;
        digitCount = digits;
        maxRunDigits = bestRun > 16 ? 16 : bestRun;
    }

    public PrivacyPolicy Policy => policy;

    public IReadOnlyList<ISensitiveDetector> Detectors => detectors;

    public RedactionResult Redact(string json) => RedactJson(json).ToRedactionResult();

    public RedactionResult Redact(string json, RedactionContext context) =>
        RedactJson(json, context).ToRedactionResult();

    /// <summary>
    /// Detector ids that warrant a first-class SOC security event when observed.
    /// High-risk regulated AU identifiers, secrets and crypto — not routine email mask noise.
    /// </summary>
    public static bool IsSecurityEventWorthy(string detectorId)
    {
        if (string.IsNullOrEmpty(detectorId))
        {
            return false;
        }

        // SubKind suffixes appear as "secret.api-key:OpenAI" in metadata Detected list.
        string root = detectorId;
        int colon = detectorId.IndexOf(':', StringComparison.Ordinal);
        if (colon > 0)
        {
            root = detectorId[..colon];
        }

        return root is DetectorIds.FieldNameSecret
            or DetectorIds.Tfn
            or DetectorIds.Crn
            or DetectorIds.Medicare
            or DetectorIds.Ihi
            or DetectorIds.Passport
            or DetectorIds.DriverLicence
            or DetectorIds.Dva
            or DetectorIds.CreditCard
            or DetectorIds.BsbAccount
            or DetectorIds.Iban
            or DetectorIds.PayId
            or DetectorIds.Aws
            or DetectorIds.Azure
            or DetectorIds.Entra
            or DetectorIds.Gcp
            or DetectorIds.Jwt
            or DetectorIds.OAuth
            or DetectorIds.ApiKey
            or DetectorIds.Kubernetes
            or DetectorIds.Docker
            or DetectorIds.Database
            or DetectorIds.EnvVar
            or DetectorIds.CryptoMaterial
            or DetectorIds.SecurityMarking;
    }

    public PrivacyScanResult RedactJson(string json) => RedactJson(json, RedactionContext.None);

    /// <summary>
    /// As <see cref="RedactJson(string)"/>, but the Bower-generated values described by
    /// <paramref name="context"/> skip value detectors (see <see cref="RedactionContext"/>).
    /// Field rules and length limits still apply; a malformed event id exempts nothing.
    /// </summary>
    public PrivacyScanResult RedactJson(string json, RedactionContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (string.IsNullOrWhiteSpace(json))
        {
            return PrivacyScanResult.Fail("empty-payload", RedactionFailureOrigin.InvalidInput);
        }

        if (Encoding.UTF8.GetByteCount(json) > MaximumPayloadBytes)
        {
            return PrivacyScanResult.Fail("payload-too-large", RedactionFailureOrigin.InvalidInput);
        }

        // Zero-DOM fast path for clean JSON when no field rules are configured: validate
        // structure, duplicate keys, field names, URLs, value detectors and length limits via
        // Utf8JsonReader and write exact compact JSON via Utf8JsonWriter. If any redaction,
        // mutation, or "change" field is needed, fall through cleanly to the full JsonNode
        // rewrite path with zero behavior change.
        if (policy.FieldRules.Count == 0 && json.Length <= 32_768)
        {
            try
            {
                if (TryFastCleanJson(json, context, out string? fastResult))
                {
                    return new PrivacyScanResult(
                        true,
                        fastResult,
                        [],
                        PrivacyMetadata.Empty,
                        [],
                        [],
                        null);
                }
            }
            catch (InvalidPrivacyInputException)
            {
                return PrivacyScanResult.Fail("redaction-failed", RedactionFailureOrigin.InvalidInput);
            }
            catch (Exception)
            {
                return PrivacyScanResult.Fail("redaction-failed", RedactionFailureOrigin.Operational);
            }
        }

        JsonNode? root;
        try
        {
            // Eagerly decode every string and property name before JsonNode parsing so escaped
            // unpaired UTF-16 surrogates (\uD800) fail closed as invalid-json (InvalidInput)
            // instead of throwing InvalidOperationException mid-walk as an Operational failure.
            ValidateUtf16JsonStrings(json);
            root = JsonNode.Parse(
                json,
                documentOptions: new JsonDocumentOptions
                {
                    AllowDuplicateProperties = false,
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 32
                });
        }
        catch (JsonException)
        {
            return IsSyntacticallyValidWithDuplicates(json)
                ? PrivacyScanResult.Fail("redaction-failed", RedactionFailureOrigin.InvalidInput)
                : PrivacyScanResult.Fail("invalid-json", RedactionFailureOrigin.InvalidInput);
        }
        catch (Exception exception) when (exception is InvalidOperationException or EncoderFallbackException
            || (exception is ArgumentException && exception.InnerException is EncoderFallbackException))
        {
            return PrivacyScanResult.Fail("invalid-json", RedactionFailureOrigin.InvalidInput);
        }
        catch (Exception)
        {
            return PrivacyScanResult.Fail("redaction-failed", RedactionFailureOrigin.Operational);
        }
        try
        {
            if (root is not JsonObject rootObject)
            {
                return PrivacyScanResult.Fail("root-must-be-object", RedactionFailureOrigin.InvalidInput);
            }

            List<AppliedFinding> findings = [];
            try { SanitizeChange(rootObject, findings); }
            catch (ArgumentException) { throw new InvalidPrivacyInputException(); }
            Generated generated = new(
                GeneratedEventIds.IsWellFormed(context.GeneratedEventId) ? context.GeneratedEventId : null);
            WalkObject(rootObject, "$", findings, new CustomScanBudget(), generated, root: true);
            ApplyFieldRules(rootObject, findings);
            EnforceFieldLength(rootObject, "$", findings);

            PrivacyMetadata metadata;
            IReadOnlyList<string> removed;
            IReadOnlyList<string> masked;
            if (findings.Count == 0)
            {
                metadata = PrivacyMetadata.Empty;
                removed = [];
                masked = [];
            }
            else
            {
                metadata = BuildMetadata(findings);
                if (policy.EmitMetadata && metadata.HasFindings)
                {
                    rootObject["privacy"] = MetadataToNode(metadata);
                }

                HashSet<string>? removedSet = null;
                List<string>? removedList = null;
                HashSet<string>? maskedSet = null;
                List<string>? maskedList = null;
                foreach (AppliedFinding f in findings)
                {
                    if (f.Action is PrivacyAction.Remove)
                    {
                        removedSet ??= new HashSet<string>(StringComparer.Ordinal);
                        if (removedSet.Add(f.Path))
                        {
                            (removedList ??= []).Add(f.Path);
                        }
                    }
                    else if (f.Action is PrivacyAction.Mask or PrivacyAction.Sha256
                        or PrivacyAction.Hmac or PrivacyAction.Encrypt or PrivacyAction.Replace
                        or PrivacyAction.Truncate)
                    {
                        maskedSet ??= new HashSet<string>(StringComparer.Ordinal);
                        if (maskedSet.Add(f.Path))
                        {
                            (maskedList ??= []).Add(f.Path);
                        }
                    }
                }

                removed = (IReadOnlyList<string>?)removedList ?? [];
                masked = (IReadOnlyList<string>?)maskedList ?? [];
            }

            string redacted = rootObject.ToJsonString();
            if (Encoding.UTF8.GetByteCount(redacted) > MaximumPayloadBytes)
            {
                return PrivacyScanResult.Fail("redacted-payload-too-large", RedactionFailureOrigin.InvalidInput);
            }

            return new PrivacyScanResult(
                true,
                redacted,
                findings,
                metadata,
                removed,
                masked,
                null);
        }
        catch (InvalidPrivacyInputException)
        {
            return PrivacyScanResult.Fail("redaction-failed", RedactionFailureOrigin.InvalidInput);
        }
        catch (Exception)
        {
            // Detector timeouts, malformed structures (for example duplicate keys) and any
            // other failure are security failures: the payload must be quarantined, never
            // persisted, and the caller must never see an exception instead of a verdict.
            return PrivacyScanResult.Fail("redaction-failed", RedactionFailureOrigin.Operational);
        }
    }

    /// <summary>Scan and sanitise a raw text payload (syslog, CSV cell, etc.).</summary>
    public PrivacyTextResult RedactText(string text)
    {
        if (text is null)
        {
            return new PrivacyTextResult(false, null, [], PrivacyMetadata.Empty, "empty-payload");
        }

        if (Encoding.UTF8.GetByteCount(text) > MaximumPayloadBytes)
        {
            return new PrivacyTextResult(false, null, [], PrivacyMetadata.Empty, "payload-too-large");
        }

        try
        {
            List<AppliedFinding> findings = [];
            string redacted = ApplyDetectorsToValue(text, "$", findings, new CustomScanBudget());
            PrivacyMetadata metadata = BuildMetadata(findings);
            return new PrivacyTextResult(true, redacted, findings, metadata, null);
        }
        catch (Exception)
        {
            // Same contract as RedactJson: quarantine, never throw or return the original.
            return new PrivacyTextResult(false, null, [], PrivacyMetadata.Empty, "redaction-failed");
        }
    }

    private void WalkObject(
        JsonObject value,
        string parentPath,
        List<AppliedFinding> findings,
        CustomScanBudget budget,
        Generated generated,
        bool root = false)
    {
        int redactedKeyIndex = 0;
        string keyPath = $"{parentPath}.[key]";
        KeyValuePair<string, JsonNode?>[] properties;
        try { properties = value.ToArray(); }
        catch (ArgumentException) { throw new InvalidPrivacyInputException(); }
        foreach ((string originalName, JsonNode? originalChild) in properties)
        {
            string propertyName = originalName;
            JsonNode? child = originalChild;
            string normalized = NormalizeFieldName(propertyName);

            if (fieldNameEnabled &&
                fieldNameDetector.MatchesFieldName(normalized))
            {
                PrivacyAction action = fieldNameAction;
                findings.Add(new AppliedFinding(
                    fieldNameDetector.Id,
                    fieldNameDetector.Category,
                    $"{parentPath}.{propertyName}",
                    action,
                    Validated: true,
                    SubKind: null));

                if (action is not (PrivacyAction.Allow or PrivacyAction.AlertOnly))
                {
                    value.Remove(propertyName);
                    continue;
                }
            }

            // Property names are attacker-controlled too: scan them with value detectors and
            // rename the property when a key carries sensitive data. Always normalise unpaired
            // surrogates before comparing so distinct escaped lone surrogates cannot serialise
            // as duplicate U+FFFD keys even when no detector matched them.
            string redactedName = ReplaceUnpairedSurrogates(ApplyDetectorsToValue(
                propertyName,
                keyPath,
                findings,
                budget));
            if (!string.Equals(redactedName, propertyName, StringComparison.Ordinal))
            {
                value.Remove(propertyName);
                do
                {
                    redactedName = string.IsNullOrEmpty(redactedName) || value.ContainsKey(redactedName)
                        ? $"redacted-key-{++redactedKeyIndex}"
                        : redactedName;
                }
                while (value.ContainsKey(redactedName));

                value[redactedName] = child;
                propertyName = redactedName;
            }

            string path = $"{parentPath}.{propertyName}";
            if (root && generated.EventId is { } id && IsGeneratedIdentity(propertyName, child, id))
            {
                continue;
            }

            if (child is JsonValue jsonValue && TryGetScannableText(jsonValue, out string? text))
            {
                string redacted = ApplyDetectorsToValue(text, path, findings, budget);
                if (!string.Equals(redacted, text, StringComparison.Ordinal))
                {
                    value[propertyName] = redacted;
                }

                continue;
            }

            if (child is JsonObject childObject)
            {
                WalkObject(childObject, path, findings, budget, generated);
            }
            else if (child is JsonArray array)
            {
                WalkArray(array, path, findings, budget, generated);
            }
        }
    }

    /// <summary>The validated <see cref="RedactionContext"/> of one scan.</summary>
    private readonly record struct Generated(string? EventId);

    /// <summary>Only exact string values of the two root identity fields; never nested values.</summary>
    private static bool IsGeneratedIdentity(string propertyName, JsonNode? child, string generatedEventId) =>
        propertyName is "eventId" or "eventOriginalId"
        && child is JsonValue value
        && value.GetValueKind() == JsonValueKind.String
        && string.Equals(value.GetValue<string>(), generatedEventId, StringComparison.Ordinal);

    private void WalkArray(JsonArray array, string path, List<AppliedFinding> findings, CustomScanBudget budget, Generated generated)
    {
        RedactSplitIdentifiers(array, path, findings);
        for (int index = 0; index < array.Count; index++)
        {
            string itemPath = $"{path}[{index}]";
            if (array[index] is JsonObject nested)
            {
                WalkObject(nested, itemPath, findings, budget, generated);
            }
            else if (array[index] is JsonArray nestedArray)
            {
                WalkArray(nestedArray, itemPath, findings, budget, generated);
            }
            else if (array[index] is JsonValue arrayValue &&
                     TryGetScannableText(arrayValue, out string? arrayText))
            {
                string redacted = ApplyDetectorsToValue(arrayText, itemPath, findings, budget);
                if (!string.Equals(redacted, arrayText, StringComparison.Ordinal))
                {
                    array[index] = redacted;
                }
            }
        }
    }

    /// <summary>Longest array element taking part in split-identifier correlation.</summary>
    internal const int MaximumSplitElementLength = 8;

    /// <summary>
    /// A card number split across consecutive string elements (["4111", "1111", "1111", "1111"])
    /// is the same card number. Runs of short digit-only strings are joined with
    /// <see cref="DigitGroupScanner.ElementSeparator"/> and scanned by the card detector, which
    /// then demands an exact printed layout (4-4-4-4 and the like) plus Luhn and a network
    /// prefix; every element of a match takes the card action. Only cards: numeric arrays (status
    /// codes, ports) and three-digit groups would pass the shorter identifier checksums by chance.
    /// Each element joins one run and each run is scanned once, so the work is linear.
    /// </summary>
    private void RedactSplitIdentifiers(JsonArray array, string path, List<AppliedFinding> findings)
    {
        int index = 0;
        while (index < array.Count)
        {
            if (!IsSplitElement(array[index], out _))
            {
                index++;
                continue;
            }

            int first = index;
            StringBuilder joined = new();
            List<int> starts = [];
            while (index < array.Count && IsSplitElement(array[index], out string? element))
            {
                if (joined.Length > 0)
                {
                    joined.Append(DigitGroupScanner.ElementSeparator);
                }

                starts.Add(joined.Length);
                joined.Append(element);
                index++;
            }

            if (index - first > 1)
            {
                RedactSplitRun(array, path, findings, first, joined.ToString(), starts);
            }
        }
    }

    private void RedactSplitRun(JsonArray array, string path, List<AppliedFinding> findings, int first, string joined, List<int> starts)
    {
        List<DetectionMatch> matches = [];
        foreach (ISensitiveDetector detector in detectors)
        {
            if (detector is CreditCardDetector && policy.IsDetectorEnabled(detector.Id))
            {
                detector.Detect(joined, path, matches);
            }
        }

        foreach (DetectionMatch match in matches)
        {
            int startElement = starts.BinarySearch(match.Start);
            if (startElement < 0)
            {
                continue;
            }

            int endElement = startElement;
            while (endElement + 1 < starts.Count && starts[endElement + 1] < match.End)
            {
                endElement++;
            }

            if (endElement == startElement)
            {
                // Within one element: the per-element scan handles it.
                continue;
            }

            PrivacyAction action = policy.ResolveAction(match.DetectorId);
            for (int element = startElement; element <= endElement; element++)
            {
                string itemPath = $"{path}[{first + element}]";
                findings.Add(new AppliedFinding(match.DetectorId, match.Category, itemPath, action, match.Validated, match.SubKind));
                if (action is PrivacyAction.Allow or PrivacyAction.AlertOnly
                    || array[first + element] is not JsonValue value
                    || !TryGetScannableText(value, out string? text))
                {
                    continue;
                }

                array[first + element] = applicator.ApplyToValue(text, action) ?? string.Empty;
            }
        }
    }

    private static bool IsSplitElement(JsonNode? node, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? digits)
    {
        digits = null;
        if (node is not JsonValue value || value.GetValueKind() != JsonValueKind.String
            || value.GetValue<string>() is not { } text
            || !IsSplitElementText(text))
        {
            return false;
        }

        digits = text;
        return true;
    }

    private static bool IsSplitElementText(string text)
    {
        if (text.Length is 0 or > MaximumSplitElementLength)
        {
            return false;
        }

        foreach (char character in text)
        {
            if (!char.IsDigit(character))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Strings are scanned as-is; numbers are scanned by their exact JSON text so card
    /// numbers, TFNs and account numbers sent as numbers cannot bypass detectors. Structured
    /// number detectors read digits next to a letter, so the exponent form (123456782e0) is
    /// found too. A redacted number becomes a string.
    /// </summary>
    private static bool TryGetScannableText(
        JsonValue value,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? text)
    {
        switch (value.GetValueKind())
        {
            case JsonValueKind.String:
                text = value.GetValue<string>();
                return true;
            case JsonValueKind.Number:
                text = value.ToJsonString();
                return true;
            default:
                text = null;
                return false;
        }
    }

    private void ApplyFieldRules(JsonObject root, List<AppliedFinding> findings)
    {
        foreach (PrivacyFieldRule rule in policy.FieldRules)
        {
            ApplyFieldRule(root, rule, 0, "$", findings);
        }
    }

    private void ApplyFieldRule(
        JsonObject node,
        PrivacyFieldRule rule,
        int depth,
        string path,
        List<AppliedFinding> findings)
    {
        string segment = rule.Segments[depth];
        IEnumerable<string> names = segment == "*"
            ? node.Select(property => property.Key).ToArray()
            : node.ContainsKey(segment) ? [segment] : [];
        foreach (string name in names)
        {
            string childPath = $"{path}.{name}";
            JsonNode? child = node[name];
            if (depth < rule.Segments.Length - 1)
            {
                if (child is JsonObject nested)
                {
                    ApplyFieldRule(nested, rule, depth + 1, childPath, findings);
                }
                else if (child is JsonArray nestedArray)
                {
                    ApplyFieldRuleToArray(nestedArray, rule, depth + 1, childPath, findings);
                }

                continue;
            }

            if (rule.Action == PrivacyAction.Remove)
            {
                node.Remove(name);
                findings.Add(new AppliedFinding(
                    DetectorIds.FieldRule,
                    DetectorCategories.FieldName,
                    childPath,
                    rule.Action,
                    Validated: true,
                    SubKind: null));
                continue;
            }

            if (child is not JsonValue value || !TryGetScannableText(value, out string? text))
            {
                if (IsNonRedacting(rule.Action))
                {
                    findings.Add(new AppliedFinding(
                        DetectorIds.FieldRule,
                        DetectorCategories.FieldName,
                        childPath,
                        rule.Action,
                        Validated: true,
                        SubKind: null));
                }

                continue;
            }

            string? replaced = applicator.ApplyToValue(text, rule.Action, rule.MaxLength);
            if (replaced is null)
            {
                node.Remove(name);
            }
            else if (!string.Equals(replaced, text, StringComparison.Ordinal))
            {
                node[name] = replaced;
            }

            findings.Add(new AppliedFinding(
                DetectorIds.FieldRule,
                DetectorCategories.FieldName,
                childPath,
                rule.Action,
                Validated: true,
                SubKind: null));
        }
    }

    private void ApplyFieldRuleToArray(
        JsonArray array,
        PrivacyFieldRule rule,
        int depth,
        string path,
        List<AppliedFinding> findings)
    {
        for (int index = 0; index < array.Count; index++)
        {
            string itemPath = $"{path}[{index}]";
            if (array[index] is JsonObject nested)
            {
                ApplyFieldRule(nested, rule, depth, itemPath, findings);
            }
            else if (array[index] is JsonArray nestedArray)
            {
                ApplyFieldRuleToArray(nestedArray, rule, depth, itemPath, findings);
            }
        }
    }

    private void EnforceFieldLength(JsonNode? node, string path, List<AppliedFinding> findings)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach ((string name, JsonNode? child) in obj.ToArray())
                {
                    if (child is JsonValue value
                        && value.GetValueKind() == JsonValueKind.String
                        && value.GetValue<string>() is { } text
                        && text.Length > policy.MaximumFieldLength)
                    {
                        obj[name] = PolicyApplicator.Truncate(text, policy.MaximumFieldLength);
                        findings.Add(new AppliedFinding(
                            DetectorIds.FieldLength, DetectorCategories.FieldName, $"{path}.{name}",
                            PrivacyAction.Truncate, Validated: true, SubKind: null));
                    }
                    else
                    {
                        EnforceFieldLength(child, $"{path}.{name}", findings);
                    }
                }

                break;
            case JsonArray array:
                for (int index = 0; index < array.Count; index++)
                {
                    if (array[index] is JsonValue value
                        && value.GetValueKind() == JsonValueKind.String
                        && value.GetValue<string>() is { } text
                        && text.Length > policy.MaximumFieldLength)
                    {
                        array[index] = PolicyApplicator.Truncate(text, policy.MaximumFieldLength);
                        findings.Add(new AppliedFinding(
                            DetectorIds.FieldLength, DetectorCategories.FieldName, $"{path}[{index}]",
                            PrivacyAction.Truncate, Validated: true, SubKind: null));
                    }
                    else
                    {
                        EnforceFieldLength(array[index], $"{path}[{index}]", findings);
                    }
                }

                break;
        }
    }

    private string ApplyDetectorsToValue(string text, string path, List<AppliedFinding> findings, CustomScanBudget budget)
    {
        string safeUrl = SafeUrl(text, path);
        if (!string.Equals(text, safeUrl, StringComparison.Ordinal))
        {
            findings.Add(new AppliedFinding(
                DetectorIds.FieldNameSecret, DetectorCategories.FieldName, path,
                PrivacyAction.Replace, Validated: true, SubKind: null));
            text = safeUrl;
        }

        List<DetectionMatch>? matches = null;
        List<DetectionMatch>? observed = null;
        ReadOnlySpan<char> span = text.AsSpan();
        ComputeTextProfile(span, out DetectorGate flags, out int digitCount, out int maxRunDigits);

        char[]? rentedWrap = null;
        int wrappedLen = 0;
        ReadOnlySpan<char> wrappedSpan = default;
        if (hasWholeWordCustomDetectors && span.Length > 0 && span.Length <= CustomPatternDetector.MaximumScannedLength)
        {
            wrappedLen = span.Length + 2;
            rentedWrap = ArrayPool<char>.Shared.Rent(wrappedLen);
        }

        try
        {
            if (rentedWrap is not null)
            {
                Span<char> targetWrap = rentedWrap.AsSpan(0, wrappedLen);
                targetWrap[0] = CustomPatternTranslator.WholeWordSentinel;
                span.CopyTo(targetWrap[1..]);
                targetWrap[span.Length + 1] = CustomPatternTranslator.WholeWordSentinel;
                wrappedSpan = targetWrap;
            }

            foreach (CompiledDetector entry in activeDetectors)
            {
                if (span.Length < entry.MinLength
                    || digitCount < entry.MinDigits
                    || maxRunDigits < entry.MinRunDigits
                    || (flags & entry.RequiredFlags) != entry.RequiredFlags)
                {
                    continue;
                }

                if (entry.Custom is { } custom)
                {
                    List<DetectionMatch> target = entry.IsNonRedacting
                        ? observed ??= []
                        : matches ??= [];
                    budget.Scan(custom, span, wrappedSpan, target);
                    continue;
                }

                List<DetectionMatch> detectorTarget = entry.IsAlertOnly
                    ? observed ??= []
                    : matches ??= [];
                int before = detectorTarget.Count;
                entry.Detector.Detect(span, path, detectorTarget);
                if (detectorTarget.Count > before && entry.IsStructuredNumber)
                {
                    CanonicalIdentifierTokens.RemoveContainedLocal(span, detectorTarget, before);
                }
            }
        }
        finally
        {
            if (rentedWrap is not null)
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(rentedWrap.AsSpan(0, wrappedLen)));
                ArrayPool<char>.Shared.Return(rentedWrap);
            }
        }

        string result = matches is null || matches.Count == 0 ? text : ApplySelected(text, path, matches, findings);
        if (observed is not null)
        {
            foreach (DetectionMatch match in observed)
            {
                findings.Add(new AppliedFinding(
                    match.DetectorId,
                    match.Category,
                    path,
                    policy.ResolveAction(match.DetectorId),
                    match.Validated,
                    match.SubKind));
            }
        }

        return result;
    }

    private static bool IsNonRedacting(PrivacyAction action) => action is PrivacyAction.Allow or PrivacyAction.AlertOnly;

    private string ApplySelected(string text, string path, List<DetectionMatch> matches, List<AppliedFinding> findings)
    {
        // Reject zero-length spans in-place before overlap resolution.
        int validCount = 0;
        for (int i = 0; i < matches.Count; i++)
        {
            if (matches[i].Length > 0)
            {
                matches[validCount++] = matches[i];
            }
        }

        if (validCount == 0)
        {
            return text;
        }

        if (validCount < matches.Count)
        {
            matches.RemoveRange(validCount, matches.Count - validCount);
        }

        List<DetectionMatch> selected;
        if (matches.Count == 1)
        {
            return ApplyInOnePassAscending(text, path, matches, findings);
        }
        else if (IsAlreadySortedAndDisjoint(matches))
        {
            // Fast O(n) path: matches from single-pass detectors (e.g. dense emails/licences/TFNs)
            // are already sorted ascending by Start and strictly non-overlapping.
            return ApplyInOnePassAscending(text, path, matches, findings);
        }
        else
        {
            // Resolve redaction priority once per match (O(n)) instead of O(n log n) inside Sort.
            int count = matches.Count;
            (DetectionMatch Match, byte Priority)[] prioritized = new (DetectionMatch, byte)[count];
            string? cachedId = null;
            byte cachedPriority = 0;
            for (int i = 0; i < count; i++)
            {
                DetectionMatch m = matches[i];
                if (!ReferenceEquals(m.DetectorId, cachedId))
                {
                    cachedId = m.DetectorId;
                    cachedPriority = IsNonRedacting(policy.ResolveAction(m.DetectorId)) ? (byte)1 : (byte)0;
                }

                prioritized[i] = (m, cachedPriority);
            }

            Array.Sort(prioritized, static (a, b) =>
            {
                int c = a.Priority.CompareTo(b.Priority);
                if (c != 0)
                {
                    return c;
                }

                c = b.Match.Length.CompareTo(a.Match.Length);
                return c != 0 ? c : a.Match.Start.CompareTo(b.Match.Start);
            });

            selected = SelectNonOverlapping(prioritized);
            selected.Sort(static (a, b) =>
            {
                int byStart = a.Start.CompareTo(b.Start);
                return byStart != 0 ? byStart : a.End.CompareTo(b.End);
            });
        }

        return ApplyInOnePassAscending(text, path, selected, findings);
    }

    private static bool IsAlreadySortedAndDisjoint(List<DetectionMatch> matches)
    {
        int prevEnd = matches[0].End;
        for (int i = 1; i < matches.Count; i++)
        {
            if (matches[i].Start < prevEnd)
            {
                return false;
            }

            prevEnd = matches[i].End;
        }

        return true;
    }

    /// <summary>
    /// Greedy selection in candidate order: a candidate is kept unless it overlaps an
    /// already kept span. Kept spans never overlap each other, so ordered by (Start, End)
    /// their ends never decrease and only the last kept span starting before the
    /// candidate's end can overlap it. A chunked sorted interval list (max 256 spans per
    /// block) keeps both binary search and insertion sub-linear for values carrying tens of
    /// thousands of overlapping matches.
    /// </summary>
    private static List<DetectionMatch> SelectNonOverlapping((DetectionMatch Match, byte Priority)[] ordered)
    {
        List<DetectionMatch> selected = new(Math.Min(ordered.Length, 256));
        if (ordered.Length == 1)
        {
            selected.Add(ordered[0].Match);
            return selected;
        }

        const int BlockSplitThreshold = 256;
        const int BlockHalf = BlockSplitThreshold / 2;
        List<List<(int Start, int End)>> blocks = [];

        for (int idx = 0; idx < ordered.Length; idx++)
        {
            DetectionMatch candidate = ordered[idx].Match;
            int candStart = candidate.Start;
            int candEnd = candidate.End;

            if (blocks.Count == 0)
            {
                blocks.Add(new List<(int, int)>(16) { (candStart, candEnd) });
                selected.Add(candidate);
                continue;
            }

            // Find the largest block index b whose first span starts before candEnd.
            int lowB = 0;
            int highB = blocks.Count;
            while (lowB < highB)
            {
                int midB = lowB + ((highB - lowB) >> 1);
                if (blocks[midB][0].Start < candEnd)
                {
                    lowB = midB + 1;
                }
                else
                {
                    highB = midB;
                }
            }

            if (lowB == 0)
            {
                // Every kept span starts at or after candEnd -> no overlap; prepend to block 0.
                List<(int Start, int End)> first = blocks[0];
                first.Insert(0, (candStart, candEnd));
                if (first.Count > BlockSplitThreshold)
                {
                    SplitBlock(blocks, 0, first, BlockHalf);
                }

                selected.Add(candidate);
                continue;
            }

            int b = lowB - 1;
            List<(int Start, int End)> block = blocks[b];
            int low = 0;
            int high = block.Count;
            while (low < high)
            {
                int mid = low + ((high - low) >> 1);
                if (block[mid].Start < candEnd)
                {
                    low = mid + 1;
                }
                else
                {
                    high = mid;
                }
            }

            // low >= 1 because block[0].Start < candEnd; block[low - 1] is the rightmost kept
            // span starting before candEnd, and thus the only span that can overlap candidate.
            if (candStart < block[low - 1].End)
            {
                continue;
            }

            block.Insert(low, (candStart, candEnd));
            if (block.Count > BlockSplitThreshold)
            {
                SplitBlock(blocks, b, block, BlockHalf);
            }

            selected.Add(candidate);
        }

        return selected;
    }

    private static void SplitBlock(
        List<List<(int Start, int End)>> blocks,
        int index,
        List<(int Start, int End)> block,
        int half)
    {
        int rightCount = block.Count - half;
        List<(int Start, int End)> right = new(rightCount);
        for (int i = half; i < block.Count; i++)
        {
            right.Add(block[i]);
        }

        block.RemoveRange(half, rightCount);
        blocks.Insert(index + 1, right);
    }

    /// <summary>
    /// Spans are non-empty, disjoint, and sorted ascending by Start, so a single forward pass
    /// builds the redacted string once with zero Substring allocations and cached action lookups.
    /// </summary>
    private string ApplyInOnePassAscending(
        string text,
        string path,
        List<DetectionMatch> selected,
        List<AppliedFinding> findings)
    {
        bool changed = false;
        int firstRedactedIndex = -1;
        string? cachedId = null;
        PrivacyAction cachedAction = default;
        for (int index = 0; index < selected.Count; index++)
        {
            DetectionMatch match = selected[index];
            PrivacyAction action;
            if (ReferenceEquals(match.DetectorId, cachedId))
            {
                action = cachedAction;
            }
            else
            {
                cachedId = match.DetectorId;
                cachedAction = action = policy.ResolveAction(match.DetectorId);
            }

            findings.Add(new AppliedFinding(
                match.DetectorId,
                match.Category,
                path,
                action,
                match.Validated,
                match.SubKind));

            if (action is not (PrivacyAction.Allow or PrivacyAction.AlertOnly))
            {
                changed = true;
                if (firstRedactedIndex < 0)
                {
                    firstRedactedIndex = index;
                }
            }
        }

        if (!changed)
        {
            return text;
        }

        StringBuilder builder = new(text.Length);
        int position = 0;
        ReadOnlySpan<char> textSpan = text.AsSpan();
        cachedId = null;
        for (int index = firstRedactedIndex; index < selected.Count; index++)
        {
            DetectionMatch match = selected[index];
            PrivacyAction action;
            if (ReferenceEquals(match.DetectorId, cachedId))
            {
                action = cachedAction;
            }
            else
            {
                cachedId = match.DetectorId;
                cachedAction = action = policy.ResolveAction(match.DetectorId);
            }

            if (action is PrivacyAction.Allow or PrivacyAction.AlertOnly)
            {
                continue;
            }

            builder.Append(textSpan.Slice(position, match.Start - position));
            applicator.AppendApplied(builder, textSpan.Slice(match.Start, match.Length), match.DetectorId, action);
            position = match.End;
        }

        builder.Append(textSpan[position..]);
        return builder.ToString();
    }

    private bool TryFastCleanJson(string json, RedactionContext context, out string? result)
    {
        result = null;
        // Delegate surrogate-bearing inputs to JsonNode.Parse so valid pairs and unpaired
        // UTF-16 surrogates behave identically across fast and slow paths.
        if (json.AsSpan().ContainsAnyInRange('\uD800', '\uDFFF'))
        {
            return false;
        }

        int byteCount = Encoding.UTF8.GetByteCount(json);
        byte[]? rented = byteCount <= 4_096 ? null : ArrayPool<byte>.Shared.Rent(byteCount);
        Span<byte> utf8 = rented is null ? stackalloc byte[4_096] : rented;
        ArrayBufferWriter<byte>? outputBuffer = null;
        bool succeeded = false;
        try
        {
            int written = Encoding.UTF8.GetBytes(json, utf8);
            Utf8JsonReader reader = new(
                utf8[..written],
                new JsonReaderOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 32
                });

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            string? generatedId = GeneratedEventIds.IsWellFormed(context.GeneratedEventId)
                ? context.GeneratedEventId
                : null;
            CustomScanBudget budget = new();
            List<DetectionMatch> probe = new(4);
            Stack<HashSet<string>> seenKeys = new(8);
            seenKeys.Push(new HashSet<string>(StringComparer.Ordinal));
            Stack<string> propStack = new(8);
            string currentProp = string.Empty;
            int arrayDepth = 0;
            int consecutiveSplitElements = 0;

            outputBuffer = new ArrayBufferWriter<byte>(written);
            using Utf8JsonWriter writer = new(outputBuffer);
            writer.WriteStartObject();

            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.PropertyName:
                        consecutiveSplitElements = 0;
                        try
                        {
                            currentProp = reader.GetString()!;
                        }
                        catch (InvalidOperationException)
                        {
                            return false;
                        }
                        if (!seenKeys.Peek().Add(currentProp))
                        {
                            return false;
                        }

                        if (seenKeys.Count == 1 && string.Equals(currentProp, "change", StringComparison.Ordinal))
                        {
                            return false;
                        }

                        if (currentProp.AsSpan().ContainsAnyInRange('\uD800', '\uDFFF'))
                        {
                            return false;
                        }

                        if (fieldNameEnabled && fieldNameDetector.MatchesFieldName(NormalizeFieldName(currentProp)))
                        {
                            return false;
                        }

                        if (HasAnyDetectorMatch(currentProp, "$", budget, probe))
                        {
                            return false;
                        }

                        writer.WritePropertyName(currentProp);
                        break;

                    case JsonTokenType.StartObject:
                        consecutiveSplitElements = 0;
                        seenKeys.Push(new HashSet<string>(StringComparer.Ordinal));
                        propStack.Push(currentProp);
                        currentProp = string.Empty;
                        writer.WriteStartObject();
                        break;

                    case JsonTokenType.EndObject:
                        consecutiveSplitElements = 0;
                        seenKeys.Pop();
                        currentProp = propStack.Count > 0 ? propStack.Pop() : string.Empty;
                        writer.WriteEndObject();
                        break;

                    case JsonTokenType.StartArray:
                        consecutiveSplitElements = 0;
                        arrayDepth++;
                        writer.WriteStartArray();
                        break;

                    case JsonTokenType.EndArray:
                        consecutiveSplitElements = 0;
                        arrayDepth--;
                        writer.WriteEndArray();
                        break;

                    case JsonTokenType.String:
                        {
                            string text;
                            try
                            {
                                text = reader.GetString()!;
                            }
                            catch (InvalidOperationException)
                            {
                                return false;
                            }
                            if (text.Length > policy.MaximumFieldLength
                                || text.AsSpan().ContainsAnyInRange('\uD800', '\uDFFF'))
                            {
                                return false;
                            }

                            if (arrayDepth > 0 && IsSplitElementText(text))
                            {
                                if (++consecutiveSplitElements >= 2)
                                {
                                    // Delegate consecutive short digit-only array elements to the full
                                    // JsonNode path so split-array payment card correlation runs.
                                    return false;
                                }
                            }
                            else
                            {
                                consecutiveSplitElements = 0;
                            }

                            if (seenKeys.Count == 1 && arrayDepth == 0 && generatedId is not null
                                && currentProp is "eventId" or "eventOriginalId"
                                && string.Equals(text, generatedId, StringComparison.Ordinal))
                            {
                                writer.WriteStringValue(text);
                                break;
                            }

                            if (HasAnyDetectorMatch(text, currentProp, budget, probe))
                            {
                                return false;
                            }

                            writer.WriteStringValue(text);
                            break;
                        }

                    case JsonTokenType.Number:
                        {
                            consecutiveSplitElements = 0;
                            string raw = Encoding.UTF8.GetString(reader.ValueSpan);
                            if (HasAnyDetectorMatch(raw, currentProp, budget, probe))
                            {
                                return false;
                            }

                            writer.WriteRawValue(reader.ValueSpan, skipInputValidation: true);
                            break;
                        }

                    case JsonTokenType.True:
                        consecutiveSplitElements = 0;
                        writer.WriteBooleanValue(true);
                        break;

                    case JsonTokenType.False:
                        consecutiveSplitElements = 0;
                        writer.WriteBooleanValue(false);
                        break;

                    case JsonTokenType.Null:
                        consecutiveSplitElements = 0;
                        writer.WriteNullValue();
                        break;
                }
            }

            writer.Flush();
            if (outputBuffer.WrittenCount > MaximumPayloadBytes)
            {
                return false;
            }

            result = Encoding.UTF8.GetString(outputBuffer.WrittenSpan);
            succeeded = true;
            return true;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8[..byteCount]);
            if (!succeeded)
            {
                outputBuffer?.Clear();
            }

            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    private bool HasAnyDetectorMatch(string text, string fieldSegment, CustomScanBudget budget, List<DetectionMatch> probe)
    {
        if (!string.Equals(text, SafeUrl(text, fieldSegment), StringComparison.Ordinal))
        {
            return true;
        }

        ReadOnlySpan<char> span = text.AsSpan();
        ComputeTextProfile(span, out DetectorGate flags, out int digitCount, out int maxRunDigits);

        char[]? rentedWrap = null;
        int wrappedLen = 0;
        ReadOnlySpan<char> wrappedSpan = default;
        if (hasWholeWordCustomDetectors && span.Length > 0 && span.Length <= CustomPatternDetector.MaximumScannedLength)
        {
            wrappedLen = span.Length + 2;
            rentedWrap = ArrayPool<char>.Shared.Rent(wrappedLen);
        }

        try
        {
            if (rentedWrap is not null)
            {
                Span<char> targetWrap = rentedWrap.AsSpan(0, wrappedLen);
                targetWrap[0] = CustomPatternTranslator.WholeWordSentinel;
                span.CopyTo(targetWrap[1..]);
                targetWrap[span.Length + 1] = CustomPatternTranslator.WholeWordSentinel;
                wrappedSpan = targetWrap;
            }

            foreach (CompiledDetector entry in activeDetectors)
            {
                if (span.Length < entry.MinLength
                    || digitCount < entry.MinDigits
                    || maxRunDigits < entry.MinRunDigits
                    || (flags & entry.RequiredFlags) != entry.RequiredFlags)
                {
                    continue;
                }

                probe.Clear();
                if (entry.Custom is { } custom)
                {
                    budget.Scan(custom, span, wrappedSpan, probe);
                }
                else
                {
                    entry.Detector.Detect(span, fieldSegment, probe);
                    if (probe.Count > 0 && entry.IsStructuredNumber)
                    {
                        CanonicalIdentifierTokens.RemoveContainedLocal(span, probe, 0);
                    }
                }

                if (probe.Count > 0)
                {
                    return true;
                }
            }
        }
        finally
        {
            if (rentedWrap is not null)
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(rentedWrap.AsSpan(0, wrappedLen)));
                ArrayPool<char>.Shared.Return(rentedWrap);
            }
        }

        return false;
    }

    private static PrivacyMetadata BuildMetadata(List<AppliedFinding> findings)
    {
        if (findings.Count == 0)
        {
            return PrivacyMetadata.Empty;
        }

        HashSet<(string DetectorId, string? SubKind)> detectedPairs = new();
        Dictionary<string, string> actions = new(StringComparer.Ordinal);
        foreach (AppliedFinding finding in findings)
        {
            detectedPairs.Add((finding.DetectorId, finding.SubKind));
            string key = finding.DetectorId;
            if (!actions.ContainsKey(key))
            {
                actions[key] = PolicyApplicator.ActionLabel(finding.Action);
            }
        }

        List<string> detected = new(detectedPairs.Count);
        foreach ((string detectorId, string? subKind) in detectedPairs)
        {
            detected.Add(subKind is null ? detectorId : $"{detectorId}:{subKind}");
        }

        detected.Sort(StringComparer.Ordinal);
        return new PrivacyMetadata(detected, actions);
    }

    private static JsonObject MetadataToNode(PrivacyMetadata metadata)
    {
        JsonArray detected = new();
        foreach (string id in metadata.Detected)
        {
            detected.Add((JsonNode)id);
        }

        JsonObject actions = new();
        foreach ((string key, string value) in metadata.Actions)
        {
            actions[key] = value;
        }

        return new JsonObject
        {
            ["detected"] = detected,
            ["actions"] = actions
        };
    }

    /// <summary>
    /// Replaces each unpaired surrogate with U+FFFD, exactly as System.Text.Json (and the
    /// UTF-8 encoder's replacement fallback) writes it. Valid strings are returned as-is.
    /// </summary>
    private static string ReplaceUnpairedSurrogates(string value)
    {
        if (!value.AsSpan().ContainsAnyInRange('\uD800', '\uDFFF'))
        {
            return value;
        }

        byte[] bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static void ValidateUtf16JsonStrings(string json)
    {
        byte[] utf8 = StrictUtf8.GetBytes(json);
        try
        {
            Utf8JsonReader reader = new(
                utf8,
                new JsonReaderOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 32
                });
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
                {
                    _ = reader.GetString();
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    private static bool IsSyntacticallyValidWithDuplicates(string json)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(
                json,
                new JsonDocumentOptions
                {
                    AllowDuplicateProperties = true,
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 32
                });
            return document.RootElement.ValueKind == JsonValueKind.Object;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static string NormalizeFieldName(string value) => FieldNameNormalizer.Normalize(value);
}

/// <summary>
/// Deterministic per-call bound on custom detector work:
/// values longer than <see cref="CustomPatternDetector.MaximumScannedLength"/> and more than
/// <see cref="CustomPatternDetector.MaximumMatchesPerEvent"/> custom matches per event fail
/// the redaction (quarantine) instead of running unbounded.
/// </summary>
internal sealed class CustomScanBudget
{
    private int remaining = CustomPatternDetector.MaximumMatchesPerEvent;

    public void Scan(
        CustomPatternDetector detector,
        ReadOnlySpan<char> text,
        ReadOnlySpan<char> wrapped,
        List<DetectionMatch> matches)
    {
        if (text.Length > CustomPatternDetector.MaximumScannedLength)
        {
            throw new InvalidPrivacyInputException();
        }

        int before = matches.Count;
        if (!detector.DetectPreWrapped(text, wrapped, matches, remaining))
        {
            throw new InvalidPrivacyInputException();
        }

        remaining -= matches.Count - before;
    }
}

public sealed record AppliedFinding(
    string DetectorId,
    string Category,
    string Path,
    PrivacyAction Action,
    bool Validated,
    string? SubKind);

internal sealed class InvalidPrivacyInputException : Exception { }

public sealed record PrivacyScanResult(
    bool Succeeded,
    string? RedactedJson,
    IReadOnlyList<AppliedFinding> Findings,
    PrivacyMetadata Metadata,
    IReadOnlyList<string> RemovedPaths,
    IReadOnlyList<string> MaskedPaths,
    string? FailureCode,
    RedactionFailureOrigin FailureOrigin = RedactionFailureOrigin.Unknown)
{
    public static PrivacyScanResult Fail(string code, RedactionFailureOrigin origin = RedactionFailureOrigin.Unknown) =>
        new(false, null, [], PrivacyMetadata.Empty, [], [], code, origin);

    public RedactionResult ToRedactionResult() =>
        new(
            Succeeded,
            RedactedJson,
            RemovedPaths,
            MaskedPaths,
            FailureCode,
            Metadata.Detected,
            Metadata.Actions,
            FailureOrigin);
}

public sealed record PrivacyTextResult(
    bool Succeeded,
    string? RedactedText,
    IReadOnlyList<AppliedFinding> Findings,
    PrivacyMetadata Metadata,
    string? FailureCode);
