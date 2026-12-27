namespace Bower.Redaction.Privacy;

/// <summary>
/// Global and per-detector privacy policy. Deterministic; no executable config.
/// </summary>
public sealed class PrivacyPolicy
{
    public PrivacyAction DefaultAction { get; init; } = PrivacyAction.Mask;

    /// <summary>Replacement text used when action is Replace.</summary>
    public string ReplacementText { get; init; } = "***REDACTED***";

    /// <summary>Per-detector action overrides keyed by <see cref="DetectorIds"/>.</summary>
    public IReadOnlyDictionary<string, PrivacyAction> DetectorActions { get; init; } =
        new Dictionary<string, PrivacyAction>(StringComparer.Ordinal);

    /// <summary>Disabled detector ids (case-sensitive stable ids).</summary>
    public IReadOnlySet<string> DisabledDetectors { get; init; } =
        new HashSet<string>(StringComparer.Ordinal);

    /// <summary>Optional detectors that are off unless explicitly enabled.</summary>
    public IReadOnlySet<string> OptInDetectors { get; init; } =
        new HashSet<string>(StringComparer.Ordinal)
        {
            DetectorIds.IpAddress,
            DetectorIds.Hostname,
            DetectorIds.Username,
            DetectorIds.Address,
            DetectorIds.Gps,
            DetectorIds.SecurityMarking
        };

    /// <summary>Explicitly enable opt-in detectors.</summary>
    public IReadOnlySet<string> EnabledOptInDetectors { get; init; } =
        new HashSet<string>(StringComparer.Ordinal);

    /// <summary>
    /// HMAC key for the Hmac action (min 32 bytes). Required when any action resolves to
    /// Hmac; the engine refuses to start without it rather than fall back to an unkeyed hash.
    /// </summary>
    public byte[]? HmacKey { get; init; }

    /// <summary>
    /// Identifier embedded in HMAC output (<c>hmac-sha256:&lt;keyId&gt;:&lt;hex&gt;</c>) so
    /// pseudonyms stay attributable to a key across rotations.
    /// </summary>
    public string HmacKeyId { get; init; } = "k1";

    /// <summary>Field-level rules applied after detectors, for example HMAC pseudonymisation of actor.username.</summary>
    public IReadOnlyList<PrivacyFieldRule> FieldRules { get; init; } = [];

    /// <summary>
    /// Custom detectors from the privacy profile, run after the built-in value detectors in
    /// this order. Enabled unless listed in <see cref="DisabledDetectors"/>. Their actions
    /// resolve through <see cref="DetectorActions"/> (the profile loader adds each one).
    /// </summary>
    public IReadOnlyList<CustomDetectorDefinition> CustomDetectors { get; init; } = [];

    /// <summary>
    /// Extra field names, normalised with <see cref="FieldNameNormalizer.Normalize"/>, that
    /// are handled exactly like the built-in field-name secrets.
    /// </summary>
    public IReadOnlyList<string> SecretFieldNames { get; init; } = [];

    /// <summary>
    /// Any string longer than this is truncated after redaction. Defaults below the Logs
    /// Ingestion API's silent 64 KB field truncation so Bower controls the cut.
    /// </summary>
    public int MaximumFieldLength { get; init; } = 32_768;

    /// <summary>
    /// AES-256 key for the Encrypt action (exact 32 bytes). Required when any action resolves to
    /// Encrypt; the engine refuses to start without it rather than silently removing values.
    /// </summary>
    public byte[]? EncryptionKey { get; init; }

    /// <summary>When true, injects privacy metadata object into JSON root.</summary>
    public bool EmitMetadata { get; init; } = true;

    /// <summary>
    /// Rejects settings that would make redaction throw at runtime or silently keep data.
    /// Engines and applicators call this on construction, so a bad policy fails at
    /// start-up instead of quarantining every event.
    /// </summary>
    /// <exception cref="ArgumentException">The policy cannot be applied safely.</exception>
    public void Validate()
    {
        if (DetectorActions is null
            || DisabledDetectors is null
            || OptInDetectors is null
            || EnabledOptInDetectors is null
            || FieldRules is null
            || CustomDetectors is null
            || SecretFieldNames is null)
        {
            throw new ArgumentException("Privacy policy collections must not be null.");
        }

        if (CustomDetectors.Any(definition => definition is null) || SecretFieldNames.Any(name => name is null))
        {
            throw new ArgumentException("Privacy policy custom detectors and secret field names must not be null.");
        }

        if (!Enum.IsDefined(DefaultAction))
        {
            throw new ArgumentException("Privacy policy DefaultAction is not a valid PrivacyAction.");
        }

        if (DetectorActions.Values.Any(action => !Enum.IsDefined(action)))
        {
            throw new ArgumentException("Privacy policy DetectorActions contains an invalid PrivacyAction.");
        }

        if (HmacKeyId is null
            || HmacKeyId.Length > 128
            || HmacKeyId.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == ':')
            || KeyedFieldHasher.HasUnpairedSurrogate(HmacKeyId))
        {
            throw new ArgumentException("Privacy policy HmacKeyId must be at most 128 valid characters and must not contain colons, whitespace or control characters.");
        }

        if (ReplacementText is null || KeyedFieldHasher.HasUnpairedSurrogate(ReplacementText))
        {
            // A null replacement would leave Replace matches unchanged (fail open).
            throw new ArgumentException("Privacy policy ReplacementText must not be null or contain unpaired surrogates.");
        }

        if (MaximumFieldLength < 0)
        {
            throw new ArgumentException("Privacy policy MaximumFieldLength must not be negative.");
        }

        foreach (PrivacyFieldRule? rule in FieldRules)
        {
            if (rule is null)
            {
                throw new ArgumentException("Privacy field rules must not be null.");
            }

            if (rule.Segments.Length == 0)
            {
                throw new ArgumentException($"Privacy field rule path '{rule.Path}' has no segments.");
            }

            if (!Enum.IsDefined(rule.Action))
            {
                throw new ArgumentException($"Privacy field rule '{rule.Path}' has an invalid PrivacyAction.");
            }

            if (rule.Action == PrivacyAction.Truncate && rule.MaxLength < 0)
            {
                throw new ArgumentException($"Privacy field rule '{rule.Path}' needs a non-negative MaxLength.");
            }
        }
    }

    public bool IsDetectorEnabled(string detectorId)
    {
        if (DisabledDetectors.Contains(detectorId))
        {
            return false;
        }

        if (OptInDetectors.Contains(detectorId) && !EnabledOptInDetectors.Contains(detectorId))
        {
            return false;
        }

        return true;
    }

    /// <summary>True when the default or any per-detector action is <paramref name="action"/>.</summary>
    public bool UsesAction(PrivacyAction action) =>
        DefaultAction == action
        || DetectorActions.Values.Any(value => value == action)
        || FieldRules.Any(rule => rule.Action == action)
        || CustomDetectors.Any(definition => ResolveAction(definition.Id) == action);

    /// <summary>
    /// Precedence: a <see cref="DetectorActions"/> entry, then a custom detector's own
    /// action, then <see cref="DefaultAction"/>. Profiles and programmatic policies resolve
    /// identically (the loader also records custom actions in <see cref="DetectorActions"/>).
    /// </summary>
    public PrivacyAction ResolveAction(string detectorId)
    {
        if (DetectorActions.TryGetValue(detectorId, out PrivacyAction action))
        {
            return action;
        }

        foreach (CustomDetectorDefinition definition in CustomDetectors)
        {
            if (string.Equals(definition.Id, detectorId, StringComparison.Ordinal))
            {
                return definition.Action;
            }
        }

        return DefaultAction;
    }

    /// <summary>Enterprise-safe defaults for production telemetry gateways.</summary>
    public static PrivacyPolicy CreateDefault()
    {
        return new PrivacyPolicy
        {
            DefaultAction = PrivacyAction.Mask,
            DetectorActions = new Dictionary<string, PrivacyAction>(StringComparer.Ordinal)
            {
                [DetectorIds.FieldNameSecret] = PrivacyAction.Remove,
                // TFNs have ~10^8 valid values, so an unkeyed hash is reversible by enumeration.
                [DetectorIds.Tfn] = PrivacyAction.Mask,
                [DetectorIds.Crn] = PrivacyAction.Mask,
                [DetectorIds.Medicare] = PrivacyAction.Mask,
                [DetectorIds.Ihi] = PrivacyAction.Mask,
                [DetectorIds.Passport] = PrivacyAction.Mask,
                [DetectorIds.DriverLicence] = PrivacyAction.Mask,
                [DetectorIds.Abn] = PrivacyAction.Allow,
                [DetectorIds.Acn] = PrivacyAction.Allow,
                [DetectorIds.Dva] = PrivacyAction.Mask,
                [DetectorIds.CreditCard] = PrivacyAction.Remove,
                [DetectorIds.BsbAccount] = PrivacyAction.Mask,
                [DetectorIds.Iban] = PrivacyAction.Mask,
                [DetectorIds.SwiftBic] = PrivacyAction.Allow,
                [DetectorIds.PayId] = PrivacyAction.Mask,
                [DetectorIds.Email] = PrivacyAction.Mask,
                [DetectorIds.PhoneAu] = PrivacyAction.Mask,
                [DetectorIds.PhoneInternational] = PrivacyAction.Mask,
                [DetectorIds.DateOfBirth] = PrivacyAction.Mask,
                [DetectorIds.Aws] = PrivacyAction.Remove,
                [DetectorIds.Azure] = PrivacyAction.Remove,
                [DetectorIds.Entra] = PrivacyAction.Remove,
                [DetectorIds.Gcp] = PrivacyAction.Remove,
                [DetectorIds.Jwt] = PrivacyAction.Remove,
                [DetectorIds.OAuth] = PrivacyAction.Remove,
                [DetectorIds.ApiKey] = PrivacyAction.Remove,
                [DetectorIds.Kubernetes] = PrivacyAction.Remove,
                [DetectorIds.Docker] = PrivacyAction.Remove,
                [DetectorIds.Database] = PrivacyAction.Remove,
                [DetectorIds.EnvVar] = PrivacyAction.Remove,
                [DetectorIds.CryptoMaterial] = PrivacyAction.Remove,
                [DetectorIds.SecurityMarking] = PrivacyAction.AlertOnly
            }
        };
    }
}

/// <summary>
/// Deterministic action on a JSON path. Paths are dot-separated camelCase names from
/// the envelope root (for example <c>actor.username</c>); <c>*</c> matches one segment.
/// </summary>
public sealed record PrivacyFieldRule(string Path, PrivacyAction Action, int? MaxLength = null)
{
    public string[] Segments { get; } = (Path ?? string.Empty).Split('.', StringSplitOptions.RemoveEmptyEntries);
}
