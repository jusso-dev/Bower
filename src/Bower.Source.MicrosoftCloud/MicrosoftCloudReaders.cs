using System.Text.Json;

namespace Bower.Source.MicrosoftCloud;

/// <summary>The span one read covers: a time window, or one UTC day's snapshot.</summary>
/// <param name="Start">Window kinds: inclusive lower bound.</param>
/// <param name="End">Window kinds: exclusive upper bound. Snapshot kinds: when the snapshot started.</param>
/// <param name="SnapshotDate">Snapshot kinds: the UTC day (yyyy-MM-dd).</param>
internal sealed record MicrosoftCloudSpan(DateTimeOffset Start, DateTimeOffset End, string? SnapshotDate = null);

/// <summary>One page: finished records (each with its event id), the next page and how many items were out of scope.</summary>
/// <param name="OutOfScope">Items the source kind never turns into records (for example compliant devices): dropped in memory, before any parser.</param>
internal sealed record MicrosoftCloudPage(IReadOnlyList<string> Records, string? Next, int Items, int OutOfScope);

/// <summary>
/// One source kind: the API it reads, the one host its token may be sent to, and how an API
/// item becomes a bounded record. Readers only ever request the fields they map.
/// </summary>
internal abstract class MicrosoftCloudReader
{
    /// <summary>Microsoft documents a seven day window for most audit APIs; never read further back.</summary>
    public virtual TimeSpan MaximumLookback => TimeSpan.FromDays(7);

    /// <summary>Longest window read before the cursor commits its upper bound.</summary>
    public virtual TimeSpan MaximumWindow => TimeSpan.FromHours(24);

    /// <summary>Snapshot kinds read the full set once per UTC day instead of a time window.</summary>
    public virtual bool IsSnapshot => false;

    /// <summary>Optional headers sent on every page request (for example Dataverse Prefer: odata.maxpagesize).</summary>
    protected virtual IReadOnlyList<KeyValuePair<string, string>>? ExtraHeaders => null;

    public abstract string Scope(MicrosoftCloudInputOptions input);

    public abstract string Host(MicrosoftCloudInputOptions input);

    public abstract Uri FirstPage(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span);

    public abstract MicrosoftCloudPage Read(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span, MicrosoftCloudResponse response);

    /// <summary>
    /// A next link is stored in the cursor and followed with a bearer token, so it must pass
    /// the same host check as a request before the page that returned it is committed.
    /// </summary>
    internal MicrosoftCloudPage Checked(MicrosoftCloudInputOptions input, MicrosoftCloudPage page)
    {
        if (page.Next is { } next
            && (!Uri.TryCreate(next, UriKind.Absolute, out Uri? uri) || !MicrosoftCloudHttp.IsAllowed(uri, Host(input))))
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.HostRefused);
        }

        return page;
    }

    public virtual async Task<MicrosoftCloudPage> ReadPageAsync(
        MicrosoftCloudHttp http,
        MicrosoftCloudInputOptions input,
        MicrosoftCloudSpan span,
        string? page,
        CancellationToken cancellationToken)
    {
        Uri uri = ResolvePageUri(page, input, span);
        using MicrosoftCloudResponse response = await http.SendAsync(
            HttpMethod.Get, uri, input, Scope(input), Host(input), cancellationToken, ExtraHeaders);
        return Checked(input, Read(input, span, response));
    }

    protected Uri ResolvePageUri(string? page, MicrosoftCloudInputOptions input, MicrosoftCloudSpan span)
    {
        if (page is null)
        {
            return FirstPage(input, span);
        }

        if (!Uri.TryCreate(page, UriKind.Absolute, out Uri? uri)
            || !MicrosoftCloudHttp.IsAllowed(uri, Host(input)))
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.HostRefused);
        }

        return uri;
    }

    public static MicrosoftCloudReader For(string kind) => kind switch
    {
        MicrosoftCloudKinds.IntuneAudit => new IntuneAuditReader(),
        MicrosoftCloudKinds.IntuneDeviceCompliance => new IntuneComplianceReader(),
        MicrosoftCloudKinds.DataverseAudit => new DataverseAuditReader(),
        MicrosoftCloudKinds.PowerPlatformActivity => new PowerPlatformActivityReader(),
        MicrosoftCloudKinds.EntraProvisioning => new EntraProvisioningReader(),
        _ => throw new InvalidDataException("Unsupported Microsoft cloud source kind.")
    };

    /// <summary>The <c>value</c> array of an OData collection and its <c>@odata.nextLink</c>.</summary>
    protected static (IReadOnlyList<JsonElement> Items, string? Next) ODataPage(MicrosoftCloudResponse response)
    {
        JsonElement root = response.Document.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("value", out JsonElement value)
            || value.ValueKind != JsonValueKind.Array)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
        }

        string? next = null;
        if (root.TryGetProperty("@odata.nextLink", out JsonElement link))
        {
            string? linkText = link.ValueKind == JsonValueKind.String ? MicrosoftCloudRecord.SafeGetString(link) : null;
            next = !string.IsNullOrWhiteSpace(linkText)
                ? linkText
                : throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
            if (next.Length > MicrosoftCloudHttp.MaximumUriLength
                || next.Any(char.IsControl)
                || !Uri.TryCreate(next, UriKind.Absolute, out _))
            {
                throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
            }
        }

        return ([.. value.EnumerateArray()], next);
    }
}

internal abstract class GraphReader : MicrosoftCloudReader
{
    public const string GraphHost = "graph.microsoft.com";

    public override string Scope(MicrosoftCloudInputOptions input) => "https://graph.microsoft.com/.default";

    public override string Host(MicrosoftCloudInputOptions input) => GraphHost;
}

/// <summary>
/// <c>GET /v1.0/deviceManagement/auditEvents</c>, filtered to the window on
/// <c>activityDateTime</c>. Least privileged application permission:
/// <c>DeviceManagementApps.Read.All</c>. Modified property values are never read: they can
/// carry configuration secrets and personal data. Only their names are kept.
/// </summary>
internal sealed class IntuneAuditReader : GraphReader
{
    /// <summary>Envelope limits: actions and target types hold 128 characters, labels and identities 256.</summary>
    internal const int Action = 128;
    internal const int Label = 256;

    public override Uri FirstPage(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span)
    {
        string filter = $"activityDateTime ge {MicrosoftCloudHttp.Time(span.Start)} and activityDateTime lt {MicrosoftCloudHttp.Time(span.End)}";
        return new Uri($"https://{GraphHost}/v1.0/deviceManagement/auditEvents?$filter={MicrosoftCloudHttp.Escape(filter)}");
    }

    public override MicrosoftCloudPage Read(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span, MicrosoftCloudResponse response)
    {
        (IReadOnlyList<JsonElement> items, string? next) = ODataPage(response);
        List<string> records = new(items.Count);
        int outOfScope = 0;
        foreach (JsonElement item in items)
        {
            string? id = MicrosoftCloudRecord.String(item, "id");
            string? time = MicrosoftCloudRecord.Time(MicrosoftCloudRecord.String(item, "activityDateTime"));
            if (id is null || time is null)
            {
                outOfScope++;
                continue;
            }

            JsonElement actor = MicrosoftCloudRecord.Object(item, "actor");
            JsonElement[] resources = [.. MicrosoftCloudRecord.Array(item, "resources").Where(resource => resource.ValueKind == JsonValueKind.Object)];
            JsonElement resource = resources.Length > 0 ? resources[0] : default;
            records.Add(new MicrosoftCloudRecord(input)
                .Add("auditEventId", id, Label)
                .Add("activityDateTime", time)
                .Add("activity", MicrosoftCloudRecord.String(item, "activity"), Action)
                .Add("activityType", MicrosoftCloudRecord.String(item, "activityType"), Action)
                .Add("activityOperationType", MicrosoftCloudRecord.String(item, "activityOperationType"), Label)
                .Add("activityResult", MicrosoftCloudRecord.String(item, "activityResult"), Label)
                .Add("category", MicrosoftCloudRecord.String(item, "category"), Label)
                .Add("componentName", MicrosoftCloudRecord.String(item, "componentName"), Label)
                .Add("correlationId", MicrosoftCloudRecord.String(item, "correlationId"), Label)
                .Add("actorType", MicrosoftCloudRecord.String(actor, "auditActorType") ?? MicrosoftCloudRecord.String(actor, "type"), Label)
                .Add("actorUserPrincipalName", MicrosoftCloudRecord.String(actor, "userPrincipalName"), Label)
                .Add("actorUserId", MicrosoftCloudRecord.String(actor, "userId"), Label)
                .Add("actorApplicationId", MicrosoftCloudRecord.String(actor, "applicationId"), Label)
                .Add("actorApplicationName", MicrosoftCloudRecord.String(actor, "applicationDisplayName"), Label)
                .Add("actorServicePrincipalName", MicrosoftCloudRecord.String(actor, "servicePrincipalName"), Label)
                .Add("actorIpAddress", MicrosoftCloudRecord.Address(MicrosoftCloudRecord.String(actor, "ipAddress")))
                .Add("resourceType", MicrosoftCloudRecord.String(resource, "auditResourceType") ?? MicrosoftCloudRecord.String(resource, "type"), Action)
                .Add("resourceId", MicrosoftCloudRecord.String(resource, "resourceId"), Label)
                .Add("resourceName", MicrosoftCloudRecord.String(resource, "displayName"), Label)
                .Add("resourceCount", resources.Length == 0 ? null : resources.Length.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Add("modifiedProperties", MicrosoftCloudRecord.Join(resources
                    .SelectMany(item => MicrosoftCloudRecord.Array(item, "modifiedProperties"))
                    .Select(property => MicrosoftCloudRecord.String(property, "displayName"))))
                .Build(id));
        }

        return new MicrosoftCloudPage(records, next, items.Count, outOfScope);
    }
}

/// <summary>
/// Once per UTC day, <c>GET /v1.0/deviceManagement/managedDevices</c> with <c>$select</c>
/// limited to compliance fields. Least privileged application permission:
/// <c>DeviceManagementManagedDevices.Read.All</c>. Device name, IMEI, serial number, phone
/// number, MAC addresses, email address and hardware inventory are never requested. Devices whose state
/// is not in the input's <c>complianceStates</c> are dropped in memory.
/// </summary>
internal sealed class IntuneComplianceReader : GraphReader
{
    internal const string Select =
        "id,complianceState,operatingSystem,osVersion,lastSyncDateTime,userPrincipalName,userId,"
        + "azureADDeviceId,managedDeviceOwnerType,isEncrypted,jailBroken,complianceGracePeriodExpirationDateTime";

    public override bool IsSnapshot => true;

    public override Uri FirstPage(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span) =>
        new($"https://{GraphHost}/v1.0/deviceManagement/managedDevices?$select={Select}");

    public override MicrosoftCloudPage Read(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span, MicrosoftCloudResponse response)
    {
        (IReadOnlyList<JsonElement> items, string? next) = ODataPage(response);
        HashSet<string> states = new(MicrosoftCloudSourceConfigurationLoader.ComplianceStates(input), StringComparer.Ordinal);
        string snapshotAt = MicrosoftCloudSourceConfigurationLoader.Format(span.End);
        List<string> records = [];
        int outOfScope = 0;
        foreach (JsonElement item in items)
        {
            string? id = MicrosoftCloudRecord.String(item, "id");
            string? state = MicrosoftCloudRecord.String(item, "complianceState");
            if (id is null || state is null || !states.Contains(state))
            {
                outOfScope++;
                continue;
            }

            records.Add(new MicrosoftCloudRecord(input)
                .Add("snapshotDate", span.SnapshotDate)
                .Add("snapshotAt", snapshotAt)
                .Add("deviceId", id, IntuneAuditReader.Label)
                .Add("complianceState", state, IntuneAuditReader.Label)
                .Add("operatingSystem", MicrosoftCloudRecord.String(item, "operatingSystem"), IntuneAuditReader.Label)
                .Add("osVersion", MicrosoftCloudRecord.String(item, "osVersion"), IntuneAuditReader.Label)
                .Add("lastSyncDateTime", MicrosoftCloudRecord.Time(MicrosoftCloudRecord.String(item, "lastSyncDateTime")))
                .Add("userPrincipalName", MicrosoftCloudRecord.String(item, "userPrincipalName"), IntuneAuditReader.Label)
                .Add("userId", MicrosoftCloudRecord.String(item, "userId"), IntuneAuditReader.Label)
                .Add("azureADDeviceId", MicrosoftCloudRecord.String(item, "azureADDeviceId"), IntuneAuditReader.Label)
                .Add("ownerType", MicrosoftCloudRecord.String(item, "managedDeviceOwnerType"), IntuneAuditReader.Label)
                .Add("isEncrypted", MicrosoftCloudRecord.String(item, "isEncrypted"), IntuneAuditReader.Label)
                .Add("jailBroken", MicrosoftCloudRecord.String(item, "jailBroken"), IntuneAuditReader.Label)
                .Add("gracePeriodExpires", MicrosoftCloudRecord.Time(MicrosoftCloudRecord.String(item, "complianceGracePeriodExpirationDateTime")))
                .Build(id + "\u001f" + span.SnapshotDate));
        }

        return new MicrosoftCloudPage(records, next, items.Count, outOfScope);
    }
}

/// <summary>
/// <c>GET https://{environment}.crm*.dynamics.com/api/data/v9.2/audits</c>, filtered to the
/// window on <c>createdon</c> and the configured security action allow-list, ordered by
/// <c>createdon asc</c> and paged with <c>Prefer: odata.maxpagesize=500</c> and
/// <c>@odata.nextLink</c>. Least privileged permission: an application user with a custom
/// security role granting only <c>prvReadAuditSummary</c>. <c>changedata</c> and attribute
/// values are never requested.
/// </summary>
internal sealed class DataverseAuditReader : MicrosoftCloudReader
{
    internal const string Select =
        "auditid,createdon,action,operation,objecttypecode,_objectid_value,_userid_value,_callinguserid_value,transactionid";

    private static readonly IReadOnlyList<KeyValuePair<string, string>> PageSizeHeader =
    [
        new("Prefer", "odata.maxpagesize=500")
    ];

    protected override IReadOnlyList<KeyValuePair<string, string>> ExtraHeaders => PageSizeHeader;

    public override string Scope(MicrosoftCloudInputOptions input) => $"https://{Host(input)}/.default";

    public override string Host(MicrosoftCloudInputOptions input) => MicrosoftCloudSourceConfigurationLoader.DataverseHost(input);

    public override Uri FirstPage(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span)
    {
        IReadOnlyList<int> actions = MicrosoftCloudSourceConfigurationLoader.DataverseAuditActions(input);
        string actionFilter = string.Join(" or ", actions.Select(code => $"action eq {code}"));
        string filter = $"createdon ge {MicrosoftCloudHttp.Time(span.Start)} and createdon lt {MicrosoftCloudHttp.Time(span.End)} and ({actionFilter})";
        if (input.AuditTables is { Count: > 0 } tables)
        {
            string tableFilter = string.Join(" or ", tables.Select(table => $"objecttypecode eq '{table}'"));
            filter += $" and ({tableFilter})";
        }

        return new Uri(
            $"https://{Host(input)}/api/data/v9.2/audits?$select={Select}&$filter={MicrosoftCloudHttp.Escape(filter)}&$orderby=createdon%20asc");
    }

    public override MicrosoftCloudPage Read(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span, MicrosoftCloudResponse response)
    {
        (IReadOnlyList<JsonElement> items, string? next) = ODataPage(response);
        HashSet<int> allowedActions = [.. MicrosoftCloudSourceConfigurationLoader.DataverseAuditActions(input)];
        HashSet<string>? allowedTables = input.AuditTables is { Count: > 0 } tables
            ? new HashSet<string>(tables, StringComparer.OrdinalIgnoreCase)
            : null;
        string host = Host(input);
        List<string> records = new(items.Count);
        int outOfScope = 0;
        foreach (JsonElement item in items)
        {
            string? id = MicrosoftCloudRecord.String(item, "auditid");
            string? createdOn = MicrosoftCloudRecord.Time(MicrosoftCloudRecord.String(item, "createdon"));
            string? actionRaw = MicrosoftCloudRecord.String(item, "action");
            if (id is null || createdOn is null
                || !int.TryParse(actionRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int actionCode)
                || !allowedActions.Contains(actionCode))
            {
                outOfScope++;
                continue;
            }

            string? objectType = MicrosoftCloudRecord.String(item, "objecttypecode");
            if (allowedTables is not null && (objectType is null || !allowedTables.Contains(objectType)))
            {
                outOfScope++;
                continue;
            }

            string? operationRaw = MicrosoftCloudRecord.String(item, "operation");
            records.Add(new MicrosoftCloudRecord(input)
                .Add("auditId", id, IntuneAuditReader.Label)
                .Add("createdOn", createdOn)
                .Add("environmentHost", host, IntuneAuditReader.Label)
                .Add("actionCode", actionCode.ToString(System.Globalization.CultureInfo.InvariantCulture), IntuneAuditReader.Action)
                .Add("actionName", ActionName(actionCode), IntuneAuditReader.Action)
                .Add("operationCode", operationRaw, IntuneAuditReader.Action)
                .Add("operationName", OperationName(operationRaw), IntuneAuditReader.Action)
                .Add("objectTypeCode", objectType, IntuneAuditReader.Action)
                .Add("objectId", MicrosoftCloudRecord.String(item, "_objectid_value"), IntuneAuditReader.Label)
                .Add("userId", MicrosoftCloudRecord.String(item, "_userid_value"), IntuneAuditReader.Label)
                .Add("callingUserId", MicrosoftCloudRecord.String(item, "_callinguserid_value"), IntuneAuditReader.Label)
                .Add("transactionId", MicrosoftCloudRecord.String(item, "transactionid"), IntuneAuditReader.Label)
                .Build(id));
        }

        return new MicrosoftCloudPage(records, next, items.Count, outOfScope);
    }

    internal static string ActionName(int code) => code switch
    {
        1 => "Create",
        2 => "Update",
        3 => "Delete",
        14 => "Assign",
        48 => "GrantAccess",
        49 => "ModifyAccess",
        53 => "AssociateEntities",
        54 => "DisassociateEntities",
        55 => "AddMember",
        56 => "RemoveMember",
        57 => "AddPrivilegesToRole",
        58 => "RemovePrivilegesFromRole",
        59 => "ReplacePrivilegesInRole",
        100 => "DeleteEntity",
        101 => "DeleteAttribute",
        102 => "AuditChangeAtEntityLevel",
        103 => "AuditChangeAtAttributeLevel",
        104 => "AuditChangeAtOrgLevel",
        105 => "EntityAuditStarted",
        106 => "AttributeAuditStarted",
        107 => "AuditEnabled",
        108 => "EntityAuditStopped",
        109 => "AttributeAuditStopped",
        110 => "AuditDisabled",
        111 => "AuditLogDeletion",
        _ => $"Action{code}"
    };

    private static string? OperationName(string? raw) => raw switch
    {
        "1" => "Create",
        "2" => "Update",
        "3" => "Delete",
        "4" => "Access",
        _ => raw
    };
}

/// <summary>
/// Office 365 Management Activity API <c>Audit.General</c> content type, keeping ONLY Power
/// Platform record types (256, 30, 45, 79, 187). All other record types are dropped in memory
/// before redaction and persistence, counted as out of scope, and never forwarded. Bower is
/// not a Unified Audit Log archive.
/// </summary>
internal sealed class PowerPlatformActivityReader : MicrosoftCloudReader
{
    public const string ManageOfficeHost = "manage.office.com";
    private const int MaximumResourceNameLength = 128;

    public override string Scope(MicrosoftCloudInputOptions input) => "https://manage.office.com/.default";

    public override string Host(MicrosoftCloudInputOptions input) => ManageOfficeHost;

    public override Uri FirstPage(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span)
    {
        string publisher = MicrosoftCloudSourceConfigurationLoader.PublisherIdentifier(input);
        return new Uri(
            $"https://{ManageOfficeHost}/api/v1.0/{input.TenantId}/activity/feed/subscriptions/content"
            + $"?contentType=Audit.General&startTime={MicrosoftCloudHttp.Escape(MicrosoftCloudHttp.Time(span.Start))}"
            + $"&endTime={MicrosoftCloudHttp.Escape(MicrosoftCloudHttp.Time(span.End))}"
            + $"&PublisherIdentifier={MicrosoftCloudHttp.Escape(publisher)}");
    }

    public static Uri SubscriptionsListUri(MicrosoftCloudInputOptions input)
    {
        string publisher = MicrosoftCloudSourceConfigurationLoader.PublisherIdentifier(input);
        return new Uri(
            $"https://{ManageOfficeHost}/api/v1.0/{input.TenantId}/activity/feed/subscriptions/list"
            + $"?PublisherIdentifier={MicrosoftCloudHttp.Escape(publisher)}");
    }

    public static Uri SubscriptionStartUri(MicrosoftCloudInputOptions input)
    {
        string publisher = MicrosoftCloudSourceConfigurationLoader.PublisherIdentifier(input);
        return new Uri(
            $"https://{ManageOfficeHost}/api/v1.0/{input.TenantId}/activity/feed/subscriptions/start"
            + $"?contentType=Audit.General&PublisherIdentifier={MicrosoftCloudHttp.Escape(publisher)}");
    }

    public override MicrosoftCloudPage Read(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span, MicrosoftCloudResponse response) =>
        throw new NotSupportedException("Power Platform activity uses two-stage listing and content-blob reads.");

    /// <summary>
    /// Checks whether the Audit.General subscription is enabled. Starts it only when
    /// <see cref="MicrosoftCloudInputOptions.StartSubscription"/> is true; never stops a subscription.
    /// Throws <see cref="MicrosoftCloudFailures.SubscriptionMissing"/> when absent and not configured to start.
    /// </summary>
    public async Task EnsureSubscriptionAsync(
        MicrosoftCloudHttp http,
        MicrosoftCloudInputOptions input,
        CancellationToken cancellationToken)
    {
        using MicrosoftCloudResponse response = await http.SendAsync(
            HttpMethod.Get, SubscriptionsListUri(input), input, Scope(input), ManageOfficeHost, cancellationToken);
        JsonElement root = response.Document.RootElement;
        if (root.ValueKind != JsonValueKind.Array)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
        }

        bool enabled = false;
        foreach (JsonElement item in root.EnumerateArray())
        {
            string? contentType = MicrosoftCloudRecord.String(item, "contentType");
            string? status = MicrosoftCloudRecord.String(item, "status");
            if (string.Equals(contentType, "Audit.General", StringComparison.OrdinalIgnoreCase)
                && string.Equals(status, "enabled", StringComparison.OrdinalIgnoreCase))
            {
                enabled = true;
                break;
            }
        }

        if (enabled)
        {
            return;
        }

        if (!input.StartSubscription)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.SubscriptionMissing);
        }

        await StartSubscriptionAsync(http, input, cancellationToken);
    }

    public async Task StartSubscriptionAsync(
        MicrosoftCloudHttp http,
        MicrosoftCloudInputOptions input,
        CancellationToken cancellationToken)
    {
        using MicrosoftCloudResponse started = await http.SendAsync(
            HttpMethod.Post, SubscriptionStartUri(input), input, Scope(input), ManageOfficeHost, cancellationToken);
        JsonElement root = started.Document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
        }
    }

    /// <summary>Reads one content listing page and validates every contentUri and NextPageUri against manage.office.com.</summary>
    public async Task<(IReadOnlyList<string> ContentUris, string? NextPageUri)> ReadListingPageAsync(
        MicrosoftCloudHttp http,
        MicrosoftCloudInputOptions input,
        MicrosoftCloudSpan span,
        string? page,
        CancellationToken cancellationToken)
    {
        Uri uri = ResolvePageUri(page, input, span);
        using MicrosoftCloudResponse response = await http.SendAsync(
            HttpMethod.Get, uri, input, Scope(input), ManageOfficeHost, cancellationToken);
        JsonElement root = response.Document.RootElement;
        if (root.ValueKind != JsonValueKind.Array)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
        }

        string? nextPage = response.NextPageUri;
        if (nextPage is not null)
        {
            if (string.IsNullOrWhiteSpace(nextPage)
                || !Uri.TryCreate(nextPage, UriKind.Absolute, out Uri? nextUri)
                || !MicrosoftCloudHttp.IsAllowed(nextUri, ManageOfficeHost))
            {
                throw new MicrosoftCloudException(MicrosoftCloudFailures.HostRefused);
            }
        }

        List<string> blobs = [];
        foreach (JsonElement item in root.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
            }

            string? contentUri = MicrosoftCloudRecord.String(item, "contentUri");
            if (string.IsNullOrWhiteSpace(contentUri)
                || !Uri.TryCreate(contentUri, UriKind.Absolute, out Uri? blobUri)
                || !MicrosoftCloudHttp.IsAllowed(blobUri, ManageOfficeHost))
            {
                throw new MicrosoftCloudException(MicrosoftCloudFailures.HostRefused);
            }

            if (blobs.Count >= MicrosoftCloudCursor.MaximumPendingBlobs)
            {
                throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseTooLarge);
            }

            blobs.Add(contentUri);
        }

        return (blobs, nextPage);
    }

    /// <summary>
    /// Reads one content blob. Returns one entry per item in the blob array: a built record for
    /// in-scope Power Platform items, or <c>null</c> for out-of-scope record types (dropped in
    /// memory before any parser).
    /// </summary>
    public async Task<IReadOnlyList<string?>> ReadBlobAsync(
        MicrosoftCloudHttp http,
        MicrosoftCloudInputOptions input,
        string blobUriText,
        CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(blobUriText, UriKind.Absolute, out Uri? blobUri)
            || !MicrosoftCloudHttp.IsAllowed(blobUri, ManageOfficeHost))
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.HostRefused);
        }

        using MicrosoftCloudResponse response = await http.SendAsync(
            HttpMethod.Get, blobUri, input, Scope(input), ManageOfficeHost, cancellationToken);
        JsonElement root = response.Document.RootElement;
        if (root.ValueKind != JsonValueKind.Array)
        {
            throw new MicrosoftCloudException(MicrosoftCloudFailures.ResponseInvalid);
        }

        HashSet<int> allowedTypes = [.. MicrosoftCloudSourceConfigurationLoader.PowerPlatformRecordTypes(input)];
        List<string?> records = [];
        foreach (JsonElement item in root.EnumerateArray())
        {
            string? recordTypeRaw = MicrosoftCloudRecord.String(item, "RecordType");
            if (!int.TryParse(recordTypeRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int recordType)
                || !allowedTypes.Contains(recordType))
            {
                records.Add(null);
                continue;
            }

            string? id = MicrosoftCloudRecord.String(item, "Id");
            string? creationTime = MicrosoftCloudRecord.Time(MicrosoftCloudRecord.String(item, "CreationTime"));
            if (id is null || creationTime is null)
            {
                records.Add(null);
                continue;
            }

            string? environmentId = MicrosoftCloudRecord.String(item, "EnvironmentName")
                ?? PropertyValue(item, "EnvironmentName")
                ?? PropertyValue(item, "envName");
            string? resourceName = MicrosoftCloudRecord.String(item, "FlowName")
                ?? MicrosoftCloudRecord.String(item, "AppName")
                ?? MicrosoftCloudRecord.String(item, "PolicyName")
                ?? MicrosoftCloudRecord.String(item, "DisplayName")
                ?? PropertyValue(item, "DisplayName")
                ?? PropertyValue(item, "PolicyName");
            string? resourceType = MicrosoftCloudRecord.String(item, "EntityName")
                ?? DefaultResourceType(recordType);

            records.Add(new MicrosoftCloudRecord(input)
                .Add("activityId", id, IntuneAuditReader.Label)
                .Add("creationTime", creationTime)
                .Add("recordType", recordType.ToString(System.Globalization.CultureInfo.InvariantCulture), IntuneAuditReader.Action)
                .Add("recordTypeName", RecordTypeName(recordType), IntuneAuditReader.Action)
                .Add("operation", MicrosoftCloudRecord.String(item, "Operation"), IntuneAuditReader.Action)
                .Add("workload", MicrosoftCloudRecord.String(item, "Workload"), IntuneAuditReader.Label)
                .Add("resultStatus", MicrosoftCloudRecord.String(item, "ResultStatus"), IntuneAuditReader.Label)
                .Add("userId", MicrosoftCloudRecord.String(item, "UserId"), IntuneAuditReader.Label)
                .Add("userKey", MicrosoftCloudRecord.String(item, "UserKey"), IntuneAuditReader.Label)
                .Add("userType", MicrosoftCloudRecord.String(item, "UserType"), IntuneAuditReader.Label)
                .Add("clientIp", MicrosoftCloudRecord.Address(MicrosoftCloudRecord.String(item, "ClientIP")))
                .Add("objectId", MicrosoftCloudRecord.String(item, "ObjectId"), IntuneAuditReader.Label)
                .Add("environmentId", environmentId, IntuneAuditReader.Label)
                .Add("resourceType", resourceType, IntuneAuditReader.Action)
                .Add("resourceName", resourceName, MaximumResourceNameLength)
                .Add("correlationId", MicrosoftCloudRecord.String(item, "CorrelationId"), IntuneAuditReader.Label)
                .Build(id));
        }

        return records;
    }

    private static string? PropertyValue(JsonElement item, string propertyName)
    {
        foreach (JsonElement entry in MicrosoftCloudRecord.Array(item, "PropertyCollection"))
        {
            if (string.Equals(MicrosoftCloudRecord.String(entry, "Name"), propertyName, StringComparison.OrdinalIgnoreCase))
            {
                return MicrosoftCloudRecord.String(entry, "Value");
            }
        }

        return null;
    }

    internal static string RecordTypeName(int code) => code switch
    {
        30 => "MicrosoftFlow",
        45 => "PowerAppsApp",
        79 => "PowerAppsResource",
        187 => "PowerPlatformAdminDlp",
        256 => "PowerPlatformAdministratorActivity",
        _ => $"RecordType{code}"
    };

    private static string DefaultResourceType(int code) => code switch
    {
        30 => "PowerAutomateFlow",
        45 => "PowerAppsApp",
        79 => "PowerAppsResource",
        187 => "PowerPlatformDlpPolicy",
        256 => "PowerPlatformEnvironment",
        _ => "PowerPlatformResource"
    };
}

/// <summary>
/// <c>GET /v1.0/auditLogs/provisioning</c>, filtered to the window on <c>activityDateTime</c>
/// and paged with <c>@odata.nextLink</c>. Least privileged application permissions:
/// <c>AuditLog.Read.All</c> and <c>Directory.Read.All</c>. Error reason text (which echoes
/// attribute values) and modified property values are never read.
/// </summary>
internal sealed class EntraProvisioningReader : GraphReader
{
    public override Uri FirstPage(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span)
    {
        string filter = $"activityDateTime ge {MicrosoftCloudHttp.Time(span.Start)} and activityDateTime lt {MicrosoftCloudHttp.Time(span.End)}";
        return new Uri($"https://{GraphHost}/v1.0/auditLogs/provisioning?$filter={MicrosoftCloudHttp.Escape(filter)}");
    }

    public override MicrosoftCloudPage Read(MicrosoftCloudInputOptions input, MicrosoftCloudSpan span, MicrosoftCloudResponse response)
    {
        (IReadOnlyList<JsonElement> items, string? next) = ODataPage(response);
        List<string> records = new(items.Count);
        int outOfScope = 0;
        foreach (JsonElement item in items)
        {
            string? id = MicrosoftCloudRecord.String(item, "id");
            string? time = MicrosoftCloudRecord.Time(MicrosoftCloudRecord.String(item, "activityDateTime"));
            if (id is null || time is null)
            {
                outOfScope++;
                continue;
            }

            JsonElement statusInfo = MicrosoftCloudRecord.Object(item, "provisioningStatusInfo");
            JsonElement errorInfo = MicrosoftCloudRecord.Object(statusInfo, "errorInformation");
            JsonElement initiatedBy = MicrosoftCloudRecord.Object(item, "initiatedBy");
            JsonElement servicePrincipal = MicrosoftCloudRecord.Object(item, "servicePrincipal");
            JsonElement sourceSystem = MicrosoftCloudRecord.Object(item, "sourceSystem");
            JsonElement targetSystem = MicrosoftCloudRecord.Object(item, "targetSystem");
            JsonElement sourceIdentity = MicrosoftCloudRecord.Object(item, "sourceIdentity");
            JsonElement targetIdentity = MicrosoftCloudRecord.Object(item, "targetIdentity");

            // Never read errorInformation.reason or modifiedProperties: they echo raw attribute values.
            records.Add(new MicrosoftCloudRecord(input)
                .Add("provisioningId", id, IntuneAuditReader.Label)
                .Add("activityDateTime", time)
                .Add("jobId", MicrosoftCloudRecord.String(item, "jobId"), IntuneAuditReader.Label)
                .Add("cycleId", MicrosoftCloudRecord.String(item, "cycleId"), IntuneAuditReader.Label)
                .Add("changeId", MicrosoftCloudRecord.String(item, "changeId"), IntuneAuditReader.Label)
                .Add("provisioningAction", MicrosoftCloudRecord.String(item, "provisioningAction"), IntuneAuditReader.Action)
                .Add("status", MicrosoftCloudRecord.String(statusInfo, "status"), IntuneAuditReader.Label)
                .Add("errorCode", MicrosoftCloudRecord.String(errorInfo, "errorCode"), IntuneAuditReader.Label)
                .Add("errorCategory", MicrosoftCloudRecord.String(errorInfo, "errorCategory"), IntuneAuditReader.Label)
                .Add("initiatorType", MicrosoftCloudRecord.String(initiatedBy, "initiatorType"), IntuneAuditReader.Label)
                .Add("initiatorId", MicrosoftCloudRecord.String(initiatedBy, "id"), IntuneAuditReader.Label)
                .Add("initiatorDisplayName", MicrosoftCloudRecord.String(initiatedBy, "displayName"), IntuneAuditReader.Label)
                .Add("servicePrincipalId", MicrosoftCloudRecord.String(servicePrincipal, "id"), IntuneAuditReader.Label)
                .Add("servicePrincipalName", MicrosoftCloudRecord.String(servicePrincipal, "name"), IntuneAuditReader.Label)
                .Add("sourceSystemName", MicrosoftCloudRecord.String(sourceSystem, "displayName"), IntuneAuditReader.Label)
                .Add("targetSystemName", MicrosoftCloudRecord.String(targetSystem, "displayName"), IntuneAuditReader.Label)
                .Add("sourceIdentityType", MicrosoftCloudRecord.String(sourceIdentity, "identityType"), IntuneAuditReader.Action)
                .Add("sourceIdentityId", MicrosoftCloudRecord.String(sourceIdentity, "id"), IntuneAuditReader.Label)
                .Add("sourceIdentityName", MicrosoftCloudRecord.String(sourceIdentity, "displayName"), IntuneAuditReader.Label)
                .Add("targetIdentityType", MicrosoftCloudRecord.String(targetIdentity, "identityType"), IntuneAuditReader.Action)
                .Add("targetIdentityId", MicrosoftCloudRecord.String(targetIdentity, "id"), IntuneAuditReader.Label)
                .Add("targetIdentityName", MicrosoftCloudRecord.String(targetIdentity, "displayName"), IntuneAuditReader.Label)
                .Build(id));
        }

        return new MicrosoftCloudPage(records, next, items.Count, outOfScope);
    }
}
