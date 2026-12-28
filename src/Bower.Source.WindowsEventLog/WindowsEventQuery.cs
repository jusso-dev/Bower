using System.Globalization;
using System.Text;

namespace Bower.Source.WindowsEventLog;

/// <summary>
/// The subscription filter handed to the Windows event log service. Only events matching
/// it are ever returned to (and so read into) the collector. Built from validated,
/// numeric or character-restricted values only; there is no free-text query.
/// </summary>
/// <param name="AfterRecordId">Bookmark position: only records after it are returned.</param>
public sealed record WindowsEventQuery(
    string Channel,
    IReadOnlyList<int> EventIds,
    IReadOnlyList<string>? Providers,
    long AfterRecordId)
{
    public static WindowsEventQuery For(WindowsEventSubscriptionOptions subscription, long afterRecordId)
    {
        ArgumentNullException.ThrowIfNull(subscription);
        ArgumentOutOfRangeException.ThrowIfNegative(afterRecordId);
        Validate(subscription.Channel, subscription.EventIds, subscription.Providers);
        return new WindowsEventQuery(subscription.Channel, subscription.EventIds, subscription.Providers, afterRecordId);
    }

    /// <summary>
    /// Structured XPath subset accepted by <c>EvtQuery</c>, for example
    /// <c>*[System[(EventID=4624 or EventID=4625) and (Provider[@Name='Microsoft-Windows-Security-Auditing']) and (EventRecordID&gt;42)]]</c>.
    /// At most 21 expressions (16 IDs, 4 providers and the bookmark).
    /// </summary>
    /// <param name="includeRecordPosition">The native reader uses false and seeks with a receiving-log bookmark separately.</param>
    public string ToXPath(bool includeRecordPosition = true)
    {
        Validate(Channel, EventIds, Providers);
        ArgumentOutOfRangeException.ThrowIfNegative(AfterRecordId);
        StringBuilder builder = new("*[System[(");
        builder.AppendJoin(" or ", EventIds.Select(id => "EventID=" + id.ToString(CultureInfo.InvariantCulture)));
        builder.Append(')');
        if (Providers is { Count: > 0 })
        {
            // Names never contain quotes (validated), so a single-quoted literal is exact.
            builder.Append(" and (Provider[");
            builder.AppendJoin(" or ", Providers.Select(name => "@Name='" + name + "'"));
            builder.Append("])");
        }

        if (includeRecordPosition)
        {
            builder.Append(" and (EventRecordID>")
                .Append(AfterRecordId.ToString(CultureInfo.InvariantCulture))
                .Append(')');
        }
        builder.Append("]]");
        return builder.ToString();
    }

    private static void Validate(string channel, IReadOnlyList<int> eventIds, IReadOnlyList<string>? providers)
    {
        if (!WindowsEventLogSourceConfigurationLoader.IsName(channel, allowSlash: true))
        {
            throw new ArgumentException("Windows Event Log channel name is invalid.", nameof(channel));
        }

        if (eventIds is not { Count: >= 1 and <= WindowsEventLogSourceConfigurationLoader.MaximumEventIds }
            || eventIds.Any(eventId => eventId is < 0 or > 65_535))
        {
            throw new ArgumentException(
                $"Windows Event Log query requires 1-{WindowsEventLogSourceConfigurationLoader.MaximumEventIds} event IDs between 0 and 65535.",
                nameof(eventIds));
        }

        if (providers is not null
            && (providers is not { Count: >= 1 and <= WindowsEventLogSourceConfigurationLoader.MaximumProviders }
                || providers.Any(provider => !WindowsEventLogSourceConfigurationLoader.IsName(provider, allowSlash: false))))
        {
            throw new ArgumentException(
                $"Windows Event Log query providers must list 1-{WindowsEventLogSourceConfigurationLoader.MaximumProviders} valid provider names.",
                nameof(providers));
        }
    }

    /// <summary>The same filter as <see cref="ToXPath"/>, for in-memory test channels.</summary>
    public bool Matches(int eventId, string provider, long recordId) =>
        recordId > AfterRecordId
        && EventIds.Contains(eventId)
        && (Providers is not { Count: > 0 } || Providers.Contains(provider, StringComparer.OrdinalIgnoreCase));
}
