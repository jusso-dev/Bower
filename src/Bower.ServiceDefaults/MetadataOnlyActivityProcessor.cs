using System.Diagnostics;
using OpenTelemetry;

namespace Bower.ServiceDefaults;

/// <summary>
/// Reduces every span to approved metadata before it reaches the exporter. ASP.NET Core and
/// HttpClient add request-derived attributes (user agent, client address, full URL and query
/// string, host header); only the allowlisted attributes below are kept. The status
/// description (which can carry exception text) and the W3C trace state (copied from the
/// caller's <c>tracestate</c> header) are cleared.
/// </summary>
public sealed class MetadataOnlyActivityProcessor : BaseProcessor<Activity>
{
    /// <summary>Attributes that may be exported: route templates, methods and status only.</summary>
    public static IReadOnlySet<string> AllowedTags { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "http.request.method",
        "http.route",
        "http.response.status_code",
        "url.scheme",
        "network.protocol.version",
        "error.type"
    };

    public override void OnEnd(Activity data)
    {
        ArgumentNullException.ThrowIfNull(data);
        // Copy the names first: setting a tag to null removes it from the live collection.
        foreach (KeyValuePair<string, object?> tag in data.TagObjects.ToArray())
        {
            if (!AllowedTags.Contains(tag.Key)
                || (tag.Value is string text && !IsSafeMetadataText(text)))
            {
                data.SetTag(tag.Key, null);
            }
        }

        if (data.StatusDescription is not null)
        {
            data.SetStatus(data.Status);
        }

        // Caller-supplied W3C headers exported separately from tags.
        data.TraceStateString = null;
        foreach (string key in data.Baggage.Select(item => item.Key).Distinct(StringComparer.Ordinal).ToArray())
        {
            data.SetBaggage(key, null);
        }

        // Never export query strings, fragments, control characters or full URLs in DisplayName.
        if (!IsSafeMetadataText(data.DisplayName))
        {
            string? method = data.GetTagItem("http.request.method") as string;
            data.DisplayName = method is not null && IsSafeMetadataText(method)
                ? method
                : IsSafeMetadataText(data.OperationName) ? data.OperationName : "span";
        }
    }

    private static bool IsSafeMetadataText(string value) =>
        value.Length <= 256
        && !value.Contains('?', StringComparison.Ordinal)
        && !value.Contains('#', StringComparison.Ordinal)
        && !value.Contains("://", StringComparison.Ordinal)
        && !value.Any(char.IsControl);
}
