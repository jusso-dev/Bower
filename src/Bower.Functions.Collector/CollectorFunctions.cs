using System.Globalization;
using System.Net;
using Azure.Messaging.ServiceBus;
using Bower.Abstractions;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Bower.Functions.Collector;

/// <summary>
/// Thin Azure Functions trigger adapter. Function-level auth is Anonymous on purpose: function
/// keys are shared secrets, and every protected HTTP route validates an Entra token in code
/// instead. Routes match the HTTP collector (host.json sets an empty route prefix).
/// </summary>
public sealed class CollectorFunctions(
    FunctionCollector collector,
    ServiceBusDeliveryProcessor deliveryProcessor)
{
    [Function("ingest")]
    public async Task<HttpResponseData> IngestAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "v1/events")] HttpRequestData request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        long? length = ReadSingleContentLength(HeaderValues(request, "Content-Length"));
        CollectorResponse response = await collector.IngestAsync(
            new IngestRequest(
                AuthorizationHeader(request),
                ReadSingleHeader(HeaderValues(request, "Content-Type")),
                length,
                request.Body),
            cancellationToken);
        HttpResponseData result = await WriteAsync(request, response, cancellationToken);
        string? correlation = ReadSingleHeader(HeaderValues(request, IngestReceipt.Header));
        if (response.StatusCode is 400 or 413 or 422 && IngestReceipt.IsValid(correlation))
            result.Headers.Add(IngestReceipt.Header, correlation!);
        return result;
    }

    /// <summary>
    /// Durable Service Bus delivery trigger: receives redacted, policy-approved events in
    /// batches, uploads to Logs Ingestion through the shared output adapter with adaptive
    /// concurrency, completes acknowledged messages, dead-letters permanent rejections, and
    /// backs off retryable failures. Uses managed identity via
    /// <c>BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace</c> (no connection strings).
    /// </summary>
    [Function("deliver")]
    public async Task DeliverAsync(
        [ServiceBusTrigger(
            "%BOWER_SERVICEBUS_QUEUE_NAME%",
            Connection = "BOWER_SERVICEBUS_CONNECTION",
            IsBatched = true,
            AutoCompleteMessages = false)]
        ServiceBusReceivedMessage[] messages,
        ServiceBusMessageActions messageActions,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(messages);
        ArgumentNullException.ThrowIfNull(messageActions);
        if (messages.Length == 0)
        {
            return;
        }

        DeliveryQueueMessage[] batch = new DeliveryQueueMessage[messages.Length];
        for (int index = 0; index < messages.Length; index++)
        {
            ServiceBusReceivedMessage current = messages[index];
            int deferredRetryCount = ReadDeferredRetryCount(current);
            batch[index] = new DeliveryQueueMessage(
                current.SequenceNumber,
                current.MessageId ?? string.Empty,
                current.DeliveryCount,
                current.Body,
                token => messageActions.CompleteMessageAsync(current, token),
                token => messageActions.AbandonMessageAsync(current, cancellationToken: token),
                (reason, description, token) => messageActions.DeadLetterMessageAsync(
                    current, deadLetterReason: reason, deadLetterErrorDescription: description, cancellationToken: token),
                RenewLockAsync: token => messageActions.RenewMessageLockAsync(current, token),
                DeferredRetryCount: deferredRetryCount);
        }

        _ = await deliveryProcessor.ProcessBatchAsync(batch, cancellationToken);
    }

    private static int ReadDeferredRetryCount(ServiceBusReceivedMessage message)
    {
        if (!message.ApplicationProperties.TryGetValue(AzureServiceBusIngestBroker.PropertyDeferredRetryAttempt, out object? raw))
        {
            return 0;
        }

        return raw switch
        {
            int count when count > 0 => count,
            long count when count is > 0 and <= int.MaxValue => (int)count,
            _ => 0
        };
    }

    /// <summary>Anonymous liveness: status only, no configuration or delivery detail.</summary>
    [Function("health")]
    public static Task<HttpResponseData> HealthAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "health")] HttpRequestData request,
        CancellationToken cancellationToken) =>
        WriteAsync(request, FunctionCollector.Health(), cancellationToken);

    [Function("intake-readiness")]
    public async Task<HttpResponseData> IntakeReadinessAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "health/intake")] HttpRequestData request,
        CancellationToken cancellationToken) =>
        await WriteAsync(request, await collector.IntakeReadinessAsync(AuthorizationHeader(request), cancellationToken), cancellationToken);

    /// <summary>Metadata-only status for authenticated producers (policy hash, mode, queue depth, limits).</summary>
    [Function("status")]
    public async Task<HttpResponseData> StatusAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "v1/status")] HttpRequestData request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        CollectorResponse response = await collector.StatusAsync(AuthorizationHeader(request), cancellationToken);
        return await WriteAsync(request, response, cancellationToken);
    }

    /// <summary>Metadata-only dead-letter queue inspection for Viewer/Operator/Administrator callers.</summary>
    [Function("dead-letters-list")]
    public async Task<HttpResponseData> ListDeadLettersAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "v1/dead-letters")] HttpRequestData request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        int? maxCount = int.TryParse(Query(request, "maxCount"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            ? parsed
            : null;
        CollectorResponse response = await collector.ListDeadLettersAsync(
            AuthorizationHeader(request), maxCount, cancellationToken);
        return await WriteAsync(request, response, cancellationToken);
    }

    /// <summary>Role-gated dead-letter replay for Operator/Administrator callers (never Bower.Producer).</summary>
    [Function("dead-letters-replay")]
    public async Task<HttpResponseData> ReplayDeadLettersAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "v1/dead-letters/replay")] HttpRequestData request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        long? length = ReadSingleContentLength(HeaderValues(request, "Content-Length"));
        CollectorResponse response = await collector.ReplayDeadLettersAsync(
            new IngestRequest(
                AuthorizationHeader(request),
                ReadSingleHeader(HeaderValues(request, "Content-Type")),
                length,
                request.Body),
            cancellationToken);
        return await WriteAsync(request, response, cancellationToken);
    }

    private static IEnumerable<string>? HeaderValues(HttpRequestData request, string name) =>
        request.Headers.TryGetValues(name, out IEnumerable<string>? values) ? values : null;

    internal static string? ReadSingleHeader(IEnumerable<string>? values)
    {
        if (values is null)
        {
            return null;
        }

        using IEnumerator<string> enumerator = values.GetEnumerator();
        if (!enumerator.MoveNext())
        {
            return null;
        }

        string first = enumerator.Current;
        // Reject duplicate headers so proxy/worker disagreement cannot confuse content framing or correlation.
        return enumerator.MoveNext() ? null : first;
    }

    internal static long? ReadSingleContentLength(IEnumerable<string>? values)
    {
        if (values is null)
        {
            return null;
        }

        using IEnumerator<string> enumerator = values.GetEnumerator();
        if (!enumerator.MoveNext())
        {
            return null;
        }

        string first = enumerator.Current;
        if (enumerator.MoveNext())
        {
            return -1;
        }

        return long.TryParse(first.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long parsed)
            ? parsed
            : -1;
    }

    private static string? AuthorizationHeader(HttpRequestData request) =>
        request.Headers.TryGetValues("Authorization", out IEnumerable<string>? values)
            ? ReadSingleAuthorizationHeader(values)
            : null;

    internal static string? ReadSingleAuthorizationHeader(IEnumerable<string>? values)
    {
        if (values is null)
        {
            return null;
        }

        using IEnumerator<string> enumerator = values.GetEnumerator();
        if (!enumerator.MoveNext())
        {
            return null;
        }

        string first = enumerator.Current;
        // Reject duplicate Authorization headers so proxy/worker disagreement cannot bypass auth.
        return enumerator.MoveNext() ? "Invalid" : first;
    }

    private static string? Query(HttpRequestData request, string name) =>
        QueryValue(request.Url.Query, name);

    internal static string? QueryValue(string? query, string name)
    {
        if (string.IsNullOrEmpty(query))
        {
            return null;
        }

        foreach (string part in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int separator = part.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0)
            {
                continue;
            }

            try
            {
                if (string.Equals(Uri.UnescapeDataString(part[..separator]), name, StringComparison.OrdinalIgnoreCase))
                {
                    return Uri.UnescapeDataString(part[(separator + 1)..]);
                }
            }
            catch (UriFormatException)
            {
                // Ignore malformed percent-encoding instead of failing the request with HTTP 500.
            }
        }

        return null;
    }

    private static async Task<HttpResponseData> WriteAsync(
        HttpRequestData request,
        CollectorResponse response,
        CancellationToken cancellationToken)
    {
        HttpResponseData result = request.CreateResponse((HttpStatusCode)response.StatusCode);
        result.Headers.Add("Content-Type", "application/json; charset=utf-8");
        result.Headers.Add("Cache-Control", "no-store");
        result.Headers.Add("X-Content-Type-Options", "nosniff");
        foreach ((string name, string value) in response.Headers)
        {
            result.Headers.Add(name, value);
        }

        await result.WriteStringAsync(response.Body, cancellationToken);
        return result;
    }
}
