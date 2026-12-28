using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;

namespace Bower.Cli.Commands;

/// <summary>
/// <c>bower tap</c> streams post-redaction outcomes from a collector's <c>/v1/tap</c> as JSON
/// lines on stdout (no file export); <c>bower top</c> renders per-stage throughput from
/// <c>/v1/status</c>. Both send BOWER_INGEST_TOKEN when it is set and never print it.
/// </summary>
internal static class TapAndTopCommands
{
    public const string DefaultCollector = "http://127.0.0.1:4319";
    internal const int MaximumSseLineChars = 256 * 1024;
    private static readonly TimeSpan TapHeaderTimeout = TimeSpan.FromSeconds(30);

    public static Task<int> TapAsync(string[] args) =>
        TapAsync(args, handler: null, Console.Out, Console.Error);

    internal static async Task<int> TapAsync(
        string[] args,
        HttpMessageHandler? handler,
        TextWriter output,
        TextWriter error,
        TimeSpan? headerTimeout = null,
        Func<string, string?>? readEnv = null,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        string collector = Collector(args);
        string queryString;
        try
        {
            queryString = BuildTapQuery(args);
        }
        catch (ArgumentException exception)
        {
            return Fail(exception.Message, error);
        }

        Uri collectorUri = CliOptions.ValidateEndpointUrl(collector, "--collector");
        using HttpClient http = new(handler ?? CliOptions.CreateDefaultHandler(collectorUri), disposeHandler: handler is null)
        {
            BaseAddress = collectorUri,
            Timeout = Timeout.InfiniteTimeSpan
        };
        using HttpRequestMessage request = new(HttpMethod.Get, "v1/tap?" + queryString);
        Authorize(request, readEnv);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        TimeSpan timeout = headerTimeout ?? TapHeaderTimeout;
        TimeProvider time = clock ?? TimeProvider.System;
        using CancellationTokenSource headerCts = new(timeout, time);
        using CancellationTokenSource headerLinked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, headerCts.Token);
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, headerLinked.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && headerCts.IsCancellationRequested)
        {
            return Fail($"Tap request timed out after {timeout.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture)} seconds.", error);
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                return Fail(TapRefusal(response.StatusCode, await ErrorCodeAsync(response, time, cancellationToken)), error);
            }

            await using Stream body = await response.Content.ReadAsStreamAsync(cancellationToken);
            using StreamReader reader = new(
                body,
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true),
                detectEncodingFromByteOrderMarks: false);
            string? eventName = null;
            bool firstLine = true;
            while (await ReadBoundedLineAsync(reader, MaximumSseLineChars, cancellationToken) is { } line)
            {
                if (firstLine)
                {
                    firstLine = false;
                    if (line.StartsWith('\uFEFF'))
                    {
                        line = line[1..];
                    }
                }

                if (line.StartsWith("event: ", StringComparison.Ordinal))
                {
                    eventName = line["event: ".Length..];
                }
                else if (line.StartsWith("data: ", StringComparison.Ordinal))
                {
                    string data = line["data: ".Length..];
                    switch (eventName)
                    {
                        case "frame":
                            output.WriteLine(data);
                            break;
                        case "start":
                            error.WriteLine($"tap started: {data}");
                            break;
                        case "end":
                            error.WriteLine($"tap ended: {data}");
                            return 0;
                    }
                }
            }
        }

        return 0;
    }

    internal static string BuildTapQuery(string[] args)
    {
        string stage = CliOptions.Get(args, "--stage") ?? "redacted";
        if (stage is not ("redacted" or "decided" or "queued"))
        {
            throw new ArgumentException(stage is "parsed" or "raw"
                ? "There is no pre-redaction tap point; the earliest is 'redacted'."
                : "--stage must be redacted, decided or queued.");
        }

        List<string> query = [$"stage={stage}"];
        foreach ((string option, string name) in new[] { ("--source", "source"), ("--event-type", "eventType") })
        {
            if (CliOptions.Get(args, option) is { } value)
            {
                if (string.IsNullOrWhiteSpace(value)
                    || value.Length > 128
                    || CliOptions.ContainsControlCharacter(value)
                    || CliOptions.ContainsUnpairedSurrogate(value))
                {
                    throw new ArgumentException($"{option} must be 1 to 128 valid characters without control characters.");
                }

                query.Add($"{name}={Uri.EscapeDataString(value)}");
            }
        }

        foreach ((string option, string name, int maximum) in new[]
                 {
                     ("--limit", "limit", int.MaxValue),
                     ("--duration", "durationSeconds", int.MaxValue),
                     ("--sample", "sample", 10_000)
                 })
        {
            if (CliOptions.Get(args, option) is { } raw)
            {
                if (!TryInteger(raw, 1, 1, maximum, out int parsed))
                {
                    throw new ArgumentException($"{option} must be a positive whole number.");
                }

                query.Add($"{name}={parsed.ToString(CultureInfo.InvariantCulture)}");
            }
        }

        return string.Join('&', query);
    }

    public static Task<int> TopAsync(string[] args) =>
        TopAsync(args, handler: null, Console.Out, Console.Error);

    internal static async Task<int> TopAsync(
        string[] args,
        HttpMessageHandler? handler,
        TextWriter output,
        TextWriter error,
        Func<string, string?>? readEnv = null,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        string collector = Collector(args);
        if (!TryInteger(CliOptions.Get(args, "--interval"), 2, 1, 60, out int interval))
        {
            return Fail("--interval must be a whole number of seconds from 1 to 60.", error);
        }

        bool once = CliOptions.Has(args, "--once");
        int? iterations = null;
        if (CliOptions.Get(args, "--iterations") is { } count)
        {
            if (!TryInteger(count, 1, 1, int.MaxValue, out int parsed))
            {
                return Fail("--iterations must be a positive whole number.", error);
            }

            iterations = parsed;
        }

        Uri collectorUri = CliOptions.ValidateEndpointUrl(collector, "--collector");
        TimeSpan statusTimeout = TimeSpan.FromSeconds(10);
        TimeProvider time = clock ?? TimeProvider.System;
        using HttpClient http = new(handler ?? CliOptions.CreateDefaultHandler(collectorUri), disposeHandler: handler is null)
        {
            BaseAddress = collectorUri,
            Timeout = statusTimeout
        };
        JsonDocument? previous = null;
        DateTimeOffset previousAt = time.GetUtcNow();
        try
        {
            // --once samples twice, an interval apart, so rates are real.
            for (int sample = 0; ; sample++)
            {
                JsonDocument? current = await StatusAsync(http, statusTimeout, readEnv, time, cancellationToken);
                try
                {
                    DateTimeOffset now = time.GetUtcNow();
                    long elapsedMilliseconds = previous is null ? 0 : Math.Max(0, (long)(now - previousAt).TotalMilliseconds);
                    if (!once || previous is not null)
                    {
                        string view = TopView.Render(collector, previous?.RootElement, current.RootElement, elapsedMilliseconds, now);
                        if (!once && ReferenceEquals(output, Console.Out) && !Console.IsOutputRedirected)
                        {
                            output.Write("\u001b[H\u001b[2J");
                        }

                        output.Write(view);
                        if (once || (iterations is { } limit && sample + 1 >= limit))
                        {
                            return 0;
                        }
                    }

                    previous?.Dispose();
                    previous = current;
                    current = null;
                    previousAt = now;
                }
                finally
                {
                    current?.Dispose();
                }

                await Task.Delay(TimeSpan.FromSeconds(interval), time, cancellationToken);
            }
        }
        finally
        {
            previous?.Dispose();
        }
    }

    private static async Task<JsonDocument> StatusAsync(
        HttpClient http,
        TimeSpan timeout,
        Func<string, string?>? readEnv,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, "v1/status");
        Authorize(request, readEnv);
        using CancellationTokenSource timer = new(timeout, clock);
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, linked.Token);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && timer.IsCancellationRequested)
        {
            throw CliOptions.CreateRequestTimeoutException(timeout, exception);
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                await CliOptions.DrainBestEffortWithTimeoutAsync(response.Content, 16 * 1024, timeout, clock, cancellationToken);
                throw new InvalidOperationException(response.StatusCode == HttpStatusCode.Unauthorized
                    ? "/v1/status returned HTTP 401: set BOWER_INGEST_TOKEN."
                    : $"/v1/status returned HTTP {(int)response.StatusCode}.");
            }

            const int maximumStatusBytes = 2 * 1024 * 1024;
            byte[]? bytes = await CliOptions.ReadBoundedWithTimeoutAsync(response.Content, maximumStatusBytes + 3, timeout, clock, cancellationToken)
                ?? throw new InvalidDataException("/v1/status response exceeded the 2 MiB limit.");
            return ParseStatusJson(bytes, maximumStatusBytes);
        }
    }

    internal static JsonDocument ParseStatusJson(byte[] bytes, int maximumBytes = 2 * 1024 * 1024)
    {
        ReadOnlyMemory<byte> payload = CliOptions.StripUtf8Bom(bytes);
        if (payload.Length > maximumBytes)
        {
            throw new InvalidDataException("/v1/status response exceeded the 2 MiB limit.");
        }
        JsonDocument document;
        try
        {
            ValidateNoUnpairedSurrogates(payload.Span);
            document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { MaxDepth = 64, AllowDuplicateProperties = false });
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException("/v1/status returned unreadable JSON.", exception);
        }

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            throw new InvalidDataException("/v1/status returned a non-object JSON payload.");
        }

        return document;
    }

    private static void ValidateNoUnpairedSurrogates(ReadOnlySpan<byte> utf8Json)
    {
        Utf8JsonReader reader = new(utf8Json, new JsonReaderOptions { MaxDepth = 64 });
        while (reader.Read())
        {
            if (reader.TokenType is JsonTokenType.PropertyName or JsonTokenType.String)
            {
                string? text = reader.GetString();
                if (text is not null && CliOptions.ContainsUnpairedSurrogate(text))
                {
                    throw new InvalidDataException("/v1/status contains an unpaired UTF-16 surrogate.");
                }
            }
        }
    }

    internal static string TapRefusal(HttpStatusCode status, string? error) => status switch
    {
        HttpStatusCode.Unauthorized => "Tap refused: a valid collector ingest token is required (set BOWER_INGEST_TOKEN).",
        HttpStatusCode.Forbidden => "Tap refused: this credential may not tap (use the shared ingest token or a BOWER_TAP_PRODUCERS producer).",
        HttpStatusCode.NotFound => "Tap is disabled on this collector (BOWER_TAP_ENABLED=false) or not supported.",
        HttpStatusCode.TooManyRequests => "Tap refused: the collector's concurrent tap session limit is reached; retry later.",
        _ => $"Tap refused: HTTP {(int)status}{(error is null ? string.Empty : $" ({error})")}."
    };

    internal static async Task<string?> ErrorCodeAsync(
        HttpResponseMessage response,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            const int maximumErrorBytes = 64 * 1024;
            byte[]? bytes = await CliOptions.ReadBoundedWithTimeoutAsync(
                response.Content,
                maximumErrorBytes + 3,
                TimeSpan.FromSeconds(15),
                clock: clock,
                cancellationToken: cancellationToken);
            if (bytes is null || bytes.Length == 0)
            {
                return null;
            }

            ReadOnlyMemory<byte> payload = CliOptions.StripUtf8Bom(bytes);
            if (payload.Length == 0 || payload.Length > maximumErrorBytes)
            {
                return null;
            }

            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { MaxDepth = 32, AllowDuplicateProperties = false });
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("error", out JsonElement error)
                && error.ValueKind == JsonValueKind.String)
            {
                string? value = error.GetString();
                if (!string.IsNullOrWhiteSpace(value)
                    && value.Length <= 128
                    && !CliOptions.ContainsControlCharacter(value)
                    && !CliOptions.ContainsUnpairedSurrogate(value))
                {
                    return value;
                }
            }

            return null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException or IOException or HttpRequestException || CliFailures.IsHttpTimeout(exception))
        {
            return null;
        }
    }

    private static void Authorize(HttpRequestMessage request, Func<string, string?>? readEnv = null)
    {
        if (CliOptions.ReadIngestToken(readEnv) is { Length: > 0 } token)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
    }

    private static string Collector(string[] args) =>
        CliOptions.Get(args, "--collector") ?? CliOptions.Get(args, "--collector-url") ?? DefaultCollector;

    private static bool TryInteger(string? value, int fallback, int minimum, int maximum, out int result)
    {
        if (value is null)
        {
            result = fallback;
            return true;
        }

        return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out result)
            && result >= minimum && result <= maximum;
    }

    internal static async Task<string?> ReadBoundedLineAsync(
        StreamReader reader,
        int maximumChars,
        CancellationToken cancellationToken = default)
    {
        StringBuilder line = new();
        char[] single = new char[1];
        bool sawAny = false;
        while (true)
        {
            int read = await reader.ReadAsync(single.AsMemory(0, 1), cancellationToken);
            if (read == 0)
            {
                return sawAny ? line.ToString() : null;
            }

            sawAny = true;
            char ch = single[0];
            if (ch == '\n')
            {
                if (line.Length > 0 && line[^1] == '\r')
                {
                    line.Length--;
                }

                return line.ToString();
            }

            if (line.Length > maximumChars || (line.Length == maximumChars && ch != '\r'))
            {
                throw new InvalidDataException($"Tap stream line exceeded the {maximumChars}-character limit.");
            }

            line.Append(ch);
        }
    }

    private static int Fail(string message, TextWriter? error = null)
    {
        (error ?? Console.Error).WriteLine(message);
        return 1;
    }
}
