using System.Net;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;

namespace Bower.Management.Api;

/// <summary>
/// Server-side notification channel configuration. Secrets (Teams webhook URL, SMTP password)
/// come strictly from files on disk and are never stored in the database or returned via HTTP.
/// </summary>
public sealed class AlertNotificationOptions
{
    public const string TeamsWebhookFileSetting = "BOWER_ALERT_TEAMS_WEBHOOK_FILE";
    public const string EmailHostSetting = "BOWER_ALERT_EMAIL_HOST";
    public const string EmailPortSetting = "BOWER_ALERT_EMAIL_PORT";
    public const string EmailFromSetting = "BOWER_ALERT_EMAIL_FROM";
    public const string EmailToSetting = "BOWER_ALERT_EMAIL_TO";
    public const string EmailUsernameSetting = "BOWER_ALERT_EMAIL_USERNAME";
    public const string EmailPasswordFileSetting = "BOWER_ALERT_EMAIL_PASSWORD_FILE";
    public const string EmailUseTlsSetting = "BOWER_ALERT_EMAIL_USE_TLS";
    public const string ConsoleUrlSetting = "BOWER_ALERT_CONSOLE_URL";
    public const string DedupMinutesSetting = "BOWER_ALERT_DEDUP_MINUTES";

    public Uri? TeamsWebhookUri { get; init; }
    public string? EmailHost { get; init; }
    public int EmailPort { get; init; } = 587;
    public string? EmailFrom { get; init; }
    public IReadOnlyList<string> EmailRecipients { get; init; } = [];
    public string? EmailUsername { get; init; }
    public string? EmailPassword { get; init; }
    public bool EmailUseTls { get; init; } = true;
    public Uri? ConsoleBaseUrl { get; init; }
    public TimeSpan DedupWindow { get; init; } = TimeSpan.FromMinutes(60);

    public bool TeamsConfigured => TeamsWebhookUri is not null;

    public bool EmailConfigured =>
        !string.IsNullOrWhiteSpace(EmailHost)
        && !string.IsNullOrWhiteSpace(EmailFrom)
        && EmailRecipients.Count > 0;

    public AlertChannelStatus Status() => new(
        TeamsConfigured,
        EmailConfigured,
        ConsoleBaseUrl is not null,
        (int)Math.Round(DedupWindow.TotalMinutes));

    public static AlertNotificationOptions FromConfiguration(IConfiguration configuration)
    {
        Uri? webhook = ReadHttpsUriFile(configuration[TeamsWebhookFileSetting], TeamsWebhookFileSetting);
        Uri? consoleUrl = ReadOptionalConsoleUrl(configuration[ConsoleUrlSetting]);
        int dedupMinutes = configuration.GetValue(DedupMinutesSetting, 60);
        if (dedupMinutes is < 5 or > 1440)
        {
            throw new InvalidOperationException($"{DedupMinutesSetting} must be between 5 and 1440.");
        }

        string? host = Blank(configuration[EmailHostSetting]);
        int port = configuration.GetValue(EmailPortSetting, 587);
        if (port is < 1 or > 65535)
        {
            throw new InvalidOperationException($"{EmailPortSetting} must be between 1 and 65535.");
        }

        string? from = Blank(configuration[EmailFromSetting]);
        string[] recipients = (configuration[EmailToSetting] ?? string.Empty)
            .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string? username = Blank(configuration[EmailUsernameSetting]);
        string? passwordFile = Blank(configuration[EmailPasswordFileSetting]);
        string? password = passwordFile is null ? null : ReadBoundedSecretFile(passwordFile, EmailPasswordFileSetting);
        bool useTls = configuration.GetValue(EmailUseTlsSetting, true);

        bool anyEmailField = host is not null || from is not null || recipients.Length > 0 || username is not null || password is not null;
        if (anyEmailField)
        {
            if (host is null || from is null || recipients.Length == 0)
            {
                throw new InvalidOperationException(
                    $"Incomplete SMTP alert configuration: {EmailHostSetting}, {EmailFromSetting} and {EmailToSetting} must all be set together.");
            }

            if (host.Length > 255
                || host.Any(ch => char.IsControl(ch) || char.IsWhiteSpace(ch))
                || HttpDurableIngestClient.HasUnpairedSurrogate(host))
            {
                throw new InvalidOperationException($"{EmailHostSetting} must be at most 255 valid characters without whitespace or control characters.");
            }

            if (from.Length > 320
                || from.Any(char.IsControl)
                || HttpDurableIngestClient.HasUnpairedSurrogate(from)
                || !MailAddress.TryCreate(from, out _))
            {
                throw new InvalidOperationException($"{EmailFromSetting} must be a valid email address.");
            }

            if (recipients.Length > 100)
            {
                throw new InvalidOperationException($"{EmailToSetting} cannot exceed 100 recipients.");
            }

            foreach (string recipient in recipients)
            {
                if (recipient.Length > 320
                    || recipient.Any(char.IsControl)
                    || HttpDurableIngestClient.HasUnpairedSurrogate(recipient)
                    || !MailAddress.TryCreate(recipient, out _))
                {
                    throw new InvalidOperationException($"{EmailToSetting} contains an invalid email address.");
                }
            }

            if ((username is null) != (password is null))
            {
                throw new InvalidOperationException($"{EmailUsernameSetting} and {EmailPasswordFileSetting} must be configured together.");
            }

            if (username is not null
                && (username.Length > 320
                    || username.Any(char.IsControl)
                    || HttpDurableIngestClient.HasUnpairedSurrogate(username)))
            {
                throw new InvalidOperationException($"{EmailUsernameSetting} must be at most 320 valid characters without control characters.");
            }

            if (password is not null && !useTls)
            {
                throw new InvalidOperationException($"{EmailUseTlsSetting} must be true when SMTP credentials are configured.");
            }
        }

        return new AlertNotificationOptions
        {
            TeamsWebhookUri = webhook,
            EmailHost = host,
            EmailPort = port,
            EmailFrom = from,
            EmailRecipients = recipients,
            EmailUsername = username,
            EmailPassword = password,
            EmailUseTls = useTls,
            ConsoleBaseUrl = consoleUrl,
            DedupWindow = TimeSpan.FromMinutes(dedupMinutes)
        };
    }

    private const int MaximumSecretFileBytes = 4_096;

    private static string ReadBoundedSecretFile(string path, string settingName)
    {
        if (path.Any(char.IsControl) || HttpDurableIngestClient.HasUnpairedSurrogate(path))
        {
            throw new InvalidOperationException($"{settingName} file path must not contain control or invalid Unicode characters.");
        }

        const int maximumRawBytes = MaximumSecretFileBytes + 3;
        byte[] buffer = new byte[maximumRawBytes + 1];
        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            if (total > maximumRawBytes)
            {
                throw new InvalidOperationException($"{settingName} exceeds {MaximumSecretFileBytes} bytes.");
            }

            int offset = total >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF ? 3 : 0;
            if (total - offset > MaximumSecretFileBytes)
            {
                throw new InvalidOperationException($"{settingName} exceeds {MaximumSecretFileBytes} bytes.");
            }

            string value = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(buffer, offset, total - offset)
                .Trim();
            if (string.IsNullOrEmpty(value)
                || value.Any(char.IsControl)
                || HttpDurableIngestClient.HasUnpairedSurrogate(value))
            {
                throw new InvalidOperationException($"{settingName} file must contain a non-empty valid value without control characters.");
            }

            return value;
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidOperationException($"{settingName} file must contain valid UTF-8 text.", exception);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new InvalidOperationException($"{settingName} file could not be read.", exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static Uri? ReadHttpsUriFile(string? path, string settingName)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string raw = ReadBoundedSecretFile(path.Trim(), settingName);
        if (!Uri.TryCreate(raw, UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new InvalidOperationException($"{settingName} must contain an absolute https:// URL without embedded credentials or fragments.");
        }

        return uri;
    }

    private static Uri? ReadOptionalConsoleUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > 2048
            || trimmed.Any(char.IsControl)
            || HttpDurableIngestClient.HasUnpairedSurrogate(trimmed)
            || !Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new InvalidOperationException($"{ConsoleUrlSetting} must be an absolute https:// URL without credentials, query strings or fragments.");
        }

        return uri;
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

/// <summary>Outbound plain-language alert notification channel.</summary>
public interface IAlertNotificationChannel
{
    string Name { get; }
    bool IsConfigured { get; }
    Task SendAsync(AlertNotificationMessage message, CancellationToken cancellationToken);
}

/// <summary>Posts metadata-only plain-language alerts to a Microsoft Teams webhook over HTTPS.</summary>
public sealed class TeamsWebhookAlertChannel(
    AlertNotificationOptions options,
    IHttpClientFactory httpClientFactory,
    TimeProvider? clock = null) : IAlertNotificationChannel
{
    public const string HttpClientName = "bower-alert-teams";

    private readonly TimeProvider clock = clock ?? TimeProvider.System;

    public string Name => "teams";
    public bool IsConfigured => options.TeamsConfigured;

    public async Task SendAsync(AlertNotificationMessage message, CancellationToken cancellationToken)
    {
        if (options.TeamsWebhookUri is null)
        {
            return;
        }

        if (!options.TeamsWebhookUri.IsAbsoluteUri
            || !string.Equals(options.TeamsWebhookUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(options.TeamsWebhookUri.Host)
            || options.TeamsWebhookUri.OriginalString.Any(char.IsControl)
            || HttpDurableIngestClient.HasUnpairedSurrogate(options.TeamsWebhookUri.OriginalString)
            || !string.IsNullOrEmpty(options.TeamsWebhookUri.UserInfo)
            || !string.IsNullOrEmpty(options.TeamsWebhookUri.Fragment))
        {
            throw new InvalidOperationException("Teams webhook URL must be an absolute https:// URL without embedded credentials or fragments.");
        }

        string title = $"Bower alert ({message.Severity.ToUpperInvariant()}): {message.ConditionId}";
        StringBuilder text = new();
        text.Append(message.Summary).Append("\n\nSuggested fix: ").Append(message.SuggestedFix);
        if (message.ConsoleAlertsUrl is not null)
        {
            text.Append("\n\nConsole (sign-in required): ").Append(message.ConsoleAlertsUrl);
        }

        TeamsWebhookPayload payload = new(title, text.ToString());
        string json = JsonSerializer.Serialize(payload, ManagementJsonContext.Default.TeamsWebhookPayload);
        using HttpClient client = httpClientFactory.CreateClient(HttpClientName);
        using HttpRequestMessage request = new(HttpMethod.Post, options.TeamsWebhookUri)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        TimeSpan maxTimeout = TimeSpan.FromMilliseconds(int.MaxValue);
        TimeSpan timeout = client.Timeout != Timeout.InfiniteTimeSpan && client.Timeout > TimeSpan.Zero
            ? (client.Timeout > maxTimeout ? maxTimeout : client.Timeout)
            : TimeSpan.FromSeconds(15);
        using CancellationTokenSource timeoutCts = new(timeout, this.clock);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            timeoutCts.Token);
        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            deadline.Token);
        if (!response.IsSuccessStatusCode)
        {
            try
            {
                await HttpGuardHelpers.DrainBoundedAsync(response.Content, 16 * 1024, deadline.Token);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Best-effort drain on error responses so the HTTP status failure is not masked.
            }

            response.EnsureSuccessStatusCode();
        }

        await HttpGuardHelpers.DrainBoundedAsync(response.Content, 16 * 1024, deadline.Token);
    }
}

public sealed record TeamsWebhookPayload(string Title, string Text);

/// <summary>Sends metadata-only plain-language alerts via SMTP email (zero extra dependencies).</summary>
public sealed class SmtpEmailAlertChannel(AlertNotificationOptions options, TimeProvider? clock = null) : IAlertNotificationChannel
{
    private static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(15);
    private readonly TimeProvider clock = clock ?? TimeProvider.System;

    public string Name => "email";
    public bool IsConfigured => options.EmailConfigured;

    public async Task SendAsync(AlertNotificationMessage message, CancellationToken cancellationToken)
    {
        if (!options.EmailConfigured)
        {
            return;
        }

        using MailMessage mail = new()
        {
            From = new MailAddress(options.EmailFrom!),
            Subject = SanitizeHeaderValue($"[Bower {message.Severity.ToUpperInvariant()}] {message.Summary}"),
            Body = BuildBody(message),
            IsBodyHtml = false
        };
        foreach (string recipient in options.EmailRecipients)
        {
            mail.To.Add(recipient);
        }

        using SmtpClient smtp = new(options.EmailHost!, options.EmailPort)
        {
            EnableSsl = options.EmailUseTls,
            Timeout = (int)SendTimeout.TotalMilliseconds
        };
        if (options.EmailUsername is not null && options.EmailPassword is not null)
        {
            smtp.Credentials = new NetworkCredential(options.EmailUsername, options.EmailPassword);
        }

        // SmtpClient.Timeout applies only to synchronous Send; enforce an explicit async deadline.
        using CancellationTokenSource timeoutCts = new(SendTimeout, this.clock);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            timeoutCts.Token);
        await smtp.SendMailAsync(mail, deadline.Token);
    }

    public static string SanitizeHeaderValue(string value)
    {
        const int maxLength = 200;
        StringBuilder cleaned = new(Math.Min(value.Length, maxLength));
        bool previousSpace = false;
        for (int index = 0; index < value.Length; index++)
        {
            if (cleaned.Length >= maxLength)
            {
                break;
            }

            char ch = value[index];
            if (char.IsHighSurrogate(ch))
            {
                if (index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    if (cleaned.Length + 2 > maxLength)
                    {
                        break;
                    }

                    cleaned.Append(ch);
                    cleaned.Append(value[index + 1]);
                    index++;
                    previousSpace = false;
                    continue;
                }

                ch = ' ';
            }
            else if (char.IsLowSurrogate(ch) || char.IsControl(ch))
            {
                ch = ' ';
            }

            if (ch == ' ')
            {
                if (cleaned.Length == 0 || previousSpace)
                {
                    continue;
                }

                previousSpace = true;
            }
            else
            {
                previousSpace = false;
            }

            cleaned.Append(ch);
        }

        return cleaned.ToString().TrimEnd();
    }

    private static string BuildBody(AlertNotificationMessage message)
    {
        StringBuilder builder = new();
        builder.AppendLine("Bower fleet alert (metadata only; no event content is included).");
        builder.AppendLine();
        builder.Append("Condition: ").AppendLine(message.ConditionId);
        builder.Append("Severity: ").AppendLine(message.Severity);
        builder.Append("Summary: ").AppendLine(message.Summary);
        builder.Append("Suggested fix: ").AppendLine(message.SuggestedFix);
        if (message.ConsoleAlertsUrl is not null)
        {
            builder.Append("Open console (sign-in required): ").AppendLine(message.ConsoleAlertsUrl);
        }

        return builder.ToString();
    }
}
