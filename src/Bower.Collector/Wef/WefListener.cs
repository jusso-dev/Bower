using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Bower.Abstractions;
using Bower.Collector.Relay;
using Bower.Source.WindowsEventLog;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace Bower.Collector.Wef;

/// <summary>
/// Opt-in native Windows Event Forwarding (MS-WSMV / WS-Eventing) listener
/// (<c>BOWER_WEF_LISTEN_URL</c>): a dedicated Kestrel HTTPS server in the collector process,
/// HTTP/1.1 over TLS 1.2/1.3 with required mutual TLS client certificates validated against
/// <c>BOWER_WEF_CLIENT_CA_BUNDLE</c>.
/// <para>
/// Serves <c>POST /wsman</c> and <c>POST /wsman/SubscriptionManager/WEC</c>, delegates SOAP
/// parsing, allow-list enforcement and durable per-client bookmarks to
/// <see cref="WefSubscriptionEndpointHandler"/>, and never logs SOAP payloads, event XML,
/// bookmarks or certificate material.
/// </para>
/// </summary>
public sealed partial class WefListener : IHostedService, IAsyncDisposable
{
    public const int MaximumConcurrentRequests = 16;
    public const string WsmanPath = "/wsman";
    public const string SubscriptionManagerPath = "/wsman/SubscriptionManager/WEC";
    private const int MaximumWireEnvelopeBytes = WefSoapLimits.MaximumEnvelopeBytes + 3;
    private static readonly TimeSpan BodyReadTimeout = TimeSpan.FromSeconds(30);

    private readonly CollectorSettings settings;
    private readonly WefClientCertificateAuthenticator authenticator;
    private readonly WefSubscriptionEndpointHandler handler;
    private readonly WindowsEventLogBookmarks bookmarks;
    private readonly TimeProvider clock;
    private readonly X509Certificate2 certificate;
    private readonly ILogger<WefListener> logger;
    private readonly CollectorIntakeGate? intakeGate;
    private readonly ManagedPrivacyProfileState? managedPrivacy;
    private readonly SemaphoreSlim requestSlots = new(MaximumConcurrentRequests, MaximumConcurrentRequests);
    private readonly Lock disposeGate = new();
    private WebApplication? app;
    private Task? disposeTask;

    internal WefListener(
        CollectorSettings settings,
        WefClientCertificateAuthenticator authenticator,
        WefSubscriptionEndpointHandler handler,
        WindowsEventLogBookmarks bookmarks,
        TimeProvider clock,
        ILogger<WefListener> logger,
        CollectorIntakeGate? intakeGate = null,
        ManagedPrivacyProfileState? managedPrivacy = null)
    {
        this.settings = settings;
        this.authenticator = authenticator;
        this.handler = handler;
        this.bookmarks = bookmarks;
        this.clock = clock;
        this.logger = logger;
        this.intakeGate = intakeGate;
        this.managedPrivacy = managedPrivacy;
        // Read at construction so a bad certificate or key stops start-up.
        certificate = RelayCertificates.Load(
            settings.WefCertificateFile!,
            settings.WefKeyFile!,
            "BOWER_WEF_CERTIFICATE_FILE and BOWER_WEF_KEY_FILE");
    }

    /// <summary>Bound addresses once started (the port is assigned when the URL uses port 0).</summary>
    public IReadOnlyList<Uri> Addresses =>
        app?.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses
            .Select(address => new Uri(address)).ToArray() ?? [];

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await bookmarks.Store.InitializeAsync(cancellationToken);

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Configuration.Sources.Clear();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = MaximumWireEnvelopeBytes;
            options.Limits.MaxConcurrentConnections = 512;
            options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(15);
            options.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(60);
            Uri listen = settings.WefListenUrl!;
            Action<ListenOptions> configure = listenOptions =>
            {
                listenOptions.Protocols = HttpProtocols.Http1;
                listenOptions.UseHttps(new HttpsConnectionAdapterOptions
                {
                    ServerCertificate = certificate,
                    ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                    SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CheckCertificateRevocation = false,
                    ClientCertificateValidation = (presented, _, _) =>
                        authenticator.ValidateAndIdentify(presented, clock.GetUtcNow()) is not null
                });
            };
            if (string.Equals(listen.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                options.ListenLocalhost(listen.Port, configure);
            }
            else if (IPAddress.TryParse(listen.Host.Trim('[', ']'), out IPAddress? address))
            {
                options.Listen(address, listen.Port, configure);
            }
            else
            {
                options.ListenAnyIP(listen.Port, configure);
            }
        });
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole(options =>
        {
            options.SingleLine = true;
            options.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
            options.UseUtcTimestamp = true;
        });
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        builder.Logging.AddFilter("Microsoft.Hosting", LogLevel.Warning);

        WebApplication wef = builder.Build();
        wef.Use(async (context, next) =>
        {
            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.Headers.CacheControl = "no-store";
            await next(context);
        });
        wef.MapPost(WsmanPath, HandleRequestAsync);
        wef.MapPost(SubscriptionManagerPath, HandleRequestAsync);
        try
        {
            await wef.StartAsync(cancellationToken);
        }
        catch
        {
            await wef.DisposeAsync();
            throw;
        }

        app = wef;
        LogStarted(logger, authenticator.TrustedRootCount);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (app is not null)
        {
            await app.StopAsync(cancellationToken);
        }
    }

    public ValueTask DisposeAsync()
    {
        Task? pending;
        lock (disposeGate)
        {
            disposeTask ??= DisposeCoreAsync();
            pending = disposeTask;
        }

        return new ValueTask(pending);
    }

    private async Task DisposeCoreAsync()
    {
        try
        {
            if (app is not null)
            {
                WebApplication active = app;
                app = null;
                await active.DisposeAsync();
            }
        }
        finally
        {
            certificate.Dispose();
            // requestSlots is not disposed: an in-flight request still running after a forced shutdown releases it.
        }
    }

    private async Task HandleRequestAsync(HttpContext context)
    {
        string? machineId = authenticator.ValidateAndIdentify(context.Connection.ClientCertificate, clock.GetUtcNow());
        if (machineId is null)
        {
            await WriteSoapAsync(
                context,
                StatusCodes.Status401Unauthorized,
                WefSoapResponses.Fault(null, WefEndpointFailures.MachineIdentityRequired, "Valid client certificate identity is required."));
            return;
        }

        if (intakeGate is { IsPaused: true })
        {
            context.Response.Headers.RetryAfter = "60";
            await WriteSoapAsync(
                context,
                StatusCodes.Status503ServiceUnavailable,
                WefSoapResponses.Fault(null, WefEndpointFailures.Backpressure, "Collector intake is paused; retry later.", serverFault: true));
            return;
        }

        if (managedPrivacy is { AcceptsEvents: false })
        {
            context.Response.Headers.RetryAfter = "30";
            await WriteSoapAsync(
                context,
                StatusCodes.Status503ServiceUnavailable,
                WefSoapResponses.Fault(null, WefEndpointFailures.Backpressure, "Collector privacy profile is not ready; retry later.", serverFault: true));
            return;
        }

        if (!await requestSlots.WaitAsync(0, context.RequestAborted))
        {
            context.Response.Headers.RetryAfter = "1";
            await WriteSoapAsync(
                context,
                StatusCodes.Status503ServiceUnavailable,
                WefSoapResponses.Fault(null, WefEndpointFailures.Backpressure, "WEF listener is busy; retry shortly.", serverFault: true));
            return;
        }

        try
        {
            if (context.Request.Headers.ContentType.Count > 1
                || !IsAcceptedSoapContentType(context.Request.ContentType))
            {
                await WriteSoapAsync(
                    context,
                    StatusCodes.Status415UnsupportedMediaType,
                    WefSoapResponses.Fault(null, WefSoapFailures.SoapInvalid, "WEF request requires application/soap+xml or XML content type."));
                return;
            }

            if (context.Request.ContentLength is < 0)
            {
                await WriteSoapAsync(
                    context,
                    StatusCodes.Status400BadRequest,
                    WefSoapResponses.Fault(null, WefSoapFailures.XmlInvalid, "WEF request Content-Length header is invalid."));
                return;
            }

            if (context.Request.ContentLength > MaximumWireEnvelopeBytes)
            {
                await WriteSoapAsync(
                    context,
                    StatusCodes.Status413PayloadTooLarge,
                    WefSoapResponses.Fault(null, WefSoapFailures.EnvelopeTooLarge, "WEF SOAP request exceeds maximum size."));
                return;
            }

            byte[]? body;
            using (CancellationTokenSource timeoutCts = new(BodyReadTimeout, clock))
            using (CancellationTokenSource readTimeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, timeoutCts.Token))
            {
                try
                {
                    body = await HttpGuardHelpers.ReadBoundedAsync(
                        context.Request.Body,
                        MaximumWireEnvelopeBytes,
                        readTimeout.Token);
                }
                catch (Microsoft.AspNetCore.Http.BadHttpRequestException exception) when (!context.RequestAborted.IsCancellationRequested)
                {
                    int statusCode = exception.StatusCode == StatusCodes.Status413PayloadTooLarge
                        ? StatusCodes.Status413PayloadTooLarge
                        : StatusCodes.Status400BadRequest;
                    string code = statusCode == StatusCodes.Status413PayloadTooLarge
                        ? WefSoapFailures.EnvelopeTooLarge
                        : WefSoapFailures.XmlInvalid;
                    await WriteSoapAsync(context, statusCode, WefSoapResponses.Fault(null, code, "WEF request body could not be read."));
                    return;
                }
                catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested && timeoutCts.IsCancellationRequested)
                {
                    await WriteSoapAsync(
                        context,
                        StatusCodes.Status408RequestTimeout,
                        WefSoapResponses.Fault(null, WefSoapFailures.XmlInvalid, "WEF request body timed out."));
                    return;
                }
            }

            if (body is null)
            {
                await WriteSoapAsync(
                    context,
                    StatusCodes.Status413PayloadTooLarge,
                    WefSoapResponses.Fault(null, WefSoapFailures.EnvelopeTooLarge, "WEF SOAP request exceeds maximum size."));
                return;
            }

            WefEndpointResponse result;
            try
            {
                result = await handler.HandleAsync(body, machineId, context.RequestAborted);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(body);
            }

            if (result.StatusCode == StatusCodes.Status503ServiceUnavailable)
            {
                context.Response.Headers.RetryAfter = "5";
            }

            await WriteSoapAsync(context, result.StatusCode, result.SoapXml, result.ContentType);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !context.RequestAborted.IsCancellationRequested)
        {
            if (context.RequestAborted.IsCancellationRequested)
            {
                return;
            }

            LogRequestFailure(logger, exception.GetType().Name);
            if (!context.Response.HasStarted)
            {
                context.Response.Headers.RetryAfter = "5";
                await WriteSoapAsync(
                    context,
                    StatusCodes.Status503ServiceUnavailable,
                    WefSoapResponses.Fault(null, WefEndpointFailures.SubmitFailed, "WEF collector is temporarily unavailable; retry later.", serverFault: true));
            }
        }
        finally
        {
            requestSlots.Release();
        }
    }

    internal static bool IsAcceptedSoapContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
        {
            return true;
        }

        if (!MediaTypeHeaderValue.TryParse(contentType, out MediaTypeHeaderValue? parsed))
        {
            return false;
        }

        return string.Equals(parsed.MediaType, "application/soap+xml", StringComparison.OrdinalIgnoreCase)
            || string.Equals(parsed.MediaType, "text/xml", StringComparison.OrdinalIgnoreCase)
            || string.Equals(parsed.MediaType, "application/xml", StringComparison.OrdinalIgnoreCase);
    }

    private static Task WriteSoapAsync(
        HttpContext context,
        int statusCode,
        string soapXml,
        string contentType = WefSubscriptionEndpointHandler.SoapMediaType)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = contentType;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        return context.Response.WriteAsync(soapXml, Encoding.UTF8, context.RequestAborted);
    }

    [LoggerMessage(
        EventId = 1460,
        Level = LogLevel.Information,
        Message = "Native WEF mutual-TLS listener started with {TrustedRoots} trusted client CA certificate(s).")]
    private static partial void LogStarted(ILogger logger, int trustedRoots);

    [LoggerMessage(
        EventId = 1461,
        Level = LogLevel.Warning,
        Message = "Native WEF request failed with {FailureType}; the forwarder will retry.")]
    private static partial void LogRequestFailure(ILogger logger, string failureType);
}
