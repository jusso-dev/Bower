using System.Net;
using System.Security.Authentication;
using System.Security.Claims;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using Bower.Jobs;
using Bower.Management.Api.Jobs;
using Bower.Pipeline;
using Bower.ServiceDefaults;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

namespace Bower.Management.Api;

/// <summary>Composes the management API host. Kept separate from Program for integration tests.</summary>
public static class ManagementApplication
{
    /// <summary>Default scheme: forwards to the collector credential or the interactive scheme.</summary>
    public const string SelectorScheme = "Bower";

    public static WebApplication Build(
        string[] args,
        Action<WebApplicationBuilder>? configure = null,
        string? environmentName = null)
    {
        // Slim builder: no reflection-based startup, as Native AOT requires. HTTPS endpoint
        // configuration is opted back in because TLS may terminate at Kestrel.
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            Args = args,
            EnvironmentName = environmentName
        });
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.Services.ConfigureHttpJsonOptions(options =>
        {
            // Source-generated metadata only (Native AOT): no reflection fallback.
            options.SerializerOptions.TypeInfoResolverChain.Clear();
            options.SerializerOptions.TypeInfoResolverChain.Add(ManagementJsonContext.Default);
            // Enum names as written, integers rejected (one converter per wire enum).
            options.SerializerOptions.Converters.Add(new JsonStringEnumConverter<CollectorStatus>(null, false));
            options.SerializerOptions.Converters.Add(new JsonStringEnumConverter<PipelineNodeKind>(null, false));
            options.SerializerOptions.Converters.Add(new JsonStringEnumConverter<CustomLogFormat>(null, false));
            options.SerializerOptions.Converters.Add(new JsonStringEnumConverter<CustomLogValueType>(null, false));
            options.SerializerOptions.Converters.Add(new JsonStringEnumConverter<PrivacyProfileVersionStatus>(null, false));
        });
        string listenUrl = string.IsNullOrWhiteSpace(builder.Configuration["BOWER_MANAGEMENT_LISTEN_URL"])
            ? "http://127.0.0.1:4320"
            : builder.Configuration["BOWER_MANAGEMENT_LISTEN_URL"]!.Trim();
        if (listenUrl.Length > 2048
            || listenUrl.Any(char.IsControl)
            || HttpDurableIngestClient.HasUnpairedSurrogate(listenUrl)
            || !Uri.TryCreate(listenUrl, UriKind.Absolute, out Uri? parsedListenUrl)
            || parsedListenUrl.Scheme is not ("http" or "https")
            || string.IsNullOrEmpty(parsedListenUrl.Host)
            || !string.IsNullOrEmpty(parsedListenUrl.UserInfo)
            || !string.IsNullOrEmpty(parsedListenUrl.Query)
            || !string.IsNullOrEmpty(parsedListenUrl.Fragment))
        {
            throw new InvalidOperationException(
                "BOWER_MANAGEMENT_LISTEN_URL must be an absolute http or https URL without credentials, query or fragment.");
        }

        builder.WebHost.UseUrls(listenUrl);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = 1_048_576;
            options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(15);
            options.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(60);
        });
        // Prevent HttpClient Information logs from printing secret webhook URLs or query strings.
        builder.Logging.AddFilter("System.Net.Http", LogLevel.Warning);
        // OpenTelemetry export for the Aspire local harness; a no-op unless
        // OTEL_EXPORTER_OTLP_ENDPOINT is set (no shipped deployment sets it).
        builder.AddBowerServiceDefaults();

        string? authMode = builder.Configuration["BOWER_AUTH_MODE"]?.Trim();
        if (!string.IsNullOrEmpty(authMode)
            && !string.Equals(authMode, "entra", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(authMode, "development", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("BOWER_AUTH_MODE must be 'entra' or 'development'.");
        }

        bool developmentAuthentication = string.Equals(
            authMode,
            "development",
            StringComparison.OrdinalIgnoreCase);
        if (developmentAuthentication && !builder.Environment.IsDevelopment())
        {
            throw new InvalidOperationException(
                "BOWER_AUTH_MODE=development is allowed only in the Development environment.");
        }

        // A policy scheme picks the handler per request: enrolled-collector assertions go to
        // the credential handler, everything else to Entra (or development) authentication.
        string interactiveScheme = developmentAuthentication
            ? DevelopmentAuthenticationHandler.AuthenticationScheme
            : JwtBearerDefaults.AuthenticationScheme;
        AuthenticationBuilder authentication = builder.Services
            .AddAuthentication(SelectorScheme)
            .AddPolicyScheme(SelectorScheme, SelectorScheme, options =>
                options.ForwardDefaultSelector = context => CollectorEnrolment.HasAssertion(context.Request)
                    ? CollectorCredentialAuthenticationHandler.SchemeName
                    : interactiveScheme)
            .AddScheme<AuthenticationSchemeOptions, CollectorCredentialAuthenticationHandler>(
                CollectorCredentialAuthenticationHandler.SchemeName,
                _ => { });
        if (developmentAuthentication)
        {
            authentication.AddScheme<AuthenticationSchemeOptions, DevelopmentAuthenticationHandler>(
                DevelopmentAuthenticationHandler.AuthenticationScheme,
                _ => { });
        }
        else
        {
            string tenantId = RequiredConfiguration(builder.Configuration, "Bower:Entra:TenantId");
            if (!Guid.TryParse(tenantId, out Guid parsedTenantId) || parsedTenantId == Guid.Empty)
            {
                throw new InvalidOperationException("Bower:Entra:TenantId must be a valid single-tenant Entra GUID.");
            }

            string audience = RequiredConfiguration(builder.Configuration, "Bower:Entra:Audience");
            if (audience.Length > 256
                || audience.Contains('*', StringComparison.Ordinal)
                || audience.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
                || HttpDurableIngestClient.HasUnpairedSurrogate(audience))
            {
                throw new InvalidOperationException(
                    "Bower:Entra:Audience must be an exact application ID or URI without wildcards, whitespace or control characters.");
            }

            authentication.AddJwtBearer(options =>
            {
                options.Authority = $"https://login.microsoftonline.com/{tenantId}/v2.0";
                options.Audience = audience;
                options.MapInboundClaims = false;
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    NameClaimType = "name",
                    RoleClaimType = "roles",
                    ValidateAudience = true,
                    ValidateIssuer = true,
                    ValidateIssuerSigningKey = true,
                    ValidateLifetime = true,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ClockSkew = TimeSpan.FromMinutes(2)
                };
            });
        }

        builder.Services.AddAuthorization(options =>
        {
            options.FallbackPolicy = new AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .Build();
            options.AddPolicy("View", policy => policy.RequireRole(BowerRoles.Interactive));
            options.AddPolicy(
                "Operate",
                policy => policy.RequireRole(
                    BowerRoles.Operator,
                    BowerRoles.Approver,
                    BowerRoles.Administrator));
            options.AddPolicy(
                "Approve",
                policy => policy.RequireRole(BowerRoles.Approver, BowerRoles.Administrator));
            options.AddPolicy("Administer", policy => policy.RequireRole(BowerRoles.Administrator));
            options.AddPolicy("Collector", policy => policy.RequireRole(BowerRoles.Collector));
            // Only a key-bound credential can rotate itself; Entra collectors have none.
            options.AddPolicy(
                "EnrolledCollector",
                policy => policy.RequireRole(BowerRoles.Collector).RequireClaim(CollectorEnrolment.CredentialIdClaim));
        });

        string databasePath = builder.Configuration["BOWER_MANAGEMENT_DB_PATH"]
            ?? Path.Combine(AppContext.BaseDirectory, "data", "management.db");
        builder.Services.AddSingleton(new ManagementStore(databasePath));
        builder.Services.AddSingleton(TimeProvider.System);
        // Optional: without a key the deployment endpoint answers 503 and all else works.
        builder.Services.AddSingleton(ManagedPrivacyProfileSigner.FromFile(
            builder.Configuration[ManagedPrivacyProfileSigner.KeyFileSetting]));
        // Optional: without a key commands cannot be issued (503) and all else works.
        builder.Services.AddSingleton(ManagementCommandSigner.FromFile(
            builder.Configuration[ManagementCommandSigner.KeyFileSetting]));
        // Optional: without a key approved source setups cannot be downloaded signed (503).
        builder.Services.AddSingleton(SourceSetupSigner.FromFile(
            builder.Configuration[SourceSetupSigner.KeyFileSetting]));
        // Optional: without trusted keys offline site bundle imports are refused (503).
        builder.Services.AddSingleton(OfflineSiteTrustKeys.FromConfiguration(builder.Configuration));
        // Optional: signed pack gallery directory + trusted signing keys (fail closed when keys absent).
        builder.Services.AddSingleton(PackGalleryService.FromConfiguration(builder.Configuration));
        // Optional: durable Azure Functions ingest DLQ visibility and audited replay (#137).
        builder.Services.AddSingleton<IDurableIngestClient>(
            HttpDurableIngestClient.FromConfiguration(builder.Configuration, builder.Environment.IsDevelopment()));

        string[] allowedOrigins = builder.Configuration
            .GetSection("Bower:AllowedOrigins")
            .Get<string[]>()
            ?? (builder.Environment.IsDevelopment() ? ["http://localhost:5173"] : []);
        string? trustedProxies = builder.Configuration["BOWER_MANAGEMENT_TRUSTED_PROXIES"];
        List<System.Net.IPNetwork> parsedProxyNetworks = [];
        List<IPAddress> parsedProxyIps = [];
        if (!string.IsNullOrWhiteSpace(trustedProxies))
        {
            foreach (string entry in trustedProxies.Split(
                [',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (entry.Contains('/', StringComparison.Ordinal) && System.Net.IPNetwork.TryParse(entry, out System.Net.IPNetwork network))
                {
                    parsedProxyNetworks.Add(network);
                }
                else if (IPAddress.TryParse(entry, out IPAddress? proxyIp))
                {
                    parsedProxyIps.Add(proxyIp);
                }
                else
                {
                    throw new InvalidOperationException($"BOWER_MANAGEMENT_TRUSTED_PROXIES contains an invalid IP or CIDR entry: '{entry}'.");
                }
            }
        }

        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = 2;
            foreach (System.Net.IPNetwork network in parsedProxyNetworks)
            {
                options.KnownIPNetworks.Add(network);
            }

            foreach (IPAddress proxyIp in parsedProxyIps)
            {
                options.KnownProxies.Add(proxyIp);
            }
        });
        builder.Services.AddCors(options =>
            options.AddDefaultPolicy(policy =>
                policy.WithOrigins(allowedOrigins)
                    .WithHeaders("Authorization", "Content-Type")
                    .WithMethods("GET", "POST")));

        int requestsPerMinute = ReadBoundedInt(builder.Configuration, "BOWER_MANAGEMENT_RATE_PER_MINUTE", 600, 1, 100_000);
        int enrolmentRequestsPerMinute = ReadBoundedInt(builder.Configuration, "BOWER_MANAGEMENT_ENROLMENT_RATE_PER_MINUTE", 10, 1, 10_000);
        _ = ReadBoundedInt(builder.Configuration, "BOWER_COLLECTOR_INACTIVE_DAYS", 30, 1, 365);
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            // Partition by authenticated principal, falling back to the client address.
            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
                RateLimitPartition.GetFixedWindowLimiter(
                    context.User.FindFirstValue("oid")
                        ?? context.Connection.RemoteIpAddress?.ToString()
                        ?? "anonymous",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = requestsPerMinute,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    }));
            // Enrolment is anonymous (the token is the credential), so it gets a far tighter
            // per-address budget: every refused token writes an audit row.
            options.AddPolicy(EnrolmentEndpoints.RateLimitPolicy, context =>
                RateLimitPartition.GetFixedWindowLimiter(
                    context.Connection.RemoteIpAddress?.ToString() ?? "anonymous",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = enrolmentRequestsPerMinute,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    }));
        });
        builder.Services.AddHsts(options =>
        {
            options.MaxAge = TimeSpan.FromDays(365);
            options.IncludeSubDomains = true;
        });

        // Onboarding canary: opt-in server configuration; invalid values fail start-up.
        builder.Services.AddSingleton(SetupCanaryOptions.FromConfiguration(builder.Configuration));
        builder.Services.AddSingleton(new SetupEnvironment(
            developmentAuthentication,
            builder.Configuration["Bower:Entra:TenantId"],
            builder.Configuration["Bower:Entra:Audience"]));
        builder.Services.AddSingleton<ISetupEvidenceClientFactory, SetupEvidenceClientFactory>();
        builder.Services.AddSingleton<SetupCanaryService>();

        builder.Services.AddSingleton(AlertNotificationOptions.FromConfiguration(builder.Configuration));
        builder.Services.AddHttpClient(TeamsWebhookAlertChannel.HttpClientName, client =>
            client.Timeout = TimeSpan.FromSeconds(15))
            .ConfigurePrimaryHttpMessageHandler(() =>
            {
                SocketsHttpHandler handler = new()
                {
                    AllowAutoRedirect = false,
                    AutomaticDecompression = System.Net.DecompressionMethods.None,
                    ConnectTimeout = TimeSpan.FromSeconds(10),
                    UseCookies = false,
                    PooledConnectionLifetime = TimeSpan.FromMinutes(10)
                };
                handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                return handler;
            });
        builder.Services.AddSingleton<IAlertNotificationChannel, TeamsWebhookAlertChannel>();
        builder.Services.AddSingleton<IAlertNotificationChannel, SmtpEmailAlertChannel>();

        builder.Services.AddBowerBackgroundJobs("bower-management", workerCount: 1);
        builder.Services.AddTransient<CollectorStalenessJob>();
        builder.Services.AddTransient<CollectorInactivityJob>();
        builder.Services.AddTransient<AlertNotificationJob>();

        configure?.Invoke(builder);

        WebApplication app = builder.Build();
        app.UseForwardedHeaders();
        if (!app.Environment.IsDevelopment())
        {
            // Emitted only on HTTPS requests; TLS terminates at Kestrel or the proxy.
            app.UseHsts();
        }

        app.Use(
            async (context, next) =>
            {
                context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
                context.Response.Headers.Append("Referrer-Policy", "no-referrer");
                context.Response.Headers.Append("X-Frame-Options", "DENY");
                context.Response.Headers.Append(
                    "Permissions-Policy",
                    "camera=(), microphone=(), geolocation=()");
                context.Response.Headers.Append(
                    "Content-Security-Policy",
                    "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; " +
                    "form-action 'self'; img-src 'self' data:; font-src 'self'; " +
                    "style-src 'self'; script-src 'self'; " +
                    "connect-src 'self' https://login.microsoftonline.com; " +
                    "frame-src https://login.microsoftonline.com;");
                if (context.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase)
                    || context.Request.Path.Equals("/health", StringComparison.OrdinalIgnoreCase))
                {
                    context.Response.Headers.CacheControl = "no-store";
                }

                await next(context);
            });
        // Runtime console settings (public SPA values, never secrets) so one published image
        // serves any tenant. Falls back to the bundled static config.js when unset.
        string? consoleConfig = ConsoleConfigScript(builder.Configuration, developmentAuthentication);
        if (consoleConfig is not null)
        {
            app.Use(async (context, next) =>
            {
                if (HttpMethods.IsGet(context.Request.Method)
                    && context.Request.Path.Equals("/config.js", StringComparison.Ordinal))
                {
                    context.Response.ContentType = "application/javascript; charset=utf-8";
                    context.Response.Headers.CacheControl = "no-store";
                    await context.Response.WriteAsync(consoleConfig);
                    return;
                }

                await next(context);
            });
        }

        // Public console assets are served before authentication: the fallback policy would
        // otherwise require a token for the JavaScript that performs the sign-in.
        string indexPath = Path.Combine(app.Environment.WebRootPath ?? string.Empty, "index.html");
        if (File.Exists(indexPath))
        {
            app.UseDefaultFiles();
            app.UseStaticFiles();
        }

        app.UseCors();
        app.UseAuthentication();
        app.UseRateLimiter();
        app.UseAuthorization();

        MapApi(app.MapGroup("/api"), developmentAuthentication);

        app.MapGet("/health", () => Results.Ok(new HealthResponse("healthy")))
            .AllowAnonymous()
            .DisableRateLimiting();

        if (File.Exists(indexPath))
        {
            app.MapFallbackToFile("index.html").AllowAnonymous();
        }

        return app;
    }

    /// <summary>Initialises storage and registers recurring jobs. Call before RunAsync.</summary>
    public static async Task InitializeAsync(WebApplication app, CancellationToken cancellationToken)
    {
        ManagementStore store = app.Services.GetRequiredService<ManagementStore>();
        await store.InitializeAsync(cancellationToken);
        // A canary left running by a previous process can never complete.
        await store.InterruptSetupCanaryRunsAsync(
            app.Services.GetRequiredService<TimeProvider>().GetUtcNow(), cancellationToken);
        RecurringJobRegistry jobs = app.Services.GetRequiredService<RecurringJobRegistry>();
        jobs.AddOrUpdate<CollectorStalenessJob>(
            CollectorStalenessJob.Id,
            (job, token) => job.RunAsync(token),
            "*/5 * * * *",
            CollectorStalenessJob.RetryAttempts);
        jobs.AddOrUpdate<CollectorInactivityJob>(
            CollectorInactivityJob.Id,
            (job, token) => job.RunAsync(token),
            Cron.Daily(2),
            CollectorInactivityJob.RetryAttempts);
        jobs.AddOrUpdate<AlertNotificationJob>(
            AlertNotificationJob.Id,
            (job, token) => job.RunAsync(token),
            "*/5 * * * *",
            AlertNotificationJob.RetryAttempts);
    }

    private const long SmallPostBodyLimit = 16 * 1024;
    private const long CollectorPostBodyLimit = 256 * 1024;

    private static void MapApi(RouteGroupBuilder api, bool developmentAuthentication)
    {
        api.MapGet(
                "/access/me",
                (ClaimsPrincipal user) => new CurrentAccess(
                    ObjectId(user),
                    DisplayName(user),
                    user.FindAll("roles").Select(item => item.Value).Order().ToArray(),
                    developmentAuthentication))
            .RequireAuthorization("View");

        api.MapGet(
                "/overview",
                async (ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                {
                    DateTimeOffset now = clock.GetUtcNow();
                    OverviewRecord overview = await store.OverviewAsync(
                        now - CollectorStalenessJob.StaleAfter,
                        cancellationToken);
                    return overview with
                    {
                        Exceptions = [.. overview.Exceptions.Select(record => CollectorConnectivity.With(record, now))]
                    };
                })
            .RequireAuthorization("View");

        // Plain-English home view: traffic lights, fixes and redaction counts, computed here.
        api.MapGet(
                "/home",
                async (ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    await store.HomeAsync(clock.GetUtcNow(), cancellationToken))
            .RequireAuthorization("View");

        AlertEndpoints.Map(api);
        DurableIngestEndpoints.Map(api);

        // Plain-English fleet view: one state, reason and fix per collector, computed here.
        api.MapGet(
                "/fleet",
                async (ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    await store.FleetAsync(clock.GetUtcNow(), cancellationToken))
            .RequireAuthorization("View");

        api.MapGet(
                "/fleet/{id}",
                async (string id, ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    await store.GetFleetCollectorAsync(id, clock.GetUtcNow(), cancellationToken) is { } collector
                        ? Results.Ok(collector)
                        : Results.NotFound())
            .RequireAuthorization("View");

        OfflineSiteEndpoints.Map(api);
        PipelineLiveEndpoints.Map(api);
        PackGalleryEndpoints.Map(api);
        EndpointControlEndpoints.Map(api);

        api.MapGet(
                "/collectors",
                async (
                    string? status,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    CollectorStatus? parsed = null;
                    if (!string.IsNullOrWhiteSpace(status))
                    {
                        string trimmedStatus = status.Trim();
                        if (!trimmedStatus.All(char.IsAsciiLetter)
                            || !Enum.TryParse(trimmedStatus, true, out CollectorStatus value)
                            || !Enum.IsDefined(value))
                        {
                            return Results.BadRequest(new ErrorResponse("Unknown collector status."));
                        }

                        parsed = value;
                    }

                    DateTimeOffset now = clock.GetUtcNow();
                    return Results.Ok((await store.ListAsync(parsed, cancellationToken))
                        .Select(record => CollectorConnectivity.With(record, now))
                        .ToList());
                })
            .RequireAuthorization("View");

        api.MapGet(
                "/collectors/{id}",
                async (string id, ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    await store.GetAsync(id, cancellationToken) is { } record
                        ? Results.Ok(CollectorConnectivity.With(record, clock.GetUtcNow()))
                        : Results.NotFound())
            .RequireAuthorization("View");

        api.MapGet(
                "/collectors/{id}/commands",
                async (string id, ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    await store.GetAsync(id, cancellationToken) is null
                        ? Results.NotFound()
                        : Results.Ok(await store.ListCommandsAsync(id, clock.GetUtcNow(), cancellationToken)))
            .RequireAuthorization("View");

        api.MapPost(
                "/collectors/{id}/commands",
                IssueCommandAsync)
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Operate");

        api.MapPost(
                "/collectors/register",
                async (
                    CollectorRegistration registration,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!CollectorEnrolment.MayActFor(user, registration.CollectorId))
                    {
                        return Results.Forbid();
                    }

                    try
                    {
                        CollectorRecord record = await store.RegisterAsync(
                            registration,
                            ObjectId(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return Results.Accepted($"/api/collectors/{record.Id}", record);
                    }
                    catch (CollectorIdentityConflictException)
                    {
                        return Results.Conflict(
                            new ErrorResponse("Collector id is bound to a different principal."));
                    }
                    catch (CollectorStateException)
                    {
                        return Results.Forbid();
                    }
                    catch (ArgumentException)
                    {
                        return Results.ValidationProblem(
                            new Dictionary<string, string[]>
                            {
                                ["registration"] = ["Collector registration is invalid."]
                            });
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(CollectorPostBodyLimit))
            .RequireAuthorization("Collector");

        api.MapPost(
                "/collectors/{id}/heartbeat",
                async (
                    string id,
                    CollectorHeartbeat heartbeat,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!CollectorEnrolment.MayActFor(user, id))
                    {
                        return Results.Forbid();
                    }

                    try
                    {
                        HeartbeatExchange? exchange = await store.ExchangeHeartbeatAsync(
                            id,
                            heartbeat,
                            ObjectId(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        if (exchange is null)
                        {
                            return Results.NotFound();
                        }

                        // v1 collectors keep receiving the collector record they always did.
                        return heartbeat.IsV2
                            ? Results.Ok(new HeartbeatResponse(
                                2,
                                exchange.Record.Id,
                                exchange.Record.Status,
                                exchange.Commands,
                                exchange.AcknowledgedResults))
                            : Results.Ok(exchange.Record);
                    }
                    catch (CollectorStateException)
                    {
                        return Results.Conflict(
                            new ErrorResponse("Collector is not approved to send heartbeats."));
                    }
                    catch (ArgumentException)
                    {
                        return Results.ValidationProblem(
                            new Dictionary<string, string[]>
                            {
                                ["heartbeat"] = ["Collector heartbeat is invalid."]
                            });
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(CollectorPostBodyLimit))
            .RequireAuthorization("Collector");

        api.MapGet(
                "/pipelines/templates",
                () => Results.Ok(
                    new[]
                    {
                        PipelineValidator.CreateTemplate("sentinel-app"),
                        PipelineValidator.CreateTemplate("aws-security")
                    }))
            .RequireAuthorization("View");

        api.MapPost(
                "/pipelines/validate",
                (TelemetryPipeline pipeline) =>
                {
                    PipelineValidationResult validation = PipelineValidator.Validate(pipeline);
                    PipelinePerformanceEstimate? estimate = PipelineValidator.TryEstimate(pipeline);
                    return Results.Ok(
                        new PipelineValidationResponse(
                            validation.IsValid,
                            validation.Issues,
                            validation.TopologicalOrder,
                            estimate));
                })
            .WithMetadata(new RequestSizeLimitAttribute(CollectorPostBodyLimit))
            .RequireAuthorization("Operate");

        api.MapPost(
                "/custom-logs/generate",
                async (CustomLogInput input, CancellationToken cancellationToken) =>
                {
                    try
                    {
                        string sample = await CustomLogSampleReader.ReadAsync(
                            input,
                            Environment.GetEnvironmentVariable("BOWER_CUSTOM_LOG_ROOTS"),
                            cancellationToken);
                        return Results.Ok(CustomLogParser.Generate(sample));
                    }
                    catch (Exception exception) when (IsCustomLogInputError(exception))
                    {
                        return Results.BadRequest(new ErrorResponse(CustomLogError(exception)));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(600 * 1024))
            .RequireAuthorization("Operate");

        api.MapPost(
                "/custom-logs/preview",
                async (CustomLogPreviewRequest request, CancellationToken cancellationToken) =>
                {
                    try
                    {
                        string sample = await CustomLogSampleReader.ReadAsync(
                            request.Input,
                            Environment.GetEnvironmentVariable("BOWER_CUSTOM_LOG_ROOTS"),
                            cancellationToken);
                        return Results.Ok(CustomLogParser.Preview(request.Configuration, sample));
                    }
                    catch (Exception exception) when (IsCustomLogInputError(exception))
                    {
                        return Results.BadRequest(new ErrorResponse(CustomLogError(exception)));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(600 * 1024))
            .RequireAuthorization("Operate");

        api.MapGet(
                "/approvals",
                (ManagementStore store, CancellationToken cancellationToken) =>
                    store.ListApprovalsAsync(cancellationToken))
            .RequireAuthorization("View");

        api.MapPost(
                "/approvals/{collectorId}/approve",
                (string collectorId, ApprovalRequest request, ClaimsPrincipal user,
                    ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    DecideAsync(
                        collectorId, CollectorStatus.Approved, "approved", request, user, store,
                        clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Approve");

        api.MapPost(
                "/approvals/{collectorId}/reject",
                (string collectorId, ApprovalRequest request, ClaimsPrincipal user,
                    ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    DecideAsync(
                        collectorId, CollectorStatus.Revoked, "rejected", request, user, store,
                        clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Approve");

        api.MapPost(
                "/collectors/{collectorId}/suspend",
                (string collectorId, ApprovalRequest request, ClaimsPrincipal user,
                    ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    DecideAsync(
                        collectorId, CollectorStatus.Suspended, "suspended", request, user, store,
                        clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Administer");

        api.MapPost(
                "/collectors/{collectorId}/revoke",
                (string collectorId, ApprovalRequest request, ClaimsPrincipal user,
                    ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    DecideAsync(
                        collectorId, CollectorStatus.Revoked, "revoked", request, user, store,
                        clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Administer");

        api.MapPost(
                "/collectors/{collectorId}/reinstate",
                (string collectorId, ApprovalRequest request, ClaimsPrincipal user,
                    ManagementStore store, TimeProvider clock, CancellationToken cancellationToken) =>
                    DecideAsync(
                        collectorId, CollectorStatus.Approved, "reinstated", request, user, store,
                        clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Administer");

        api.MapPost(
                "/collectors/{collectorId}/desired-policy",
                async (
                    string collectorId,
                    DesiredPolicyRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        CollectorRecord? record = await store.SetDesiredPolicyAsync(
                            collectorId,
                            string.IsNullOrWhiteSpace(request.PolicyHash) ? null : request.PolicyHash.Trim(),
                            request.Reason,
                            ObjectId(user),
                            DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return record is null ? Results.NotFound() : Results.Ok(record);
                    }
                    catch (ArgumentException)
                    {
                        return Results.ValidationProblem(
                            new Dictionary<string, string[]>
                            {
                                ["desiredPolicy"] = ["A sha256: policy hash (or empty to clear) and a 1–500 character reason are required."]
                            });
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Administer");

        PrivacyProfileEndpoints.Map(api);
        PrivacyProfileForm.Map(api);
        PolicyFormEndpoints.Map(api);
        SetupEndpoints.Map(api);
        EnrolmentEndpoints.Map(api);
        SourceSetupEndpoints.Map(api);

        api.MapGet(
                "/audit",
                (ManagementStore store, CancellationToken cancellationToken) =>
                    store.ListAuditAsync(cancellationToken))
            .RequireAuthorization("View");

        api.MapGet("/jobs", (BackgroundJobCatalog jobs) => Results.Ok(jobs.List()))
            .RequireAuthorization("View");

        api.MapPost(
                "/jobs/{id}/trigger",
                async (
                    string id,
                    ClaimsPrincipal user,
                    RecurringJobRegistry jobs,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!jobs.Trigger(id))
                    {
                        return Results.NotFound();
                    }

                    await store.RecordAuditAsync(
                        "job.triggered",
                        "job",
                        id,
                        ObjectId(user),
                        DisplayName(user),
                        clock.GetUtcNow(),
                        cancellationToken);
                    return Results.Accepted();
                })
            .WithMetadata(new RequestSizeLimitAttribute(SmallPostBodyLimit))
            .RequireAuthorization("Administer");
    }

    /// <summary>
    /// Builds window.__BOWER_CONFIG__ from Bower:Console:* settings, or null when none are
    /// set. System.Text.Json escapes HTML-sensitive characters, so values cannot break out.
    /// </summary>
    internal static string? ConsoleConfigScript(IConfiguration configuration, bool developmentAuthentication)
    {
        IConfigurationSection console = configuration.GetSection("Bower:Console");
        string? clientId = console["ClientId"];
        if (string.IsNullOrWhiteSpace(clientId) && !developmentAuthentication)
        {
            return null;
        }

        Dictionary<string, string> values = new(StringComparer.Ordinal)
        {
            ["authMode"] = developmentAuthentication ? "development" : "entra",
            ["apiBaseUrl"] = string.Empty,
            ["entraTenantId"] = configuration["Bower:Entra:TenantId"] ?? string.Empty,
            ["entraClientId"] = clientId ?? string.Empty,
            ["entraApiScope"] = console["ApiScope"] ?? string.Empty,
            ["entraRedirectUri"] = console["RedirectUri"] ?? string.Empty
        };
        return $"window.__BOWER_CONFIG__ = {System.Text.Json.JsonSerializer.Serialize(values, ManagementJsonContext.Default.DictionaryStringString)};\n";
    }

    private static bool IsCustomLogInputError(Exception exception) =>
        exception is ArgumentException
            or InvalidDataException
            or InvalidOperationException
            or UnauthorizedAccessException
            or FileNotFoundException;

    /// <summary>
    /// Only Bower-authored validation messages reach the client. Framework exceptions can
    /// carry server paths or internal detail, so they map to fixed messages.
    /// </summary>
    private static string CustomLogError(Exception exception) =>
        exception switch
        {
            InvalidDataException => exception.Message,
            CustomLogInputException => exception.Message,
            UnauthorizedAccessException =>
                "Server path is outside configured custom-log roots or uses a symbolic link.",
            FileNotFoundException => "Custom-log sample file was not found.",
            _ => "Custom-log request is invalid."
        };

    /// <summary>
    /// Issues a command from the closed set. Unknown commands are refused and audited.
    /// <c>reload</c> and <c>rotate-credential</c> need an administrator.
    /// </summary>
    private static async Task<IResult> IssueCommandAsync(
        string id,
        CollectorCommandRequest request,
        ClaimsPrincipal user,
        ManagementStore store,
        ManagementCommandSigner signer,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        string command = request.Command?.Trim() ?? string.Empty;
        if (!CollectorCommandTypes.All.Contains(command, StringComparer.Ordinal))
        {
            if (await store.GetAsync(id, cancellationToken) is not null)
            {
                await store.RecordAuditAsync(
                    "collector.command-refused", "collector", id, ObjectId(user), DisplayName(user),
                    clock.GetUtcNow(), cancellationToken);
            }

            return Results.BadRequest(new ErrorResponse(
                $"Unknown command. Allowed: {string.Join(", ", CollectorCommandTypes.All)}."));
        }

        if (CollectorCommandTypes.RequiresAdministrator(command) && !user.IsInRole(BowerRoles.Administrator))
        {
            if (await store.GetAsync(id, cancellationToken) is not null)
            {
                await store.RecordAuditAsync(
                    $"collector.command-forbidden:{command}", "collector", id, ObjectId(user), DisplayName(user),
                    clock.GetUtcNow(), cancellationToken);
            }

            return Results.Forbid();
        }

        if (!signer.Configured)
        {
            return ApiResults.ServiceUnavailable("Collector command signing is not configured.");
        }

        try
        {
            CollectorCommandRecord? record = await store.IssueCommandAsync(
                id,
                command,
                request.Reason,
                request.ExpiresInMinutes ?? ManagementStore.DefaultCommandLifetimeMinutes,
                signer,
                ObjectId(user),
                DisplayName(user),
                clock.GetUtcNow(),
                cancellationToken);
            return record is null
                ? Results.NotFound()
                : Results.Accepted($"/api/collectors/{record.CollectorId}/commands", record);
        }
        catch (ArgumentException)
        {
            return Results.ValidationProblem(
                new Dictionary<string, string[]>
                {
                    ["command"] = ["A 1–500 character reason and a lifetime of 1–60 minutes are required."]
                });
        }
        catch (CollectorStateException)
        {
            return Results.Conflict(new ErrorResponse("Collector is not active."));
        }
        catch (CollectorCommandCapabilityException)
        {
            return Results.Conflict(new ErrorResponse(
                "Collector did not advertise this command on its last heartbeat."));
        }
        catch (CollectorCommandLimitException)
        {
            return Results.Conflict(new ErrorResponse("Collector has too many outstanding commands."));
        }
    }

    private static async Task<IResult> DecideAsync(
        string collectorId,
        CollectorStatus status,
        string action,
        ApprovalRequest request,
        ClaimsPrincipal user,
        ManagementStore store,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        try
        {
            ApprovalRecord? record = await store.DecideAsync(
                collectorId,
                status,
                action,
                request.Reason,
                ObjectId(user),
                DisplayName(user),
                clock.GetUtcNow(),
                cancellationToken);
            return record is null ? Results.NotFound() : Results.Ok(record);
        }
        catch (ArgumentException)
        {
            return ApiResults.ReasonRequired();
        }
        catch (CollectorStateException)
        {
            return Results.Conflict(
                new ErrorResponse("Collector is not in a state that allows this decision."));
        }
    }

    internal static string ObjectId(ClaimsPrincipal user) =>
        user.FindFirstValue("oid")
        ?? user.FindFirstValue(ClaimTypes.NameIdentifier)
        ?? throw new InvalidOperationException("Authenticated principal has no object identifier.");

    internal static string DisplayName(ClaimsPrincipal user) =>
        user.FindFirstValue("name") ?? "Unknown principal";

    private static string RequiredConfiguration(ConfigurationManager configuration, string key)
    {
        string? value = configuration[key];
        return string.IsNullOrWhiteSpace(value)
            ? throw new InvalidOperationException($"Required configuration is missing: {key}")
            : value.Trim();
    }

    private static int ReadBoundedInt(ConfigurationManager configuration, string key, int defaultValue, int min, int max)
    {
        string? raw = configuration[key];
        if (string.IsNullOrWhiteSpace(raw))
        {
            return defaultValue;
        }

        if (!int.TryParse(raw.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int parsed)
            || parsed < min || parsed > max)
        {
            throw new InvalidOperationException($"{key} must be an integer between {min} and {max}.");
        }

        return parsed;
    }
}
