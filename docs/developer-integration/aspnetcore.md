# ASP.NET Core instrumentation

**I'm trying to send high-value security events from a C# / ASP.NET Core application.**

Add `Bower.Sdk`, call `services.AddBower(...)`, then inject `IBowerTelemetry` (for default
policy events) and `IAsvsTelemetry` (for OWASP ASVS 5.0 pack events). Emit once after an
authoritative decision or transaction finishes — never emit duplicate copies from controller,
service and repository layers.

`Bower.Sdk` and `Bower.Contracts` target **.NET 10 (LTS)** and **.NET 11**, so applications
on either runtime can reference them. The rest of Bower targets .NET 11 only.

## 1. Register `Bower.Sdk`

```csharp
using Bower.Sdk;

builder.Services.AddBower(options =>
{
    options.Application.Name = "contoso-portal";
    options.Application.Environment = builder.Environment.EnvironmentName;
    options.Application.Version = "2.4.1";
    options.LocalCollector.Endpoint = builder.Configuration["Bower:CollectorUrl"]
        ?? "http://127.0.0.1:4319";
    // Load from a secret store or environment variable — never commit tokens to source control.
    options.LocalCollector.IngestToken = builder.Configuration["Bower:IngestToken"];
    options.FailApplicationOnTelemetryFailure = false;
});
```

`AddBower` registers three services backed by one bounded background sender:

- `IBowerTelemetry` — typed methods for the three default application policies
  (`AuthenticationFailedAsync`, `RoleMembershipChangedAsync`, `SensitiveDataExportedAsync`).
- `IAsvsTelemetry` — typed methods for all eleven
  [OWASP ASVS 5.0 pack](../security/asvs-logging-pack.md) families (sign-in success, MFA,
  factor/password lifecycle, account status, sessions, authorisation failures, sensitive data
  access, admin/config changes, control bypass/anti-automation, security errors, database audit).
- `IBowerTelemetryDiagnostics` — payload-free delivery counters (`Accepted`, `Delivered`,
  `Failed`, `Pending`, `Rejected`, `Retries`, `SenderState`, `LastFailureCode`).

SDK acceptance (`EmitResult.AcceptedForDelivery == true`) means bounded in-memory handoff.
It does **not** mean collector, Azure or Sentinel delivery succeeded.

## 2. Emit high-value events

### Default policy events (`IBowerTelemetry`)

These work out of the box with `policies/default`:

```csharp
// Failed sign-in (after credential check rejects the attempt)
await bower.AuthenticationFailedAsync(new AuthenticationFailedEvent
{
    Username = request.Username,
    SourceIpAddress = clientIp,
    FailureReason = "InvalidCredentials",
    CorrelationId = httpContext.TraceIdentifier
}, cancellationToken);

// Role grant or removal (after database commit)
await bower.RoleMembershipChangedAsync(new RoleMembershipChangedEvent
{
    ActorUserId = adminUserId,
    TargetUserId = targetUserId,
    Role = "billing-approver",
    Change = MembershipChange.Added,
    Reason = "Ticket-INC-4821",
    CorrelationId = httpContext.TraceIdentifier
}, cancellationToken);

// Sensitive data export (when export finishes)
await bower.SensitiveDataExportedAsync(new SensitiveDataExportedEvent
{
    ActorUserId = userId,
    RecordCount = exportedRows,
    ExportFormat = "csv",
    DataClassification = "OFFICIAL:Sensitive",
    ExportId = exportId,
    CorrelationId = httpContext.TraceIdentifier
}, cancellationToken);
```

### OWASP ASVS 5.0 pack events (`IAsvsTelemetry`)

When your collector loads the signed [`owasp-asvs-app-logging`](../security/asvs-logging-pack.md)
pack, inject `IAsvsTelemetry` for strongly typed buffered emission:

```csharp
// Successful sign-in
await asvs.AuthenticationSucceededAsync(new AuthenticationSucceededEvent
{
    UserId = user.Id,
    Username = user.Email,
    Kind = AuthenticationSuccessKind.Login,
    AuthMethod = "password+totp",
    SourceIpAddress = clientIp,
    UserAgent = httpContext.Request.Headers.UserAgent.ToString(),
    CorrelationId = httpContext.TraceIdentifier
}, cancellationToken);

// Object-level authorisation failure (IDOR / BOLA)
await asvs.AuthorisationFailedAsync(new AuthorisationFailedEvent
{
    ActorUserId = user.Id,
    ActorRole = "customer",
    Kind = AuthorisationFailureKind.ObjectLevel,
    TargetType = "invoice",
    TargetId = invoiceId,
    Route = "/api/invoices/{id}",
    HttpMethod = "GET",
    RequiredPermission = "invoice.read",
    Reason = "NotResourceOwner",
    SourceIpAddress = clientIp,
    CorrelationId = httpContext.TraceIdentifier
}, cancellationToken);
```

For full copy-paste JSON envelopes and scenarios across all event families, see
[High-value security log examples](high-value-examples.md).

## Keep secrets out of events

Authentication failures should contain username or user ID, a short safe failure reason,
correlation ID and trusted source IP where approved. Never attach request bodies,
`Authorization` headers, cookies, submitted passwords, MFA codes, or raw exception messages
that may contain secrets.

## Event ID scope and conflicts

Event IDs must be globally unique across producers and stable across retries. `Bower.Sdk`
generates a UUIDv7 per event automatically. If you emit raw envelopes over HTTP, generate a
random UUID once per event or use a globally namespaced stable source ID. HTTP `409`
`event-identity-conflict` requires producer repair: preserve the upstream event without
acknowledging or discarding it. See
[event identity conflict recovery](../operations/event-identity-conflicts.md).

## Serilog and the ASVS pack

Prefer `Bower.Sdk` (`IBowerTelemetry` and `IAsvsTelemetry`) in .NET applications because it
handles bounded buffering and retries automatically.

If you want a complete runnable reference showing **Serilog + `ForwardedHeaders` + global
exception handling** wired together, see the standalone
[`examples/asvs-logging/aspnetcore-serilog`](../../examples/asvs-logging/aspnetcore-serilog)
project (kept outside `Bower.sln` so Serilog is not a Bower dependency; it uses the shared
lightweight HTTP `BowerEvents` helper alongside the other
[framework guides](asvs-logging-frameworks.md)):

- **Serilog.** `UseSerilog` with `RenderedCompactJsonFormatter` writes JSON, which escapes CR
  and LF (ASVS 5.0 V16.4.1). A filter drops any log event with a secret-named property
  (`BowerEvents.IsSecret`) before a sink sees it (V16.2.5). `UseSerilogRequestLogging` writes
  one line per request, and `LogContext` adds the request ID to each line.
- **Client IP.** `ForwardedHeadersOptions` clears the default known proxies and adds only the
  `TRUSTED_PROXIES` networks, with `ForwardLimit = null` so every trusted hop is skipped. The
  example enables `UseForwardedHeaders` only when at least one network is configured: with both
  lists cleared and nothing added, ASP.NET Core would accept the header from any peer.
  `HttpContext.Connection.RemoteIpAddress` is then the original client address (V15.3.4,
  V4.1.3).
- **Request ID.** Uses the W3C trace ID of `Activity.Current` (which ASP.NET Core takes from an
  incoming `traceparent`), falling back to `TraceIdentifier`. It is returned in `X-Request-Id`
  and becomes `request.correlationId`.
- **Events.** `Security(context, spec)` adds the client IP, user agent, route pattern
  (`RouteEndpoint.RoutePattern.RawText`) and request fields, and `BowerSender` posts in the
  background with a typed `HttpClient`. `UseExceptionHandler` sends `application_error` and
  returns a generic body (V16.3.4, V16.5.1, V16.5.4). With ASP.NET Core Identity, emit from
  your sign-in handler after `PasswordSignInAsync` returns, using `SignInResult.IsLockedOut`,
  `RequiresTwoFactor` and `Succeeded` to pick the event type.

**What was run.** The example builds with no warnings on .NET 10 (`Serilog.AspNetCore` 10.0.0)
and matches the cross-language contract. It was run against a local collector with the ASVS
pack: all four test requests were accepted, a spoofed `X-Forwarded-For` was ignored unless
loopback was listed in `TRUSTED_PROXIES`, and no password reached the collector or the
Serilog output.
