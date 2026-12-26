using System.Security.Claims;
using Bower.Evidence;
using Bower.Integrity;
using Microsoft.AspNetCore.Mvc;

namespace Bower.Management.Api;

/// <summary>
/// Trusted ECDSA P-256 public keys permitted to sign air-gapped offline site reports
/// (<c>BOWER_OFFLINE_IMPORT_TRUSTED_KEYS</c>). Fail-closed: when unconfigured, offline
/// imports are refused with HTTP 503.
/// </summary>
public sealed class OfflineSiteTrustKeys(IReadOnlyList<string> publicKeyPems)
{
    public const string SettingName = "BOWER_OFFLINE_IMPORT_TRUSTED_KEYS";

    public IReadOnlyList<string> PublicKeyPems { get; } = publicKeyPems;

    public bool IsConfigured => PublicKeyPems.Count > 0;

    public static OfflineSiteTrustKeys FromConfiguration(IConfiguration configuration)
    {
        string? raw = configuration[SettingName];
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new OfflineSiteTrustKeys([]);
        }

        string[] paths = raw.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        List<string> pems = DetachedSigner.LoadTrustedPublicKeys(paths, out string? failureType);
        if (failureType is not null || pems.Count == 0)
        {
            throw new InvalidOperationException(
                $"{SettingName} must name readable ECDSA P-256 public key PEM file(s).");
        }

        return new OfflineSiteTrustKeys(pems);
    }
}

internal static class OfflineSiteEndpoints
{
    private const long BodyLimit = 256 * 1024;
    public static void Map(RouteGroupBuilder api)
    {
        api.MapPost(
                "/fleet/offline-import",
                async (
                    SignedOfflineSiteReport signedReport,
                    ClaimsPrincipal user,
                    OfflineSiteTrustKeys trustKeys,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!trustKeys.IsConfigured)
                    {
                        return ApiResults.ServiceUnavailable(
                            "Offline bundle import is not enabled (configure BOWER_OFFLINE_IMPORT_TRUSTED_KEYS).");
                    }

                    if (!AirGappedBundle.VerifyOfflineSiteReport(signedReport, trustKeys.PublicKeyPems))
                    {
                        return Results.BadRequest(new ErrorResponse("Offline site report signature is missing, invalid or untrusted."));
                    }

                    DateTimeOffset now = clock.GetUtcNow();
                    string actorId = ManagementApplication.ObjectId(user);
                    string actorName = ManagementApplication.DisplayName(user);
                    try
                    {
                        _ = await store.ImportOfflineSiteReportAsync(signedReport.Report, actorId, actorName, now, cancellationToken);
                        FleetCollector? collector = await store.GetFleetCollectorAsync(
                            signedReport.Report.CollectorId, now, cancellationToken);
                        return collector is null
                            ? Results.Ok(await store.FleetAsync(now, cancellationToken))
                            : Results.Ok(collector);
                    }
                    catch (OfflineBundleChainException exception)
                    {
                        return Results.Conflict(new ErrorResponse(exception.Message));
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");
    }
}
