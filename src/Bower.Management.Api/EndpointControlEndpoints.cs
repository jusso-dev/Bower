using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;

namespace Bower.Management.Api;

internal static class EndpointControlEndpoints
{
    private const long BodyLimit = 64 * 1024;

    public static void Map(RouteGroupBuilder api)
    {
        MapProducerScopes(api);
        MapEndpointConfigs(api);
        MapAgents(api);
        MapFleetBulk(api);
    }

    private static void MapProducerScopes(RouteGroupBuilder api)
    {
        api.MapGet(
                "/producer-scopes",
                async (string? environment, string? status, ManagementStore store, CancellationToken cancellationToken) =>
                    Results.Ok(await store.ListProducerScopesAsync(environment, status, cancellationToken)))
            .RequireAuthorization("View");

        api.MapPost(
                "/producer-scopes",
                async (
                    ProducerScopeRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        ProducerScopeRecord created = await store.CreateProducerScopeAsync(
                            request,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return Results.Created($"/api/producer-scopes/{created.Id}", created);
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");

        api.MapPost(
                "/producer-scopes/{id}/approve",
                async (
                    string id,
                    ApprovalRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                    await ReviewProducerScopeAsync(id, true, request.Reason, user, store, clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Approve");

        api.MapPost(
                "/producer-scopes/{id}/reject",
                async (
                    string id,
                    ApprovalRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                    await ReviewProducerScopeAsync(id, false, request.Reason, user, store, clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Approve");

        api.MapPost(
                "/producer-scopes/{id}/revoke",
                async (
                    string id,
                    ApprovalRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        ProducerScopeRecord? revoked = await store.RevokeProducerScopeAsync(
                            id,
                            request.Reason,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return revoked is null ? Results.NotFound() : Results.Ok(revoked);
                    }
                    catch (CollectorStateException exception)
                    {
                        return Results.Conflict(new ErrorResponse(exception.Message));
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");

        api.MapGet(
                "/producer-scopes/{id}/onboarding",
                async (string id, ManagementStore store, CancellationToken cancellationToken) =>
                    await store.BuildProducerScopeOnboardingKitAsync(id, cancellationToken) is { } kit
                        ? Results.Ok(kit)
                        : Results.NotFound())
            .RequireAuthorization("View");

        api.MapGet(
                "/collectors/{id}/producer-scopes/deployment",
                async (
                    string id,
                    ClaimsPrincipal user,
                    ManagementCommandSigner signer,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!signer.Configured)
                    {
                        return Results.Json(
                            new ErrorResponse("Collector signing key is not configured."),
                            ManagementJsonContext.Default.ErrorResponse,
                            statusCode: StatusCodes.Status503ServiceUnavailable);
                    }

                    try
                    {
                        SignedProducerScopeDeployment? deployment = await store.BuildSignedProducerScopeDeploymentAsync(
                            id, ManagementApplication.ObjectId(user), signer, clock.GetUtcNow(), cancellationToken);
                        return deployment is null ? Results.NotFound() : Results.Ok(deployment);
                    }
                    catch (CollectorIdentityConflictException)
                    {
                        return Results.Forbid();
                    }
                    catch (CollectorStateException exception)
                    {
                        return Results.Conflict(new ErrorResponse(exception.Message));
                    }
                })
            .RequireAuthorization("Collector");
    }

    private static async Task<IResult> ReviewProducerScopeAsync(
        string id,
        bool approve,
        string reason,
        ClaimsPrincipal user,
        ManagementStore store,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        try
        {
            ProducerScopeRecord? updated = await store.ReviewProducerScopeAsync(
                id,
                approve,
                reason,
                ManagementApplication.ObjectId(user),
                ManagementApplication.DisplayName(user),
                clock.GetUtcNow(),
                cancellationToken);
            return updated is null ? Results.NotFound() : Results.Ok(updated);
        }
        catch (SelfApprovalException exception)
        {
            return Results.Json(
                new ErrorResponse(exception.Message),
                ManagementJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status403Forbidden);
        }
        catch (CollectorStateException exception)
        {
            return Results.Conflict(new ErrorResponse(exception.Message));
        }
        catch (ArgumentException exception)
        {
            return Results.BadRequest(new ErrorResponse(exception.Message));
        }
    }

    private static void MapEndpointConfigs(RouteGroupBuilder api)
    {
        api.MapGet(
                "/endpoint-configs",
                async (string? environment, ManagementStore store, CancellationToken cancellationToken) =>
                    Results.Ok(await store.ListEndpointConfigsAsync(environment, cancellationToken)))
            .RequireAuthorization("View");

        api.MapPost(
                "/endpoint-configs",
                async (
                    CollectorEndpointConfigRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        CollectorEndpointConfigRecord created = await store.CreateEndpointConfigAsync(
                            request,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return Results.Created($"/api/endpoint-configs/{created.Id}", created);
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");

        api.MapPost(
                "/endpoint-configs/{id}/approve",
                async (
                    string id,
                    ApprovalRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                    await ReviewEndpointConfigAsync(id, true, request.Reason, user, store, clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Approve");

        api.MapPost(
                "/endpoint-configs/{id}/reject",
                async (
                    string id,
                    ApprovalRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                    await ReviewEndpointConfigAsync(id, false, request.Reason, user, store, clock, cancellationToken))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Approve");

        api.MapGet(
                "/endpoint-configs/{id}/env",
                async (string id, ManagementStore store, CancellationToken cancellationToken) =>
                    await store.BuildEndpointConfigEnvPreviewAsync(id, cancellationToken) is { } preview
                        ? Results.Ok(preview)
                        : Results.NotFound())
            .RequireAuthorization("View");

        api.MapGet(
                "/collectors/{id}/endpoint-config/deployment",
                async (
                    string id,
                    ClaimsPrincipal user,
                    ManagementCommandSigner signer,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!signer.Configured)
                    {
                        return Results.Json(
                            new ErrorResponse("Collector signing key is not configured."),
                            ManagementJsonContext.Default.ErrorResponse,
                            statusCode: StatusCodes.Status503ServiceUnavailable);
                    }

                    try
                    {
                        SignedCollectorEndpointConfig? config = await store.BuildSignedEndpointConfigDeploymentAsync(
                            id, ManagementApplication.ObjectId(user), signer, clock.GetUtcNow(), cancellationToken);
                        return config is null ? Results.NoContent() : Results.Ok(config);
                    }
                    catch (CollectorIdentityConflictException)
                    {
                        return Results.Forbid();
                    }
                    catch (CollectorStateException exception)
                    {
                        return Results.Conflict(new ErrorResponse(exception.Message));
                    }
                })
            .RequireAuthorization("Collector");
    }

    private static async Task<IResult> ReviewEndpointConfigAsync(
        string id,
        bool approve,
        string reason,
        ClaimsPrincipal user,
        ManagementStore store,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        try
        {
            CollectorEndpointConfigRecord? updated = await store.ReviewEndpointConfigAsync(
                id,
                approve,
                reason,
                ManagementApplication.ObjectId(user),
                ManagementApplication.DisplayName(user),
                clock.GetUtcNow(),
                cancellationToken);
            return updated is null ? Results.NotFound() : Results.Ok(updated);
        }
        catch (SelfApprovalException exception)
        {
            return Results.Json(
                new ErrorResponse(exception.Message),
                ManagementJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status403Forbidden);
        }
        catch (CollectorStateException exception)
        {
            return Results.Conflict(new ErrorResponse(exception.Message));
        }
        catch (ArgumentException exception)
        {
            return Results.BadRequest(new ErrorResponse(exception.Message));
        }
    }

    private static void MapAgents(RouteGroupBuilder api)
    {
        api.MapGet(
                "/agents",
                async (string? environment, ManagementStore store, CancellationToken cancellationToken) =>
                    Results.Ok(await store.ListAgentsAsync(environment, cancellationToken)))
            .RequireAuthorization("View");

        api.MapPost(
                "/agents/heartbeat",
                async (
                    AgentHeartbeatRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        AgentHeartbeatResponse response = await store.HeartbeatAgentAsync(
                            request, ManagementApplication.ObjectId(user), clock.GetUtcNow(), cancellationToken);
                        return Results.Ok(response);
                    }
                    catch (CollectorIdentityConflictException)
                    {
                        return Results.Forbid();
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Collector");

        MapAgentAction(api, "approve", "Approve");
        MapAgentAction(api, "suspend", "Administer");
        MapAgentAction(api, "reinstate", "Administer");
        MapAgentAction(api, "revoke", "Administer");
        MapAgentAction(api, "pause", "Operate");
        MapAgentAction(api, "resume", "Operate");

        api.MapPost(
                "/agents/{id}/target",
                async (
                    string id,
                    AgentTargetRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        AgentEndpointRecord? updated = await store.AssignAgentTargetAsync(
                            id,
                            request.CollectorUrl,
                            request.Reason,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return updated is null ? Results.NotFound() : Results.Ok(updated);
                    }
                    catch (CollectorStateException exception)
                    {
                        return Results.Conflict(new ErrorResponse(exception.Message));
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");
    }

    private static void MapAgentAction(RouteGroupBuilder api, string action, string policy)
    {
        api.MapPost(
                $"/agents/{{id}}/{action}",
                async (
                    string id,
                    ApprovalRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        AgentEndpointRecord? updated = await store.DecideAgentAsync(
                            id,
                            action,
                            request.Reason,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return updated is null ? Results.NotFound() : Results.Ok(updated);
                    }
                    catch (CollectorStateException exception)
                    {
                        return Results.Conflict(new ErrorResponse(exception.Message));
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization(policy);
    }

    private static void MapFleetBulk(RouteGroupBuilder api)
    {
        api.MapPost(
                "/fleet/bulk/command",
                async (
                    FleetBulkCommandRequest request,
                    ClaimsPrincipal user,
                    ManagementCommandSigner signer,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    if (!signer.Configured)
                    {
                        return Results.Json(
                            new ErrorResponse("Collector command signing is not configured."),
                            ManagementJsonContext.Default.ErrorResponse,
                            statusCode: StatusCodes.Status503ServiceUnavailable);
                    }

                    if (CollectorCommandTypes.RequiresAdministrator(request.Command)
                        && !user.IsInRole(BowerRoles.Administrator))
                    {
                        return Results.Forbid();
                    }

                    try
                    {
                        FleetBulkActionResult result = await store.BulkIssueCommandAsync(
                            request,
                            signer,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return Results.Ok(result);
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");

        api.MapPost(
                "/fleet/bulk/policy",
                async (
                    FleetBulkPolicyRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        FleetBulkActionResult result = await store.BulkAssignPolicyAsync(
                            request,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return Results.Ok(result);
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");

        api.MapPost(
                "/fleet/bulk/privacy-profile",
                async (
                    FleetBulkPrivacyProfileRequest request,
                    ClaimsPrincipal user,
                    ManagementStore store,
                    TimeProvider clock,
                    CancellationToken cancellationToken) =>
                {
                    try
                    {
                        FleetBulkActionResult result = await store.BulkAssignPrivacyProfileAsync(
                            request,
                            ManagementApplication.ObjectId(user),
                            ManagementApplication.DisplayName(user),
                            clock.GetUtcNow(),
                            cancellationToken);
                        return Results.Ok(result);
                    }
                    catch (ArgumentException exception)
                    {
                        return Results.BadRequest(new ErrorResponse(exception.Message));
                    }
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");
    }
}
