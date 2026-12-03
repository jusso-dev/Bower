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
        api.MapGet("/producer-scopes",
                async (string? environment, string? status, ManagementStore store, CancellationToken ct) =>
                    Results.Ok(await store.ListProducerScopesAsync(environment, status, ct)))
            .RequireAuthorization("View");

        api.MapPost("/producer-scopes",
                (ProducerScopeRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleAsync(async () =>
                    {
                        ProducerScopeRecord created = await store.CreateProducerScopeAsync(
                            request, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct);
                        return Results.Created($"/api/producer-scopes/{created.Id}", created);
                    }))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");

        MapReviewPair(api, "/producer-scopes", (store, id, approve, reason, user, clock, ct) =>
            store.ReviewProducerScopeAsync(id, approve, reason, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct));

        api.MapPost("/producer-scopes/{id}/revoke",
                (string id, ApprovalRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleOptionalAsync(() => store.RevokeProducerScopeAsync(
                        id, request.Reason, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct)))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");

        api.MapGet("/producer-scopes/{id}/onboarding",
                async (string id, ManagementStore store, CancellationToken ct) =>
                    await store.BuildProducerScopeOnboardingKitAsync(id, ct) is { } kit ? Results.Ok(kit) : Results.NotFound())
            .RequireAuthorization("View");

        MapSignedDeployment(api, "/collectors/{id}/producer-scopes/deployment", notFound: true,
            (store, id, principal, signer, now, ct) => store.BuildSignedProducerScopeDeploymentAsync(id, principal, signer, now, ct));
    }

    private static void MapEndpointConfigs(RouteGroupBuilder api)
    {
        api.MapGet("/endpoint-configs",
                async (string? environment, ManagementStore store, CancellationToken ct) =>
                    Results.Ok(await store.ListEndpointConfigsAsync(environment, ct)))
            .RequireAuthorization("View");

        api.MapPost("/endpoint-configs",
                (CollectorEndpointConfigRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleAsync(async () =>
                    {
                        CollectorEndpointConfigRecord created = await store.CreateEndpointConfigAsync(
                            request, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct);
                        return Results.Created($"/api/endpoint-configs/{created.Id}", created);
                    }))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");

        MapReviewPair(api, "/endpoint-configs", (store, id, approve, reason, user, clock, ct) =>
            store.ReviewEndpointConfigAsync(id, approve, reason, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct));

        api.MapGet("/endpoint-configs/{id}/env",
                async (string id, ManagementStore store, CancellationToken ct) =>
                    await store.BuildEndpointConfigEnvPreviewAsync(id, ct) is { } preview ? Results.Ok(preview) : Results.NotFound())
            .RequireAuthorization("View");

        MapSignedDeployment(api, "/collectors/{id}/endpoint-config/deployment", notFound: false,
            (store, id, principal, signer, now, ct) => store.BuildSignedEndpointConfigDeploymentAsync(id, principal, signer, now, ct));
    }

    private static void MapAgents(RouteGroupBuilder api)
    {
        api.MapGet("/agents",
                async (string? environment, ManagementStore store, CancellationToken ct) =>
                    Results.Ok(await store.ListAgentsAsync(environment, ct)))
            .RequireAuthorization("View");

        api.MapPost("/agents/heartbeat",
                (AgentHeartbeatRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleAsync(async () => Results.Ok(await store.HeartbeatAgentAsync(
                        request, ManagementApplication.ObjectId(user), clock.GetUtcNow(), ct))))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Collector");

        MapAgentAction(api, "approve", "Approve");
        MapAgentAction(api, "suspend", "Administer");
        MapAgentAction(api, "reinstate", "Administer");
        MapAgentAction(api, "revoke", "Administer");
        MapAgentAction(api, "pause", "Operate");
        MapAgentAction(api, "resume", "Operate");

        api.MapPost("/agents/{id}/target",
                (string id, AgentTargetRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleOptionalAsync(() => store.AssignAgentTargetAsync(
                        id, request.CollectorUrl, request.Reason, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct)))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");
    }

    private static void MapAgentAction(RouteGroupBuilder api, string action, string policy) =>
        api.MapPost($"/agents/{{id}}/{action}",
                (string id, ApprovalRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleOptionalAsync(() => store.DecideAgentAsync(
                        id, action, request.Reason, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct)))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization(policy);

    private static void MapFleetBulk(RouteGroupBuilder api)
    {
        api.MapPost("/fleet/bulk/command",
                (FleetBulkCommandRequest request, ClaimsPrincipal user, ManagementCommandSigner signer, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                {
                    if (!signer.Configured)
                    {
                        return Task.FromResult(ErrorJson("Collector command signing is not configured.", StatusCodes.Status503ServiceUnavailable));
                    }

                    if (CollectorCommandTypes.RequiresAdministrator(request.Command) && !user.IsInRole(BowerRoles.Administrator))
                    {
                        return Task.FromResult(Results.Forbid());
                    }

                    return HandleAsync(async () => Results.Ok(await store.BulkIssueCommandAsync(
                        request, signer, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct)));
                })
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Operate");

        api.MapPost("/fleet/bulk/policy",
                (FleetBulkPolicyRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleAsync(async () => Results.Ok(await store.BulkAssignPolicyAsync(
                        request, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct))))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");

        api.MapPost("/fleet/bulk/privacy-profile",
                (FleetBulkPrivacyProfileRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    HandleAsync(async () => Results.Ok(await store.BulkAssignPrivacyProfileAsync(
                        request, ManagementApplication.ObjectId(user), ManagementApplication.DisplayName(user), clock.GetUtcNow(), ct))))
            .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
            .RequireAuthorization("Administer");
    }

    private static void MapReviewPair<T>(
        RouteGroupBuilder api,
        string prefix,
        Func<ManagementStore, string, bool, string, ClaimsPrincipal, TimeProvider, CancellationToken, Task<T?>> review)
        where T : class
    {
        foreach ((string verb, bool approve) in new[] { ("approve", true), ("reject", false) })
        {
            api.MapPost($"{prefix}/{{id}}/{verb}",
                    (string id, ApprovalRequest request, ClaimsPrincipal user, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                        HandleOptionalAsync(() => review(store, id, approve, request.Reason, user, clock, ct)))
                .WithMetadata(new RequestSizeLimitAttribute(BodyLimit))
                .RequireAuthorization("Approve");
        }
    }

    private static void MapSignedDeployment<T>(
        RouteGroupBuilder api,
        string route,
        bool notFound,
        Func<ManagementStore, string, string, ManagementCommandSigner, DateTimeOffset, CancellationToken, Task<T?>> build)
        where T : class =>
        api.MapGet(route,
                (string id, ClaimsPrincipal user, ManagementCommandSigner signer, ManagementStore store, TimeProvider clock, CancellationToken ct) =>
                    !signer.Configured
                        ? Task.FromResult(ErrorJson("Collector signing key is not configured.", StatusCodes.Status503ServiceUnavailable))
                        : HandleAsync(async () =>
                        {
                            T? payload = await build(store, id, ManagementApplication.ObjectId(user), signer, clock.GetUtcNow(), ct);
                            return payload is null ? (notFound ? Results.NotFound() : Results.NoContent()) : Results.Ok(payload);
                        }))
            .RequireAuthorization("Collector");

    private static Task<IResult> HandleOptionalAsync<T>(Func<Task<T?>> action) where T : class =>
        HandleAsync(async () => await action() is { } result ? Results.Ok(result) : Results.NotFound());

    private static async Task<IResult> HandleAsync(Func<Task<IResult>> action)
    {
        try
        {
            return await action();
        }
        catch (SelfApprovalException exception)
        {
            return ErrorJson(exception.Message, StatusCodes.Status403Forbidden);
        }
        catch (CollectorIdentityConflictException)
        {
            return Results.Forbid();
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

    private static IResult ErrorJson(string message, int statusCode) =>
        Results.Json(new ErrorResponse(message), ManagementJsonContext.Default.ErrorResponse, statusCode: statusCode);
}
