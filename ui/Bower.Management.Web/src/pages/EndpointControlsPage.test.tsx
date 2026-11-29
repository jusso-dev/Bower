import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthenticationProvider } from "../auth";
import { EndpointControlsPage } from "./EndpointControlsPage";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("EndpointControlsPage", () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("renders producer scopes, endpoint configs, agent endpoints, and bulk actions tabs", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/producer-scopes")) {
          return json([
            {
              id: "scope-1",
              collectorId: null,
              environment: "production",
              producer: "default",
              applicationName: "checkout-api",
              applicationEnvironment: "production",
              tenantId: null,
              instance: null,
              sourceHostname: null,
              sourceIpAddress: null,
              sourcePort: null,
              packId: "owasp-asvs-app-logging",
              reason: "Onboard checkout",
              status: "Approved",
              authorObjectId: "author-1",
              authorName: "Alice",
              createdAt: "2026-11-29T08:00:00Z",
              reviewerName: "Bob",
              reviewedAt: "2026-11-29T08:05:00Z",
              reviewReason: "Approved"
            }
          ]);
        }
        if (url.includes("/api/endpoint-configs")) {
          return json([]);
        }
        if (url.includes("/api/agents")) {
          return json([
            {
              id: "docker-sidecar-01",
              agentType: "docker",
              hostname: "app-host-01",
              environment: "production",
              version: "1.0.1",
              collectorUrl: "https://collector.example.com",
              desiredCollectorUrl: null,
              status: "Active",
              desiredPaused: false,
              principalObjectId: "agent-oid",
              firstSeenAt: "2026-11-29T08:00:00Z",
              lastSeenAt: "2026-11-29T08:10:00Z",
              eventsForwarded: 42,
              eventsDropped: 0,
              lastErrorCode: null
            }
          ]);
        }
        return json({});
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <EndpointControlsPage />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(await screen.findByText("checkout-api")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Agent endpoints" }));
    expect(await screen.findByText("docker-sidecar-01")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Fleet bulk actions" }));
    expect(screen.getByText("Fleet & environment bulk controls")).toBeTruthy();
  });
});
