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

  it("renders producer scopes, endpoint configs, and bulk actions tabs", async () => {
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

    fireEvent.click(screen.getByRole("tab", { name: "Fleet bulk actions" }));
    expect(screen.getByText("Fleet & environment bulk controls")).toBeTruthy();
  });
});
