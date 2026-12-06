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
        if (url.includes("/api/access/me")) {
          return json({
            objectId: "approver-1",
            displayName: "Bob",
            roles: ["Bower.Approver", "Bower.Administrator"],
            developmentAuthentication: true
          });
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

  it("requires an operator-entered decision reason before revoking an approved scope", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
      const url = String(input);
      if (url.includes("/api/access/me")) {
        return json({
          objectId: "admin-1",
          displayName: "Admin",
          roles: ["Bower.Administrator"],
          developmentAuthentication: true
        });
      }
      if (url.includes("/api/producer-scopes/scope-1/revoke")) {
        return json({ id: "scope-1", status: "Revoked" });
      }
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
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <EndpointControlsPage />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    const revokeButton = await screen.findByRole("button", { name: "Revoke" });
    fireEvent.click(revokeButton);
    expect((await screen.findByRole("alert")).textContent).toContain("Enter a decision reason before revoking.");

    fireEvent.change(
      screen.getByLabelText("Decision reason (required for approve, reject, or revoke)"),
      { target: { value: "CHG-4219 decommissioned" } }
    );
    fireEvent.click(revokeButton);

    expect((await screen.findByRole("status")).textContent).toContain("Revoked scope for checkout-api.");
    const revokeCall = fetchMock.mock.calls.find(([u]) => String(u).includes("/revoke"));
    expect(revokeCall?.[1]).toMatchObject({
      method: "POST",
      body: JSON.stringify({ reason: "CHG-4219 decommissioned" })
    });
  });
});
