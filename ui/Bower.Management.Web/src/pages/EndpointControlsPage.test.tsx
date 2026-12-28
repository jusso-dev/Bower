import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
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

  it("validates bulk policy/profile inputs and max collectors before posting", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/access/me")) {
        return json({
          objectId: "admin-1",
          displayName: "Admin",
          roles: ["Bower.Administrator"],
          developmentAuthentication: true
        });
      }
      if (url.includes("/api/producer-scopes") || url.includes("/api/endpoint-configs")) {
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

    fireEvent.click(await screen.findByRole("tab", { name: "Fleet bulk actions" }));
    expect(screen.getByRole("tabpanel")).toBeTruthy();

    fireEvent.click(await screen.findByRole("button", { name: "Assign policy" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Enter a policy hash before assigning.");

    fireEvent.click(screen.getByRole("button", { name: "Assign privacy profile" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Enter an approved privacy profile version ID before assigning."
    );

    fireEvent.change(screen.getByLabelText("Max collectors (canary batch cap, 1 to 100)"), {
      target: { value: "0" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Run bulk command" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Max collectors must be a whole number between 1 and 100."
    );

    const bulkCalls = fetchMock.mock.calls.filter(([u]) => String(u).includes("/api/fleet/bulk/"));
    expect(bulkCalls).toHaveLength(0);
  });

  it("shows a stale banner when refreshing scopes fails", async () => {
    let scopeLoads = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/access/me")) {
          return json({
            objectId: "admin-1",
            displayName: "Admin",
            roles: ["Bower.Administrator"],
            developmentAuthentication: true
          });
        }
        if (url.includes("/api/producer-scopes")) {
          scopeLoads += 1;
          return scopeLoads === 1 ? json([]) : json({ error: "Scope refresh error" }, 503);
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

    expect(await screen.findByText("No managed producer scopes yet.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect((await screen.findByRole("status")).textContent).toContain("Could not refresh endpoint controls.");
  });

  it("clears a prior success banner when a subsequent action fails local validation", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/access/me")) {
          return json({
            objectId: "admin-1",
            displayName: "Admin",
            roles: ["Bower.Administrator"],
            developmentAuthentication: true
          });
        }
        if (url.includes("/api/producer-scopes") || url.includes("/api/endpoint-configs")) {
          return json([]);
        }
        if (url.includes("/api/fleet/bulk/command")) {
          return json({ action: "pause-intake", matched: 1, succeeded: 1, skipped: 0, results: [] });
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

    fireEvent.click(await screen.findByRole("tab", { name: "Fleet bulk actions" }));
    fireEvent.click(await screen.findByRole("button", { name: "Run bulk command" }));
    expect(await screen.findByText("Issued bulk command 'pause-intake' to production.")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Assign policy" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Enter a policy hash before assigning.");
    expect(screen.queryByText("Issued bulk command 'pause-intake' to production.")).toBeNull();

    // Switching tabs clears stale validation banners and supports keyboard arrow navigation.
    const bulkTab = screen.getByRole("tab", { name: "Fleet bulk actions" });
    fireEvent.keyDown(bulkTab, { key: "ArrowRight" });
    const scopesTab = screen.getByRole("tab", { name: "Producer scopes & onboarding" });
    expect(scopesTab.getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(scopesTab);
    expect(screen.queryByRole("alert")).toBeNull();

    fireEvent.keyDown(scopesTab, { key: "End" });
    expect(screen.getByRole("tab", { name: "Fleet bulk actions" }).getAttribute("aria-selected")).toBe("true");
    fireEvent.keyDown(screen.getByRole("tab", { name: "Fleet bulk actions" }), { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "Collector endpoint & AMA config" }).getAttribute("aria-selected")).toBe("true");
    fireEvent.keyDown(screen.getByRole("tab", { name: "Collector endpoint & AMA config" }), { key: "Home" });
    expect(screen.getByRole("tab", { name: "Producer scopes & onboarding" }).getAttribute("aria-selected")).toBe("true");
  });

  it("surfaces a retryable permission check error when /api/access/me fails", async () => {
    let accessCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/access/me")) {
          accessCalls += 1;
          return accessCalls === 1
            ? json({ error: "Access unavailable" }, 503)
            : json({
                objectId: "admin-1",
                displayName: "Admin",
                roles: ["Bower.Administrator"],
                developmentAuthentication: true
              });
        }
        if (url.includes("/api/producer-scopes") || url.includes("/api/endpoint-configs")) {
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

    expect(await screen.findByText(/Could not check your permissions\./)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Request scope" })).toBeNull();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Collector endpoint & AMA config" }));
    expect(screen.queryByRole("button", { name: "Propose config" })).toBeNull();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Fleet bulk actions" }));
    expect(screen.queryByRole("button", { name: "Run bulk command" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Assign policy" })).toBeNull();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Retry permission check" }));
    await waitFor(() => {
      expect(screen.queryByText(/Could not check your permissions\./)).toBeNull();
    });
    expect(await screen.findByRole("button", { name: "Run bulk command" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Assign policy" })).toBeTruthy();
  });

  it("clears stale validation errors when editing inputs and guards state on unmount during in-flight actions", async () => {
    let resolveRevoke!: (response: Response) => void;
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/access/me")) {
        return Promise.resolve(
          json({
            objectId: "admin-1",
            displayName: "Admin",
            roles: ["Bower.Administrator"],
            developmentAuthentication: true
          })
        );
      }
      if (url.includes("/api/producer-scopes/scope-1/revoke")) {
        return new Promise<Response>((resolve) => {
          resolveRevoke = resolve;
        });
      }
      if (url.includes("/api/producer-scopes")) {
        return Promise.resolve(
          json([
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
          ])
        );
      }
      return Promise.resolve(json([]));
    });
    vi.stubGlobal("fetch", fetchMock);

    const view = render(
      <AuthenticationProvider>
        <MemoryRouter>
          <EndpointControlsPage />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    const revokeButton = await screen.findByRole("button", { name: "Revoke" });
    fireEvent.click(revokeButton);
    const alert = await screen.findByRole("alert");
    expect(alert.id).toBe("endpoint-controls-error");

    const reasonInput = screen.getByLabelText("Decision reason (required for approve, reject, or revoke)");
    expect(reasonInput.getAttribute("aria-invalid")).toBe("true");
    expect(reasonInput.getAttribute("aria-describedby")).toBe("endpoint-controls-error");

    fireEvent.change(reasonInput, { target: { value: "CHG-9999" } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(reasonInput.getAttribute("aria-invalid")).toBeNull();

    // Lock form inputs while revoke POST is in flight, and guard state on unmount.
    fireEvent.click(revokeButton);
    await waitFor(() => {
      expect(resolveRevoke).toBeTypeOf("function");
      expect((reasonInput as HTMLInputElement).disabled).toBe(true);
    });
    view.unmount();
    resolveRevoke(json({ id: "scope-1", status: "Revoked" }));
    await Promise.resolve();
  });

  it("hides write forms for viewers and limits non-admin operators to operator-allowed bulk commands", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/access/me")) {
          return json({
            objectId: "viewer-1",
            displayName: "Viewer",
            roles: ["Bower.Viewer"],
            developmentAuthentication: false
          });
        }
        return json([]);
      })
    );

    const viewer = render(
      <AuthenticationProvider>
        <MemoryRouter>
          <EndpointControlsPage />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(await screen.findByText(/Viewing only\..*request a producer scope/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Request scope" })).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Collector endpoint & AMA config" }));
    expect(screen.getByText(/Viewing only\..*propose collector endpoint configuration/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Propose config" })).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Fleet bulk actions" }));
    expect(screen.getByText(/Viewing only\..*run fleet bulk commands/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Run bulk command" })).toBeNull();
    viewer.unmount();

    const operatorFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/access/me")) {
        return json({
          objectId: "op-1",
          displayName: "Operator",
          roles: ["Bower.Operator"],
          developmentAuthentication: false
        });
      }
      if (url.includes("/api/fleet/bulk/command")) {
        return json({ action: "run-canary", matched: 1, succeeded: 1, skipped: 0, results: [] });
      }
      return json([]);
    });
    vi.stubGlobal("fetch", operatorFetch);

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <EndpointControlsPage />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByRole("tab", { name: "Fleet bulk actions" }));
    await waitFor(() => {
      const select = screen.getByLabelText("Bulk command") as HTMLSelectElement;
      expect(select.value).toBe("run-canary");
      expect([...select.options].map((option) => option.value)).toEqual(["run-canary", "fetch-bundle"]);
    });
    expect(screen.queryByRole("button", { name: "Assign policy" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Assign privacy profile" })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Run bulk command" }));
    expect(await screen.findByText("Issued bulk command 'run-canary' to production.")).toBeTruthy();
  });

  it("hides write forms and viewer-only copy while /api/access/me is still loading", async () => {
    let resolveAccess!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/access/me")) {
          return new Promise<Response>((resolve) => {
            resolveAccess = resolve;
          });
        }
        return Promise.resolve(json([]));
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <EndpointControlsPage />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(await screen.findByText("Checking your permissions…")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Request scope" })).toBeNull();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Fleet bulk actions" }));
    expect(screen.getByText("Checking your permissions…")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Run bulk command" })).toBeNull();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();

    resolveAccess(
      json({
        objectId: "admin-1",
        displayName: "Admin",
        roles: ["Bower.Administrator"],
        developmentAuthentication: false
      })
    );
    expect(await screen.findByRole("button", { name: "Run bulk command" })).toBeTruthy();
  });

  it("offers copy and close controls for onboarding kits and bower.env previews and rejects scientific notation integers", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/access/me")) {
          return json({
            objectId: "admin-1",
            displayName: "Admin",
            roles: ["Bower.Administrator"],
            developmentAuthentication: true
          });
        }
        if (url.includes("/api/producer-scopes/scope-1/onboarding")) {
          return json({
            scopeId: "scope-1",
            applicationName: "checkout-api",
            applicationEnvironment: "production",
            collectorHint: "production",
            packId: "owasp-asvs-app-logging",
            dotNetSnippet: "builder.Services.AddBower();",
            curlSnippet: "curl http://127.0.0.1:4319/v1/events",
            producerScopeJson: "{\"producer\":\"default\"}"
          });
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
        if (url.includes("/api/endpoint-configs/cfg-1/env")) {
          return json({ id: "cfg-1", envContent: "BOWER_OUTPUT=ama-syslog\n" });
        }
        if (url.includes("/api/endpoint-configs")) {
          return json([
            {
              id: "cfg-1",
              collectorId: null,
              environment: "production",
              outputMode: "ama-syslog",
              amaSyslogFacility: "local4",
              amaSyslogMaxBytes: 7680,
              ingestRatePerMinute: 600,
              intakePaused: false,
              reason: "Standard",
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

    fireEvent.click(await screen.findByRole("button", { name: "Dev kit" }));
    expect(await screen.findByRole("button", { name: "Copy .NET snippet" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy curl smoke test" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy scope JSON" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close kit" }));
    expect(screen.queryByRole("button", { name: "Copy .NET snippet" })).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Collector endpoint & AMA config" }));
    fireEvent.click(await screen.findByRole("button", { name: "View bower.env" }));
    expect(await screen.findByRole("button", { name: "Copy bower.env" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close preview" }));
    expect(screen.queryByRole("button", { name: "Copy bower.env" })).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Fleet bulk actions" }));
    fireEvent.change(screen.getByLabelText("Max collectors (canary batch cap, 1 to 100)"), {
      target: { value: "1e2" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Run bulk command" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Max collectors must be a whole number between 1 and 100."
    );
  });
});
