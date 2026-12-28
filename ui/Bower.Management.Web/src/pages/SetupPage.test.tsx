import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthenticationProvider } from "../auth";
import type { SetupCanaryRun, SetupStatus, SetupStep, SetupStepId } from "../types";

const ids: SetupStepId[] = ["sign-in", "entra", "destination", "collector", "probe", "canary", "proof"];

function steps(states: Partial<Record<SetupStepId, SetupStep["state"]>>, overrides: Partial<Record<SetupStepId, Partial<SetupStep>>> = {}): SetupStep[] {
  return ids.map((id) => ({
    id,
    state: states[id] ?? "complete",
    checks: [],
    updatedBy: null,
    updatedAt: null,
    ...overrides[id]
  }));
}

const baseStatus: SetupStatus = {
  canChange: true,
  steps: steps({ destination: "not-started", probe: "not-started", canary: "blocked", proof: "not-started" }, {
    destination: {
      checks: [
        {
          id: "workspace",
          state: "pending",
          message: "No Log Analytics workspace chosen yet.",
          fix: "Enter the workspace ID from the workspace's Overview page in the Azure portal."
        }
      ]
    }
  }),
  destination: null,
  probe: null,
  probeOptions: [
    {
      profile: "generic",
      title: "Generic test event",
      description: "Sends Bower's canary event through the collector's event intake.",
      packId: null,
      expectedEventType: "collector_canary"
    }
  ],
  canary: {
    configured: true,
    verifierConfigured: true,
    signingConfigured: true,
    collectorHost: "collector.example.test",
    timeoutMinutes: 15
  },
  latestRun: null
};

const finishedRun: SetupCanaryRun = {
  id: "a".repeat(32),
  profile: "generic",
  state: "completed",
  mode: "verified",
  outcome: "verified",
  message: "Verified: Bower queried Microsoft Sentinel and found the exact test event.",
  fix: "Nothing to fix.",
  collectorAccepted: true,
  eventId: "bower-canary-0192",
  workspaceId: "6f1c2b9e-3d4a-4e5f-8a7b-9c0d1e2f3a4b",
  table: "BowerSecurity_CL",
  latencySeconds: 42,
  hasSignature: true,
  hasBundle: true,
  requestedBy: "Alex Admin",
  requestedAt: "2026-10-27T00:00:00Z",
  completedAt: "2026-10-27T00:01:00Z"
};

let requests: { method: string; path: string; body: unknown }[] = [];

function stubSetup(sequence: (SetupStatus | "error")[], roles = ["Bower.Administrator"]) {
  let index = 0;
  requests = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://localhost").pathname;
      const method = init?.method ?? "GET";
      requests.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (path === "/api/access/me") {
        return json({ objectId: "oid", displayName: "Alex", roles, developmentAuthentication: false });
      }
      if (path === "/api/setup" && method === "GET") {
        const status = sequence[Math.min(index, sequence.length - 1)]!;
        index += 1;
        return status === "error" ? json({ error: "Service unavailable." }, 503) : json(status);
      }
      if (path === "/api/setup/destination" && method === "POST") {
        return json({});
      }
      return json({ error: `Unexpected ${method} ${path}` }, 500);
    })
  );
}

describe("Setup page", () => {
  beforeEach(() => {
    // These tests exercise technical-page permissions after the viewer opts in.
    localStorage.setItem("bower-console-view:development:oid", "detailed");
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn()
    }));
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("opens the first unfinished step with its reason and suggested fix", async () => {
    stubSetup([baseStatus]);
    renderSetup();

    const step = await screen.findByRole("region", { name: "Choose where events go" });
    expect(within(step).getByText("Step 3 of 7")).toBeTruthy();
    expect(within(step).getByText("Why this matters:")).toBeTruthy();
    expect(within(step).getByText(/Enter the workspace ID from the workspace's Overview page/)).toBeTruthy();
    const nav = screen.getByRole("navigation", { name: "Setup steps" });
    expect(within(nav).getByRole("button", { name: /Step 3: Choose where events go/ }).getAttribute("aria-current")).toBe("step");
    expect(screen.getByRole("link", { name: "Setup" })).toBeTruthy();
  });

  it("opens a linked checklist step and falls back for an unknown step", async () => {
    stubSetup([baseStatus]);
    renderSetup("/setup?step=proof");
    expect(await screen.findByRole("region", { name: "See proof it arrived" })).toBeTruthy();
    cleanup();
    renderSetup("/setup?step=unknown");
    expect(await screen.findByRole("region", { name: "Choose where events go" })).toBeTruthy();
  });

  it("offers recovery when the server returns no setup steps", async () => {
    stubSetup([{ ...baseStatus, steps: [] }, baseStatus]);
    renderSetup();
    expect(await screen.findByRole("heading", { name: "No setup steps available" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Refresh setup progress" }));
    expect(await screen.findByRole("region", { name: "Sign in" })).toBeTruthy();
  });

  it("shows read-only progress to people who cannot change setup", async () => {
    stubSetup([{ ...baseStatus, canChange: false }], ["Bower.Viewer"]);
    renderSetup();

    await screen.findByRole("region", { name: "Choose where events go" });
    expect(screen.getByText(/Viewing only/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save destination" })).toBeNull();
    expect(screen.queryByLabelText("Workspace ID")).toBeNull();
  });

  it("saves the destination on the server and refreshes progress in place", async () => {
    const saved: SetupStatus = {
      ...baseStatus,
      steps: steps({ probe: "not-started", canary: "blocked", proof: "not-started" }),
      destination: {
        workspaceId: "6f1c2b9e-3d4a-4e5f-8a7b-9c0d1e2f3a4b",
        workspaceResourceId: null,
        dcrResourceId: null,
        table: "BowerSecurity_CL",
        updatedBy: "Alex Admin",
        updatedAt: "2026-10-27T00:00:00Z"
      }
    };
    stubSetup([baseStatus, saved]);
    renderSetup();

    fireEvent.change(await screen.findByLabelText("Workspace ID"), {
      target: { value: "6f1c2b9e-3d4a-4e5f-8a7b-9c0d1e2f3a4b" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Save destination" }));

    await waitFor(() =>
      expect(requests).toContainEqual({
        method: "POST",
        path: "/api/setup/destination",
        body: {
          workspaceId: "6f1c2b9e-3d4a-4e5f-8a7b-9c0d1e2f3a4b",
          workspaceResourceId: "",
          dcrResourceId: "",
          table: "BowerSecurity_CL"
        }
      })
    );
    const step = screen.getByRole("region", { name: "Choose where events go" });
    await waitFor(() => expect(within(step).getByText("Done")).toBeTruthy());
    expect(screen.queryByLabelText("Loading")).toBeNull();
    expect(liveRegion().textContent).toContain("Choose where events go: Done");
  });

  it("keeps the last progress on a failed poll, backs off, recovers and announces the result", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const running: SetupStatus = {
      ...baseStatus,
      steps: steps({ canary: "in-progress", proof: "in-progress" }),
      latestRun: { ...finishedRun, state: "running", mode: null, outcome: null, completedAt: null }
    };
    stubSetup([running, "error", "error", { ...baseStatus, steps: steps({}), latestRun: finishedRun }]);
    renderSetup();
    await screen.findByRole("region", { name: "Send a test event" });

    await act(() => vi.advanceTimersByTimeAsync(5000));
    await screen.findByText(/Could not refresh setup progress/);
    // The wizard stays in place with the last good data.
    expect(screen.getByRole("region", { name: "Send a test event" })).toBeTruthy();
    expect(screen.queryByText("Could not load this view.")).toBeNull();
    const polls = () => requests.filter((request) => request.path === "/api/setup").length;
    expect(polls()).toBe(2);

    // Backoff: the second attempt waits 10 seconds, not 5.
    await act(() => vi.advanceTimersByTimeAsync(5000));
    expect(polls()).toBe(2);
    await act(() => vi.advanceTimersByTimeAsync(5000));
    expect(polls()).toBe(3);
    await act(() => vi.advanceTimersByTimeAsync(20000));
    await waitFor(() => expect(polls()).toBe(4));

    await waitFor(() => expect(screen.queryByText(/Could not refresh setup progress/)).toBeNull());
    expect(liveRegion().textContent).toContain("Test event finished. Verified in Sentinel");
    vi.useRealTimers();
  });

  it("says Sentinel was not checked when the verifier could not sign in after acceptance", async () => {
    stubSetup([
      {
        ...baseStatus,
        steps: steps({ proof: "attention" }),
        latestRun: {
          ...finishedRun,
          mode: "failed",
          outcome: "accepted-not-checked",
          message: "Accepted by the collector; Sentinel could not be checked (verifier sign-in failed).",
          latencySeconds: null,
          hasSignature: false,
          hasBundle: false
        }
      }
    ]);
    renderSetup();

    const step = await screen.findByRole("region", { name: "See proof it arrived" });
    expect(within(step).getByText(/Sentinel could not be checked \(verifier sign-in failed\)/)).toBeTruthy();
    expect(within(step).queryByText(/not found in Sentinel/)).toBeNull();
    expect(within(step).getByText("bower-canary-0192")).toBeTruthy();
  });

  it("labels a simulated run as simulated and never as verified", async () => {
    stubSetup([
      {
        ...baseStatus,
        steps: steps({ proof: "attention" }, {
          proof: {
            checks: [
              {
                id: "proof",
                state: "warn",
                message: "Simulated: the collector accepted the test event, but Bower did not query Sentinel, so this is not proof of delivery.",
                fix: "Configure a read-only verifier identity."
              }
            ]
          }
        }),
        latestRun: { ...finishedRun, mode: "simulated", outcome: "accepted-not-verified", hasSignature: false }
      }
    ]);
    renderSetup();

    const step = await screen.findByRole("region", { name: "See proof it arrived" });
    expect(within(step).getByText("Simulated, not proof")).toBeTruthy();
    expect(within(step).getByText(/no Sentinel query ran, so this is not proof/)).toBeTruthy();
    expect(within(step).queryByText(/Verified/)).toBeNull();
    expect(within(step).getByRole("button", { name: "Download simulated evidence bundle" })).toBeTruthy();
  });

  it("shows verified proof only for a query-verified run", async () => {
    stubSetup([{ ...baseStatus, steps: steps({}), latestRun: finishedRun }]);
    renderSetup();

    const step = await screen.findByRole("region", { name: "See proof it arrived" });
    expect(within(step).getAllByText("Verified in Sentinel").length).toBeGreaterThan(0);
    expect(within(step).getByText("bower-canary-0192")).toBeTruthy();
    expect(within(step).getByText("42 seconds")).toBeTruthy();
    expect(within(step).getByText("Signed")).toBeTruthy();
    expect(within(step).getByRole("button", { name: "Download evidence bundle" })).toBeTruthy();
  });

  it("keeps an accepted but unproven run out of the verified state", async () => {
    stubSetup([
      {
        ...baseStatus,
        steps: steps({ proof: "attention" }),
        latestRun: {
          ...finishedRun,
          mode: "failed",
          outcome: "destination-row-missing",
          message: "The collector accepted the test event, but it was not found in Sentinel before the time limit.",
          latencySeconds: null
        }
      }
    ]);
    renderSetup();

    const step = await screen.findByRole("region", { name: "See proof it arrived" });
    expect(within(step).getByText("Needs attention")).toBeTruthy();
    expect(within(step).getByText(/it was not found in Sentinel before the time limit/)).toBeTruthy();
    expect(within(step).queryByText("Verified in Sentinel")).toBeNull();
  });

  it("disables sending while a test is in progress", async () => {
    stubSetup([
      {
        ...baseStatus,
        steps: steps({ canary: "in-progress", proof: "in-progress" }),
        latestRun: { ...finishedRun, state: "running", mode: null, outcome: null, completedAt: null }
      }
    ]);
    renderSetup();

    const step = await screen.findByRole("region", { name: "Send a test event" });
    const button = within(step).getByRole("button", { name: "Test in progress…" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
  });

  it("refreshes setup progress manually and rejects whitespace-only workspace IDs", async () => {
    stubSetup([baseStatus, "error"]);
    renderSetup();

    const workspaceInput = await screen.findByLabelText("Workspace ID");
    fireEvent.change(workspaceInput, { target: { value: "   " } });
    fireEvent.submit(workspaceInput.closest("form")!);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toMatch(/Enter a workspace ID/i);
    expect(requests.some((req) => req.path === "/api/setup/destination")).toBe(false);

    fireEvent.change(workspaceInput, { target: { value: "6f1c2b9e-3d4a-4e5f-8a7b-9c0d1e2f3a4b" } });
    expect(screen.queryByRole("alert")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    expect(await screen.findByText(/Could not refresh setup progress/i)).toBeTruthy();
    expect(screen.getByRole("region", { name: "Choose where events go" })).toBeTruthy();
  });

  it("handles unknown step IDs and states from a newer API without crashing", async () => {
    const unknownInitial: SetupStatus = {
      ...baseStatus,
      steps: [
        {
          id: "future-step" as SetupStepId,
          state: "verifying" as SetupStep["state"],
          checks: [],
          updatedBy: null,
          updatedAt: null
        }
      ]
    };
    const unknownUpdated: SetupStatus = {
      ...baseStatus,
      steps: [
        {
          id: "future-step" as SetupStepId,
          state: "complete",
          checks: [],
          updatedBy: null,
          updatedAt: null
        }
      ]
    };
    stubSetup([unknownInitial, unknownUpdated]);
    renderSetup();

    const step = await screen.findByRole("region", { name: "future-step" });
    expect(within(step).getByText("verifying")).toBeTruthy();
    expect(within(step).queryByText("Why this matters:")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    await waitFor(() => expect(liveRegion().textContent).toContain("future-step: Done."));
  });

  it("falls back to the first step when the selected step disappears on refresh", async () => {
    const narrowed: SetupStatus = {
      ...baseStatus,
      steps: steps({}).filter((step) => step.id === "sign-in" || step.id === "entra")
    };
    stubSetup([baseStatus, narrowed]);
    renderSetup("/setup?step=proof");

    expect(await screen.findByRole("region", { name: "See proof it arrived" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    expect(await screen.findByRole("region", { name: "Sign in" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "No setup steps available" })).toBeNull();
    const nav = screen.getByRole("navigation", { name: "Setup steps" });
    expect(within(nav).getByRole("button", { name: /Step 1: Sign in/ }).getAttribute("aria-current")).toBe("step");
  });

  it("disables destination inputs while saving the Sentinel destination", async () => {
    let resolveSave!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        const method = init?.method ?? "GET";
        if (path === "/api/access/me") {
          return Promise.resolve(json({ objectId: "oid", displayName: "Alex", roles: ["Bower.Administrator"], developmentAuthentication: false }));
        }
        if (path === "/api/setup" && method === "GET") {
          return Promise.resolve(json(baseStatus));
        }
        if (path === "/api/setup/destination" && method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveSave = resolve;
          });
        }
        return Promise.resolve(json({ error: `Unexpected ${method} ${path}` }, 500));
      })
    );
    renderSetup();

    const workspaceInput = (await screen.findByLabelText("Workspace ID")) as HTMLInputElement;
    const tableInput = screen.getByLabelText("Table") as HTMLInputElement;
    fireEvent.change(workspaceInput, { target: { value: "6f1c2b9e-3d4a-4e5f-8a7b-9c0d1e2f3a4b" } });
    fireEvent.click(screen.getByRole("button", { name: "Save destination" }));

    await waitFor(() => {
      expect(workspaceInput.disabled).toBe(true);
      expect(tableInput.disabled).toBe(true);
    });
    resolveSave(json({ error: "Try again" }, 503));
    await waitFor(() => {
      expect(workspaceInput.disabled).toBe(false);
      expect(tableInput.disabled).toBe(false);
    });
    expect(workspaceInput.getAttribute("aria-invalid")).toBe("true");
    expect(workspaceInput.getAttribute("aria-describedby")).toBe(
      "setup-workspace-id-help setup-destination-error"
    );
  });

  it("omits arrival latency when latencySeconds is non-finite", async () => {
    stubSetup([
      {
        ...baseStatus,
        steps: steps({}),
        latestRun: { ...finishedRun, latencySeconds: Number.NaN }
      }
    ]);
    renderSetup("/setup?step=proof");

    const step = await screen.findByRole("region", { name: "See proof it arrived" });
    expect(within(step).getAllByText("Verified in Sentinel").length).toBeGreaterThan(0);
    expect(within(step).queryByText(/Time to arrive/i)).toBeNull();
  });

  it("syncs destination fields on refresh while preserving unsaved local edits", async () => {
    const updatedFromServer: SetupStatus = {
      ...baseStatus,
      steps: steps({ probe: "not-started", canary: "blocked", proof: "not-started" }),
      destination: {
        workspaceId: "11111111-2222-4333-8444-555555555555",
        workspaceResourceId: "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws",
        dcrResourceId: null,
        table: "CustomSecurity_CL",
        updatedBy: "Morgan Admin",
        updatedAt: "2026-10-27T01:00:00Z"
      }
    };
    const updatedAgain: SetupStatus = {
      ...updatedFromServer,
      destination: {
        ...updatedFromServer.destination!,
        workspaceId: "99999999-2222-4333-8444-555555555555"
      }
    };
    stubSetup([baseStatus, updatedFromServer, updatedAgain]);
    renderSetup();

    const workspaceInput = (await screen.findByLabelText("Workspace ID")) as HTMLInputElement;
    const tableInput = screen.getByLabelText("Table") as HTMLInputElement;
    expect(workspaceInput.value).toBe("");
    expect(tableInput.value).toBe("BowerSecurity_CL");

    // Clean form updates to match refreshed server state.
    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    await waitFor(() => {
      expect(workspaceInput.value).toBe("11111111-2222-4333-8444-555555555555");
      expect(tableInput.value).toBe("CustomSecurity_CL");
    });

    // Once the user edits a field, another refresh does not clobber unsaved input.
    fireEvent.change(workspaceInput, { target: { value: "unsaved-draft-id" } });
    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    await waitFor(() =>
      expect(requests.filter((entry) => entry.path === "/api/setup").length).toBe(3)
    );
    expect(workspaceInput.value).toBe("unsaved-draft-id");
  });

  it("syncs probe choice on refresh when untouched", async () => {
    const withOptions: SetupStatus = {
      ...baseStatus,
      probeOptions: [
        ...baseStatus.probeOptions,
        {
          profile: "linux-ssh",
          title: "Linux SSH sign-in test",
          description: "Sends a synthetic SSH auth failure through the syslog listener.",
          packId: "linux-syslog-security",
          expectedEventType: "authentication_failure"
        }
      ]
    };
    const serverChanged: SetupStatus = {
      ...withOptions,
      probe: {
        profile: "linux-ssh",
        updatedBy: "Morgan Admin",
        updatedAt: "2026-10-27T01:00:00Z"
      }
    };
    stubSetup([withOptions, serverChanged]);
    renderSetup("/setup?step=probe");

    const genericRadio = (await screen.findByDisplayValue("generic")) as HTMLInputElement;
    const sshRadio = screen.getByDisplayValue("linux-ssh") as HTMLInputElement;
    expect(genericRadio.checked).toBe(true);
    expect(sshRadio.checked).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    await waitFor(() => {
      expect(sshRadio.checked).toBe(true);
      expect(genericRadio.checked).toBe(false);
    });
  });
});

function liveRegion(): HTMLElement {
  return screen.getByTestId("setup-announcer");
}

function renderSetup(path = "/setup") {
  render(
    <AuthenticationProvider>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </AuthenticationProvider>
  );
}

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}
