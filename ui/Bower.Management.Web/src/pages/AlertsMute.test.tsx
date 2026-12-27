import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthenticationProvider } from "../auth";
import type { Home } from "../types";

describe("Alerts page mute controls", () => {
  beforeEach(() => {
    localStorage.setItem("bower-theme", "light");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it("allows an Operator to mute and unmute an active alert with an audited reason", async () => {
    let muted = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://localhost").pathname;
      if (path === "/api/access/me") {
        return new Response(
          JSON.stringify({
            objectId: "op-1",
            displayName: "Alex Operator",
            roles: ["Bower.Operator"],
            developmentAuthentication: true
          }),
          { status: 200 }
        );
      }
      if (path === "/api/alerts/mute" && init?.method === "POST") {
        muted = true;
        return new Response(JSON.stringify({ id: "0123456789abcdef0123456789abcdef" }), { status: 201 });
      }
      if (path === "/api/alerts/mutes/0123456789abcdef0123456789abcdef/unmute" && init?.method === "POST") {
        muted = false;
        return new Response(JSON.stringify({ id: "0123456789abcdef0123456789abcdef" }), { status: 200 });
      }
      if (path === "/api/home") {
        const home: Home = {
          generatedAt: "2026-11-22T00:00:00Z",
          state: "red",
          flow: {
            state: "red",
            summary: "No. Your collector is not sending events right now.",
            sending: 0,
            enrolled: 1,
            lastAcceptedAt: null,
            proof: {
              state: "verified",
              message: "Proven: Bower found a test event in Microsoft Sentinel.",
              at: "2026-11-22T00:00:00Z",
              fix: null
            }
          },
          protection: {
            since: "2026-11-16T00:00:00Z",
            summary: "Bower removed sensitive details.",
            byType: [],
            collectorsReporting: 1,
            collectorsNotReporting: 0
          },
          attention: [
            {
              id: "offline",
              state: "red",
              message: "1 collector has not checked in for more than 15 minutes.",
              fix: { action: "Check that the machine is switched on and can reach Bower.", page: "/collectors" },
              count: 1,
              muted,
              muteId: muted ? "0123456789abcdef0123456789abcdef" : null,
              mutedUntil: muted ? "2026-11-22T04:00:00Z" : null,
              muteReason: muted ? "Planned host maintenance" : null
            }
          ],
          groups: [],
          groupsTotal: 0
        };
        return new Response(JSON.stringify(home), { status: 200 });
      }
      return new Response("Not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/alerts"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Mute alert" })).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Mute alert" }));
    fireEvent.change(screen.getByLabelText("Reason for muting (audited)"), {
      target: { value: "Planned host maintenance" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm mute" }));

    await waitFor(() => {
      expect(screen.getByText(/Mute reason: Planned host maintenance/i)).toBeTruthy();
      expect(screen.getByRole("button", { name: "Unmute notifications" })).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Unmute notifications" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Mute alert" })).toBeTruthy();
    });
    expect(screen.getByText("Notifications unmuted.")).toBeTruthy();

    // Navigating away from /alerts to Home clears stale mute feedback and open form state.
    fireEvent.click(screen.getByRole("link", { name: "Home" }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { level: 1, name: "Home" })).toBeTruthy();
    });
    expect(screen.queryByText("Notifications unmuted.")).toBeNull();
  });

  it("clears mute validation errors when cancelling the mute form", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return new Response(
            JSON.stringify({
              objectId: "op-1",
              displayName: "Alex Operator",
              roles: ["Bower.Operator"],
              developmentAuthentication: true
            }),
            { status: 200 }
          );
        }
        if (path === "/api/home") {
          const home: Home = {
            generatedAt: "2026-11-22T00:00:00Z",
            state: "red",
            flow: {
              state: "red",
              summary: "No. Your collector is not sending events right now.",
              sending: 0,
              enrolled: 1,
              lastAcceptedAt: null,
              proof: { state: "verified", message: "Proven.", at: "2026-11-22T00:00:00Z", fix: null }
            },
            protection: {
              since: "2026-11-16T00:00:00Z",
              summary: "Bower removed sensitive details.",
              byType: [],
              collectorsReporting: 1,
              collectorsNotReporting: 0
            },
            attention: [
              {
                id: "offline",
                state: "red",
                message: "1 collector has not checked in for more than 15 minutes.",
                fix: { action: "Check the collector.", page: "/collectors" },
                count: 1,
                muted: false,
                muteId: null,
                mutedUntil: null,
                muteReason: null
              }
            ],
            groups: [],
            groupsTotal: 0
          };
          return new Response(JSON.stringify(home), { status: 200 });
        }
        return new Response("Not found", { status: 404 });
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/alerts"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByRole("button", { name: "Mute alert" }));
    const muteInput = screen.getByLabelText("Reason for muting (audited)");
    fireEvent.change(muteInput, {
      target: { value: "   " }
    });
    fireEvent.submit(muteInput.closest("form")!);
    const alert = await screen.findByRole("alert");
    expect(alert.id).toBe("alert-mute-error");
    expect(muteInput.getAttribute("aria-invalid")).toBe("true");
    expect(muteInput.getAttribute("aria-describedby")).toBe("alert-mute-error");

    // Typing clears stale validation errors immediately.
    fireEvent.change(muteInput, { target: { value: "CHG-500" } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(muteInput.getAttribute("aria-invalid")).toBeNull();

    fireEvent.change(muteInput, { target: { value: "   " } });
    fireEvent.submit(muteInput.closest("form")!);
    expect(await screen.findByRole("alert")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("disables mute duration and reason controls while submitting a mute request", async () => {
    let resolveMute!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                objectId: "op-1",
                displayName: "Alex Operator",
                roles: ["Bower.Operator"],
                developmentAuthentication: true
              }),
              { status: 200 }
            )
          );
        }
        if (path === "/api/alerts/mute" && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveMute = resolve;
          });
        }
        if (path === "/api/home") {
          const home: Home = {
            generatedAt: "2026-11-22T00:00:00Z",
            state: "red",
            flow: {
              state: "red",
              summary: "No.",
              sending: 0,
              enrolled: 1,
              lastAcceptedAt: null,
              proof: { state: "verified", message: "Proven.", at: "2026-11-22T00:00:00Z", fix: null }
            },
            protection: {
              since: "2026-11-16T00:00:00Z",
              summary: "Protected.",
              byType: [],
              collectorsReporting: 1,
              collectorsNotReporting: 0
            },
            attention: [
              {
                id: "offline",
                state: "red",
                message: "1 collector offline.",
                fix: { action: "Check the collector.", page: "/collectors" },
                count: 1,
                muted: false,
                muteId: null,
                mutedUntil: null,
                muteReason: null
              }
            ],
            groups: [],
            groupsTotal: 0
          };
          return Promise.resolve(new Response(JSON.stringify(home), { status: 200 }));
        }
        return Promise.resolve(new Response("Not found", { status: 404 }));
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/alerts"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByRole("button", { name: "Mute alert" }));
    const durationSelect = screen.getByLabelText("Mute duration") as HTMLSelectElement;
    const reasonInput = screen.getByLabelText("Reason for muting (audited)") as HTMLInputElement;
    fireEvent.change(reasonInput, { target: { value: "Maintenance CHG-701" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm mute" }));

    await waitFor(() => {
      expect(durationSelect.disabled).toBe(true);
      expect(reasonInput.disabled).toBe(true);
    });
    resolveMute(new Response(JSON.stringify({ error: "Busy" }), { status: 503 }));
    await waitFor(() => {
      expect(durationSelect.disabled).toBe(false);
      expect(reasonInput.disabled).toBe(false);
    });
  });
});
