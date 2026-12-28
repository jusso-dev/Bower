import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthenticationProvider } from "../auth";
import { AccessProvider } from "../hooks/useAccess";
import { EnrolmentPage } from "./EnrolmentPage";

const token = {
  id: "0123456789abcdef",
  environment: "production",
  collectorId: null,
  status: "active",
  reason: "New gateway",
  createdByObjectId: "object-1",
  createdByName: "Morgan Lee",
  createdAt: "2026-10-27T00:00:00Z",
  expiresAt: "2026-10-28T00:00:00Z",
  usedAt: null,
  usedByCollectorId: null,
  revokedAt: null
};

const credential = {
  id: "fedcba9876543210",
  collectorId: "edge-onprem-01",
  status: "active",
  origin: "enrolment",
  issuedAt: "2026-10-27T00:00:00Z",
  expiresAt: "2026-11-26T00:00:00Z",
  lastUsedAt: "2026-10-27T00:05:00Z",
  endedAt: null
};

const secret = "bwe1.0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

describe("Token enrolment page", () => {
  beforeEach(() => {
    // These tests exercise technical-page permissions after the viewer opts in.
    localStorage.setItem("bower-console-view:development:object-1", "detailed");
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn()
    }));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    localStorage.clear();
    sessionStorage.clear();
  });

  it("shows a created token once and never stores it in the browser", async () => {
    const fetchMock = stubApi({ roles: ["Bower.Administrator"], tokens: [], credentials: [] });

    renderApp("/enrolment");
    fireEvent.change(await screen.findByLabelText("Environment"), {
      target: { value: "production" }
    });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "New gateway" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));

    const tokenPre = await screen.findByLabelText("Enrolment token");
    expect(tokenPre.textContent).toContain(secret);
    expect(tokenPre.getAttribute("tabindex")).toBe("0");
    expect(screen.getByText(/Shown once/)).toBeTruthy();
    const create = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith("/api/enrolment-tokens") &&
        (init as RequestInit | undefined)?.method === "POST"
    );
    expect(JSON.parse(String((create?.[1] as RequestInit).body))).toEqual({
      environment: "production",
      reason: "New gateway",
      collectorId: null,
      expiresInHours: 24
    });
    expect(JSON.stringify({ ...localStorage })).not.toContain(secret);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(secret);

    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByText(secret)).toBeNull());
  });

  it("lists metadata read-only for viewers", async () => {
    stubApi({ roles: ["Bower.Viewer"], tokens: [token], credentials: [credential] });

    renderApp("/enrolment");

    expect(await screen.findByText("0123456789abcdef")).toBeTruthy();
    expect(await screen.findByText("fedcba9876543210")).toBeTruthy();
    expect(screen.getByText(/Viewing only/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Create token" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
  });

  it("revokes a credential with a reason", async () => {
    const fetchMock = stubApi({
      roles: ["Bower.Administrator"],
      tokens: [],
      credentials: [credential]
    });

    renderApp("/enrolment");
    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    fireEvent.change(screen.getByLabelText("Revocation reason"), {
      target: { value: "Host decommissioned" }
    });
    fireEvent.click(
      screen.getAllByRole("button", { name: "Revoke" }).find(
        (button) => button.getAttribute("type") === "submit"
      )!
    );

    expect(await screen.findByText(/next heartbeat is refused/)).toBeTruthy();
    const revoke = fetchMock.mock.calls.find(([input]) =>
      String(input).endsWith("/api/collectors/edge-onprem-01/credentials/fedcba9876543210/revoke")
    );
    expect(JSON.parse(String((revoke?.[1] as RequestInit).body))).toEqual({
      reason: "Host decommissioned"
    });
  });

  it("renders empty states without inventing data", async () => {
    stubApi({ roles: ["Bower.Viewer"], tokens: [], credentials: [] });

    renderApp("/enrolment");

    expect(await screen.findByText("No enrolment tokens")).toBeTruthy();
    expect(await screen.findByText("No collector credentials")).toBeTruthy();
  });

  it("keeps loaded enrolment records visible and shows a warning when refresh fails", async () => {
    let failRefresh = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input);
        if (path.includes("/api/enrolment-tokens")) {
          return failRefresh
            ? new Response(JSON.stringify({ title: "Gateway timeout" }), { status: 504 })
            : json([token]);
        }
        if (path.includes("/api/collector-credentials")) {
          return json([credential]);
        }
        return json({
          objectId: "object-1",
          displayName: "Morgan Lee",
          roles: ["Bower.Viewer"],
          developmentAuthentication: false
        });
      })
    );

    renderApp("/enrolment");
    expect(await screen.findByText("0123456789abcdef")).toBeTruthy();

    failRefresh = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Enrolment records may be out of date.")).toBeTruthy();
    expect(screen.getByText("0123456789abcdef")).toBeTruthy();
  });

  it("surfaces a retryable permission check error and clears validation errors when cancelling revocation", async () => {
    const reloadAccess = vi.fn();
    stubApi({ roles: ["Bower.Administrator"], tokens: [token], credentials: [credential] });

    const { unmount } = render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider data={null} loading={false} error="Entra lookup unavailable." reload={reloadAccess}>
            <EnrolmentPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(await screen.findByText(/Permission check failed:/)).toBeTruthy();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry permission check" }));
    expect(reloadAccess).toHaveBeenCalledTimes(1);
    unmount();

    const loadingView = render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider data={null} loading={true} error={null} reload={() => {}}>
            <EnrolmentPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );
    expect(await screen.findByText("Checking your permissions…")).toBeTruthy();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();
    loadingView.unmount();

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider
            data={{
              objectId: "admin-1",
              displayName: "Morgan Lee",
              roles: ["Bower.Administrator"],
              developmentAuthentication: false
            }}
            loading={false}
            error={null}
            reload={() => {}}
          >
            <EnrolmentPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click((await screen.findAllByRole("button", { name: "Revoke" }))[0]!);
    const revokeReason = screen.getByLabelText("Revocation reason");
    fireEvent.submit(revokeReason.closest("form")!);
    expect(await screen.findByRole("alert")).toBeTruthy();
    fireEvent.change(revokeReason, { target: { value: "Rotated key" } });
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.change(revokeReason, { target: { value: "   " } });
    fireEvent.submit(revokeReason.closest("form")!);
    expect(await screen.findByRole("alert")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("disables token creation inputs while submission is in flight", async () => {
    let resolveCreate!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        if (path.endsWith("/api/enrolment-tokens") && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveCreate = resolve;
          });
        }
        if (path.includes("/api/enrolment-tokens")) {
          return Promise.resolve(json([]));
        }
        if (path.includes("/api/collector-credentials")) {
          return Promise.resolve(json([]));
        }
        return Promise.resolve(
          json({
            objectId: "object-1",
            displayName: "Morgan Lee",
            roles: ["Bower.Administrator"],
            developmentAuthentication: false
          })
        );
      })
    );

    renderApp("/enrolment");
    const envInput = (await screen.findByLabelText("Environment")) as HTMLInputElement;
    const reasonInput = screen.getByLabelText("Reason") as HTMLTextAreaElement;
    fireEvent.change(envInput, { target: { value: "production" } });
    fireEvent.change(reasonInput, { target: { value: "New gateway" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));

    await waitFor(() => expect(envInput.disabled).toBe(true));
    expect(reasonInput.disabled).toBe(true);

    resolveCreate(json({ token: secret, record: token }, 201));
    expect(await screen.findByLabelText("Enrolment token")).toBeTruthy();
    expect(envInput.disabled).toBe(false);
  });

  it("resets revocation reason and clears stale alerts when switching revocation target and sets aria-invalid on create errors", async () => {
    stubApi({ roles: ["Bower.Administrator"], tokens: [token], credentials: [credential] });

    renderApp("/enrolment");
    const envInput = (await screen.findByLabelText("Environment")) as HTMLInputElement;
    const hoursInput = screen.getByLabelText(/Valid for/) as HTMLInputElement;
    const reasonInput = screen.getByLabelText("Reason") as HTMLTextAreaElement;

    // Blank submission marks create inputs aria-invalid and links them to the error alert.
    fireEvent.submit(envInput.closest("form")!);
    expect((await screen.findByRole("alert")).id).toBe("enrolment-message");
    expect(envInput.getAttribute("aria-invalid")).toBe("true");
    expect(hoursInput.getAttribute("aria-invalid")).toBe("true");
    expect(reasonInput.getAttribute("aria-invalid")).toBe("true");

    // Opening revocation on token clears the stale alert; switching to credential resets the typed reason.
    const revokeButtons = screen.getAllByRole("button", { name: "Revoke" });
    fireEvent.click(revokeButtons[0]!);
    expect(screen.queryByRole("alert")).toBeNull();
    const tokenReason = screen.getByLabelText("Revocation reason") as HTMLTextAreaElement;
    fireEvent.change(tokenReason, { target: { value: "Reason for token only" } });
    expect(tokenReason.value).toBe("Reason for token only");

    fireEvent.click(screen.getAllByRole("button", { name: "Revoke" })[2]!);
    const credentialReason = screen.getByLabelText("Revocation reason") as HTMLTextAreaElement;
    expect(credentialReason.value).toBe("");
  });
});

function stubApi({
  roles,
  tokens,
  credentials
}: {
  roles: string[];
  tokens: unknown[];
  credentials: unknown[];
}) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input);
    if (path.endsWith("/revoke") && init?.method === "POST") {
      return json({ ...credential, status: "revoked" });
    }
    if (path.endsWith("/api/enrolment-tokens") && init?.method === "POST") {
      return json({ token: secret, record: token }, 201);
    }
    if (path.includes("/api/enrolment-tokens")) {
      return json(tokens);
    }
    if (path.includes("/api/collector-credentials")) {
      return json(credentials);
    }
    return json({
      objectId: "object-1",
      displayName: "Morgan Lee",
      roles,
      developmentAuthentication: false
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function renderApp(path: string) {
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
