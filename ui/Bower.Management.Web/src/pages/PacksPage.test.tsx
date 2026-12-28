import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthenticationProvider } from "../auth";
import { AccessProvider } from "../hooks/useAccess";
import { PacksPage } from "./PacksPage";
import type { PackGalleryResponse, PackInstallRequestRecord } from "../types";

const galleryFixture: PackGalleryResponse = {
  configured: true,
  trustedKeyCount: 1,
  packs: [
    {
      trusted: true,
      fileName: "linux-ssh-gateway-1.0.0.bowerpack",
      id: "linux-ssh-gateway",
      version: "1.0.0",
      name: "Linux SSH Gateway",
      description: "Captures SSH authentication successes and failures.",
      owner: "platform-security",
      builtAtUtc: "2026-11-20T00:00:00Z",
      packHash: "abcdef0123456789abcdef0123456789",
      signedByKeyId: "key-prod-1",
      eventTypes: ["auth.ssh.failed", "auth.ssh.succeeded"],
      policies: [
        {
          id: "ssh-auth",
          version: "1.0.0",
          action: "accept",
          eventTypes: ["auth.ssh.failed", "auth.ssh.succeeded"],
          hash: "111122223333"
        }
      ],
      redactions: ["Default Australian privacy policy."],
      detectionCount: 1,
      parserCount: 1,
      sampleResults: [
        {
          name: "ssh-failed-login",
          passed: true,
          expectedDecision: "accept",
          actualDecision: "accept",
          problems: []
        }
      ],
      refusalReason: null
    },
    {
      trusted: false,
      fileName: "untrusted-evil-1.0.0.bowerpack",
      id: null,
      version: null,
      name: null,
      description: null,
      owner: null,
      builtAtUtc: null,
      packHash: null,
      signedByKeyId: null,
      eventTypes: [],
      policies: [],
      redactions: [],
      detectionCount: 0,
      parserCount: 0,
      sampleResults: [],
      refusalReason: "Pack signature is invalid or not from a trusted key."
    }
  ],
  groups: [
    {
      environment: "production",
      eligibleCollectors: 2,
      collectorIds: ["col-prod-1", "col-prod-2"]
    }
  ]
};

describe("PacksPage", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    localStorage.setItem("bower-theme", "light");
    localStorage.setItem("bower-console-view", "detailed");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    fetchMock.mockReset();
    localStorage.clear();
  });

  it("shows trusted packs, surfaces untrusted refusal reasons, and submits a group install with population diff", async () => {
    const createdRequest: PackInstallRequestRecord = {
      id: "0123456789abcdef0123456789abcdef",
      packId: "linux-ssh-gateway",
      packVersion: "1.0.0",
      packName: "Linux SSH Gateway",
      packHash: "abcdef0123456789abcdef0123456789",
      signedByKeyId: "key-prod-1",
      targetEnvironment: "production",
      targetCollectorId: null,
      status: "pending-review",
      diff: {
        packId: "linux-ssh-gateway",
        packVersion: "1.0.0",
        packHash: "abcdef0123456789abcdef0123456789",
        eventTypesAdded: ["auth.ssh.failed", "auth.ssh.succeeded"],
        policyChanges: [],
        affectedCollectors: [
          {
            collectorId: "col-prod-1",
            machineName: "prod-1",
            environment: "production",
            currentPolicyHash: "old-hash",
            currentDesiredPolicyHash: null,
            targetPolicyHash: "abcdef0123456789abcdef0123456789",
            alreadyAssigned: false
          },
          {
            collectorId: "col-prod-2",
            machineName: "prod-2",
            environment: "production",
            currentPolicyHash: "old-hash",
            currentDesiredPolicyHash: null,
            targetPolicyHash: "abcdef0123456789abcdef0123456789",
            alreadyAssigned: false
          }
        ]
      },
      reason: "Roll out SSH pack to production",
      requestedByObjectId: "op-1",
      requestedByName: "Alex Operator",
      requestedAt: "2026-11-22T00:00:00Z",
      reviewerName: null,
      reviewedAt: null,
      reviewReason: null
    };

    const installRequests: PackInstallRequestRecord[] = [];
    fetchMock.mockImplementation((input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/access/me")) {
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
      if (url.endsWith("/api/packs")) {
        return Promise.resolve(new Response(JSON.stringify(galleryFixture), { status: 200 }));
      }
      if (url.endsWith("/api/packs/install-requests") && init?.method === "POST") {
        installRequests.push(createdRequest);
        return Promise.resolve(new Response(JSON.stringify(createdRequest), { status: 201 }));
      }
      if (url.endsWith("/api/packs/install-requests")) {
        return Promise.resolve(new Response(JSON.stringify(installRequests), { status: 200 }));
      }
      return Promise.resolve(new Response("Not found", { status: 404 }));
    });

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/packs"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    await waitFor(() => {
      expect(screen.getByText("Linux SSH Gateway")).toBeTruthy();
    });

    // Untrusted pack is clearly refused with server reason.
    expect(screen.getByText("untrusted-evil-1.0.0.bowerpack")).toBeTruthy();
    expect(
      screen.getByText("Pack signature is invalid or not from a trusted key.")
    ).toBeTruthy();

    // Under-5-clicks install to collector group with population diff preview.
    fireEvent.click(screen.getByRole("button", { name: "Install to group" }));
    expect(screen.getByText(/Population diff preview/i)).toBeTruthy();
    expect(screen.getByText(/2 collectors in/i)).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Reason for change"), {
      target: { value: "Roll out SSH pack to production" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Submit for approval" }));

    await waitFor(() => {
      expect(screen.getByText(/Pack install submitted for approval/i)).toBeTruthy();
    });
  });

  it("refreshes the gallery on demand and shows a stale banner when refresh fails", async () => {
    let packFetches = 0;
    fetchMock.mockImplementation((input: string | URL) => {
      const url = String(input);
      if (url.endsWith("/api/access/me")) {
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
      if (url.endsWith("/api/packs")) {
        packFetches += 1;
        return Promise.resolve(
          packFetches === 1
            ? new Response(JSON.stringify(galleryFixture), { status: 200 })
            : new Response(JSON.stringify({ error: "Gallery temporarily unavailable" }), { status: 503 })
        );
      }
      if (url.endsWith("/api/packs/install-requests")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      return Promise.resolve(new Response("Not found", { status: 404 }));
    });

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/packs"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(await screen.findByText("Linux SSH Gateway")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    const notice = await screen.findByText(
      "Could not refresh pack gallery or install requests. Showing what was last loaded."
    );
    expect(notice.getAttribute("role")).toBe("status");
    expect(screen.getByText("Linux SSH Gateway")).toBeTruthy();
  });

  it("falls back to an available collector group if the chosen group disappears on refresh", async () => {
    let packFetches = 0;
    let submittedEnvironment: string | null = null;
    fetchMock.mockImplementation((input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/access/me")) {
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
      if (url.endsWith("/api/packs")) {
        packFetches += 1;
        return Promise.resolve(
          new Response(
            JSON.stringify(
              packFetches === 1
                ? {
                    ...galleryFixture,
                    groups: [
                      { environment: "production", eligibleCollectors: 2, collectorIds: ["col-prod-1", "col-prod-2"] },
                      { environment: "staging", eligibleCollectors: 1, collectorIds: ["col-stg-1"] }
                    ]
                  }
                : {
                    ...galleryFixture,
                    groups: [{ environment: "staging", eligibleCollectors: 1, collectorIds: ["col-stg-1"] }]
                  }
            ),
            { status: 200 }
          )
        );
      }
      if (url.endsWith("/api/packs/install-requests") && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { targetEnvironment: string };
        submittedEnvironment = body.targetEnvironment;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "1".repeat(32),
              packId: "linux-ssh-gateway",
              packVersion: "1.0.0",
              packName: "Linux SSH Gateway",
              packHash: "abcdef0123456789abcdef0123456789",
              signedByKeyId: "key-prod-1",
              targetEnvironment: body.targetEnvironment,
              targetCollectorId: null,
              status: "pending-review",
              diff: {
                packId: "linux-ssh-gateway",
                packVersion: "1.0.0",
                packHash: "abcdef0123456789abcdef0123456789",
                eventTypesAdded: ["auth.ssh.failed"],
                policyChanges: [],
                affectedCollectors: []
              },
              reason: "Stage rollout",
              requestedByObjectId: "op-1",
              requestedByName: "Alex Operator",
              requestedAt: "2026-11-22T00:00:00Z",
              reviewerName: null,
              reviewedAt: null,
              reviewReason: null
            }),
            { status: 201 }
          )
        );
      }
      if (url.endsWith("/api/packs/install-requests")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      return Promise.resolve(new Response("Not found", { status: 404 }));
    });

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/packs"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByRole("button", { name: "Install to group" }));
    const groupSelect = screen.getByLabelText("Collector group") as HTMLSelectElement;
    expect(groupSelect.value).toBe("production");

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(groupSelect.value).toBe("staging"));

    fireEvent.change(screen.getByLabelText("Reason for change"), {
      target: { value: "Stage rollout" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Submit for approval" }));

    await waitFor(() => expect(submittedEnvironment).toBe("staging"));
  });

  it("surfaces a retryable permission check error and clears validation errors on install cancel", async () => {
    const reloadAccess = vi.fn();
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/packs")) {
        return Promise.resolve(new Response(JSON.stringify(galleryFixture), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
    });

    const { unmount } = render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider data={null} loading={false} error="Role lookup failed." reload={reloadAccess}>
            <PacksPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(await screen.findByText("Linux SSH Gateway")).toBeTruthy();
    expect(screen.getByText(/Permission check failed:/)).toBeTruthy();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry permission check" }));
    expect(reloadAccess).toHaveBeenCalledTimes(1);
    unmount();

    const loadingView = render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider data={null} loading={true} error={null} reload={() => {}}>
            <PacksPage />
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
              objectId: "op-1",
              displayName: "Alex Operator",
              roles: ["Bower.Operator"],
              developmentAuthentication: false
            }}
            loading={false}
            error={null}
            reload={() => {}}
          >
            <PacksPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByRole("button", { name: "Install to group" }));
    fireEvent.submit(screen.getByRole("button", { name: "Submit for approval" }).closest("form")!);
    expect(await screen.findByText(/Enter a short reason before submitting for approval\./)).toBeTruthy();
    const reasonBox = screen.getByLabelText("Reason for change") as HTMLTextAreaElement;
    expect(reasonBox.getAttribute("aria-invalid")).toBe("true");
    expect(reasonBox.getAttribute("aria-describedby")).toBe("packs-error");
    fireEvent.change(reasonBox, { target: { value: "Approved rollout" } });
    expect(screen.queryByText(/Enter a short reason before submitting for approval\./)).toBeNull();
    expect(reasonBox.getAttribute("aria-invalid")).toBeNull();
    fireEvent.change(reasonBox, { target: { value: "   " } });
    fireEvent.submit(screen.getByRole("button", { name: "Submit for approval" }).closest("form")!);
    expect(await screen.findByText(/Enter a short reason before submitting for approval\./)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText(/Enter a short reason before submitting for approval\./)).toBeNull();
  });

  it("disables the install reason textarea while submitting a pack install request", async () => {
    let resolvePost!: (response: Response) => void;
    fetchMock.mockImplementation((input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/packs")) {
        return Promise.resolve(new Response(JSON.stringify(galleryFixture), { status: 200 }));
      }
      if (url.endsWith("/api/packs/install-requests") && init?.method === "POST") {
        return new Promise<Response>((resolve) => {
          resolvePost = resolve;
        });
      }
      return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
    });

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider
            data={{
              objectId: "op-1",
              displayName: "Alex Operator",
              roles: ["Bower.Operator"],
              developmentAuthentication: false
            }}
            loading={false}
            error={null}
            reload={() => {}}
          >
            <PacksPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByRole("button", { name: "Install to group" }));
    const reasonBox = screen.getByLabelText("Reason for change") as HTMLTextAreaElement;
    fireEvent.change(reasonBox, { target: { value: "Change BWR-404" } });
    fireEvent.click(screen.getByRole("button", { name: "Submit for approval" }));

    await waitFor(() => expect(reasonBox.disabled).toBe(true));
    resolvePost(new Response(JSON.stringify({ error: "Temporarily busy" }), { status: 503 }));
    await waitFor(() => expect(reasonBox.disabled).toBe(false));
  });

  it("revalidates gallery and install requests in place after submitting without flashing a reload spinner", async () => {
    const createdRequest: PackInstallRequestRecord = {
      id: "0123456789abcdef0123456789abcdef",
      packId: "linux-ssh-gateway",
      packVersion: "1.0.0",
      packName: "Linux SSH Gateway",
      packHash: "abcdef0123456789abcdef0123456789",
      signedByKeyId: "key-prod-1",
      targetEnvironment: "production",
      targetCollectorId: null,
      status: "pending-review",
      diff: {
        packId: "linux-ssh-gateway",
        packVersion: "1.0.0",
        packHash: "abcdef0123456789abcdef0123456789",
        eventTypesAdded: ["auth.ssh.failed"],
        policyChanges: [],
        affectedCollectors: []
      },
      requestedByObjectId: "op-1",
      requestedByName: "Alex Operator",
      requestedAt: "2026-12-28T01:00:00Z",
      reason: "Change BWR-505",
      reviewerName: null,
      reviewedAt: null,
      reviewReason: null
    };

    let packsCalls = 0;
    let resolveSecondPacks!: (response: Response) => void;
    fetchMock.mockImplementation((input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/packs")) {
        packsCalls += 1;
        if (packsCalls === 1) {
          return Promise.resolve(new Response(JSON.stringify(galleryFixture), { status: 200 }));
        }
        return new Promise<Response>((resolve) => {
          resolveSecondPacks = resolve;
        });
      }
      if (url.endsWith("/api/packs/install-requests") && init?.method === "POST") {
        return Promise.resolve(new Response(JSON.stringify(createdRequest), { status: 201 }));
      }
      return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
    });

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider
            data={{
              objectId: "op-1",
              displayName: "Alex Operator",
              roles: ["Bower.Operator"],
              developmentAuthentication: false
            }}
            loading={false}
            error={null}
            reload={() => {}}
          >
            <PacksPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByRole("button", { name: "Install to group" }));
    fireEvent.change(screen.getByLabelText("Reason for change"), { target: { value: "Change BWR-505" } });
    fireEvent.click(screen.getByRole("button", { name: "Submit for approval" }));

    await waitFor(() => expect(packsCalls).toBe(2));
    expect(screen.getByText("Linux SSH Gateway")).toBeTruthy();
    expect(screen.queryByText("Loading…")).toBeNull();

    resolveSecondPacks(new Response(JSON.stringify(galleryFixture), { status: 200 }));
    await waitFor(() => expect(screen.getByText(/Pack install submitted for approval:/)).toBeTruthy());
  });
});
