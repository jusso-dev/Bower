import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthenticationProvider } from "../auth";
import { AccessProvider } from "../hooks/useAccess";
import type { Access, Collector } from "../types";
import { ApprovalsPage } from "./ApprovalsPage";

const pendingCollector: Collector = {
  id: "edge-syd-01",
  machineName: "app-syd-01",
  environment: "production",
  version: "0.1.0",
  status: "Pending",
  principalObjectId: "enrolled:edge-syd-01",
  firstSeenAt: "2026-12-26T01:00:00Z",
  lastSeenAt: "2026-12-26T01:05:00Z",
  configurationHash: "sha256:cfg",
  policyHash: "sha256:pol",
  queueDepth: 0,
  deliveryStatus: "unknown",
  sources: [],
  outputs: []
};

function respond(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function renderApprovals(access: Access) {
  return render(
    <AuthenticationProvider>
      <MemoryRouter>
        <AccessProvider data={access} loading={false} error={null} reload={() => {}}>
          <ApprovalsPage />
        </AccessProvider>
      </MemoryRouter>
    </AuthenticationProvider>
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("ApprovalsPage", () => {
  it("shows read-only guidance for viewers and hides decision buttons", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/collectors?status=Pending")) {
          return respond([pendingCollector]);
        }
        return respond([]);
      })
    );

    renderApprovals({
      objectId: "viewer-1",
      displayName: "Casey Viewer",
      roles: ["Bower.Viewer"],
      developmentAuthentication: false
    });

    expect(await screen.findByText("app-syd-01")).toBeTruthy();
    expect(screen.getByText(/Viewing only/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Reject" })).toBeNull();
  });

  it("validates reasons and announces recorded approval for approvers", async () => {
    let pendingList: Collector[] = [pendingCollector];
    let recordedReason: string | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes("/api/collectors?status=Pending")) {
          return respond(pendingList);
        }
        if (url.includes("/api/approvals/edge-syd-01/approve") && init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as { reason: string };
          recordedReason = body.reason;
          pendingList = [];
          return respond({ ok: true });
        }
        return respond([]);
      })
    );

    renderApprovals({
      objectId: "approver-1",
      displayName: "Sam Approver",
      roles: ["Bower.Approver"],
      developmentAuthentication: false
    });

    expect(await screen.findByText("app-syd-01")).toBeTruthy();

    // Clicking Reject with a blank reason reports a validation error without calling the API.
    fireEvent.click(screen.getByRole("button", { name: "Reject" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toMatch(/Enter a reason/i);

    fireEvent.change(screen.getByLabelText("Decision reason"), {
      target: { value: "Matched asset register BWR-210" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));

    await waitFor(() => {
      expect(screen.getByRole("status").textContent).toBe("Recorded approval for app-syd-01.");
    });
    expect(recordedReason).toBe("Matched asset register BWR-210");
    expect(await screen.findByText("Approval queue clear")).toBeTruthy();
  });

  it("refreshes pending requests manually and shows a stale notice when refresh fails", async () => {
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/collectors?status=Pending")) {
          calls += 1;
          return calls === 1 ? respond([pendingCollector]) : respond({ error: "Management API offline" }, 503);
        }
        return respond([]);
      })
    );

    renderApprovals({
      objectId: "approver-1",
      displayName: "Sam Approver",
      roles: ["Bower.Approver"],
      developmentAuthentication: false
    });

    expect(await screen.findByText("app-syd-01")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));

    const stale = await screen.findByText(/Could not refresh approvals/i);
    expect(stale.getAttribute("role")).toBe("status");
    expect(screen.getByText("app-syd-01")).toBeTruthy();
  });

  it("disables sibling decision buttons while an approval is in flight", async () => {
    const secondCollector: Collector = {
      ...pendingCollector,
      id: "edge-mel-02",
      machineName: "app-mel-02"
    };
    let resolveApproval: ((response: Response) => void) | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes("/api/collectors?status=Pending")) {
          return Promise.resolve(respond([pendingCollector, secondCollector]));
        }
        if (url.includes("/api/approvals/edge-syd-01/approve") && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveApproval = resolve;
          });
        }
        return Promise.resolve(respond([]));
      })
    );

    renderApprovals({
      objectId: "approver-1",
      displayName: "Sam Approver",
      roles: ["Bower.Approver"],
      developmentAuthentication: false
    });

    expect(await screen.findByText("app-syd-01")).toBeTruthy();
    const reasons = screen.getAllByLabelText("Decision reason");
    fireEvent.change(reasons[0]!, { target: { value: "Matched change BWR-300" } });
    const approveButtons = screen.getAllByRole("button", { name: "Approve" });
    fireEvent.click(approveButtons[0]!);

    await waitFor(() => {
      const recordingButton = screen.getByRole("button", { name: "Recording…" }) as HTMLButtonElement;
      const otherApprove = screen.getByRole("button", { name: "Approve" }) as HTMLButtonElement;
      expect(recordingButton.disabled).toBe(true);
      expect(otherApprove.disabled).toBe(true);
    });

    resolveApproval!(respond({ ok: true }));
    await waitFor(() => {
      expect(screen.getByRole("status").textContent).toBe("Recorded approval for app-syd-01.");
    });
  });

  it("marks blank decision reasons aria-invalid and labels only Reject as Recording when rejecting", async () => {
    let resolveReject: ((response: Response) => void) | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes("/api/collectors?status=Pending")) {
          return Promise.resolve(respond([pendingCollector]));
        }
        if (url.includes("/api/approvals/edge-syd-01/reject") && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveReject = resolve;
          });
        }
        if (url.includes("/api/packs/install-requests")) {
          return Promise.resolve(
            respond([
              {
                id: "pack-req-1",
                packId: "linux-ssh",
                packVersion: "1.0.0",
                packName: "Linux SSH",
                packHash: "abcdef0123456789",
                signedByKeyId: "key-1",
                targetEnvironment: "production",
                targetCollectorId: null,
                status: "pending-review",
                diff: {
                  packId: "linux-ssh",
                  packVersion: "1.0.0",
                  packHash: "abcdef0123456789",
                  eventTypesAdded: [],
                  policyChanges: [],
                  affectedCollectors: []
                },
                reason: "Enable SSH telemetry",
                requestedByObjectId: "other-op",
                requestedByName: "Jordan Operator",
                requestedAt: "2026-12-26T01:00:00Z",
                reviewerName: null,
                reviewedAt: null,
                reviewReason: null
              }
            ])
          );
        }
        return Promise.resolve(respond([]));
      })
    );

    renderApprovals({
      objectId: "approver-1",
      displayName: "Sam Approver",
      roles: ["Bower.Approver"],
      developmentAuthentication: false
    });

    const reasonInput = (await screen.findByLabelText("Decision reason", {
      selector: "#reason-edge-syd-01"
    })) as HTMLTextAreaElement;
    // Empty eventTypesAdded in pack diff renders without a dangling middot.
    expect(await screen.findByText("0 collectors")).toBeTruthy();

    fireEvent.click(screen.getAllByRole("button", { name: "Reject" })[0]!);
    expect(reasonInput.getAttribute("aria-invalid")).toBe("true");
    expect(reasonInput.getAttribute("aria-describedby")).toContain("approvals-error");

    fireEvent.change(reasonInput, { target: { value: "Unknown server hostname" } });
    expect(reasonInput.getAttribute("aria-invalid")).toBeNull();
    expect(reasonInput.getAttribute("aria-describedby")).not.toContain("approvals-error");

    fireEvent.click(screen.getAllByRole("button", { name: "Reject" })[0]!);
    await waitFor(() => {
      const recordingReject = screen.getByRole("button", { name: "Recording…" }) as HTMLButtonElement;
      const approveButton = screen.getAllByRole("button", { name: "Approve" })[0] as HTMLButtonElement;
      expect(recordingReject.disabled).toBe(true);
      expect(approveButton.disabled).toBe(true);
      expect(reasonInput.disabled).toBe(true);
    });

    resolveReject!(respond({ ok: true }));
    await waitFor(() => {
      expect(screen.getByRole("status").textContent).toBe("Recorded rejection for app-syd-01.");
    });
  });

  it("surfaces a retryable permission check error without misleading viewer-only copy when access lookup fails", async () => {
    const reloadAccess = vi.fn();
    const pendingSourceSummary = {
      id: "src-req-1",
      type: "syslog",
      typeTitle: "Linux syslog",
      collectorId: "edge-syd-01",
      status: "pending-review",
      contentHash: "sha256:src",
      reason: "Enable syslog listener",
      requestedByName: "Jordan Operator",
      requestedAt: "2026-12-26T01:00:00Z",
      reviewerName: null,
      reviewedAt: null,
      reviewReason: null,
      check: {
        state: "waiting",
        label: "Waiting",
        checks: [],
        lastEventAt: null,
        collectorSeenAt: null,
        checkedAt: "2026-12-26T01:00:00Z"
      }
    };
    const pendingSourceDetail = {
      ...pendingSourceSummary,
      requestedByObjectId: "other-op",
      values: {},
      plan: {
        files: [],
        variables: [],
        snippets: [],
        verification: { kind: "source", reportId: "linux-syslog", description: "Check syslog" },
        contentHash: "sha256:src"
      }
    };
    const pendingPack = {
      id: "pack-req-access",
      packId: "linux-ssh",
      packVersion: "1.0.0",
      packName: "Linux SSH",
      packHash: "abcdef0123456789",
      signedByKeyId: "key-1",
      targetEnvironment: "production",
      targetCollectorId: null,
      status: "pending-review",
      diff: {
        packId: "linux-ssh",
        packVersion: "1.0.0",
        packHash: "abcdef0123456789",
        eventTypesAdded: ["ssh.login"],
        policyChanges: [],
        affectedCollectors: ["edge-syd-01"]
      },
      reason: "Enable SSH telemetry",
      requestedByObjectId: "other-op",
      requestedByName: "Jordan Operator",
      requestedAt: "2026-12-26T01:00:00Z",
      reviewerName: null,
      reviewedAt: null,
      reviewReason: null
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/collectors?status=Pending")) {
          return respond([pendingCollector]);
        }
        if (url.includes("/api/sources/requests/src-req-1")) {
          return respond(pendingSourceDetail);
        }
        if (url.includes("/api/sources/requests")) {
          return respond([pendingSourceSummary]);
        }
        if (url.includes("/api/packs/install-requests")) {
          return respond([pendingPack]);
        }
        return respond([]);
      })
    );

    const { unmount } = render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider data={null} loading={false} error="HTTP 503" reload={reloadAccess}>
            <ApprovalsPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(await screen.findByText("app-syd-01")).toBeTruthy();
    expect(await screen.findByText("Linux syslog on edge-syd-01")).toBeTruthy();
    expect(await screen.findByText(/Linux SSH/)).toBeTruthy();
    expect(screen.getByText(/Permission check failed:/)).toBeTruthy();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve source" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry permission check" }));
    expect(reloadAccess).toHaveBeenCalledTimes(1);
    unmount();

    render(
      <AuthenticationProvider>
        <MemoryRouter>
          <AccessProvider data={null} loading={true} error={null} reload={() => {}}>
            <ApprovalsPage />
          </AccessProvider>
        </MemoryRouter>
      </AuthenticationProvider>
    );
    expect(await screen.findByText("Checking your permissions…")).toBeTruthy();
    expect(await screen.findByText("Linux syslog on edge-syd-01")).toBeTruthy();
    expect(await screen.findByText(/Linux SSH/)).toBeTruthy();
    expect(screen.queryByText(/Viewing only/i)).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve source" })).toBeNull();
  });

  it("revalidates pack install approvals in place on manual refresh and preserves rows if refresh fails", async () => {
    let packCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/packs/install-requests")) {
          packCalls += 1;
          if (packCalls === 1) {
            return respond([
              {
                id: "pack-req-refresh",
                packId: "linux-ssh",
                packVersion: "1.2.0",
                packName: "Linux SSH",
                packHash: "abcdef0123456789",
                signedByKeyId: "key-1",
                targetEnvironment: "production",
                targetCollectorId: null,
                status: "pending-review",
                diff: {
                  packId: "linux-ssh",
                  packVersion: "1.2.0",
                  packHash: "abcdef0123456789",
                  eventTypesAdded: ["ssh.login"],
                  policyChanges: [],
                  affectedCollectors: ["edge-syd-01"]
                },
                reason: "Roll out updated parser",
                requestedByObjectId: "other-op",
                requestedByName: "Jordan Operator",
                requestedAt: "2026-12-26T01:00:00Z",
                reviewerName: null,
                reviewedAt: null,
                reviewReason: null
              }
            ]);
          }
          return respond({ error: "Upstream unavailable" }, 503);
        }
        return respond([]);
      })
    );

    renderApprovals({
      objectId: "approver-1",
      displayName: "Sam Approver",
      roles: ["Bower.Approver"],
      developmentAuthentication: false
    });

    expect(await screen.findByText(/Linux SSH v1\.2\.0/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));

    expect(await screen.findByText(/Could not refresh pack installation requests/i)).toBeTruthy();
    expect(screen.getByText(/Linux SSH v1\.2\.0/)).toBeTruthy();
  });
});
