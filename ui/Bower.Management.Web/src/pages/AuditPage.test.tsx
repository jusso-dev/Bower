import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthenticationProvider } from "../auth";
import type { Audit } from "../types";
import { AuditPage } from "./AuditPage";

const sampleRecords: Audit[] = [
  {
    id: "aud-1",
    action: "collector.approved",
    targetType: "collector",
    targetId: "edge-mel-01",
    actorObjectId: "oid-approver-1",
    actorName: "Sam Approver",
    occurredAt: "2026-12-26T10:00:00Z"
  },
  {
    id: "aud-2",
    action: "enrolment-token.created",
    targetType: "enrolment-token",
    targetId: "tok-99",
    actorObjectId: "oid-admin-1",
    actorName: "Pat Admin",
    initiatedByName: "Jordan Operator",
    occurredAt: "2026-12-26T09:30:00Z"
  }
];

function respond(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function renderAudit() {
  return render(
    <AuthenticationProvider>
      <MemoryRouter>
        <AuditPage />
      </MemoryRouter>
    </AuthenticationProvider>
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("AuditPage", () => {
  it("renders an empty state with setup checklist link and refresh control when no actions exist", async () => {
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        calls += 1;
        return calls === 1 ? respond([]) : respond(sampleRecords);
      })
    );

    renderAudit();

    expect(await screen.findByText("No management actions recorded")).toBeTruthy();
    expect(screen.getByRole("link", { name: "View setup checklist" }).getAttribute("href")).toBe("/help#setup-checklist");

    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    expect(await screen.findByText("Showing 2 of 2 audit records")).toBeTruthy();
  });

  it("falls back to status text when an error response has an empty or non-string error field", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => respond({ error: { code: "Upstream" }, detail: "Proxy unavailable" }, 502))
    );

    renderAudit();

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Proxy unavailable");
    expect(alert.textContent).not.toContain("[object Object]");
  });

  it("filters audit records by action and search query and clears filters cleanly", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => respond(sampleRecords)));

    renderAudit();

    expect(await screen.findByText("Showing 2 of 2 audit records")).toBeTruthy();
    expect(screen.getByText("Pat Admin (for Jordan Operator)")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "collector.approved" } });
    expect(screen.getByText("Showing 1 of 2 audit records")).toBeTruthy();
    expect(screen.getByText("edge-mel-01")).toBeTruthy();
    expect(screen.queryByText("tok-99")).toBeNull();

    fireEvent.change(screen.getByLabelText("Find an action, target or actor"), { target: { value: "nonexistent" } });
    expect(screen.getByText("No matching audit records")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Show all audit records" }));
    expect(screen.getByText("Showing 2 of 2 audit records")).toBeTruthy();
    expect(screen.getByText("tok-99")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "collector.approved" } });
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByText("Showing 2 of 2 audit records")).toBeTruthy();
  });

  it("surfaces refresh failures without clearing loaded audit records and supports initial retry", async () => {
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        calls += 1;
        if (calls === 1) {
          return respond({ error: "Management database busy" }, 503);
        }
        if (calls === 2) {
          return respond(sampleRecords);
        }
        return respond({ error: "Temporary gateway timeout" }, 504);
      })
    );

    renderAudit();

    expect(await screen.findByRole("alert")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Showing 2 of 2 audit records")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toMatch(/Could not refresh audit records/i);
    });
    expect(screen.getByText("edge-mel-01")).toBeTruthy();
  });
});
