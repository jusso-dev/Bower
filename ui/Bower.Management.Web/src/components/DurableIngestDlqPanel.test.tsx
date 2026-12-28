import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthenticationProvider } from "../auth";
import { AccessProvider } from "../hooks/useAccess";
import { DurableIngestDlqPanel } from "./DurableIngestDlqPanel";
import type { DurableIngestDeadLetterResponse } from "../types";

const sampleDlq: DurableIngestDeadLetterResponse = {
  configured: true,
  collectorHost: "bower-fn-prod.azurewebsites.net",
  queueName: "bower-events",
  activeMessages: 14,
  deadLetterMessages: 2,
  scheduledMessages: 1,
  reasonCounts: [
    { reason: "azure-http-400-isolated", count: 1 },
    { reason: "delivery-attempts-exhausted:destination-azure-http-503", count: 1 }
  ],
  items: [
    {
      sequenceNumber: 41,
      messageId: "sha256:v2:m1",
      eventId: "ev-41",
      eventType: "authentication_failure",
      reason: "azure-http-400-isolated",
      enqueuedAtUtc: "2026-12-05T10:00:00Z",
      deliveryCount: 1,
      sizeBytes: 512
    },
    {
      sequenceNumber: 42,
      messageId: "sha256:v2:m2",
      eventId: "ev-42",
      eventType: "privilege_escalation",
      reason: "delivery-attempts-exhausted:destination-azure-http-503",
      enqueuedAtUtc: "2026-12-05T10:05:00Z",
      deliveryCount: 10,
      sizeBytes: 640
    }
  ]
};

function respond(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("DurableIngestDlqPanel", () => {
  it("shows metadata-only DLQ counts and hides replay controls for Bower.Viewer", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "viewer-1",
            displayName: "Viewer",
            roles: ["Bower.Viewer"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          return respond(sampleDlq);
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    expect(await screen.findByText("Azure durable ingest queue")).toBeTruthy();
    expect(screen.getByText("azure-http-400-isolated")).toBeTruthy();
    expect(screen.getByText("privilege_escalation")).toBeTruthy();
    expect(screen.getByText(/Metadata only/i)).toBeTruthy();
    expect(screen.getByText(/Viewing only/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Replay/i })).toBeNull();
  });

  it("allows Bower.Operator to replay selected dead letters with audit justification", async () => {
    let replayPayload: Record<string, unknown> | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "op-1",
            displayName: "Operator",
            roles: ["Bower.Operator"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          return respond(sampleDlq);
        }
        if (path === "/api/durable-ingest/dead-letters/replay" && init?.method === "POST") {
          replayPayload = JSON.parse(String(init.body)) as Record<string, unknown>;
          return respond({
            replayed: 1,
            skipped: 1,
            replayedSequenceNumbers: [42],
            auditedAtUtc: "2026-12-05T10:15:00Z"
          });
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    const checkbox = await screen.findByLabelText("Select dead letter #42");
    fireEvent.click(checkbox);
    fireEvent.change(screen.getByLabelText("Audit justification"), {
      target: { value: "Transient 503 resolved" }
    });
    fireEvent.click(screen.getByRole("button", { name: /Replay selected \(1\)/i }));

    await waitFor(() => {
      expect(screen.getByText(/Replayed 1 dead-letter message/i)).toBeTruthy();
    });
    expect(replayPayload).toEqual({
      sequenceNumbers: [42],
      reason: null,
      maxCount: 1,
      justification: "Transient 503 resolved"
    });
  });

  it("signals when outcome audit recording fails while preserving replay counts", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "op-1",
            displayName: "Operator",
            roles: ["Bower.Operator"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          return respond(sampleDlq);
        }
        if (path === "/api/durable-ingest/dead-letters/replay" && init?.method === "POST") {
          return respond({
            replayed: 1,
            skipped: 0,
            replayedSequenceNumbers: [42],
            auditedAtUtc: "2026-12-05T10:15:00Z",
            outcomeAuditRecorded: false
          });
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    const checkbox = await screen.findByLabelText("Select dead letter #42");
    fireEvent.click(checkbox);
    fireEvent.change(screen.getByLabelText("Audit justification"), {
      target: { value: "Transient 503 resolved" }
    });
    fireEvent.click(screen.getByRole("button", { name: /Replay selected \(1\)/i }));

    await waitFor(() => {
      expect(screen.getByText(/outcome audit pending/i)).toBeTruthy();
    });
  });

  it("shows a non-blocking alert when manual refresh fails and labels table cells for mobile", async () => {
    let dlqCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "viewer-1",
            displayName: "Viewer",
            roles: ["Bower.Viewer"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          dlqCalls += 1;
          if (dlqCalls === 1) {
            return respond(sampleDlq);
          }
          return respond({ error: "Service Bus temporarily unreachable" }, 503);
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    const { container } = render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    expect(await screen.findByText("Azure durable ingest queue")).toBeTruthy();
    const cells = Array.from(container.querySelectorAll("tbody td"));
    expect(cells.length).toBeGreaterThan(0);
    expect(cells.every((cell) => Boolean(cell.getAttribute("data-label")))).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: /Refresh queue/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toMatch(/Could not refresh dead-letter queue/i);
    });
    expect(screen.getByText("azure-http-400-isolated")).toBeTruthy();
  });

  it("prunes stale selections when a previously selected message disappears after refresh", async () => {
    let dlqCalls = 0;
    let replayPayload: Record<string, unknown> | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "op-1",
            displayName: "Operator",
            roles: ["Bower.Operator"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          dlqCalls += 1;
          return respond(
            dlqCalls === 1
              ? sampleDlq
              : {
                  ...sampleDlq,
                  deadLetterMessages: 1,
                  items: [sampleDlq.items[0]!]
                }
          );
        }
        if (path === "/api/durable-ingest/dead-letters/replay" && init?.method === "POST") {
          replayPayload = JSON.parse(String(init.body)) as Record<string, unknown>;
          return respond({
            replayed: 1,
            skipped: 0,
            replayedSequenceNumbers: [41],
            auditedAtUtc: "2026-12-05T10:15:00Z"
          });
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    fireEvent.click(await screen.findByLabelText("Select dead letter #42"));
    expect(screen.getByRole("button", { name: /Replay selected \(1\)/i })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Refresh queue/i }));
    await waitFor(() => {
      expect(screen.queryByLabelText("Select dead letter #42")).toBeNull();
    });
    expect(screen.getByRole("button", { name: /Replay matching dead letters/i })).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Audit justification"), {
      target: { value: "Replay remaining item" }
    });
    fireEvent.click(screen.getByRole("button", { name: /Replay matching dead letters/i }));
    await waitFor(() => {
      expect(replayPayload).not.toBeNull();
    });
    expect(replayPayload).toEqual({
      sequenceNumbers: null,
      reason: null,
      maxCount: 50,
      justification: "Replay remaining item"
    });
  });

  it("shows a filtered empty message with Clear filter when a reason filter matches zero items", async () => {
    let dlqCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "op-1",
            displayName: "Operator",
            roles: ["Bower.Operator"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          dlqCalls += 1;
          return respond(
            dlqCalls === 1
              ? sampleDlq
              : {
                  ...sampleDlq,
                  deadLetterMessages: 1,
                  reasonCounts: [{ reason: "azure-http-400-isolated", count: 1 }],
                  items: [sampleDlq.items[0]!]
                }
          );
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    const filter = (await screen.findByLabelText("Filter by reason code")) as HTMLSelectElement;
    fireEvent.change(filter, {
      target: { value: "delivery-attempts-exhausted:destination-azure-http-503" }
    });
    expect(screen.getByText("privilege_escalation")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Refresh queue/i }));
    expect(
      await screen.findByText("No dead-lettered messages match the selected reason filter.")
    ).toBeTruthy();
    expect(screen.queryByText(/No dead-lettered messages in the Azure Service Bus queue/)).toBeNull();
    expect(filter.value).toBe("delivery-attempts-exhausted:destination-azure-http-503");

    fireEvent.click(screen.getByRole("button", { name: "Clear filter" }));
    expect(screen.getByText("authentication_failure")).toBeTruthy();
  });

  it("disables selection checkboxes and the reason filter select while replaying", async () => {
    let resolveReplay!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return Promise.resolve(
            respond({
              objectId: "op-1",
              displayName: "Operator",
              roles: ["Bower.Operator"],
              developmentAuthentication: false
            })
          );
        }
        if (path === "/api/durable-ingest/dead-letters") {
          return Promise.resolve(respond(sampleDlq));
        }
        if (path === "/api/durable-ingest/dead-letters/replay" && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveReplay = resolve;
          });
        }
        return Promise.resolve(respond({ error: "Not found" }, 404));
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    const checkbox = (await screen.findByLabelText("Select dead letter #42")) as HTMLInputElement;
    const filter = screen.getByLabelText("Filter by reason code") as HTMLSelectElement;
    fireEvent.click(checkbox);
    fireEvent.change(screen.getByLabelText("Audit justification"), {
      target: { value: "Transient 503 resolved" }
    });
    fireEvent.click(screen.getByRole("button", { name: /Replay selected \(1\)/i }));

    await waitFor(() => {
      expect(checkbox.disabled).toBe(true);
      expect(filter.disabled).toBe(true);
    });

    resolveReplay(
      respond({
        replayed: 1,
        skipped: 0,
        replayedSequenceNumbers: [42],
        auditedAtUtc: "2026-12-05T10:15:00Z"
      })
    );

    await waitFor(() => {
      expect(filter.disabled).toBe(false);
    });

    // Submitting a too-short justification clears the prior replay success banner, sets
    // aria-invalid/aria-describedby, and editing the justification or changing the filter clears the error.
    const justificationInput = screen.getByLabelText("Audit justification");
    fireEvent.change(justificationInput, {
      target: { value: "no" }
    });
    fireEvent.click(screen.getByRole("button", { name: /Replay matching dead letters/i }));
    const validationAlert = await screen.findByRole("alert");
    expect(validationAlert.textContent).toMatch(/at least 3 characters/i);
    expect(validationAlert.id).toBe("dlq-replay-error");
    expect(justificationInput.getAttribute("aria-invalid")).toBe("true");
    expect(justificationInput.getAttribute("aria-describedby")).toBe("dlq-replay-error");
    expect(screen.queryByText(/Replay audited/i)).toBeNull();

    fireEvent.change(justificationInput, { target: { value: "now" } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(justificationInput.getAttribute("aria-invalid")).toBe("false");

    fireEvent.change(justificationInput, { target: { value: "no" } });
    fireEvent.click(screen.getByRole("button", { name: /Replay matching dead letters/i }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    fireEvent.click(checkbox);
    expect(screen.queryByRole("alert")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /Replay selected/i }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    fireEvent.change(filter, { target: { value: "azure-http-400-isolated" } });
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("surfaces a retryable permission check error instead of misleading viewer-only copy", async () => {
    const reloadAccess = vi.fn();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/durable-ingest/dead-letters") {
          return respond(sampleDlq);
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <AccessProvider
          data={null}
          loading={false}
          error="Could not check your permissions."
          reload={reloadAccess}
        >
          <DurableIngestDlqPanel />
        </AccessProvider>
      </AuthenticationProvider>
    );

    expect(await screen.findByText("Azure durable ingest queue")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toMatch(/Permission check failed:/i);
    expect(screen.queryByText(/Viewing only/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry permission check" }));
    expect(reloadAccess).toHaveBeenCalledTimes(1);
  });

  it("renders non-finite or missing numeric DLQ fields as 0 instead of throwing or showing NaN", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "viewer-1",
            displayName: "Viewer",
            roles: ["Bower.Viewer"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          return respond({
            ...sampleDlq,
            activeMessages: null,
            deadLetterMessages: Number.NaN,
            scheduledMessages: -5,
            reasonCounts: [{ reason: "azure-http-400-isolated", count: Number.NaN }],
            items: [{ ...sampleDlq.items[0], deliveryCount: undefined, sizeBytes: Number.NaN }]
          });
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    expect(await screen.findByText("Azure durable ingest queue")).toBeTruthy();
    expect(document.body.textContent).not.toContain("NaN");
  });

  it("toggles all visible dead letters with the header select-all checkbox", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return respond({
            objectId: "op-1",
            displayName: "Operator",
            roles: ["Bower.Operator"],
            developmentAuthentication: false
          });
        }
        if (path === "/api/durable-ingest/dead-letters") {
          return respond(sampleDlq);
        }
        return respond({ error: "Not found" }, 404);
      })
    );

    render(
      <AuthenticationProvider>
        <DurableIngestDlqPanel />
      </AuthenticationProvider>
    );

    const selectAll = (await screen.findByLabelText("Select all visible dead letters")) as HTMLInputElement;
    expect(selectAll.checked).toBe(false);
    expect(screen.getByRole("button", { name: /Replay matching dead letters/i })).toBeTruthy();

    fireEvent.click(selectAll);
    expect(selectAll.checked).toBe(true);
    expect(screen.getByRole("button", { name: /Replay selected \(2\)/i })).toBeTruthy();

    fireEvent.click(selectAll);
    expect(selectAll.checked).toBe(false);
    expect(screen.getByRole("button", { name: /Replay matching dead letters/i })).toBeTruthy();
  });
});
