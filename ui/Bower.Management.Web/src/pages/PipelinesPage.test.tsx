import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthenticationProvider } from "../auth";
import { PipelinesPage } from "./PipelinesPage";
import type { CollectorPipelineFlow } from "../types";

const sampleFlow: CollectorPipelineFlow = {
  collectorId: "edge-01",
  machineName: "edge-01.corp.example",
  site: "production",
  connectivity: "online",
  lastSeenAt: "2026-11-22T07:00:00Z",
  policyHash: "sha256:abcdef0123456789",
  privacyProfileHash: "sha256:1234567890abcdef",
  eventsIn: 1000,
  eventsQueued: 120,
  eventsSuppressed: 80,
  eventsRejected: 800,
  duplicates: 0,
  bytesIn: 500000,
  bytesQueued: 60000,
  reductionPercent: 88,
  queueDepth: 4,
  deadLettered: 0,
  oldestUndeliveredAgeSeconds: 12,
  deliveryStatus: "healthy",
  lastSuccessfulDeliveryAt: "2026-11-22T06:59:45Z",
  stages: [
    { id: "collect", title: "Collect", light: "green", headline: "2 sources configured", detail: "1,000 candidate event(s) seen" },
    { id: "redact", title: "Redact", light: "green", headline: "5 finding(s) protected", detail: "Assigned privacy profile in sync" },
    { id: "select", title: "Select", light: "green", headline: "120 kept of 1,000", detail: "88% noise filtered" },
    { id: "queue", title: "Queue", light: "green", headline: "4 waiting", detail: "Oldest waiting event is 12s old" },
    { id: "deliver", title: "Deliver", light: "green", headline: "azure-logs-ingestion", detail: "Status: healthy" }
  ],
  sources: [{ id: "local-http", type: "local-http", status: "healthy", lagSeconds: null, lastEventAt: null }],
  outputs: [{ id: "azure-logs-ingestion", type: "azure-logs-ingestion", status: "healthy", lastAcknowledgedAt: null, lastErrorCode: null }],
  topSources: [{ application: "portal", environment: "production", lastSeenAt: "2026-11-22T06:59:50Z", eventCount: 120 }],
  redactions: [{ type: "au.tfn", label: "Tax file numbers", events: 5 }],
  policyBreakdown: [
    { stage: "policy", policyId: "BWR-POL-AUTH-FAILURE", action: "accept", events: 120, queued: 120, duplicates: 0, suppressed: 0, bytesIn: 60000, bytesQueued: 60000 }
  ]
};

function stubApi(roles: string[]) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(String(input), "http://localhost").pathname;
    if (path === "/api/access/me") {
      return json({ objectId: "u1", displayName: "Alex", roles, developmentAuthentication: true });
    }
    if (path === "/api/pipelines/live") {
      return json([sampleFlow]);
    }
    if (path === "/api/pipelines/templates") {
      return json([]);
    }
    if (path === "/api/pipelines/collectors/edge-01/tap" && init?.method === "POST") {
      return json({
        collectorId: "edge-01",
        mode: "cli",
        command: "bower tap --collector http://127.0.0.1:4319 --limit 10 --duration 15",
        note: "Collectors communicate outbound only.",
        frames: [],
        capturedAt: "2026-11-22T07:01:00Z"
      });
    }
    return json({ error: `Unexpected ${path}` }, 500);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("PipelinesPage visual flow", () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("renders all five stages, top sources, redactions, and operator tap", async () => {
    stubApi(["Bower.Operator"]);
    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("Live pipeline flow")).toBeTruthy();
    expect(screen.getByText("88%")).toBeTruthy();
    expect(screen.getByText("portal")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /^Redact/i }));
    expect(screen.getByText(/Tax file numbers/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Sample redacted events/i }));
    expect(await screen.findByText(/bower tap --collector/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy tap command" })).toBeTruthy();
  });

  it("hides the tap button for Viewers", async () => {
    stubApi(["Bower.Viewer"]);
    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("Live pipeline flow")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Sample redacted events/i })).toBeNull();
  });

  it("rejects oversized pasted samples in CustomLogWorkbench before calling the API", async () => {
    const fetchMock = stubApi(["Bower.Operator"]);
    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    const sampleInput = await screen.findByLabelText("Sample records");
    fireEvent.change(sampleInput, { target: { value: "a".repeat(256 * 1024 + 10) } });
    fireEvent.click(screen.getByRole("button", { name: "Infer parser and schema" }));

    expect(await screen.findByText("Sample cannot exceed 256 KiB.")).toBeTruthy();
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes("/api/custom-logs/generate"))).toBe(false);

    // Switching sample source mode clears stale validation errors from the previous mode.
    fireEvent.click(screen.getByLabelText("Server path"));
    expect(screen.queryByText("Sample cannot exceed 256 KiB.")).toBeNull();
  });

  it("refreshes pipeline templates manually and shows a stale notice on failure", async () => {
    let templateCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return json({ objectId: "u1", displayName: "Alex", roles: ["Bower.Viewer"], developmentAuthentication: true });
        }
        if (path === "/api/pipelines/live") {
          return json([sampleFlow]);
        }
        if (path === "/api/pipelines/templates") {
          templateCalls += 1;
          return templateCalls === 1
            ? json([{ id: "t1", name: "Sentinel app", version: "1.0.0", description: "HTTP to Sentinel", nodes: [], edges: [] }])
            : json({ error: "Service unavailable" }, 503);
        }
        return json({ error: `Unexpected ${path}` }, 500);
      })
    );

    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("Sentinel app")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Refresh templates/i }));
    expect(await screen.findByText(/Could not refresh pipeline templates/i)).toBeTruthy();
    expect(screen.getByText("Sentinel app")).toBeTruthy();
  });

  it("preserves live flow on refresh failure and discards stale tap responses after switching collectors", async () => {
    const secondFlow: CollectorPipelineFlow = {
      ...sampleFlow,
      collectorId: "edge-02",
      machineName: "edge-02.corp.example"
    };
    let liveCalls = 0;
    let resolveTap: ((response: Response) => void) | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return Promise.resolve(json({ objectId: "u1", displayName: "Alex", roles: ["Bower.Operator"], developmentAuthentication: true }));
        }
        if (path === "/api/pipelines/live") {
          liveCalls += 1;
          return Promise.resolve(
            liveCalls === 1 ? json([sampleFlow, secondFlow]) : json({ error: "Upstream timeout" }, 503)
          );
        }
        if (path === "/api/pipelines/templates") {
          return Promise.resolve(json([]));
        }
        if (path === "/api/pipelines/collectors/edge-01/tap" && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveTap = resolve;
          });
        }
        return Promise.resolve(json({ error: `Unexpected ${path}` }, 500));
      })
    );

    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("Live pipeline flow")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Sample redacted events/i }));
    await waitFor(() => expect(resolveTap).toBeDefined());
    fireEvent.change(screen.getByLabelText("Collector"), { target: { value: "edge-02" } });
    resolveTap!(
      json({
        collectorId: "edge-01",
        mode: "cli",
        command: "bower tap --stale-edge-01",
        note: "Stale response for edge-01.",
        frames: [],
        capturedAt: "2026-11-22T07:01:00Z"
      })
    );

    fireEvent.click(screen.getByRole("button", { name: /Refresh flow/i }));
    expect(await screen.findByText(/Live pipeline flow may be out of date/i)).toBeTruthy();
    expect(screen.queryByText(/bower tap --stale-edge-01/)).toBeNull();
  });

  it("strips an optional leading UTF-8 BOM in CustomLogWorkbench parser configuration JSON", async () => {
    let previewBody: unknown = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return json({ objectId: "u1", displayName: "Alex", roles: ["Bower.Operator"], developmentAuthentication: true });
        }
        if (path === "/api/pipelines/live") {
          return json([sampleFlow]);
        }
        if (path === "/api/pipelines/templates") {
          return json([]);
        }
        if (path === "/api/custom-logs/generate" && init?.method === "POST") {
          return json({
            format: "json",
            confidence: Number.NaN,
            rationale: ["Structured JSON records detected."],
            schema: {
              fields: [
                { name: "action", type: "string", ocsfPath: "activity_name", asimField: "EventType", required: true }
              ]
            },
            configuration: { version: "1.0", format: "json", fields: [] },
            tests: [],
            preview: { isValid: true, parsedLineCount: 1, rejectedLineCount: 0, issues: [], rows: [] }
          });
        }
        if (path === "/api/custom-logs/preview" && init?.method === "POST") {
          previewBody = JSON.parse(String(init.body));
          return json({ isValid: true, parsedLineCount: 1, rejectedLineCount: 0, issues: [], rows: [] });
        }
        return json({ error: `Unexpected ${path}` }, 500);
      })
    );

    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    fireEvent.change(await screen.findByLabelText("Sample records"), {
      target: { value: '{"action":"login"}' }
    });
    fireEvent.click(screen.getByRole("button", { name: "Infer parser and schema" }));

    const configEditor = (await screen.findByLabelText("Parser configuration")) as HTMLTextAreaElement;
    expect(screen.getByText("json · 0%")).toBeTruthy();

    fireEvent.change(configEditor, {
      target: { value: '\uFEFF{"version":"1.0","format":"json","fields":[]}' }
    });
    fireEvent.click(screen.getByRole("button", { name: "Validate live preview" }));

    expect(await screen.findByText(/Preview validated: 1 parsed, 0 rejected\./)).toBeTruthy();
    expect(previewBody).toMatchObject({
      configuration: { version: "1.0", format: "json", fields: [] }
    });
  });

  it("hides stale tap output when the tapped collector disappears on refresh and lets operators refresh empty templates", async () => {
    const secondFlow: CollectorPipelineFlow = {
      ...sampleFlow,
      collectorId: "edge-02",
      machineName: "edge-02.corp.example",
      reductionPercent: Number.NaN,
      oldestUndeliveredAgeSeconds: Number.NaN
    };
    let liveCalls = 0;
    let templateCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return json({ objectId: "u1", displayName: "Alex", roles: ["Bower.Operator"], developmentAuthentication: true });
        }
        if (path === "/api/pipelines/live") {
          liveCalls += 1;
          return json(liveCalls === 1 ? [sampleFlow, secondFlow] : [secondFlow]);
        }
        if (path === "/api/pipelines/templates") {
          templateCalls += 1;
          return json(
            templateCalls === 1
              ? []
              : [{ id: "t1", name: "Recovered template", version: "1.0.0", description: "Loaded after refresh", nodes: [], edges: [] }]
          );
        }
        if (path === "/api/pipelines/collectors/edge-01/tap" && init?.method === "POST") {
          return json({
            collectorId: "edge-01",
            mode: "cli",
            command: "bower tap --collector edge-01",
            note: "Sample from edge-01.",
            frames: [],
            capturedAt: "2026-11-22T07:01:00Z"
          });
        }
        return json({ error: `Unexpected ${path}` }, 500);
      })
    );

    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("No pipeline templates")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Refresh templates/i }));
    expect(await screen.findByText("Recovered template")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Sample redacted events/i }));
    const tapCommand = await screen.findByText("bower tap --collector edge-01");
    expect(tapCommand.closest("pre")?.getAttribute("tabindex")).toBe("0");

    // Refresh drops edge-01, so active falls back to edge-02; edge-01's tap output must not stay visible.
    fireEvent.click(screen.getByRole("button", { name: /Refresh flow/i }));
    await waitFor(() => {
      expect(screen.queryByText("bower tap --collector edge-01")).toBeNull();
    });
    expect(screen.queryByText(/NaN/)).toBeNull();
  });

  it("shows checking status instead of viewer-only copy while /api/access/me is still loading", async () => {
    let resolveAccess!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return new Promise<Response>((resolve) => {
            resolveAccess = resolve;
          });
        }
        if (path === "/api/pipelines/live") {
          return Promise.resolve(json([sampleFlow]));
        }
        if (path === "/api/pipelines/templates") {
          return Promise.resolve(json([]));
        }
        return Promise.resolve(json({ error: `Unexpected ${path}` }, 500));
      })
    );

    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("Checking your permissions…")).toBeTruthy();
    expect(screen.queryByText(/Viewing only\./)).toBeNull();
    expect(screen.queryByLabelText("Sample records")).toBeNull();

    resolveAccess(
      json({ objectId: "u1", displayName: "Alex", roles: ["Bower.Operator"], developmentAuthentication: true })
    );
    expect(await screen.findByLabelText("Sample records")).toBeTruthy();
    expect(screen.queryByText("Checking your permissions…")).toBeNull();
  });

  it("shows a retryable permission error banner when /api/access/me fails instead of a misleading viewer note", async () => {
    let accessCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          accessCalls += 1;
          return accessCalls === 1
            ? json({ error: "Access service unavailable" }, 503)
            : json({ objectId: "u1", displayName: "Alex", roles: ["Bower.Operator"], developmentAuthentication: true });
        }
        if (path === "/api/pipelines/live") {
          return json([sampleFlow]);
        }
        if (path === "/api/pipelines/templates") {
          return json([]);
        }
        return json({ error: `Unexpected ${path}` }, 500);
      })
    );

    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText(/Could not check your permissions\./)).toBeTruthy();
    expect(screen.queryByText(/Viewing only\./)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Retry permission check" }));
    expect(await screen.findByLabelText("Sample records")).toBeTruthy();
    expect(screen.queryByText(/Could not check your permissions\./)).toBeNull();
  });

  it("disables workbench inputs while inferring, guards stale file reads, and validates preview input before calling the API", async () => {
    let resolveGenerate!: (response: Response) => void;
    let previewCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path === "/api/access/me") {
          return Promise.resolve(json({ objectId: "u1", displayName: "Alex", roles: ["Bower.Operator"], developmentAuthentication: true }));
        }
        if (path === "/api/pipelines/live") {
          return Promise.resolve(json([sampleFlow]));
        }
        if (path === "/api/pipelines/templates") {
          return Promise.resolve(json([]));
        }
        if (path === "/api/custom-logs/generate" && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveGenerate = resolve;
          });
        }
        if (path === "/api/custom-logs/preview" && init?.method === "POST") {
          previewCalls += 1;
          return Promise.resolve(json({ isValid: true, parsedLineCount: 1, rejectedLineCount: 0, issues: [], rows: [] }));
        }
        return Promise.resolve(json({ error: `Unexpected ${path}` }, 500));
      })
    );

    render(
      <MemoryRouter>
        <AuthenticationProvider>
          <PipelinesPage />
        </AuthenticationProvider>
      </MemoryRouter>
    );

    const fileInput = (await screen.findByLabelText("Sample log file")) as HTMLInputElement;
    const sampleInput = screen.getByLabelText("Sample records") as HTMLTextAreaElement;

    // Out-of-order file read must not overwrite a newer manual edit.
    let resolveSlowFile!: (text: string) => void;
    const slowFile = {
      name: "slow.log",
      size: 20,
      text: () => new Promise<string>((resolve) => { resolveSlowFile = resolve; })
    } as unknown as File;
    fireEvent.change(fileInput, { target: { files: [slowFile] } });
    fireEvent.change(sampleInput, { target: { value: '{"action":"newer"}' } });
    resolveSlowFile('{"action":"stale"}');
    await Promise.resolve();
    expect(sampleInput.value).toBe('{"action":"newer"}');

    // Inputs are disabled while inference is in flight.
    fireEvent.click(screen.getByRole("button", { name: "Infer parser and schema" }));
    await waitFor(() => expect(sampleInput.disabled).toBe(true));
    expect(fileInput.disabled).toBe(true);

    resolveGenerate(
      json({
        format: "json",
        confidence: 0.9,
        rationale: ["Structured JSON records detected."],
        schema: { fields: [] },
        configuration: { version: "1.0", format: "json", fields: [] },
        tests: [],
        preview: { isValid: true, parsedLineCount: 1, rejectedLineCount: 0, issues: [], rows: [] }
      })
    );
    await screen.findByLabelText("Parser configuration");
    expect(sampleInput.disabled).toBe(false);

    // Clearing the sample prevents Validate live preview from making a wasted API call.
    fireEvent.change(sampleInput, { target: { value: "   " } });
    fireEvent.click(screen.getByRole("button", { name: "Validate live preview" }));
    expect(await screen.findByText("Paste or upload sample records before inferring.")).toBeTruthy();
    expect(previewCalls).toBe(0);

    // Invalid configuration JSON error clears immediately when editing the configuration textarea.
    fireEvent.change(sampleInput, { target: { value: '{"action":"newer"}' } });
    const configTextarea = screen.getByLabelText("Parser configuration");
    fireEvent.change(configTextarea, { target: { value: "{invalid json" } });
    fireEvent.click(screen.getByRole("button", { name: "Validate live preview" }));
    expect(await screen.findByText("Parser configuration is not valid JSON.")).toBeTruthy();
    fireEvent.change(configTextarea, { target: { value: '{"version":"1.0","format":"json","fields":[]}' } });
    expect(screen.queryByText("Parser configuration is not valid JSON.")).toBeNull();
  });
});
