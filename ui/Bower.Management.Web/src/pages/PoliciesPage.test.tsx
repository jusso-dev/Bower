import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthenticationProvider } from "../auth";

describe("PoliciesPage", () => {
  beforeEach(() => {
    localStorage.setItem("bower-theme", "light");
    localStorage.setItem("bower-console-view", "detailed");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it("changes a policy decision to aggregate with suppression and displays redacted preview and diff", async () => {
    const initialYaml = "apiVersion: bower.security/v1\nkind: TelemetryPolicy\n";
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
      if (path === "/api/policies/templates") {
        return new Response(
          JSON.stringify([
            {
              id: "authentication-failure",
              title: "Authentication failures",
              description: "Auth failures",
              content: initialYaml
            }
          ]),
          { status: 200 }
        );
      }
      if (path === "/api/policies/form" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { form: { action?: string } | null };
        const action = body.form?.action ?? "accept";
        return new Response(
          JSON.stringify({
            form: {
              id: "BWR-POL-AUTH-FAILURE",
              name: "Authentication failures",
              version: action === "aggregate" ? "1.1.0" : "1.0.0",
              owner: "Security Operations",
              eventCategories: ["authentication"],
              eventTypes: ["authentication_failure"],
              requiredFields: ["timeGenerated", "eventType", "eventResult", "application.name"],
              atLeastOne: ["actor.username"],
              recommendedFields: ["source.ipAddress"],
              action,
              minimumValueScore: 70,
              neverSample: action !== "aggregate",
              suppression: {
                enabled: action === "aggregate",
                keyFields: ["application.name", "eventType", "source.ipAddress"],
                windowSeconds: 60,
                allowPerWindow: 0
              }
            },
            content: `${initialYaml}decision:\n  action: ${action}\n`,
            valid: true,
            errors: [],
            policyHash: action === "aggregate" ? "sha256:bbbbbbbbbbbbbbbbbbbb" : "sha256:aaaaaaaaaaaaaaaaaaaa",
            diff: {
              beforeHash: "sha256:aaaaaaaaaaaaaaaaaaaa",
              afterHash: action === "aggregate" ? "sha256:bbbbbbbbbbbbbbbbbbbb" : "sha256:aaaaaaaaaaaaaaaaaaaa",
              semanticallyIdentical: action !== "aggregate",
              changes:
                action === "aggregate"
                  ? [{ change: "action-changed", detail: "Decision action changes from accept to aggregate." }]
                  : []
            },
            preview: {
              valid: true,
              beforeDecision: "accept",
              afterDecision: action,
              valueScore: 80,
              redactedEventJson: JSON.stringify({ eventType: "authentication_failure", attributes: { note: "Synthetic preview only" } }),
              findings: [{ detectorId: "au.tfn", action: "Mask", path: "attributes.tfn" }]
            }
          }),
          { status: 200 }
        );
      }
      return new Response("Not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/policies"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    await waitFor(() => {
      expect(screen.getByLabelText("Decision action")).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText("Decision action"), {
      target: { value: "aggregate" }
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview & diff" }));

    await waitFor(() => {
      expect(screen.getByText(/Decision action changes from accept to aggregate/i)).toBeTruthy();
      expect(screen.getByLabelText("Redacted sample event")).toBeTruthy();
      expect(
        screen.getByText("Policy preview updated with 1 semantic change.").getAttribute("role")
      ).toBe("status");
    });
  });

  it("validates blank trimmed policy fields locally and preserves templates when refresh fails", async () => {
    const initialYaml = "apiVersion: bower.security/v1\nkind: TelemetryPolicy\n";
    let failTemplates = false;
    let formPosts = 0;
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
      if (path === "/api/policies/templates") {
        if (failTemplates) {
          return new Response(JSON.stringify({ title: "Temporarily unavailable" }), { status: 503 });
        }
        return new Response(
          JSON.stringify([
            {
              id: "authentication-failure",
              title: "Authentication failures",
              description: "Auth failures",
              content: initialYaml
            }
          ]),
          { status: 200 }
        );
      }
      if (path === "/api/policies/form" && init?.method === "POST") {
        formPosts += 1;
        return new Response(
          JSON.stringify({
            form: {
              id: "BWR-POL-AUTH-FAILURE",
              name: "Authentication failures",
              version: "1.0.0",
              owner: "Security Operations",
              eventCategories: ["authentication"],
              eventTypes: ["authentication_failure"],
              requiredFields: ["timeGenerated", "eventType"],
              atLeastOne: [],
              recommendedFields: [],
              action: "accept",
              minimumValueScore: 70,
              neverSample: true,
              suppression: null
            },
            content: initialYaml,
            valid: true,
            errors: [],
            policyHash: "sha256:aaaaaaaaaaaaaaaaaaaa",
            diff: null,
            preview: null
          }),
          { status: 200 }
        );
      }
      return new Response("Not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/policies"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    const policyIdInput = await screen.findByLabelText("Policy ID");
    expect(formPosts).toBe(1);

    fireEvent.change(policyIdInput, { target: { value: "   " } });
    fireEvent.submit(policyIdInput.closest("form")!);

    expect(
      await screen.findByText("Enter a policy ID, version, and at least one event type before checking.")
    ).toBeTruthy();
    expect(policyIdInput.getAttribute("aria-invalid")).toBe("true");
    expect(policyIdInput.getAttribute("aria-describedby")).toBe("policy-editor-error");
    expect(formPosts).toBe(1);

    // Fixing the invalid field clears the stale validation alert immediately.
    fireEvent.change(policyIdInput, { target: { value: "BWR-POL-AUTH-FAILURE" } });
    expect(
      screen.queryByText("Enter a policy ID, version, and at least one event type before checking.")
    ).toBeNull();

    failTemplates = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Policy templates may be out of date.")).toBeTruthy();
    expect(screen.getByLabelText("Start from policy template")).toBeTruthy();
  });

  it("disables template selection while a policy preview request is in flight and strips UTF-8 BOM in preview JSON", async () => {
    const initialYaml = "apiVersion: bower.security/v1\nkind: TelemetryPolicy\n";
    let formCalls = 0;
    let resolvePreview!: (response: Response) => void;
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
        if (path === "/api/policies/templates") {
          return Promise.resolve(
            new Response(
              JSON.stringify([
                { id: "t1", title: "Template One", description: "One", content: initialYaml },
                { id: "t2", title: "Template Two", description: "Two", content: `${initialYaml}# two\n` }
              ]),
              { status: 200 }
            )
          );
        }
        if (path === "/api/policies/form" && init?.method === "POST") {
          formCalls += 1;
          const payload = {
            form: {
              id: "BWR-POL-AUTH-FAILURE",
              name: "Authentication failures",
              version: "1.0.0",
              owner: "Security Operations",
              eventCategories: ["authentication"],
              eventTypes: ["authentication_failure"],
              requiredFields: ["timeGenerated", "eventType"],
              atLeastOne: [],
              recommendedFields: [],
              action: "accept",
              minimumValueScore: 70,
              neverSample: true,
              suppression: null
            },
            content: initialYaml,
            valid: true,
            errors: [],
            policyHash: "sha256:aaaaaaaaaaaaaaaaaaaa",
            diff: null,
            preview: {
              valid: true,
              beforeDecision: "accept",
              afterDecision: "accept",
              valueScore: 80,
              redactedEventJson: '\uFEFF{"eventType":"authentication_failure"}',
              findings: []
            }
          };
          if (formCalls === 1) {
            return Promise.resolve(new Response(JSON.stringify(payload), { status: 200 }));
          }
          return new Promise<Response>((resolve) => {
            resolvePreview = () => resolve(new Response(JSON.stringify(payload), { status: 200 }));
          });
        }
        return Promise.resolve(new Response("Not found", { status: 404 }));
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/policies"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    const templateSelect = (await screen.findByLabelText("Start from policy template")) as HTMLSelectElement;
    const policyIdInput = (await screen.findByLabelText("Policy ID")) as HTMLInputElement;
    const actionSelect = screen.getByLabelText("Decision action") as HTMLSelectElement;
    expect(screen.getByLabelText("Redacted sample event").textContent).toContain('"eventType": "authentication_failure"');

    fireEvent.click(screen.getByRole("button", { name: "Preview & diff" }));
    await waitFor(() => {
      expect(templateSelect.disabled).toBe(true);
      expect(policyIdInput.disabled).toBe(true);
      expect(actionSelect.disabled).toBe(true);
    });

    resolvePreview(new Response("", { status: 200 }));
    await waitFor(() => {
      expect(templateSelect.disabled).toBe(false);
      expect(policyIdInput.disabled).toBe(false);
      expect(actionSelect.disabled).toBe(false);
    });
  });

  it("aligns suppression allowPerWindow defaults across aggregate and accept actions and marks numeric fields aria-invalid", async () => {
    const initialYaml = "apiVersion: bower.security/v1\nkind: TelemetryPolicy\n";
    let formPosts = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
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
        if (path === "/api/policies/templates") {
          return new Response(
            JSON.stringify([
              { id: "t1", title: "Auth failures", description: "Auth", content: initialYaml }
            ]),
            { status: 200 }
          );
        }
        if (path === "/api/policies/form" && init?.method === "POST") {
          formPosts += 1;
          return new Response(
            JSON.stringify({
              form: {
                id: "BWR-POL-AUTH-FAILURE",
                name: "Auth failures",
                version: "1.0.0",
                owner: "Security Operations",
                eventCategories: ["authentication"],
                eventTypes: ["authentication_failure"],
                requiredFields: ["timeGenerated", "eventType"],
                atLeastOne: [],
                recommendedFields: [],
                action: "accept",
                minimumValueScore: 70,
                neverSample: true,
                suppression: null
              },
              content: initialYaml,
              valid: true,
              errors: [],
              policyHash: "sha256:aaaaaaaaaaaaaaaaaaaa",
              diff: null,
              preview: null
            }),
            { status: 200 }
          );
        }
        return new Response("Not found", { status: 404 });
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/policies"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    const actionSelect = (await screen.findByLabelText("Decision action")) as HTMLSelectElement;
    expect(formPosts).toBe(1);

    // Enabling flood suppression on an accept policy defaults allowPerWindow to 1 (valid for PolicyLoader).
    const suppressionCheckbox = screen.getByRole("checkbox", {
      name: /Enable flood suppression/i
    }) as HTMLInputElement;
    fireEvent.click(suppressionCheckbox);
    const allowInput = screen.getByLabelText(/Allow individual events per window/i) as HTMLInputElement;
    expect(allowInput.value).toBe("1");

    // Setting 0 on a non-aggregate policy fails local validation and marks numeric controls aria-invalid.
    fireEvent.change(allowInput, { target: { value: "0" } });
    fireEvent.submit(allowInput.closest("form")!);
    expect(
      await screen.findByText(/between 1 and 1000 when flood suppression is enabled/i)
    ).toBeTruthy();
    expect(allowInput.getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByLabelText(/Window length/i).getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByLabelText(/Minimum value score/i).getAttribute("aria-invalid")).toBe("true");
    expect(formPosts).toBe(1);

    // Switching to aggregate forces allowPerWindow to 0; switching back lifts it to 1.
    fireEvent.change(allowInput, { target: { value: "5" } });
    fireEvent.change(actionSelect, { target: { value: "aggregate" } });
    expect((screen.getByLabelText(/Allow individual events per window/i) as HTMLInputElement).value).toBe("0");

    fireEvent.change(actionSelect, { target: { value: "accept" } });
    expect((screen.getByLabelText(/Allow individual events per window/i) as HTMLInputElement).value).toBe("1");
  });

  it("clears the previous template form when switching templates fails and lets operators retry", async () => {
    const yamlOne = "apiVersion: bower.security/v1\nkind: TelemetryPolicy\n# one\n";
    const yamlTwo = "apiVersion: bower.security/v1\nkind: TelemetryPolicy\n# two\n";
    let failSecondTemplate = true;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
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
        if (path === "/api/policies/templates") {
          return new Response(
            JSON.stringify([
              { id: "t1", title: "Template One", description: "One", content: yamlOne },
              { id: "t2", title: "Template Two", description: "Two", content: yamlTwo }
            ]),
            { status: 200 }
          );
        }
        if (path === "/api/policies/form" && init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as { content: string };
          if (body.content === yamlTwo && failSecondTemplate) {
            return new Response(JSON.stringify({ error: "Template check failed." }), { status: 503 });
          }
          return new Response(
            JSON.stringify({
              form: {
                id: body.content === yamlTwo ? "BWR-POL-TWO" : "BWR-POL-ONE",
                name: body.content === yamlTwo ? "Template Two" : "Template One",
                version: "1.0.0",
                owner: "Security Operations",
                eventCategories: ["authentication"],
                eventTypes: ["authentication_failure"],
                requiredFields: ["timeGenerated", "eventType"],
                atLeastOne: [],
                recommendedFields: [],
                action: "accept",
                minimumValueScore: 70,
                neverSample: true,
                suppression: null
              },
              content: body.content,
              valid: true,
              errors: [],
              policyHash: "sha256:aaaaaaaaaaaaaaaaaaaa",
              diff: null,
              preview: null
            }),
            { status: 200 }
          );
        }
        return new Response("Not found", { status: 404 });
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/policies"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    expect(((await screen.findByLabelText("Policy ID")) as HTMLInputElement).value).toBe("BWR-POL-ONE");

    fireEvent.change(screen.getByLabelText("Start from policy template"), { target: { value: "t2" } });
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByLabelText("Policy ID")).toBeNull();

    failSecondTemplate = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry loading template" }));
    await waitFor(() => {
      expect((screen.getByLabelText("Policy ID") as HTMLInputElement).value).toBe("BWR-POL-TWO");
    });
  });

  it("preserves trailing commas and blank numeric drafts while typing in comma-separated and numeric fields", async () => {
    const initialYaml = "apiVersion: bower.security/v1\nkind: TelemetryPolicy\n";
    let postedForm: { eventTypes?: string[]; suppression?: { keyFields?: string[] } } | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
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
        if (path === "/api/policies/templates") {
          return new Response(
            JSON.stringify([
              { id: "t1", title: "Auth failures", description: "Auth", content: initialYaml }
            ]),
            { status: 200 }
          );
        }
        if (path === "/api/policies/form" && init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as {
            form: { eventTypes?: string[]; suppression?: { keyFields?: string[] } } | null;
          };
          if (body.form) {
            postedForm = body.form;
          }
          return new Response(
            JSON.stringify({
              form: {
                id: "BWR-POL-AUTH-FAILURE",
                name: "Auth failures",
                version: "1.0.0",
                owner: "Security Operations",
                eventCategories: ["authentication"],
                eventTypes: body.form?.eventTypes ?? ["authentication_failure"],
                requiredFields: ["timeGenerated", "eventType"],
                atLeastOne: [],
                recommendedFields: [],
                action: "accept",
                minimumValueScore: 70,
                neverSample: true,
                suppression: body.form?.suppression ?? null
              },
              content: initialYaml,
              valid: true,
              errors: [],
              policyHash: "sha256:aaaaaaaaaaaaaaaaaaaa",
              diff: { beforeHash: "sha256:aaa", afterHash: "sha256:bbb", semanticallyIdentical: false, changes: [] },
              preview: null
            }),
            { status: 200 }
          );
        }
        return new Response("Not found", { status: 404 });
      })
    );

    render(
      <AuthenticationProvider>
        <MemoryRouter initialEntries={["/policies"]}>
          <App />
        </MemoryRouter>
      </AuthenticationProvider>
    );

    const eventTypesInput = (await screen.findByLabelText("Event types (comma-separated)")) as HTMLInputElement;
    // Typing a trailing comma + space stays intact instead of being immediately stripped.
    fireEvent.change(eventTypesInput, { target: { value: "authentication_failure, " } });
    expect(eventTypesInput.value).toBe("authentication_failure, ");

    fireEvent.change(eventTypesInput, {
      target: { value: "authentication_failure, authentication_lockout" }
    });
    expect(eventTypesInput.value).toBe("authentication_failure, authentication_lockout");

    // Clearing minimum value score stays blank instead of snapping to 0, and fails local validation clearly.
    const minScoreInput = screen.getByLabelText(/Minimum value score/i) as HTMLInputElement;
    fireEvent.change(minScoreInput, { target: { value: "" } });
    expect(minScoreInput.value).toBe("");
    fireEvent.submit(minScoreInput.closest("form")!);
    expect(await screen.findByText("Enter a minimum value score between 0 and 100.")).toBeTruthy();

    fireEvent.change(minScoreInput, { target: { value: "75" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /Enable flood suppression/i }));
    const keyFieldsInput = screen.getByLabelText(/Group by fields/i) as HTMLInputElement;
    fireEvent.change(keyFieldsInput, { target: { value: "application.name, " } });
    expect(keyFieldsInput.value).toBe("application.name, ");
    fireEvent.change(keyFieldsInput, { target: { value: "application.name, actor.username" } });

    fireEvent.click(screen.getByRole("button", { name: "Preview & diff" }));
    await waitFor(() => {
      expect(postedForm?.eventTypes).toEqual(["authentication_failure", "authentication_lockout"]);
      expect(postedForm?.suppression?.keyFields).toEqual(["application.name", "actor.username"]);
    });
  });
});
