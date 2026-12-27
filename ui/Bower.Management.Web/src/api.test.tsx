import { cleanup, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, buildApiUrl, useApi, useApiDownload } from "./api";

vi.mock("./auth", () => ({
  useAuth: () => ({
    getAccessToken: vi.fn().mockResolvedValue("test-token")
  })
}));

describe("API client error handling", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("throws a clear ApiError when a 200 response is non-JSON HTML", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("<html><body>Sign in</body></html>", {
        status: 200,
        headers: { "Content-Type": "text/html" }
      })
    );

    const { result } = renderHook(() => useApi());
    await expect(result.current("/api/overview")).rejects.toMatchObject({
      name: "Error",
      status: 200,
      message: "The management API returned an unexpected non-JSON response."
    });
  });

  it("surfaces server JSON error messages on failed downloads", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "Source setup signing is not configured." }), {
        status: 503,
        headers: { "Content-Type": "application/json" }
      })
    );

    const { result } = renderHook(() => useApiDownload());
    let caught: unknown;
    try {
      await result.current("/api/sources/requests/abc/signed", "signed.json");
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect((caught as ApiError).status).toBe(503);
    expect((caught as ApiError).message).toBe("Source setup signing is not configured.");
  });

  it("normalises base URL slashes, handles BOM-prefixed JSON, empty 204 bodies, and null error payloads", async () => {
    expect(buildApiUrl("", "/api/home")).toBe("/api/home");
    expect(buildApiUrl("https://mgmt.example.test/", "/api/home")).toBe(
      "https://mgmt.example.test/api/home"
    );
    expect(buildApiUrl("https://mgmt.example.test///", "api/home")).toBe(
      "https://mgmt.example.test/api/home"
    );

    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("\uFEFF{\"ok\":true}", {
          status: 200,
          headers: { "Content-Type": "application/json" }
        })
      )
      .mockResolvedValueOnce(new Response("   ", { status: 202 }))
      .mockResolvedValueOnce(
        new Response("\uFEFF{\"error\":\"Collector is suspended.\"}", {
          status: 409,
          headers: { "Content-Type": "application/json" }
        })
      )
      .mockResolvedValueOnce(
        new Response("null", {
          status: 500,
          headers: { "Content-Type": "application/json" }
        })
      );

    const { result } = renderHook(() => useApi());
    await expect(result.current<{ ok: boolean }>("/api/bom")).resolves.toEqual({ ok: true });
    await expect(result.current("/api/empty")).resolves.toBeUndefined();
    await expect(result.current("/api/bom-error")).rejects.toMatchObject({
      status: 409,
      message: "Collector is suspended."
    });
    await expect(result.current("/api/null-error")).rejects.toMatchObject({
      status: 500,
      message: "Request failed with status 500."
    });
  });

  it("ignores JSON array error payloads and whitespace-only validation entries", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify(["unexpected"]), {
          status: 502,
          headers: { "Content-Type": "application/json" }
        })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            errors: { reason: ["   "] },
            detail: "Reason is required."
          }),
          {
            status: 400,
            headers: { "Content-Type": "application/json" }
          }
        )
      );

    const { result } = renderHook(() => useApi());
    await expect(result.current("/api/array-error")).rejects.toMatchObject({
      status: 502,
      message: "Request failed with status 502."
    });
    await expect(result.current("/api/blank-validation")).rejects.toMatchObject({
      status: 400,
      message: "Reason is required."
    });
  });

  it("sanitises control characters, caps oversized server errors, and reads reasons arrays", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: `Line1\r\n\t${"x".repeat(600)}` }), {
          status: 400,
          headers: { "Content-Type": "application/json" }
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ reasons: ["schema-invalid\n", "  missing-field  "] }), {
          status: 422,
          headers: { "Content-Type": "application/json" }
        })
      );

    const { result } = renderHook(() => useApi());
    let oversized: unknown;
    try {
      await result.current("/api/long-error");
    } catch (error) {
      oversized = error;
    }
    expect(oversized).toBeInstanceOf(ApiError);
    expect((oversized as ApiError).message).not.toMatch(/[\x00-\x1F\x7F]/);
    expect((oversized as ApiError).message.length).toBe(503);
    expect((oversized as ApiError).message.endsWith("...")).toBe(true);

    await expect(result.current("/api/reasons-error")).rejects.toMatchObject({
      status: 422,
      message: "schema-invalid, missing-field"
    });
  });

  it("strips ANSI CSI sequences, C1 controls, unpaired surrogates, truncates surrogate pairs safely, and ignores oversized error bodies", async () => {
    const rocket = "\u{1F680}";
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: `\x1B[31mred\x9B0m\u0085${"a".repeat(495)}${rocket}\uD800tail`
          }),
          {
            status: 400,
            headers: { "Content-Type": "application/json" }
          }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: `ok ${rocket} \uD800\uDC00_bad_\uD800`
          }),
          {
            status: 400,
            headers: { "Content-Type": "application/json" }
          }
        )
      )
      .mockResolvedValueOnce(
        new Response(`{"error":"${"z".repeat(70_000)}"}`, {
          status: 502,
          headers: { "Content-Type": "application/json" }
        })
      );

    const { result } = renderHook(() => useApi());
    let caught: unknown;
    try {
      await result.current("/api/ansi-surrogate");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ApiError);
    const msg = (caught as ApiError).message;
    expect(msg).toBe(`red ${"a".repeat(495)}...`);
    expect(msg).not.toMatch(/[\x00-\x1F\x7F-\x9F\uD800-\uDFFF]/);

    await expect(result.current("/api/valid-pair")).rejects.toMatchObject({
      status: 400,
      message: `ok ${rocket} \uD800\uDC00_bad_`
    });

    // Oversized error bodies (>64 KiB) fall back cleanly without JSON parsing.
    await expect(result.current("/api/huge-error")).rejects.toMatchObject({
      status: 502,
      message: "Request failed with status 502."
    });
  });
});
