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
});
