import { cleanup, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, useApi, useApiDownload } from "./api";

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
});
