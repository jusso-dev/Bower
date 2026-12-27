import { afterEach, describe, expect, it, vi } from "vitest";
import { resolveRuntimeConfig } from "../runtimeConfig";
import { downloadBlob, formatDate, sanitiseFileName, shortHash } from "./format";
import { resolveInitialDarkTheme, saveThemePreference } from "./theme";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("format helpers", () => {
  it("handles empty, non-string, and malformed timestamps without throwing", () => {
    expect(formatDate("")).toBe("not reported");
    expect(formatDate("   ")).toBe("not reported");
    expect(formatDate(null as unknown as string)).toBe("not reported");
    expect(formatDate("not-a-timestamp")).toBe("not-a-timestamp");
    expect(formatDate("2026-12-27T01:02:03Z")).toMatch(/2026/);
    expect(shortHash(123 as unknown as string)).toBe("not reported");
  });

  it("shortens sha256 hashes and keeps fallback labels readable", () => {
    expect(shortHash(null)).toBe("not reported");
    expect(shortHash("   ")).toBe("not reported");
    expect(shortHash("default")).toBe("default");
    expect(shortHash("sha256:0123456789abcdef")).toBe("01234567");
    expect(shortHash("SHA256:fedcba9876543210\n")).toBe("fedcba98");
    expect(shortHash("sha256:\u0085\uD800abcdef1234")).toBe("abcdef12");
    expect(shortHash("1234567\u{1F680}9")).toBe("1234567");
    expect(sanitiseFileName("../evidence/signed\r\n.json")).toBe("_evidence_signed_.json");
    expect(sanitiseFileName("report<1>:a|b?.json . ")).toBe("report_1_a_b_.json");
    expect(sanitiseFileName("bad\u0085\uD800name.txt")).toBe("bad_name.txt");
    expect(sanitiseFileName("...")).toBe("download");
  });

  it("revokes object URLs even when anchor click throws", () => {
    const createObjectURL = vi.fn(() => "blob:test-download");
    const revokeObjectURL = vi.fn();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL }));
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {
      throw new Error("blocked");
    });

    expect(() => downloadBlob(new Blob(["ok"]), "sample.txt")).toThrow("blocked");
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:test-download");
  });
});

describe("theme helpers", () => {
  it("falls back to OS preference and never throws when browser storage is disabled", () => {
    vi.stubGlobal("localStorage", {
      getItem: () => {
        throw new DOMException("Storage disabled", "SecurityError");
      },
      setItem: () => {
        throw new DOMException("Storage disabled", "SecurityError");
      }
    });
    vi.stubGlobal("matchMedia", () => ({ matches: true }));

    expect(resolveInitialDarkTheme()).toBe(true);
    expect(() => saveThemePreference(true)).not.toThrow();
  });

  it("honours an explicit stored theme preference over OS preference", () => {
    const storage = new Map<string, string>([["bower-theme", "light"]]);
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value)
    });
    vi.stubGlobal("matchMedia", () => ({ matches: true }));

    expect(resolveInitialDarkTheme()).toBe(false);
    saveThemePreference(true);
    expect(storage.get("bower-theme")).toBe("dark");
  });
});

describe("runtime config resolution", () => {
  it("ignores non-string runtime fields and trims whitespace-only build variables", () => {
    const resolved = resolveRuntimeConfig(
      {
        authMode: 42 as unknown as string,
        apiBaseUrl: "  https://mgmt.example.test  ",
        entraTenantId: null as unknown as string
      },
      {
        VITE_BOWER_AUTH_MODE: "   ",
        VITE_BOWER_ENTRA_TENANT_ID: "  tenant-123  "
      }
    );

    expect(resolved).toEqual({
      authMode: "entra",
      apiBaseUrl: "https://mgmt.example.test",
      entraTenantId: "tenant-123",
      entraClientId: "",
      entraApiScope: "",
      entraRedirectUri: undefined
    });

    const hardened = resolveRuntimeConfig(
      {
        apiBaseUrl: "https://mgmt.example.test/\n",
        entraTenantId: "tenant/../../evil",
        entraClientId: "client-ok"
      },
      {
        VITE_BOWER_API_BASE_URL: "https://fallback.example.test",
        VITE_BOWER_ENTRA_TENANT_ID: "valid-tenant"
      }
    );
    expect(hardened.apiBaseUrl).toBe("https://fallback.example.test");
    expect(hardened.entraTenantId).toBe("");
    expect(hardened.entraClientId).toBe("client-ok");

    const fromArray = resolveRuntimeConfig([] as unknown as Record<string, string>, {
      VITE_BOWER_AUTH_MODE: "development"
    });
    expect(fromArray.authMode).toBe("development");
  });

  it("rejects unsafe schemes, protocol-relative URLs, embedded credentials, C1 controls and lone surrogates", () => {
    const resolved = resolveRuntimeConfig(
      {
        apiBaseUrl: "javascript:alert(1)",
        entraRedirectUri: "https://user:pass@console.example.test/cb",
        entraClientId: "client-\uD800",
        entraApiScope: "api://bower/\u0085scope"
      },
      {
        VITE_BOWER_API_BASE_URL: "//evil.example.test/api",
        VITE_BOWER_ENTRA_REDIRECT_URI: "data:text/html,hi",
        VITE_BOWER_ENTRA_CLIENT_ID: "fallback-client",
        VITE_BOWER_ENTRA_API_SCOPE: "api://bower/fallback"
      }
    );

    expect(resolved.apiBaseUrl).toBe("");
    expect(resolved.entraRedirectUri).toBeUndefined();
    expect(resolved.entraClientId).toBe("fallback-client");
    expect(resolved.entraApiScope).toBe("api://bower/fallback");

    const relativeApi = resolveRuntimeConfig(
      {
        apiBaseUrl: "/bower-api",
        entraRedirectUri: "https://console.example.test/callback"
      },
      {}
    );
    expect(relativeApi.apiBaseUrl).toBe("/bower-api");
    expect(relativeApi.entraRedirectUri).toBe("https://console.example.test/callback");
  });
});
