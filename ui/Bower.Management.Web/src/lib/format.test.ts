import { afterEach, describe, expect, it, vi } from "vitest";
import { downloadBlob, formatDate, shortHash } from "./format";
import { resolveInitialDarkTheme, saveThemePreference } from "./theme";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("format helpers", () => {
  it("handles empty and malformed timestamps without throwing", () => {
    expect(formatDate("")).toBe("not reported");
    expect(formatDate("   ")).toBe("not reported");
    expect(formatDate("not-a-timestamp")).toBe("not-a-timestamp");
    expect(formatDate("2026-12-27T01:02:03Z")).toMatch(/2026/);
  });

  it("shortens sha256 hashes and keeps fallback labels readable", () => {
    expect(shortHash(null)).toBe("not reported");
    expect(shortHash("   ")).toBe("not reported");
    expect(shortHash("default")).toBe("default");
    expect(shortHash("sha256:0123456789abcdef")).toBe("01234567");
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
