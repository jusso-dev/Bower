const THEME_STORAGE_KEY = "bower-theme";

/** Reads the saved theme preference or OS preference without failing if browser storage is disabled. */
export function resolveInitialDarkTheme(): boolean {
  let saved: string | null = null;
  try {
    saved = localStorage.getItem(THEME_STORAGE_KEY);
  } catch {
    /* Storage can be disabled in hardened browsers or private browsing modes. */
  }
  if (saved === "dark") {
    return true;
  }
  if (saved === "light") {
    return false;
  }
  return typeof window !== "undefined" && Boolean(window.matchMedia?.("(prefers-color-scheme: dark)")?.matches);
}

/** Persists the theme preference when browser storage is writable. */
export function saveThemePreference(dark: boolean): void {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, dark ? "dark" : "light");
  } catch {
    /* Session-only theme remains usable when browser storage is disabled. */
  }
}
