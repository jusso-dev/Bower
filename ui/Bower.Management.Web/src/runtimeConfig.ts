/** Settings injected at container start through /config.js. Never secrets. */
export interface BowerRuntimeConfig {
  authMode?: string;
  apiBaseUrl?: string;
  entraTenantId?: string;
  entraClientId?: string;
  entraApiScope?: string;
  entraRedirectUri?: string;
}

declare global {
  interface Window {
    __BOWER_CONFIG__?: BowerRuntimeConfig;
  }
}

function nonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  if (/[\x00-\x1F\x7F]/.test(value)) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function pick(runtimeValue: unknown, buildValue: unknown): string | undefined {
  return nonEmptyString(runtimeValue) ?? nonEmptyString(buildValue);
}

function pickTenantSegment(runtimeValue: unknown, buildValue: unknown): string {
  const candidate = pick(runtimeValue, buildValue) ?? "";
  return /[/?#\s\\@]/.test(candidate) ? "" : candidate;
}

/** Runtime values win when set; otherwise build-time VITE_BOWER_* values apply. */
export function resolveRuntimeConfig(
  runtimeSource: BowerRuntimeConfig | null | undefined,
  env: Record<string, unknown>
) {
  const source: Record<string, unknown> =
    runtimeSource && typeof runtimeSource === "object" && !Array.isArray(runtimeSource)
      ? (runtimeSource as Record<string, unknown>)
      : {};
  return {
    authMode: pick(source.authMode, env.VITE_BOWER_AUTH_MODE) ?? "entra",
    apiBaseUrl: pick(source.apiBaseUrl, env.VITE_BOWER_API_BASE_URL) ?? "",
    entraTenantId: pickTenantSegment(source.entraTenantId, env.VITE_BOWER_ENTRA_TENANT_ID),
    entraClientId: pick(source.entraClientId, env.VITE_BOWER_ENTRA_CLIENT_ID) ?? "",
    entraApiScope: pick(source.entraApiScope, env.VITE_BOWER_ENTRA_API_SCOPE) ?? "",
    entraRedirectUri: pick(source.entraRedirectUri, env.VITE_BOWER_ENTRA_REDIRECT_URI)
  };
}

export const bowerConfig = resolveRuntimeConfig(
  typeof window === "undefined" ? undefined : window.__BOWER_CONFIG__,
  import.meta.env
);
