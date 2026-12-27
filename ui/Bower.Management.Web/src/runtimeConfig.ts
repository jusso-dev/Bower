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

function hasUnpairedSurrogate(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = index + 1 < value.length ? value.charCodeAt(index + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      index++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function nonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  if (/[\x00-\x1F\x7F-\x9F]/.test(value) || hasUnpairedSurrogate(value)) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function validHttpUrl(value: unknown, allowQueryOrHash: boolean): string | undefined {
  const candidate = nonEmptyString(value);
  if (!candidate) {
    return undefined;
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return undefined;
    }
    if (parsed.username || parsed.password) {
      return undefined;
    }
    if (!allowQueryOrHash && (parsed.search || parsed.hash)) {
      return undefined;
    }
    return candidate;
  } catch {
    return undefined;
  }
}

function validApiBaseUrl(value: unknown): string | undefined {
  const candidate = nonEmptyString(value);
  if (!candidate) {
    return undefined;
  }
  if (candidate.startsWith("/")) {
    // Allow same-origin relative prefixes (for example "/api"), never protocol-relative "//host".
    if (candidate.startsWith("//") || /[?#\\]/.test(candidate)) {
      return undefined;
    }
    return candidate;
  }
  return validHttpUrl(candidate, false);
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
    apiBaseUrl: validApiBaseUrl(source.apiBaseUrl) ?? validApiBaseUrl(env.VITE_BOWER_API_BASE_URL) ?? "",
    entraTenantId: pickTenantSegment(source.entraTenantId, env.VITE_BOWER_ENTRA_TENANT_ID),
    entraClientId: pick(source.entraClientId, env.VITE_BOWER_ENTRA_CLIENT_ID) ?? "",
    entraApiScope: pick(source.entraApiScope, env.VITE_BOWER_ENTRA_API_SCOPE) ?? "",
    entraRedirectUri:
      validHttpUrl(source.entraRedirectUri, true) ?? validHttpUrl(env.VITE_BOWER_ENTRA_REDIRECT_URI, true)
  };
}

export const bowerConfig = resolveRuntimeConfig(
  typeof window === "undefined" ? undefined : window.__BOWER_CONFIG__,
  import.meta.env
);
