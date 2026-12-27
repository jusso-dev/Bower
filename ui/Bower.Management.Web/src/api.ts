import { useCallback } from "react";
import { useAuth } from "./auth";
import { downloadBlob } from "./lib/format";
import { bowerConfig } from "./runtimeConfig";

const baseUrl = bowerConfig.apiBaseUrl;

/** Joins an optional API base URL and request path without introducing double slashes. */
export function buildApiUrl(base: string, path: string): string {
  const cleanBase = base.trim().replace(/\/+$/, "");
  if (!cleanBase) {
    return path;
  }
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  return `${cleanBase}${cleanPath}`;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number
  ) {
    super(message);
  }
}

export function useApi() {
  const { getAccessToken } = useAuth();

  return useCallback(
    async function request<T>(path: string, init?: RequestInit): Promise<T> {
      const token = await getAccessToken();
      const response = await fetch(buildApiUrl(baseUrl, path), {
        ...init,
        headers: {
          Accept: "application/json",
          ...(init?.body ? { "Content-Type": "application/json" } : {}),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...init?.headers
        }
      });
      if (!response.ok) {
        const message = await readErrorMessage(
          response,
          `Request failed with status ${response.status}.`
        );
        throw new ApiError(message, response.status);
      }
      // 202/204 responses (for example job triggers) carry no body.
      const text = (await response.text()).replace(/^\uFEFF/, "");
      if (!text.trim()) {
        return undefined as T;
      }
      try {
        return JSON.parse(text) as T;
      } catch {
        throw new ApiError(
          "The management API returned an unexpected non-JSON response.",
          response.status
        );
      }
    },
    [getAccessToken]
  );
}

async function readErrorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const raw = (await response.text()).replace(/^\uFEFF/, "");
    if (!raw.trim()) {
      return fallback;
    }
    const body = JSON.parse(raw) as unknown;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return fallback;
    }
    const details = body as {
      error?: unknown;
      detail?: unknown;
      title?: unknown;
      errors?: Record<string, unknown>;
    };
    return (
      nonEmptyText(details.error) ??
      validationMessages(details.errors) ??
      nonEmptyText(details.detail) ??
      nonEmptyText(details.title) ??
      fallback
    );
  } catch {
    // The status is still useful when the response is not JSON.
    return fallback;
  }
}

function nonEmptyText(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value : undefined;
}

/** Flattens ASP.NET validation problem details (`errors: { field: string[] }`) into one message. */
function validationMessages(errors: Record<string, unknown> | undefined): string | undefined {
  if (!errors || typeof errors !== "object" || Array.isArray(errors)) {
    return undefined;
  }
  const messages = Object.values(errors)
    .flatMap((value) => (Array.isArray(value) ? value : [value]))
    .filter((value): value is string => typeof value === "string" && value.trim().length > 0)
    .map((value) => value.trim());
  return messages.length ? messages.join(" ") : undefined;
}

/**
 * Saves an authenticated response as a file, byte for byte (signed evidence must not be
 * re-serialised). Nothing is kept in browser storage.
 */
export function useApiDownload() {
  const { getAccessToken } = useAuth();

  return useCallback(
    async (path: string, fileName: string) => {
      const token = await getAccessToken();
      const response = await fetch(buildApiUrl(baseUrl, path), {
        headers: {
          Accept: "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        }
      });
      if (!response.ok) {
        const message = await readErrorMessage(
          response,
          `Download failed with status ${response.status}.`
        );
        throw new ApiError(message, response.status);
      }
      downloadBlob(await response.blob(), fileName);
    },
    [getAccessToken]
  );
}
