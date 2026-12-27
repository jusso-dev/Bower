import { useCallback } from "react";
import { useAuth } from "./auth";
import { downloadBlob } from "./lib/format";
import { bowerConfig } from "./runtimeConfig";

const baseUrl = bowerConfig.apiBaseUrl;

/** Joins an optional API base URL and request path without introducing double slashes. */
export function buildApiUrl(base: string, path: string): string {
  const cleanBase = base.trim().replace(/\/+$/, "");
  const trimmedPath = path.trim();
  if (!cleanBase) {
    return trimmedPath;
  }
  const cleanPath = trimmedPath.startsWith("/") ? trimmedPath : `/${trimmedPath}`;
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

const MAX_ERROR_BODY_LENGTH = 65_536;

async function readErrorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const raw = (await response.text()).replace(/^\uFEFF/, "");
    if (!raw.trim() || raw.length > MAX_ERROR_BODY_LENGTH) {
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
      reasons?: unknown;
      errors?: Record<string, unknown>;
    };
    return (
      nonEmptyText(details.error) ??
      validationMessages(details.errors) ??
      reasonMessages(details.reasons) ??
      nonEmptyText(details.detail) ??
      nonEmptyText(details.title) ??
      fallback
    );
  } catch {
    // The status is still useful when the response is not JSON.
    return fallback;
  }
}

const MAX_ERROR_MESSAGE_LENGTH = 500;

function stripUnpairedSurrogates(value: string): string {
  let result = "";
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = index + 1 < value.length ? value.charCodeAt(index + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        result += value.slice(index, index + 2);
        index++;
      }
    } else if (code < 0xdc00 || code > 0xdfff) {
      result += value.charAt(index);
    }
  }
  return result;
}

function sanitiseMessage(value: string): string {
  const withoutAnsi = value.replace(/(?:\x1B\[|\x9B)[0-9;?]*[ -/]*[@-~]/g, "");
  const cleaned = stripUnpairedSurrogates(withoutAnsi.replace(/[\x00-\x1F\x7F-\x9F]+/g, " ")).trim();
  if (cleaned.length <= MAX_ERROR_MESSAGE_LENGTH) {
    return cleaned;
  }
  let cut = MAX_ERROR_MESSAGE_LENGTH;
  const lastCode = cleaned.charCodeAt(cut - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cut--;
  }
  return `${cleaned.slice(0, cut)}...`;
}

function nonEmptyText(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const cleaned = sanitiseMessage(value);
  return cleaned.length > 0 ? cleaned : undefined;
}

function reasonMessages(reasons: unknown): string | undefined {
  if (!Array.isArray(reasons)) {
    return undefined;
  }
  const messages = reasons
    .filter((value): value is string => typeof value === "string")
    .map((value) => sanitiseMessage(value))
    .filter((value) => value.length > 0);
  return messages.length ? sanitiseMessage(messages.join(", ")) : undefined;
}

/** Flattens ASP.NET validation problem details (`errors: { field: string[] }`) into one message. */
function validationMessages(errors: Record<string, unknown> | undefined): string | undefined {
  if (!errors || typeof errors !== "object" || Array.isArray(errors)) {
    return undefined;
  }
  const messages = Object.values(errors)
    .flatMap((value) => (Array.isArray(value) ? value : [value]))
    .filter((value): value is string => typeof value === "string")
    .map((value) => sanitiseMessage(value))
    .filter((value) => value.length > 0);
  return messages.length ? sanitiseMessage(messages.join(" ")) : undefined;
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
