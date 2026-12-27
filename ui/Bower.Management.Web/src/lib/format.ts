export function formatDate(value: string): string {
  if (typeof value !== "string" || !value.trim()) {
    return "not reported";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(date);
}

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

function safeSlice(value: string, maxUnits: number): string {
  if (value.length <= maxUnits) {
    return value;
  }
  let end = maxUnits;
  const last = value.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) {
    end--;
  }
  return value.slice(0, end);
}

/** First eight hex characters of a sha256 hash; "default" and missing values stay readable. */
export function shortHash(value: string | null | undefined): string {
  const trimmed =
    typeof value === "string"
      ? stripUnpairedSurrogates(value.replace(/[\x00-\x1F\x7F-\x9F]+/g, "")).trim()
      : "";
  if (!trimmed) {
    return "not reported";
  }
  return trimmed === "default" ? "default" : safeSlice(trimmed.replace(/^sha256:/i, ""), 8);
}

/** Strips path separators, Windows-reserved characters and control characters from download file names. */
export function sanitiseFileName(fileName: string): string {
  const cleaned = stripUnpairedSurrogates(typeof fileName === "string" ? fileName : "")
    .replace(/[\x00-\x1F\x7F-\x9F/\\<>:"|?*]+/g, "_")
    .replace(/^\.+/, "")
    .replace(/[. ]+$/, "")
    .trim();
  return cleaned || "download";
}

/** Triggers a browser download for a Blob and releases the temporary object URL. */
export function downloadBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = sanitiseFileName(fileName);
    link.click();
  } finally {
    URL.revokeObjectURL(url);
  }
}
