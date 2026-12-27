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

/** First eight hex characters of a sha256 hash; "default" and missing values stay readable. */
export function shortHash(value: string | null | undefined): string {
  const trimmed = typeof value === "string" ? value.replace(/[\x00-\x1F\x7F]+/g, "").trim() : "";
  if (!trimmed) {
    return "not reported";
  }
  return trimmed === "default" ? "default" : trimmed.replace(/^sha256:/i, "").slice(0, 8);
}

/** Strips path separators and control characters from download file names. */
export function sanitiseFileName(fileName: string): string {
  const cleaned = (typeof fileName === "string" ? fileName : "")
    .replace(/[\x00-\x1F\x7F/\\]+/g, "_")
    .replace(/^\.+/, "")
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
