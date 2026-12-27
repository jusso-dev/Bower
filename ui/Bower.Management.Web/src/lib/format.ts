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
  const trimmed = typeof value === "string" ? value.trim() : "";
  if (!trimmed) {
    return "not reported";
  }
  return trimmed === "default" ? "default" : trimmed.replace("sha256:", "").slice(0, 8);
}

/** Triggers a browser download for a Blob and releases the temporary object URL. */
export function downloadBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = fileName;
    link.click();
  } finally {
    URL.revokeObjectURL(url);
  }
}
