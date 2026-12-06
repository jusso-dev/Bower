export function formatDate(value: string): string {
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(new Date(value));
}

/** First eight hex characters of a sha256 hash; "default" and missing values stay readable. */
export function shortHash(value: string | null | undefined): string {
  if (!value) {
    return "not reported";
  }
  return value === "default" ? "default" : value.replace("sha256:", "").slice(0, 8);
}

/** Triggers a browser download for a Blob and releases the temporary object URL. */
export function downloadBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  link.click();
  URL.revokeObjectURL(url);
}
