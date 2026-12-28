import { ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useApi } from "../api";
import { CopyButton } from "../components/SourcePlanView";
import { Page, ResourceState } from "../components/ui";
import { useResource } from "../hooks/useResource";
import { shortHash } from "../lib/format";
import { DiffView } from "./PrivacyProfileVersionPanel";

interface PolicyTemplateItem {
  id: string;
  title: string;
  description: string;
  content: string;
}

interface PolicySuppressionForm {
  enabled: boolean;
  keyFields: string[];
  windowSeconds: number;
  allowPerWindow: number;
}

interface PolicyForm {
  id: string;
  name: string;
  version: string;
  owner: string;
  eventCategories: string[];
  eventTypes: string[];
  requiredFields: string[];
  atLeastOne: string[];
  recommendedFields: string[];
  action: string;
  minimumValueScore: number;
  neverSample: boolean;
  suppression: PolicySuppressionForm | null;
}

interface PolicyFormResult {
  form: PolicyForm;
  content: string;
  valid: boolean;
  errors: string[];
  policyHash: string | null;
  diff: {
    beforeHash: string;
    afterHash: string;
    semanticallyIdentical: boolean;
    changes: { change: string; detail: string }[];
  } | null;
  preview: {
    valid: boolean;
    beforeDecision: string;
    afterDecision: string;
    valueScore: number;
    redactedEventJson: string | null;
    findings: { detectorId: string; action: string; path: string }[];
  } | null;
}

const decisionOptions = [
  { value: "accept", label: "Accept: keep and deliver matching events" },
  { value: "redact-and-accept", label: "Redact and accept: require redaction before delivery" },
  { value: "aggregate", label: "Aggregate: summarise floods into window counts" },
  { value: "quarantine", label: "Quarantine: set aside for review instead of delivering" },
  { value: "reject", label: "Reject: drop matching events" }
];

function formatJsonSafely(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw.replace(/^\uFEFF/, "")), null, 2);
  } catch {
    return raw;
  }
}

function parseCsvList(raw: string): string[] {
  return raw
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
}

function parseStrictInteger(raw: string): number {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return Number.NaN;
  }
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : Number.NaN;
}

export function PoliciesPage() {
  const api = useApi();
  const templates = useResource<PolicyTemplateItem[]>("/api/policies/templates");
  const [selectedTemplateId, setSelectedTemplateId] = useState("");
  const [baselineContent, setBaselineContent] = useState("");
  const [form, setForm] = useState<PolicyForm | null>(null);
  const [eventTypesDraft, setEventTypesDraft] = useState("");
  const [keyFieldsDraft, setKeyFieldsDraft] = useState("");
  const [minScoreDraft, setMinScoreDraft] = useState("");
  const [windowSecondsDraft, setWindowSecondsDraft] = useState("");
  const [allowPerWindowDraft, setAllowPerWindowDraft] = useState("");
  const [result, setResult] = useState<PolicyFormResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const refreshInFlight = useRef(false);
  const previewInFlight = useRef(false);
  const templateRevision = useRef(0);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  function syncDrafts(next: PolicyForm) {
    setEventTypesDraft(next.eventTypes.join(", "));
    setMinScoreDraft(String(next.minimumValueScore));
    setKeyFieldsDraft((next.suppression?.keyFields ?? []).join(", "));
    setWindowSecondsDraft(String(next.suppression?.windowSeconds ?? 60));
    setAllowPerWindowDraft(
      String(next.suppression?.allowPerWindow ?? (next.action === "aggregate" ? 0 : 1))
    );
  }

  function updateForm(next: PolicyForm) {
    setForm(next);
    if (error) {
      setError(null);
    }
    if (statusMessage) {
      setStatusMessage(null);
    }
  }

  async function refreshTemplates() {
    if (refreshInFlight.current || templates.loading) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      await templates.revalidate();
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  useEffect(() => {
    const first = templates.data?.[0];
    if (first && !selectedTemplateId) {
      setSelectedTemplateId(first.id);
      setBaselineContent(first.content);
    }
  }, [templates.data, selectedTemplateId]);

  useEffect(() => {
    if (!baselineContent) return;
    let active = true;
    setBusy(true);
    setError(null);
    setStatusMessage(null);
    api<PolicyFormResult>("/api/policies/form", {
      method: "POST",
      body: JSON.stringify({ content: baselineContent, form: null })
    })
      .then((loaded) => {
        if (active) {
          setForm(loaded.form);
          syncDrafts(loaded.form);
          setResult(loaded);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Could not load policy.");
      })
      .finally(() => {
        if (active) setBusy(false);
      });
    return () => {
      active = false;
    };
  }, [api, baselineContent, loadAttempt]);

  async function previewChanges() {
    if (!form || !baselineContent || busy || previewInFlight.current) return;
    if (!form.id.trim() || !form.version.trim() || form.eventTypes.length === 0) {
      setError("Enter a policy ID, version, and at least one event type before checking.");
      setStatusMessage(null);
      return;
    }
    if (
      !Number.isInteger(form.minimumValueScore) ||
      form.minimumValueScore < 0 ||
      form.minimumValueScore > 100
    ) {
      setError("Enter a minimum value score between 0 and 100.");
      setStatusMessage(null);
      return;
    }
    if (form.suppression?.enabled) {
      if (form.suppression.keyFields.length === 0 || form.suppression.keyFields.length > 5) {
        setError("Enter between 1 and 5 group-by fields when flood suppression is enabled.");
        setStatusMessage(null);
        return;
      }
      if (
        !Number.isInteger(form.suppression.windowSeconds) ||
        form.suppression.windowSeconds < 60 ||
        form.suppression.windowSeconds > 3600
      ) {
        setError("Enter a suppression window length between 60 and 3600 seconds.");
        setStatusMessage(null);
        return;
      }
      if (
        !Number.isInteger(form.suppression.allowPerWindow) ||
        form.suppression.allowPerWindow < 0 ||
        form.suppression.allowPerWindow > 1000
      ) {
        setError("Enter an allowed events per window value between 0 and 1000.");
        setStatusMessage(null);
        return;
      }
      if (form.action === "aggregate" && form.suppression.allowPerWindow !== 0) {
        setError("Aggregate policies summarise every event; set allowed events per window to 0.");
        setStatusMessage(null);
        return;
      }
      if (form.action !== "aggregate" && form.suppression.allowPerWindow < 1) {
        setError("Enter an allowed events per window value between 1 and 1000 when flood suppression is enabled.");
        setStatusMessage(null);
        return;
      }
    }
    const requestRevision = templateRevision.current;
    previewInFlight.current = true;
    setBusy(true);
    setError(null);
    setStatusMessage(null);
    try {
      const next = await api<PolicyFormResult>("/api/policies/form", {
        method: "POST",
        body: JSON.stringify({ content: baselineContent, form })
      });
      if (!mounted.current || requestRevision !== templateRevision.current) {
        return;
      }
      setResult(next);
      if (next.valid) {
        setForm(next.form);
        syncDrafts(next.form);
        const changeCount = next.diff?.changes.length ?? 0;
        setStatusMessage(
          changeCount === 0
            ? "Policy preview updated. No semantic changes yet."
            : `Policy preview updated with ${changeCount} semantic ${changeCount === 1 ? "change" : "changes"}.`
        );
      }
    } catch (err) {
      if (mounted.current && requestRevision === templateRevision.current) {
        setError(err instanceof Error ? err.message : "Policy check failed.");
      }
    } finally {
      previewInFlight.current = false;
      if (mounted.current && requestRevision === templateRevision.current) {
        setBusy(false);
      }
    }
  }

  function updateAction(action: string) {
    if (!form) return;
    const isAggregate = action === "aggregate";
    const nextSuppression = isAggregate
      ? {
          enabled: true,
          keyFields: form.suppression?.keyFields.length
            ? form.suppression.keyFields
            : ["application.name", "eventType", "source.ipAddress"],
          windowSeconds:
            form.suppression && Number.isInteger(form.suppression.windowSeconds) && form.suppression.windowSeconds > 0
              ? form.suppression.windowSeconds
              : 60,
          allowPerWindow: 0
        }
      : form.suppression?.enabled
        ? {
            ...form.suppression,
            allowPerWindow:
              Number.isInteger(form.suppression.allowPerWindow) && form.suppression.allowPerWindow > 0
                ? form.suppression.allowPerWindow
                : 1
          }
        : form.suppression;
    const nextForm: PolicyForm = {
      ...form,
      action,
      neverSample: isAggregate ? false : form.neverSample,
      suppression: nextSuppression
    };
    updateForm(nextForm);
    if (nextSuppression?.enabled) {
      if (!form.suppression?.keyFields.length) {
        setKeyFieldsDraft(nextSuppression.keyFields.join(", "));
      }
      if (!form.suppression?.enabled) {
        setWindowSecondsDraft(String(nextSuppression.windowSeconds));
      }
      setAllowPerWindowDraft(String(nextSuppression.allowPerWindow));
    }
  }

  return (
    <Page
      title="Policy editor"
      description="Edit telemetry policy decisions and flood suppression rules with plain-language controls, redacted sample previews, and population diffs."
    >
      <div className="fleet-updated">
        <p>Policy templates and guided preview</p>
        <button
          className="button button--secondary"
          type="button"
          disabled={refreshing || templates.loading}
          onClick={() => void refreshTemplates()}
        >
          {refreshing ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      {templates.refreshError && templates.data && (
        <div className="alert" role="status">
          <strong>Policy templates may be out of date.</strong>{" "}
          <span>Could not refresh ({templates.refreshError}). Showing the last loaded snapshot.</span>
        </div>
      )}
      {error && (
        <div id="policy-editor-error" className="alert alert--danger" role="alert">
          {error}
        </div>
      )}
      {statusMessage && (
        <div className="alert alert--positive" role="status">
          {statusMessage}
        </div>
      )}

      <ResourceState loading={templates.loading} error={templates.error} data={templates.data} onRetry={() => void templates.reload()}>
        {(items) => (
          <section className="sheet" aria-labelledby="policy-editor-heading">
            <div className="section-heading">
              <h2 id="policy-editor-heading">
                <ShieldCheck aria-hidden="true" /> Guided policy decision &amp; suppression editor
              </h2>
              <span>Validated with the collector&apos;s PolicyLoader</span>
            </div>
            <div className="sheet-body">
              <label htmlFor="policy-template-select">Start from policy template</label>
              <select
                id="policy-template-select"
                value={selectedTemplateId}
                disabled={busy}
                onChange={(event) => {
                  const chosen = items.find((item) => item.id === event.target.value);
                  if (chosen && chosen.id !== selectedTemplateId) {
                    templateRevision.current += 1;
                    setSelectedTemplateId(chosen.id);
                    setBaselineContent(chosen.content);
                    setForm(null);
                    setEventTypesDraft("");
                    setKeyFieldsDraft("");
                    setMinScoreDraft("");
                    setWindowSecondsDraft("");
                    setAllowPerWindowDraft("");
                    setResult(null);
                    setError(null);
                    setStatusMessage(null);
                  }
                }}
              >
                {selectedTemplateId && !items.some((item) => item.id === selectedTemplateId) && (
                  <option value={selectedTemplateId}>{selectedTemplateId} (unavailable)</option>
                )}
                {items.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.title}
                  </option>
                ))}
              </select>

              {!form && error && baselineContent && (
                <div className="button-row section-gap">
                  <button
                    className="button button--secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => setLoadAttempt((attempt) => attempt + 1)}
                  >
                    Retry loading template
                  </button>
                </div>
              )}

              {form && (
                <form
                  className="parser-form section-gap"
                  onSubmit={(event) => {
                    event.preventDefault();
                    void previewChanges();
                  }}
                >
                  <label htmlFor="policy-id">Policy ID</label>
                  <input
                    id="policy-id"
                    type="text"
                    required
                    disabled={busy}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? "policy-editor-error" : undefined}
                    value={form.id}
                    onChange={(event) => updateForm({ ...form, id: event.target.value })}
                  />

                  <label htmlFor="policy-version">Version</label>
                  <input
                    id="policy-version"
                    type="text"
                    required
                    disabled={busy}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? "policy-editor-error" : undefined}
                    value={form.version}
                    onChange={(event) => updateForm({ ...form, version: event.target.value })}
                  />

                  <label htmlFor="policy-event-types">Event types (comma-separated)</label>
                  <input
                    id="policy-event-types"
                    type="text"
                    required
                    disabled={busy}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? "policy-editor-error" : undefined}
                    value={eventTypesDraft}
                    onChange={(event) => {
                      const raw = event.target.value;
                      setEventTypesDraft(raw);
                      updateForm({
                        ...form,
                        eventTypes: parseCsvList(raw)
                      });
                    }}
                  />

                  <label htmlFor="policy-action">Decision action</label>
                  <select
                    id="policy-action"
                    disabled={busy}
                    value={form.action}
                    onChange={(event) => updateAction(event.target.value)}
                  >
                    {decisionOptions.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>

                  <label htmlFor="policy-min-score">Minimum value score (0–100)</label>
                  <input
                    id="policy-min-score"
                    type="number"
                    min={0}
                    max={100}
                    disabled={busy}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? "policy-editor-error" : undefined}
                    value={minScoreDraft}
                    onChange={(event) => {
                      const raw = event.target.value;
                      setMinScoreDraft(raw);
                      updateForm({
                        ...form,
                        minimumValueScore: parseStrictInteger(raw)
                      });
                    }}
                  />

                  <label>
                    <input
                      type="checkbox"
                      disabled={busy}
                      checked={form.suppression?.enabled ?? false}
                      onChange={(event) => {
                        const enabled = event.target.checked;
                        const nextKeyFields = form.suppression?.keyFields.length
                          ? form.suppression.keyFields
                          : ["application.name", "eventType", "source.ipAddress"];
                        const nextWindowSeconds =
                          form.suppression &&
                          Number.isInteger(form.suppression.windowSeconds) &&
                          form.suppression.windowSeconds > 0
                            ? form.suppression.windowSeconds
                            : 60;
                        const nextAllowPerWindow =
                          form.action === "aggregate"
                            ? 0
                            : form.suppression &&
                                Number.isInteger(form.suppression.allowPerWindow) &&
                                form.suppression.allowPerWindow > 0
                              ? form.suppression.allowPerWindow
                              : 1;
                        updateForm({
                          ...form,
                          neverSample: enabled ? false : form.neverSample,
                          suppression: {
                            enabled,
                            keyFields: nextKeyFields,
                            windowSeconds: nextWindowSeconds,
                            allowPerWindow: nextAllowPerWindow
                          }
                        });
                        if (enabled) {
                          setKeyFieldsDraft(nextKeyFields.join(", "));
                          setWindowSecondsDraft(String(nextWindowSeconds));
                          setAllowPerWindowDraft(String(nextAllowPerWindow));
                        }
                      }}
                    />{" "}
                    Enable flood suppression / aggregation window
                  </label>

                  {form.suppression?.enabled && (
                    <fieldset className="privacy-field-rule" disabled={busy}>
                      <legend>Suppression &amp; aggregation window</legend>
                      <label htmlFor="policy-key-fields">Group by fields (comma-separated, max 5)</label>
                      <input
                        id="policy-key-fields"
                        type="text"
                        aria-invalid={error ? true : undefined}
                        aria-describedby={error ? "policy-editor-error" : undefined}
                        value={keyFieldsDraft}
                        onChange={(event) => {
                          const raw = event.target.value;
                          setKeyFieldsDraft(raw);
                          updateForm({
                            ...form,
                            suppression: {
                              ...form.suppression!,
                              keyFields: parseCsvList(raw)
                            }
                          });
                        }}
                      />
                      <label htmlFor="policy-window-seconds">Window length (seconds, 60–3600)</label>
                      <input
                        id="policy-window-seconds"
                        type="number"
                        min={60}
                        max={3600}
                        aria-invalid={error ? true : undefined}
                        aria-describedby={error ? "policy-editor-error" : undefined}
                        value={windowSecondsDraft}
                        onChange={(event) => {
                          const raw = event.target.value;
                          setWindowSecondsDraft(raw);
                          updateForm({
                            ...form,
                            suppression: {
                              ...form.suppression!,
                              windowSeconds: parseStrictInteger(raw)
                            }
                          });
                        }}
                      />
                      <label htmlFor="policy-allow-per-window">
                        Allow individual events per window (0 = summary only)
                      </label>
                      <input
                        id="policy-allow-per-window"
                        type="number"
                        min={form.action === "aggregate" ? 0 : 1}
                        max={form.action === "aggregate" ? 0 : 1000}
                        aria-invalid={error ? true : undefined}
                        aria-describedby={error ? "policy-editor-error" : undefined}
                        value={allowPerWindowDraft}
                        onChange={(event) => {
                          const raw = event.target.value;
                          setAllowPerWindowDraft(raw);
                          updateForm({
                            ...form,
                            suppression: {
                              ...form.suppression!,
                              allowPerWindow: parseStrictInteger(raw)
                            }
                          });
                        }}
                      />
                    </fieldset>
                  )}

                  <div className="button-row">
                    <button className="button button--primary" type="submit" disabled={busy}>
                      {busy ? "Checking…" : "Preview & diff"}
                    </button>
                  </div>
                </form>
              )}

              {result && (
                <section className="section-gap" aria-label="Policy preview and diff">
                  {!result.valid && (
                    <div className="alert alert--danger" role="alert">
                      {result.errors.join(" ")}
                    </div>
                  )}

                  {result.preview && (
                    <div className="sheet-body">
                      <h3>Sample preview (post-redaction only)</h3>
                      <p>
                        Before decision: <code>{result.preview.beforeDecision}</code> → After decision:{" "}
                        <code>{result.preview.afterDecision}</code> (value score{" "}
                        {Number.isFinite(result.preview.valueScore) ? result.preview.valueScore : 0}).
                      </p>
                      {result.preview.redactedEventJson && (
                        <pre className="code-block" tabIndex={0} aria-label="Redacted sample event">
                          {formatJsonSafely(result.preview.redactedEventJson)}
                        </pre>
                      )}
                    </div>
                  )}

                  {result.diff && (
                    <div className="sheet-body section-gap">
                      <h3>Population diff</h3>
                      <p>
                        Hash: <code title={result.diff.beforeHash}>{shortHash(result.diff.beforeHash)}</code> →{" "}
                        <code title={result.diff.afterHash}>{shortHash(result.diff.afterHash)}</code>{" "}
                        {result.diff.semanticallyIdentical && "(identical semantics)"}
                      </p>
                      {result.diff.changes.length === 0 ? (
                        <p>No semantic policy changes yet.</p>
                      ) : (
                        <ul>
                          {result.diff.changes.map((entry, idx) => (
                            <li key={idx}>
                              <strong>{entry.change}:</strong> {entry.detail}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  <div className="section-gap">
                    <h3>Generated YAML diff</h3>
                    <DiffView previous={baselineContent} next={result.content} />
                    <details className="section-gap">
                      <summary>Generated TelemetryPolicy YAML</summary>
                      <pre className="code-block" tabIndex={0}>
                        {result.content}
                      </pre>
                      <CopyButton label="Copy policy YAML" text={result.content} />
                    </details>
                  </div>
                </section>
              )}
            </div>
          </section>
        )}
      </ResourceState>
    </Page>
  );
}
