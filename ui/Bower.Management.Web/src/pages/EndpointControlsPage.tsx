import { KeyRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useApi } from "../api";
import { CopyButton, Page, ResourceState } from "../components/ui";
import { useAccess } from "../hooks/useAccess";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type {
  CollectorEndpointConfigEnvPreview,
  CollectorEndpointConfigRecord,
  FleetBulkActionResult,
  ProducerScopeOnboardingKit,
  ProducerScopeRecord
} from "../types";

type ControlTab = "scopes" | "configs" | "bulk";

const BULK_COMMANDS = [
  { value: "pause-intake", label: "Pause intake (admin)", adminOnly: true },
  { value: "resume-intake", label: "Resume intake (admin)", adminOnly: true },
  { value: "drain-queue", label: "Drain queue (admin)", adminOnly: true },
  { value: "replay-dead-letters", label: "Replay dead letters (admin)", adminOnly: true },
  { value: "run-canary", label: "Run canary", adminOnly: false },
  { value: "fetch-bundle", label: "Fetch privacy bundle", adminOnly: false },
  { value: "reload", label: "Reload collector (admin)", adminOnly: true },
  { value: "rotate-credential", label: "Rotate credential (admin)", adminOnly: true }
];

export function EndpointControlsPage() {
  const api = useApi();
  const access = useAccess();
  const { canOperate, canApprove, canAdminister } = access;
  const isViewerOnly = Boolean(access.data && !canOperate);
  const isNonAdmin = Boolean(access.data && !canAdminister);
  const availableBulkCommands = canAdminister
    ? BULK_COMMANDS
    : BULK_COMMANDS.filter((cmd) => !cmd.adminOnly);
  const [tab, setTab] = useState<ControlTab>("scopes");
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scopeDecisionReason, setScopeDecisionReason] = useState("");
  const [cfgDecisionReason, setCfgDecisionReason] = useState("");

  const scopes = useResource<ProducerScopeRecord[]>("/api/producer-scopes");
  const configs = useResource<CollectorEndpointConfigRecord[]>("/api/endpoint-configs");

  // Producer scope request form
  const [scopeEnv, setScopeEnv] = useState("production");
  const [scopeProducer, setScopeProducer] = useState("default");
  const [scopeApp, setScopeApp] = useState("");
  const [scopeAppEnv, setScopeAppEnv] = useState("production");
  const [scopeCollectorId, setScopeCollectorId] = useState("");
  const [scopeReason, setScopeReason] = useState("");
  const [onboarding, setOnboarding] = useState<ProducerScopeOnboardingKit | null>(null);

  // Endpoint config request form
  const [cfgEnv, setCfgEnv] = useState("production");
  const [cfgCollectorId, setCfgCollectorId] = useState("");
  const [cfgOutput, setCfgOutput] = useState("ama-syslog");
  const [cfgFacility, setCfgFacility] = useState("local4");
  const [cfgMaxBytes, setCfgMaxBytes] = useState("7680");
  const [cfgRate, setCfgRate] = useState("600");
  const [cfgPaused, setCfgPaused] = useState(false);
  const [cfgReason, setCfgReason] = useState("");
  const [envPreview, setEnvPreview] = useState<CollectorEndpointConfigEnvPreview | null>(null);

  // Fleet bulk actions
  const [bulkEnv, setBulkEnv] = useState("production");
  const [bulkCommand, setBulkCommand] = useState("pause-intake");
  const effectiveBulkCommand = availableBulkCommands.some((cmd) => cmd.value === bulkCommand)
    ? bulkCommand
    : (availableBulkCommands[0]?.value ?? "run-canary");
  const [bulkPolicyHash, setBulkPolicyHash] = useState("");
  const [bulkProfileVersionId, setBulkProfileVersionId] = useState("");
  const [bulkMaxCollectors, setBulkMaxCollectors] = useState("100");
  const [bulkReason, setBulkReason] = useState("");
  const [bulkResult, setBulkResult] = useState<FleetBulkActionResult | null>(null);
  const refreshInFlight = useRef(false);
  const actionInFlight = useRef(false);
  const mounted = useRef(true);
  const tabRefs = useRef<Partial<Record<ControlTab, HTMLButtonElement | null>>>({});

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  function selectTab(next: ControlTab, focusTab = false) {
    if (next !== tab) {
      setTab(next);
      setMessage(null);
      setError(null);
    }
    if (focusTab) {
      tabRefs.current[next]?.focus();
    }
  }

  async function refreshAll() {
    if (refreshInFlight.current || scopes.loading || configs.loading) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      await Promise.all([scopes.revalidate(), configs.revalidate()]);
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  function parseIntegerInRange(raw: string, min: number, max: number): number | null {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      return null;
    }
    const parsed = Number(trimmed);
    if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
      return null;
    }
    return parsed;
  }

  function showValidationError(text: string) {
    setMessage(null);
    setError(text);
  }

  function clearErrorIfPresent() {
    if (error) {
      setError(null);
    }
  }

  async function runAction(action: () => Promise<void>, successText: string) {
    if (actionInFlight.current) {
      return;
    }
    actionInFlight.current = true;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      await action();
      if (mounted.current) {
        setMessage(successText);
      }
    } catch (err) {
      if (mounted.current) {
        setError(err instanceof Error ? err.message : "Action failed.");
      }
    } finally {
      actionInFlight.current = false;
      if (mounted.current) {
        setBusy(false);
      }
    }
  }

  return (
    <Page
      title="Endpoint controls"
      description="Manage signed producer scopes, collector AMA/output settings, and fleet bulk operations."
    >
      <div className="fleet-updated">
        <p>Managed scopes, collector configs and fleet operations</p>
        <button
          className="button button--secondary"
          type="button"
          disabled={refreshing || scopes.loading || configs.loading}
          onClick={() => void refreshAll()}
        >
          {refreshing ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      {access.error && (
        <div className="alert alert--danger" role="alert">
          Could not check your permissions. Operator, approval and administrator actions are unavailable until this check succeeds.
          <button className="button button--secondary" type="button" onClick={() => void access.reload()}>
            Retry permission check
          </button>
        </div>
      )}
      {((scopes.refreshError && scopes.data) || (configs.refreshError && configs.data)) && (
        <div className="alert" role="status">
          Could not refresh endpoint controls. Showing what was last loaded.
        </div>
      )}
      <div className="button-row" role="tablist" aria-label="Control sections">
        {(
          [
            ["scopes", "Producer scopes & onboarding"],
            ["configs", "Collector endpoint & AMA config"],
            ["bulk", "Fleet bulk actions"]
          ] as const
        ).map(([id, label], index, allTabs) => (
          <button
            key={id}
            ref={(element) => {
              tabRefs.current[id] = element;
            }}
            id={`endpoint-tab-${id}`}
            role="tab"
            tabIndex={tab === id ? 0 : -1}
            aria-selected={tab === id}
            aria-controls={`endpoint-panel-${id}`}
            type="button"
            className={`button ${tab === id ? "button--primary" : "button--secondary"}`}
            onClick={() => selectTab(id)}
            onKeyDown={(event) => {
              let nextIndex: number | null = null;
              if (event.key === "ArrowRight") {
                nextIndex = (index + 1) % allTabs.length;
              } else if (event.key === "ArrowLeft") {
                nextIndex = (index - 1 + allTabs.length) % allTabs.length;
              } else if (event.key === "Home") {
                nextIndex = 0;
              } else if (event.key === "End") {
                nextIndex = allTabs.length - 1;
              }
              if (nextIndex !== null) {
                event.preventDefault();
                selectTab(allTabs[nextIndex]![0], true);
              }
            }}
          >
            {label}
          </button>
        ))}
      </div>

      {message && (
        <div className="alert section-gap" role="status">
          {message}
        </div>
      )}
      {error && (
        <div id="endpoint-controls-error" className="alert alert--danger section-gap" role="alert">
          {error}
        </div>
      )}

      {tab === "scopes" && (
        <section
          id="endpoint-panel-scopes"
          role="tabpanel"
          aria-labelledby="endpoint-tab-scopes"
          className="sheet sheet-body section-gap"
        >
          <h2>Request producer scope (dev-team app onboarding)</h2>
          <p>
            Propose an exact application identity tuple. A second reviewer with Approver or
            Administrator role must approve before collectors pull the signed scope list.
          </p>
          {canOperate ? (
          <form
            className="parser-form"
            onSubmit={(event) => {
              event.preventDefault();
              if (actionInFlight.current) {
                return;
              }
              const env = scopeEnv.trim();
              const producer = scopeProducer.trim();
              const app = scopeApp.trim();
              const appEnv = scopeAppEnv.trim();
              const reason = scopeReason.trim();
              if (!env || !producer || !app || !appEnv || !reason) {
                showValidationError("Complete all required producer scope fields and enter a reason.");
                return;
              }
              void runAction(async () => {
                await api("/api/producer-scopes", {
                  method: "POST",
                  body: JSON.stringify({
                    environment: env,
                    producer,
                    applicationName: app,
                    applicationEnvironment: appEnv,
                    collectorId: scopeCollectorId.trim() || null,
                    reason
                  })
                });
                if (!mounted.current) {
                  return;
                }
                setScopeApp("");
                setScopeReason("");
                await scopes.revalidate();
              }, "Producer scope request submitted for approval.");
            }}
          >
            <label>
              Target environment
              <input value={scopeEnv} disabled={busy} onChange={(e) => { setScopeEnv(e.target.value); clearErrorIfPresent(); }} required />
            </label>
            <label>
              Producer ID
              <input value={scopeProducer} disabled={busy} onChange={(e) => { setScopeProducer(e.target.value); clearErrorIfPresent(); }} required />
            </label>
            <label>
              Application name
              <input
                value={scopeApp}
                disabled={busy}
                onChange={(e) => { setScopeApp(e.target.value); clearErrorIfPresent(); }}
                placeholder="checkout-api"
                required
              />
            </label>
            <label>
              Application environment
              <input value={scopeAppEnv} disabled={busy} onChange={(e) => { setScopeAppEnv(e.target.value); clearErrorIfPresent(); }} required />
            </label>
            <label>
              Collector ID (optional; blank = whole environment)
              <input
                value={scopeCollectorId}
                disabled={busy}
                onChange={(e) => { setScopeCollectorId(e.target.value); clearErrorIfPresent(); }}
                placeholder="edge-prod-01"
              />
            </label>
            <label>
              Reason
              <input
                value={scopeReason}
                maxLength={500}
                disabled={busy}
                onChange={(e) => { setScopeReason(e.target.value); clearErrorIfPresent(); }}
                placeholder="Onboard checkout-api to OWASP ASVS pack"
                required
              />
            </label>
            <button className="button button--primary" type="submit" disabled={busy}>
              {busy ? "Submitting…" : "Request scope"}
            </button>
          </form>
          ) : access.loading ? (
            <p className="home-card__note" role="status">
              Checking your permissions…
            </p>
          ) : isViewerOnly ? (
            <div className="permission-note">
              <KeyRound aria-hidden="true" />
              <p>
                Viewing only. An Entra assignment for <code>Bower.Operator</code> or higher is
                required to request a producer scope.
              </p>
            </div>
          ) : null}

          <h3 className="section-gap">Scope requests & active grants</h3>
          {(canApprove || canAdminister) && (
            <div className="parser-form">
              <label>
                Decision reason (required for approve, reject, or revoke)
                <input
                  value={scopeDecisionReason}
                  disabled={busy}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "endpoint-controls-error" : undefined}
                  onChange={(e) => { setScopeDecisionReason(e.target.value); clearErrorIfPresent(); }}
                  placeholder="Reviewed ticket / change reference"
                  maxLength={500}
                />
              </label>
            </div>
          )}
          <ResourceState loading={scopes.loading} error={scopes.error} data={scopes.data} onRetry={() => void scopes.reload()}>
            {(items) =>
              items.length === 0 ? (
                <p>No managed producer scopes yet.</p>
              ) : (
                <div className="responsive-table">
                <table>
                  <thead>
                    <tr>
                      <th>Scope</th>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Requested</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((item) => (
                      <tr key={item.id}>
                        <td data-label="Scope">
                          <strong>{item.applicationName}</strong> ({item.applicationEnvironment})
                          <br />
                          <small>producer: {item.producer}</small>
                        </td>
                        <td data-label="Target">{item.collectorId ?? `All in ${item.environment}`}</td>
                        <td data-label="Status">{item.status}</td>
                        <td data-label="Requested">
                          {item.authorName} · {formatDate(item.createdAt)}
                        </td>
                        <td data-label="Actions" className="button-row">
                          {item.status === "Pending" && canApprove && (
                            <>
                                <button
                                  className="button button--primary"
                                  type="button"
                                  disabled={busy}
                                  onClick={() => {
                                    if (actionInFlight.current) {
                                      return;
                                    }
                                    const reason = scopeDecisionReason.trim();
                                    if (!reason) {
                                      showValidationError("Enter a decision reason before approving.");
                                      return;
                                    }
                                    void runAction(async () => {
                                      await api(`/api/producer-scopes/${encodeURIComponent(item.id)}/approve`, {
                                        method: "POST",
                                        body: JSON.stringify({ reason })
                                      });
                                      if (!mounted.current) {
                                        return;
                                      }
                                      setScopeDecisionReason("");
                                      await scopes.revalidate();
                                    }, `Approved scope for ${item.applicationName}.`);
                                  }}
                                >
                                  Approve
                                </button>
                                <button
                                  className="button button--secondary"
                                  type="button"
                                  disabled={busy}
                                  onClick={() => {
                                    if (actionInFlight.current) {
                                      return;
                                    }
                                    const reason = scopeDecisionReason.trim();
                                    if (!reason) {
                                      showValidationError("Enter a decision reason before rejecting.");
                                      return;
                                    }
                                    void runAction(async () => {
                                      await api(`/api/producer-scopes/${encodeURIComponent(item.id)}/reject`, {
                                        method: "POST",
                                        body: JSON.stringify({ reason })
                                      });
                                      if (!mounted.current) {
                                        return;
                                      }
                                      setScopeDecisionReason("");
                                      await scopes.revalidate();
                                    }, `Rejected scope for ${item.applicationName}.`);
                                  }}
                                >
                                  Reject
                                </button>
                              </>
                            )}
                            {item.status === "Approved" && canAdminister && (
                              <button
                                className="button button--secondary"
                                type="button"
                                disabled={busy}
                                onClick={() => {
                                  if (actionInFlight.current) {
                                    return;
                                  }
                                  const reason = scopeDecisionReason.trim();
                                  if (!reason) {
                                    showValidationError("Enter a decision reason before revoking.");
                                    return;
                                  }
                                  void runAction(async () => {
                                    await api(`/api/producer-scopes/${encodeURIComponent(item.id)}/revoke`, {
                                      method: "POST",
                                      body: JSON.stringify({ reason })
                                    });
                                    if (!mounted.current) {
                                      return;
                                    }
                                    setScopeDecisionReason("");
                                    await scopes.revalidate();
                                  }, `Revoked scope for ${item.applicationName}.`);
                                }}
                              >
                                Revoke
                              </button>
                            )}
                            <button
                              className="button button--secondary"
                              type="button"
                              disabled={busy}
                              onClick={() =>
                                void runAction(async () => {
                                  const kit = await api<ProducerScopeOnboardingKit>(
                                    `/api/producer-scopes/${encodeURIComponent(item.id)}/onboarding`
                                  );
                                  if (!mounted.current) {
                                    return;
                                  }
                                  setOnboarding(kit);
                                }, `Loaded dev onboarding kit for ${item.applicationName}.`)
                              }
                            >
                              Dev kit
                            </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                </div>
              )
            }
          </ResourceState>

          {onboarding && (
            <div className="sheet sheet-body section-gap">
              <div className="section-heading">
                <h3>
                  Developer onboarding kit: {onboarding.applicationName} ({onboarding.applicationEnvironment})
                </h3>
                <button
                  className="button button--secondary"
                  type="button"
                  onClick={() => setOnboarding(null)}
                >
                  Close kit
                </button>
              </div>
              <p>
                <strong>Target:</strong> {onboarding.collectorHint} · <strong>Pack:</strong> {onboarding.packId}
              </p>
              <div className="subsection-heading">
                <h4>
                  .NET (<code>Bower.Sdk</code>)
                </h4>
                <CopyButton text={onboarding.dotNetSnippet} label="Copy .NET snippet" />
              </div>
              <pre className="code-block" tabIndex={0}>
                {onboarding.dotNetSnippet}
              </pre>
              <div className="subsection-heading">
                <h4>
                  Smoke test (<code>curl</code>)
                </h4>
                <CopyButton text={onboarding.curlSnippet} label="Copy curl smoke test" />
              </div>
              <pre className="code-block" tabIndex={0}>
                {onboarding.curlSnippet}
              </pre>
              <div className="subsection-heading">
                <h4>Producer scope JSON</h4>
                <CopyButton text={onboarding.producerScopeJson} label="Copy scope JSON" />
              </div>
              <pre className="code-block" tabIndex={0}>
                {onboarding.producerScopeJson}
              </pre>
            </div>
          )}
        </section>
      )}

      {tab === "configs" && (
        <section
          id="endpoint-panel-configs"
          role="tabpanel"
          aria-labelledby="endpoint-tab-configs"
          className="sheet sheet-body section-gap"
        >
          <h2>Propose collector endpoint & AMA output configuration</h2>
          {canOperate ? (
          <form
            className="parser-form"
            onSubmit={(event) => {
              event.preventDefault();
              if (actionInFlight.current) {
                return;
              }
              const env = cfgEnv.trim();
              const reason = cfgReason.trim();
              if (!env || !reason) {
                showValidationError("Enter an environment and a reason before proposing configuration.");
                return;
              }
              const parsedRate = parseIntegerInRange(cfgRate, 1, 100000);
              if (parsedRate === null) {
                showValidationError("Ingest rate per minute must be a whole number between 1 and 100000.");
                return;
              }
              const parsedMaxBytes =
                cfgOutput === "ama-syslog" ? parseIntegerInRange(cfgMaxBytes, 1024, 65507) : null;
              if (cfgOutput === "ama-syslog" && parsedMaxBytes === null) {
                showValidationError("AMA syslog max bytes must be a whole number between 1024 and 65507.");
                return;
              }
              void runAction(async () => {
                await api("/api/endpoint-configs", {
                  method: "POST",
                  body: JSON.stringify({
                    environment: env,
                    collectorId: cfgCollectorId.trim() || null,
                    outputMode: cfgOutput,
                    amaSyslogFacility: cfgOutput === "ama-syslog" ? cfgFacility : null,
                    amaSyslogMaxBytes: parsedMaxBytes,
                    ingestRatePerMinute: parsedRate,
                    intakePaused: cfgPaused,
                    reason
                  })
                });
                if (!mounted.current) {
                  return;
                }
                setCfgReason("");
                await configs.revalidate();
              }, "Endpoint configuration submitted for four-eyes approval.");
            }}
          >
            <label>
              Environment
              <input value={cfgEnv} disabled={busy} onChange={(e) => { setCfgEnv(e.target.value); clearErrorIfPresent(); }} required />
            </label>
            <label>
              Collector ID (optional)
              <input
                value={cfgCollectorId}
                disabled={busy}
                onChange={(e) => { setCfgCollectorId(e.target.value); clearErrorIfPresent(); }}
                placeholder="Leave blank for environment default"
              />
            </label>
            <label>
              Output mode
              <select value={cfgOutput} disabled={busy} onChange={(e) => { setCfgOutput(e.target.value); clearErrorIfPresent(); }}>
                <option value="ama-syslog">ama-syslog (Linux AMA via /dev/log)</option>
                <option value="ama-spool">ama-spool (AMA custom log spool)</option>
                <option value="azure-logs-ingestion">azure-logs-ingestion (Direct DCE/DCR)</option>
                <option value="relay">relay (mTLS relay upstream)</option>
                <option value="http">http (Splunk HEC / NDJSON)</option>
                <option value="s3">s3 (Amazon S3 NDJSON)</option>
              </select>
            </label>
            {cfgOutput === "ama-syslog" && (
              <>
                <label>
                  AMA syslog facility
                  <select value={cfgFacility} disabled={busy} onChange={(e) => { setCfgFacility(e.target.value); clearErrorIfPresent(); }}>
                    {["local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"].map((f) => (
                      <option key={f} value={f}>
                        {f}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  AMA syslog max bytes
                  <input
                    type="number"
                    min={1024}
                    max={65507}
                    disabled={busy}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? "endpoint-controls-error" : undefined}
                    value={cfgMaxBytes}
                    onChange={(e) => { setCfgMaxBytes(e.target.value); clearErrorIfPresent(); }}
                  />
                </label>
              </>
            )}
            <label>
              Ingest rate / minute
              <input
                type="number"
                min={1}
                max={100000}
                disabled={busy}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "endpoint-controls-error" : undefined}
                value={cfgRate}
                onChange={(e) => { setCfgRate(e.target.value); clearErrorIfPresent(); }}
              />
            </label>
            <label>
              <input
                type="checkbox"
                disabled={busy}
                checked={cfgPaused}
                onChange={(e) => { setCfgPaused(e.target.checked); clearErrorIfPresent(); }}
              />{" "}
              Pause HTTP intake on target collectors
            </label>
            <label>
              Reason
              <input
                value={cfgReason}
                maxLength={500}
                disabled={busy}
                onChange={(e) => { setCfgReason(e.target.value); clearErrorIfPresent(); }}
                placeholder="Standardise production AMA syslog local4"
                required
              />
            </label>
            <button className="button button--primary" type="submit" disabled={busy}>
              {busy ? "Submitting…" : "Propose config"}
            </button>
          </form>
          ) : access.loading ? (
            <p className="home-card__note" role="status">
              Checking your permissions…
            </p>
          ) : isViewerOnly ? (
            <div className="permission-note">
              <KeyRound aria-hidden="true" />
              <p>
                Viewing only. An Entra assignment for <code>Bower.Operator</code> or higher is
                required to propose collector endpoint configuration.
              </p>
            </div>
          ) : null}

          <h3 className="section-gap">Endpoint configuration history</h3>
          {canApprove && (
            <div className="parser-form">
              <label>
                Config decision reason (required for approve or reject)
                <input
                  value={cfgDecisionReason}
                  disabled={busy}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "endpoint-controls-error" : undefined}
                  onChange={(e) => { setCfgDecisionReason(e.target.value); clearErrorIfPresent(); }}
                  placeholder="Reviewed ticket / change reference"
                  maxLength={500}
                />
              </label>
            </div>
          )}
          <ResourceState loading={configs.loading} error={configs.error} data={configs.data} onRetry={() => void configs.reload()}>
            {(items) =>
              items.length === 0 ? (
                <p>No managed endpoint configurations yet.</p>
              ) : (
                <div className="responsive-table">
                <table>
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Output & limits</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((item) => (
                      <tr key={item.id}>
                        <td data-label="Target">{item.collectorId ?? `All in ${item.environment}`}</td>
                        <td data-label="Output & limits">
                          <code>{item.outputMode}</code>
                          {item.amaSyslogFacility && ` · ${item.amaSyslogFacility}`}
                          {item.intakePaused && " · INTAKE PAUSED"}
                        </td>
                        <td data-label="Status">{item.status}</td>
                        <td data-label="Actions" className="button-row">
                          {item.status === "Pending" && canApprove && (
                            <>
                              <button
                                className="button button--primary"
                                type="button"
                                disabled={busy}
                                onClick={() => {
                                  if (actionInFlight.current) {
                                    return;
                                  }
                                  const reason = cfgDecisionReason.trim();
                                  if (!reason) {
                                    showValidationError("Enter a decision reason before approving.");
                                    return;
                                  }
                                  void runAction(async () => {
                                    await api(`/api/endpoint-configs/${encodeURIComponent(item.id)}/approve`, {
                                      method: "POST",
                                      body: JSON.stringify({ reason })
                                    });
                                    if (!mounted.current) {
                                      return;
                                    }
                                    setCfgDecisionReason("");
                                    await configs.revalidate();
                                  }, `Approved endpoint config ${item.id}.`);
                                }}
                              >
                                Approve
                              </button>
                              <button
                                className="button button--secondary"
                                type="button"
                                disabled={busy}
                                onClick={() => {
                                  if (actionInFlight.current) {
                                    return;
                                  }
                                  const reason = cfgDecisionReason.trim();
                                  if (!reason) {
                                    showValidationError("Enter a decision reason before rejecting.");
                                    return;
                                  }
                                  void runAction(async () => {
                                    await api(`/api/endpoint-configs/${encodeURIComponent(item.id)}/reject`, {
                                      method: "POST",
                                      body: JSON.stringify({ reason })
                                    });
                                    if (!mounted.current) {
                                      return;
                                    }
                                    setCfgDecisionReason("");
                                    await configs.revalidate();
                                  }, `Rejected endpoint config ${item.id}.`);
                                }}
                              >
                                Reject
                              </button>
                            </>
                          )}
                          <button
                            className="button button--secondary"
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              void runAction(async () => {
                                const preview = await api<CollectorEndpointConfigEnvPreview>(
                                  `/api/endpoint-configs/${encodeURIComponent(item.id)}/env`
                                );
                                if (!mounted.current) {
                                  return;
                                }
                                setEnvPreview(preview);
                              }, `Loaded bower.env preview for ${item.id}.`)
                            }
                          >
                            View bower.env
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                </div>
              )
            }
          </ResourceState>

          {envPreview && (
            <div className="sheet sheet-body section-gap">
              <div className="section-heading">
                <h3>
                  Exportable <code>/etc/bower/bower.env</code>
                </h3>
                <div className="button-row">
                  <CopyButton text={envPreview.envContent} label="Copy bower.env" />
                  <button
                    className="button button--secondary"
                    type="button"
                    onClick={() => setEnvPreview(null)}
                  >
                    Close preview
                  </button>
                </div>
              </div>
              <pre className="code-block" tabIndex={0}>
                {envPreview.envContent}
              </pre>
            </div>
          )}
        </section>
      )}

      {tab === "bulk" && (
        <section
          id="endpoint-panel-bulk"
          role="tabpanel"
          aria-labelledby="endpoint-tab-bulk"
          className="sheet sheet-body section-gap"
        >
          <h2>Fleet & environment bulk controls</h2>
          {canOperate ? (
            <>
          <div className="parser-form">
            <label>
              Target environment
              <input value={bulkEnv} disabled={busy} onChange={(e) => { setBulkEnv(e.target.value); clearErrorIfPresent(); }} required />
            </label>
            <label>
              Max collectors (canary batch cap, 1 to 100)
              <input
                type="number"
                min={1}
                max={100}
                disabled={busy}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "endpoint-controls-error" : undefined}
                value={bulkMaxCollectors}
                onChange={(e) => { setBulkMaxCollectors(e.target.value); clearErrorIfPresent(); }}
              />
            </label>
            <label>
              Audit reason
              <input
                value={bulkReason}
                maxLength={500}
                disabled={busy}
                onChange={(e) => { setBulkReason(e.target.value); clearErrorIfPresent(); }}
                placeholder="Maintenance window / rollout"
                required
              />
            </label>
          </div>

          <h3 className="section-gap">1. Issue signed command across environment</h3>
          <div className="button-row">
            <select
              aria-label="Bulk command"
              disabled={busy}
              value={effectiveBulkCommand}
              onChange={(e) => { setBulkCommand(e.target.value); clearErrorIfPresent(); }}
            >
              {availableBulkCommands.map((cmd) => (
                <option key={cmd.value} value={cmd.value}>
                  {cmd.label}
                </option>
              ))}
            </select>
            <button
              className="button button--primary"
              type="button"
              disabled={busy}
              onClick={() => {
                if (actionInFlight.current) {
                  return;
                }
                const env = bulkEnv.trim();
                const maxCollectors = parseIntegerInRange(bulkMaxCollectors, 1, 100);
                if (!env) {
                  showValidationError("Enter a target environment first.");
                  return;
                }
                if (maxCollectors === null) {
                  showValidationError("Max collectors must be a whole number between 1 and 100.");
                  return;
                }
                const commandToRun = effectiveBulkCommand;
                void runAction(async () => {
                  const res = await api<FleetBulkActionResult>("/api/fleet/bulk/command", {
                    method: "POST",
                    body: JSON.stringify({
                      environment: env,
                      command: commandToRun,
                      maxCollectors,
                      reason: bulkReason.trim() || `Bulk ${commandToRun}`
                    })
                  });
                  if (!mounted.current) {
                    return;
                  }
                  setBulkResult(res);
                }, `Issued bulk command '${commandToRun}' to ${env}.`);
              }}
            >
              Run bulk command
            </button>
          </div>

          <h3 className="section-gap">2. Assign policy hash across environment</h3>
          {canAdminister ? (
          <div className="button-row">
            <input
              aria-label="Bulk policy hash"
              disabled={busy}
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? "endpoint-controls-error" : undefined}
              value={bulkPolicyHash}
              onChange={(e) => { setBulkPolicyHash(e.target.value); clearErrorIfPresent(); }}
              placeholder="sha256:..."
            />
            <button
              className="button button--secondary"
              type="button"
              disabled={busy}
              onClick={() => {
                if (actionInFlight.current) {
                  return;
                }
                const env = bulkEnv.trim();
                const policyHash = bulkPolicyHash.trim();
                const maxCollectors = parseIntegerInRange(bulkMaxCollectors, 1, 100);
                if (!env) {
                  showValidationError("Enter a target environment first.");
                  return;
                }
                if (!policyHash) {
                  showValidationError("Enter a policy hash before assigning.");
                  return;
                }
                if (maxCollectors === null) {
                  showValidationError("Max collectors must be a whole number between 1 and 100.");
                  return;
                }
                void runAction(async () => {
                  const res = await api<FleetBulkActionResult>("/api/fleet/bulk/policy", {
                    method: "POST",
                    body: JSON.stringify({
                      environment: env,
                      policyHash,
                      maxCollectors,
                      reason: bulkReason.trim() || "Bulk policy rollout"
                    })
                  });
                  if (!mounted.current) {
                    return;
                  }
                  setBulkResult(res);
                }, `Assigned policy hash across ${env}.`);
              }}
            >
              Assign policy
            </button>
          </div>
          ) : isNonAdmin ? (
            <div className="permission-note">
              <KeyRound aria-hidden="true" />
              <p>
                An Entra assignment for <code>Bower.Administrator</code> is required to assign a
                policy hash across an environment.
              </p>
            </div>
          ) : null}

          <h3 className="section-gap">3. Assign privacy profile version across environment</h3>
          {canAdminister ? (
          <div className="button-row">
            <input
              aria-label="Bulk privacy profile version ID"
              disabled={busy}
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? "endpoint-controls-error" : undefined}
              value={bulkProfileVersionId}
              onChange={(e) => { setBulkProfileVersionId(e.target.value); clearErrorIfPresent(); }}
              placeholder="Approved privacy profile version ID"
            />
            <button
              className="button button--secondary"
              type="button"
              disabled={busy}
              onClick={() => {
                if (actionInFlight.current) {
                  return;
                }
                const env = bulkEnv.trim();
                const versionId = bulkProfileVersionId.trim();
                const maxCollectors = parseIntegerInRange(bulkMaxCollectors, 1, 100);
                if (!env) {
                  showValidationError("Enter a target environment first.");
                  return;
                }
                if (!versionId) {
                  showValidationError("Enter an approved privacy profile version ID before assigning.");
                  return;
                }
                if (maxCollectors === null) {
                  showValidationError("Max collectors must be a whole number between 1 and 100.");
                  return;
                }
                void runAction(async () => {
                  const res = await api<FleetBulkActionResult>("/api/fleet/bulk/privacy-profile", {
                    method: "POST",
                    body: JSON.stringify({
                      environment: env,
                      versionId,
                      maxCollectors,
                      reason: bulkReason.trim() || "Bulk privacy profile rollout"
                    })
                  });
                  if (!mounted.current) {
                    return;
                  }
                  setBulkResult(res);
                }, `Assigned privacy profile across ${env}.`);
              }}
            >
              Assign privacy profile
            </button>
          </div>
          ) : isNonAdmin ? (
            <div className="permission-note">
              <KeyRound aria-hidden="true" />
              <p>
                An Entra assignment for <code>Bower.Administrator</code> is required to assign a
                privacy profile version across an environment.
              </p>
            </div>
          ) : null}

          {bulkResult && (
            <div className="sheet sheet-body section-gap" role="status">
              <h3>
                Bulk result: {bulkResult.action} ({bulkResult.succeeded}/{bulkResult.matched} succeeded,{" "}
                {bulkResult.skipped} skipped)
              </h3>
              <ul>
                {bulkResult.results.map((item) => (
                  <li key={item.collectorId}>
                    <code>{item.collectorId}</code>: {item.outcome}
                    {item.detail ? ` (${item.detail})` : ""}
                  </li>
                ))}
              </ul>
            </div>
          )}
            </>
          ) : access.loading ? (
            <p className="home-card__note" role="status">
              Checking your permissions…
            </p>
          ) : isViewerOnly ? (
            <div className="permission-note">
              <KeyRound aria-hidden="true" />
              <p>
                Viewing only. An Entra assignment for <code>Bower.Operator</code> or higher is
                required to run fleet bulk commands, and <code>Bower.Administrator</code> is
                required for bulk policy or privacy profile rollouts.
              </p>
            </div>
          ) : null}
        </section>
      )}
    </Page>
  );
}
