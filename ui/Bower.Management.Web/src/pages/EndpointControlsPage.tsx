import { useState } from "react";
import { useApi } from "../api";
import { Page, ResourceState } from "../components/ui";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type {
  AgentEndpointRecord,
  CollectorEndpointConfigEnvPreview,
  CollectorEndpointConfigRecord,
  FleetBulkActionResult,
  ProducerScopeOnboardingKit,
  ProducerScopeRecord
} from "../types";

type ControlTab = "scopes" | "configs" | "agents" | "bulk";

const BULK_COMMANDS = [
  { value: "pause-intake", label: "Pause intake (admin)" },
  { value: "resume-intake", label: "Resume intake (admin)" },
  { value: "drain-queue", label: "Drain queue (admin)" },
  { value: "replay-dead-letters", label: "Replay dead letters (admin)" },
  { value: "run-canary", label: "Run canary" },
  { value: "fetch-bundle", label: "Fetch privacy bundle" },
  { value: "reload", label: "Reload collector (admin)" },
  { value: "rotate-credential", label: "Rotate credential (admin)" }
];

export function EndpointControlsPage() {
  const api = useApi();
  const [tab, setTab] = useState<ControlTab>("scopes");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const scopes = useResource<ProducerScopeRecord[]>("/api/producer-scopes");
  const configs = useResource<CollectorEndpointConfigRecord[]>("/api/endpoint-configs");
  const agents = useResource<AgentEndpointRecord[]>("/api/agents");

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

  // Agent target update state
  const [targetUrlByAgent, setTargetUrlByAgent] = useState<Record<string, string>>({});

  // Fleet bulk actions
  const [bulkEnv, setBulkEnv] = useState("production");
  const [bulkCommand, setBulkCommand] = useState("pause-intake");
  const [bulkPolicyHash, setBulkPolicyHash] = useState("");
  const [bulkProfileVersionId, setBulkProfileVersionId] = useState("");
  const [bulkMaxCollectors, setBulkMaxCollectors] = useState("100");
  const [bulkReason, setBulkReason] = useState("");
  const [bulkResult, setBulkResult] = useState<FleetBulkActionResult | null>(null);

  async function runAction(action: () => Promise<void>, successText: string) {
    setError(null);
    setMessage(null);
    try {
      await action();
      setMessage(successText);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Action failed.");
    }
  }

  return (
    <Page
      title="Endpoint controls"
      description="Manage signed producer scopes, collector AMA/output settings, forwarder agent endpoints, and fleet bulk operations."
    >
      <div className="button-row" role="tablist" aria-label="Control sections">
        {(
          [
            ["scopes", "Producer scopes & onboarding"],
            ["configs", "Collector endpoint & AMA config"],
            ["agents", "Agent endpoints"],
            ["bulk", "Fleet bulk actions"]
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            role="tab"
            aria-selected={tab === id}
            type="button"
            className={`button ${tab === id ? "button--primary" : "button--secondary"}`}
            onClick={() => setTab(id)}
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
        <div className="alert alert--danger section-gap" role="alert">
          {error}
        </div>
      )}

      {tab === "scopes" && (
        <section className="sheet sheet-body section-gap" aria-label="Managed producer scopes">
          <h2>Request producer scope (dev-team app onboarding)</h2>
          <p>
            Propose an exact application identity tuple. A second reviewer with Approver or
            Administrator role must approve before collectors pull the signed scope list.
          </p>
          <form
            className="form-grid"
            onSubmit={(event) => {
              event.preventDefault();
              void runAction(async () => {
                await api("/api/producer-scopes", {
                  method: "POST",
                  body: JSON.stringify({
                    environment: scopeEnv,
                    producer: scopeProducer,
                    applicationName: scopeApp,
                    applicationEnvironment: scopeAppEnv,
                    collectorId: scopeCollectorId || null,
                    reason: scopeReason
                  })
                });
                setScopeApp("");
                setScopeReason("");
                scopes.reload();
              }, "Producer scope request submitted for approval.");
            }}
          >
            <label>
              Target environment
              <input value={scopeEnv} onChange={(e) => setScopeEnv(e.target.value)} required />
            </label>
            <label>
              Producer ID
              <input value={scopeProducer} onChange={(e) => setScopeProducer(e.target.value)} required />
            </label>
            <label>
              Application name
              <input
                value={scopeApp}
                onChange={(e) => setScopeApp(e.target.value)}
                placeholder="checkout-api"
                required
              />
            </label>
            <label>
              Application environment
              <input value={scopeAppEnv} onChange={(e) => setScopeAppEnv(e.target.value)} required />
            </label>
            <label>
              Collector ID (optional; blank = whole environment)
              <input
                value={scopeCollectorId}
                onChange={(e) => setScopeCollectorId(e.target.value)}
                placeholder="edge-prod-01"
              />
            </label>
            <label>
              Reason
              <input
                value={scopeReason}
                onChange={(e) => setScopeReason(e.target.value)}
                placeholder="Onboard checkout-api to OWASP ASVS pack"
                required
              />
            </label>
            <button className="button button--primary" type="submit">
              Request scope
            </button>
          </form>

          <h3 className="section-gap">Scope requests & active grants</h3>
          <ResourceState loading={scopes.loading} error={scopes.error} data={scopes.data}>
            {(items) =>
              items.length === 0 ? (
                <p>No managed producer scopes yet.</p>
              ) : (
                <table className="data-table">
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
                        <td>
                          <strong>{item.applicationName}</strong> ({item.applicationEnvironment})
                          <br />
                          <small>producer: {item.producer}</small>
                        </td>
                        <td>{item.collectorId ?? `All in ${item.environment}`}</td>
                        <td>{item.status}</td>
                        <td>
                          {item.authorName} · {formatDate(item.createdAt)}
                        </td>
                        <td className="button-row">
                          {item.status === "Pending" && (
                            <>
                              <button
                                className="button button--primary"
                                type="button"
                                onClick={() =>
                                  void runAction(async () => {
                                    await api(`/api/producer-scopes/${encodeURIComponent(item.id)}/approve`, {
                                      method: "POST",
                                      body: JSON.stringify({ reason: "Approved via console" })
                                    });
                                    scopes.reload();
                                  }, `Approved scope for ${item.applicationName}.`)
                                }
                              >
                                Approve
                              </button>
                              <button
                                className="button button--secondary"
                                type="button"
                                onClick={() =>
                                  void runAction(async () => {
                                    await api(`/api/producer-scopes/${encodeURIComponent(item.id)}/reject`, {
                                      method: "POST",
                                      body: JSON.stringify({ reason: "Rejected via console" })
                                    });
                                    scopes.reload();
                                  }, `Rejected scope for ${item.applicationName}.`)
                                }
                              >
                                Reject
                              </button>
                            </>
                          )}
                          {item.status === "Approved" && (
                            <button
                              className="button button--secondary"
                              type="button"
                              onClick={() =>
                                void runAction(async () => {
                                  await api(`/api/producer-scopes/${encodeURIComponent(item.id)}/revoke`, {
                                    method: "POST",
                                    body: JSON.stringify({ reason: "Revoked via console" })
                                  });
                                  scopes.reload();
                                }, `Revoked scope for ${item.applicationName}.`)
                              }
                            >
                              Revoke
                            </button>
                          )}
                          <button
                            className="button button--secondary"
                            type="button"
                            onClick={() =>
                              void runAction(async () => {
                                const kit = await api<ProducerScopeOnboardingKit>(
                                  `/api/producer-scopes/${encodeURIComponent(item.id)}/onboarding`
                                );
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
              )
            }
          </ResourceState>

          {onboarding && (
            <div className="sheet sheet-body section-gap">
              <h3>
                Developer onboarding kit — {onboarding.applicationName} ({onboarding.applicationEnvironment})
              </h3>
              <p>
                <strong>Target:</strong> {onboarding.collectorHint} · <strong>Pack:</strong> {onboarding.packId}
              </p>
              <h4>.NET (`Bower.Sdk`)</h4>
              <pre className="code-block" tabIndex={0}>
                {onboarding.dotNetSnippet}
              </pre>
              <h4>Smoke test (`curl`)</h4>
              <pre className="code-block" tabIndex={0}>
                {onboarding.curlSnippet}
              </pre>
              <h4>Producer scope JSON</h4>
              <pre className="code-block" tabIndex={0}>
                {onboarding.producerScopeJson}
              </pre>
            </div>
          )}
        </section>
      )}

      {tab === "configs" && (
        <section className="sheet sheet-body section-gap" aria-label="Managed collector endpoint configuration">
          <h2>Propose collector endpoint & AMA output configuration</h2>
          <form
            className="form-grid"
            onSubmit={(event) => {
              event.preventDefault();
              void runAction(async () => {
                await api("/api/endpoint-configs", {
                  method: "POST",
                  body: JSON.stringify({
                    environment: cfgEnv,
                    collectorId: cfgCollectorId || null,
                    outputMode: cfgOutput,
                    amaSyslogFacility: cfgOutput === "ama-syslog" ? cfgFacility : null,
                    amaSyslogMaxBytes: cfgOutput === "ama-syslog" ? Number(cfgMaxBytes) : null,
                    ingestRatePerMinute: Number(cfgRate),
                    intakePaused: cfgPaused,
                    reason: cfgReason
                  })
                });
                setCfgReason("");
                configs.reload();
              }, "Endpoint configuration submitted for four-eyes approval.");
            }}
          >
            <label>
              Environment
              <input value={cfgEnv} onChange={(e) => setCfgEnv(e.target.value)} required />
            </label>
            <label>
              Collector ID (optional)
              <input
                value={cfgCollectorId}
                onChange={(e) => setCfgCollectorId(e.target.value)}
                placeholder="Leave blank for environment default"
              />
            </label>
            <label>
              Output mode
              <select value={cfgOutput} onChange={(e) => setCfgOutput(e.target.value)}>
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
                  <select value={cfgFacility} onChange={(e) => setCfgFacility(e.target.value)}>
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
                    value={cfgMaxBytes}
                    onChange={(e) => setCfgMaxBytes(e.target.value)}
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
                value={cfgRate}
                onChange={(e) => setCfgRate(e.target.value)}
              />
            </label>
            <label>
              <input
                type="checkbox"
                checked={cfgPaused}
                onChange={(e) => setCfgPaused(e.target.checked)}
              />{" "}
              Pause HTTP intake on target collectors
            </label>
            <label>
              Reason
              <input
                value={cfgReason}
                onChange={(e) => setCfgReason(e.target.value)}
                placeholder="Standardise production AMA syslog local4"
                required
              />
            </label>
            <button className="button button--primary" type="submit">
              Propose config
            </button>
          </form>

          <h3 className="section-gap">Endpoint configuration history</h3>
          <ResourceState loading={configs.loading} error={configs.error} data={configs.data}>
            {(items) =>
              items.length === 0 ? (
                <p>No managed endpoint configurations yet.</p>
              ) : (
                <table className="data-table">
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
                        <td>{item.collectorId ?? `All in ${item.environment}`}</td>
                        <td>
                          <code>{item.outputMode}</code>
                          {item.amaSyslogFacility && ` · ${item.amaSyslogFacility}`}
                          {item.intakePaused && " · INTAKE PAUSED"}
                        </td>
                        <td>{item.status}</td>
                        <td className="button-row">
                          {item.status === "Pending" && (
                            <>
                              <button
                                className="button button--primary"
                                type="button"
                                onClick={() =>
                                  void runAction(async () => {
                                    await api(`/api/endpoint-configs/${encodeURIComponent(item.id)}/approve`, {
                                      method: "POST",
                                      body: JSON.stringify({ reason: "Approved via console" })
                                    });
                                    configs.reload();
                                  }, `Approved endpoint config ${item.id}.`)
                                }
                              >
                                Approve
                              </button>
                              <button
                                className="button button--secondary"
                                type="button"
                                onClick={() =>
                                  void runAction(async () => {
                                    await api(`/api/endpoint-configs/${encodeURIComponent(item.id)}/reject`, {
                                      method: "POST",
                                      body: JSON.stringify({ reason: "Rejected via console" })
                                    });
                                    configs.reload();
                                  }, `Rejected endpoint config ${item.id}.`)
                                }
                              >
                                Reject
                              </button>
                            </>
                          )}
                          <button
                            className="button button--secondary"
                            type="button"
                            onClick={() =>
                              void runAction(async () => {
                                const preview = await api<CollectorEndpointConfigEnvPreview>(
                                  `/api/endpoint-configs/${encodeURIComponent(item.id)}/env`
                                );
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
              )
            }
          </ResourceState>

          {envPreview && (
            <div className="sheet sheet-body section-gap">
              <h3>Exportable `/etc/bower/bower.env`</h3>
              <pre className="code-block" tabIndex={0}>
                {envPreview.envContent}
              </pre>
            </div>
          )}
        </section>
      )}

      {tab === "agents" && (
        <section className="sheet sheet-body section-gap" aria-label="Forwarder agent endpoints">
          <h2>Forwarder agent endpoints (Docker, Cloud, AWS)</h2>
          <ResourceState loading={agents.loading} error={agents.error} data={agents.data}>
            {(items) =>
              items.length === 0 ? (
                <p>No forwarder agents have reported yet.</p>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Agent</th>
                      <th>Status</th>
                      <th>Collector endpoint</th>
                      <th>Reassign collector URL</th>
                      <th>Controls</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((agent) => (
                      <tr key={agent.id}>
                        <td>
                          <strong>{agent.id}</strong> ({agent.agentType})
                          <br />
                          <small>
                            {agent.hostname} · {agent.environment} · fwd {agent.eventsForwarded} / drop{" "}
                            {agent.eventsDropped}
                          </small>
                        </td>
                        <td>
                          {agent.status}
                          {agent.desiredPaused ? " (Paused)" : ""}
                        </td>
                        <td>
                          <code>{agent.collectorUrl}</code>
                          {agent.desiredCollectorUrl && agent.desiredCollectorUrl !== agent.collectorUrl && (
                            <div>
                              <small>Desired: {agent.desiredCollectorUrl}</small>
                            </div>
                          )}
                        </td>
                        <td>
                          <div className="button-row">
                            <input
                              aria-label={`Target collector URL for ${agent.id}`}
                              value={targetUrlByAgent[agent.id] ?? agent.desiredCollectorUrl ?? agent.collectorUrl}
                              onChange={(e) =>
                                setTargetUrlByAgent((prev) => ({ ...prev, [agent.id]: e.target.value }))
                              }
                            />
                            <button
                              className="button button--secondary"
                              type="button"
                              onClick={() =>
                                void runAction(async () => {
                                  await api(`/api/agents/${encodeURIComponent(agent.id)}/target`, {
                                    method: "POST",
                                    body: JSON.stringify({
                                      collectorUrl: targetUrlByAgent[agent.id] ?? agent.collectorUrl,
                                      reason: "Updated target collector via console"
                                    })
                                  });
                                  agents.reload();
                                }, `Assigned new target collector URL for ${agent.id}.`)
                              }
                            >
                              Set URL
                            </button>
                          </div>
                        </td>
                        <td className="button-row">
                          {agent.status === "Pending" && (
                            <button
                              className="button button--primary"
                              type="button"
                              onClick={() =>
                                void runAction(async () => {
                                  await api(`/api/agents/${encodeURIComponent(agent.id)}/approve`, {
                                    method: "POST",
                                    body: JSON.stringify({ reason: "Approved via console" })
                                  });
                                  agents.reload();
                                }, `Approved agent ${agent.id}.`)
                              }
                            >
                              Approve
                            </button>
                          )}
                          {(agent.status === "Active" || agent.status === "Approved") && (
                            <button
                              className="button button--secondary"
                              type="button"
                              onClick={() =>
                                void runAction(async () => {
                                  const action = agent.desiredPaused ? "resume" : "pause";
                                  await api(`/api/agents/${encodeURIComponent(agent.id)}/${action}`, {
                                    method: "POST",
                                    body: JSON.stringify({ reason: `${action} via console` })
                                  });
                                  agents.reload();
                                }, `Sent ${agent.desiredPaused ? "resume" : "pause"} to ${agent.id}.`)
                              }
                            >
                              {agent.desiredPaused ? "Resume" : "Pause"}
                            </button>
                          )}
                          {agent.status !== "Revoked" && (
                            <button
                              className="button button--secondary"
                              type="button"
                              onClick={() =>
                                void runAction(async () => {
                                  await api(`/api/agents/${encodeURIComponent(agent.id)}/revoke`, {
                                    method: "POST",
                                    body: JSON.stringify({ reason: "Revoked via console" })
                                  });
                                  agents.reload();
                                }, `Revoked agent ${agent.id}.`)
                              }
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )
            }
          </ResourceState>
        </section>
      )}

      {tab === "bulk" && (
        <section className="sheet sheet-body section-gap" aria-label="Fleet bulk actions">
          <h2>Fleet & environment bulk controls</h2>
          <div className="form-grid">
            <label>
              Target environment
              <input value={bulkEnv} onChange={(e) => setBulkEnv(e.target.value)} required />
            </label>
            <label>
              Max collectors (canary batch cap, 1–100)
              <input
                type="number"
                min={1}
                max={100}
                value={bulkMaxCollectors}
                onChange={(e) => setBulkMaxCollectors(e.target.value)}
              />
            </label>
            <label>
              Audit reason
              <input
                value={bulkReason}
                onChange={(e) => setBulkReason(e.target.value)}
                placeholder="Maintenance window / rollout"
                required
              />
            </label>
          </div>

          <h3 className="section-gap">1. Issue signed command across environment</h3>
          <div className="button-row">
            <select
              aria-label="Bulk command"
              value={bulkCommand}
              onChange={(e) => setBulkCommand(e.target.value)}
            >
              {BULK_COMMANDS.map((cmd) => (
                <option key={cmd.value} value={cmd.value}>
                  {cmd.label}
                </option>
              ))}
            </select>
            <button
              className="button button--primary"
              type="button"
              onClick={() =>
                void runAction(async () => {
                  const res = await api<FleetBulkActionResult>("/api/fleet/bulk/command", {
                    method: "POST",
                    body: JSON.stringify({
                      environment: bulkEnv,
                      command: bulkCommand,
                      maxCollectors: Number(bulkMaxCollectors),
                      reason: bulkReason || `Bulk ${bulkCommand}`
                    })
                  });
                  setBulkResult(res);
                }, `Issued bulk command '${bulkCommand}' to ${bulkEnv}.`)
              }
            >
              Run bulk command
            </button>
          </div>

          <h3 className="section-gap">2. Assign policy hash across environment</h3>
          <div className="button-row">
            <input
              aria-label="Bulk policy hash"
              value={bulkPolicyHash}
              onChange={(e) => setBulkPolicyHash(e.target.value)}
              placeholder="sha256:..."
            />
            <button
              className="button button--secondary"
              type="button"
              onClick={() =>
                void runAction(async () => {
                  const res = await api<FleetBulkActionResult>("/api/fleet/bulk/policy", {
                    method: "POST",
                    body: JSON.stringify({
                      environment: bulkEnv,
                      policyHash: bulkPolicyHash,
                      maxCollectors: Number(bulkMaxCollectors),
                      reason: bulkReason || "Bulk policy rollout"
                    })
                  });
                  setBulkResult(res);
                }, `Assigned policy hash across ${bulkEnv}.`)
              }
            >
              Assign policy
            </button>
          </div>

          <h3 className="section-gap">3. Assign privacy profile version across environment</h3>
          <div className="button-row">
            <input
              aria-label="Bulk privacy profile version ID"
              value={bulkProfileVersionId}
              onChange={(e) => setBulkProfileVersionId(e.target.value)}
              placeholder="Approved privacy profile version ID"
            />
            <button
              className="button button--secondary"
              type="button"
              onClick={() =>
                void runAction(async () => {
                  const res = await api<FleetBulkActionResult>("/api/fleet/bulk/privacy-profile", {
                    method: "POST",
                    body: JSON.stringify({
                      environment: bulkEnv,
                      versionId: bulkProfileVersionId,
                      maxCollectors: Number(bulkMaxCollectors),
                      reason: bulkReason || "Bulk privacy profile rollout"
                    })
                  });
                  setBulkResult(res);
                }, `Assigned privacy profile across ${bulkEnv}.`)
              }
            >
              Assign privacy profile
            </button>
          </div>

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
        </section>
      )}
    </Page>
  );
}
