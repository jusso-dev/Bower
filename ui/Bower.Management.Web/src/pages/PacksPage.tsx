import { CheckCircle2, KeyRound, Package, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useApi } from "../api";
import { EmptyState, Page, ResourceState } from "../components/ui";
import { useAccess } from "../hooks/useAccess";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type {
  PackGalleryItem,
  PackGalleryResponse,
  PackInstallRequestRecord
} from "../types";

export function PacksPage() {
  const api = useApi();
  const gallery = useResource<PackGalleryResponse>("/api/packs");
  const requests = useResource<PackInstallRequestRecord[]>("/api/packs/install-requests");
  const access = useAccess();
  const canOperate = access.canOperate;
  const [installingKey, setInstallingKey] = useState<string | null>(null);
  const [targetEnvironment, setTargetEnvironment] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState<PackInstallRequestRecord | null>(null);
  const mounted = useRef(true);
  const refreshInFlight = useRef(false);
  const submitInFlight = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function refreshAll() {
    if (refreshInFlight.current || gallery.loading || requests.loading) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      await Promise.all([gallery.revalidate(), requests.revalidate()]);
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  function startInstall(pack: PackGalleryItem, defaultGroup: string) {
    if (submitInFlight.current) {
      return;
    }
    setInstallingKey(`${pack.id}@${pack.version}`);
    setTargetEnvironment(defaultGroup);
    setReason("");
    setError(null);
    setSubmitted(null);
  }

  async function submitInstall(pack: PackGalleryItem, environment: string) {
    if (submitInFlight.current || !pack.id || !pack.version) {
      return;
    }
    const trimmedEnvironment = environment.trim();
    if (!trimmedEnvironment) {
      setError("Choose a collector group first.");
      return;
    }
    if (!reason.trim()) {
      setError("Enter a short reason before submitting for approval.");
      return;
    }
    submitInFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      const created = await api<PackInstallRequestRecord>("/api/packs/install-requests", {
        method: "POST",
        body: JSON.stringify({
          packId: pack.id,
          version: pack.version,
          targetEnvironment: trimmedEnvironment,
          reason: reason.trim()
        })
      });
      if (!mounted.current) {
        return;
      }
      setSubmitted(created);
      setInstallingKey(null);
      await Promise.all([gallery.revalidate(), requests.revalidate()]);
    } catch (submitError) {
      if (!mounted.current) {
        return;
      }
      setError(submitError instanceof Error ? submitError.message : "Could not submit pack install request.");
    } finally {
      submitInFlight.current = false;
      if (mounted.current) {
        setBusy(false);
      }
    }
  }

  return (
    <Page
      title="Signed packs"
      description="Browse cryptographically verified telemetry packs, inspect what events they keep and redact, and request installation to a collector group through Approvals."
    >
      <div className="fleet-updated">
        <p>Verified pack gallery and install requests</p>
        <button
          className="button button--secondary"
          type="button"
          disabled={refreshing || gallery.loading || requests.loading}
          onClick={() => void refreshAll()}
        >
          {refreshing ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      {access.error && (
        <div className="alert alert--danger" role="alert">
          <strong>Permission check failed:</strong> {access.error}{" "}
          <button className="inline-action" type="button" onClick={() => access.reload()}>
            Retry permission check
          </button>
        </div>
      )}
      {((gallery.refreshError && gallery.data) || (requests.refreshError && requests.data)) && (
        <div className="alert" role="status">
          Could not refresh pack gallery or install requests. Showing what was last loaded.
        </div>
      )}
      {error && (
        <div id="packs-error" className="alert alert--danger" role="alert">
          {error}
        </div>
      )}
      {submitted && (
        <div className="alert" role="status">
          <strong>Pack install submitted for approval:</strong> {submitted.packName} v{submitted.packVersion} for{" "}
          <code>{submitted.targetEnvironment ?? submitted.targetCollectorId}</code> (
          {submitted.diff.affectedCollectors.length} collector
          {submitted.diff.affectedCollectors.length === 1 ? "" : "s"}).{" "}
          <Link className="inline-action" to="/approvals">
            Open Approvals
          </Link>
        </div>
      )}

      <ResourceState loading={gallery.loading} error={gallery.error} data={gallery.data} onRetry={() => void gallery.reload()}>
        {(data) => {
          const trusted = data.packs.filter((item) => item.trusted);
          const refused = data.packs.filter((item) => !item.trusted);
          const defaultGroup = data.groups[0]?.environment ?? "";

          if (!data.configured) {
            return (
              <EmptyState
                icon={<Package aria-hidden="true" />}
                title="Pack gallery directory is not configured"
                detail="Set BOWER_PACK_GALLERY_DIR and BOWER_PACK_TRUSTED_KEYS on the management API to list and verify signed .bowerpack archives."
              />
            );
          }

          return (
            <>
              <section className="sheet" aria-labelledby="trusted-packs-heading">
                <div className="section-heading">
                  <h2 id="trusted-packs-heading">Verified packs</h2>
                  <span>
                    {trusted.length} trusted · {data.trustedKeyCount} signing key
                    {data.trustedKeyCount === 1 ? "" : "s"}
                  </span>
                </div>

                {trusted.length === 0 ? (
                  <EmptyState
                    icon={<Package aria-hidden="true" />}
                    title="No trusted packs found"
                    detail="Add signed .bowerpack files signed by a key in BOWER_PACK_TRUSTED_KEYS to list them here."
                  />
                ) : (
                  <div className="approval-list">
                    {trusted.map((pack) => {
                      const key = `${pack.id}@${pack.version}`;
                      const isInstalling = installingKey === key;
                      const selectedGroup =
                        data.groups.find((group) => group.environment === targetEnvironment) ??
                        data.groups[0];
                      const effectiveEnvironment = selectedGroup?.environment ?? "";
                      const passedSamples = pack.sampleResults.filter((sample) => sample.passed).length;

                      return (
                        <article className="approval-item" key={key}>
                          <div>
                            <div className="button-row">
                              <span className="status-badge status-badge--active">
                                <ShieldCheck aria-hidden="true" /> Signed & verified
                              </span>
                              <span>v{pack.version}</span>
                              {pack.signedByKeyId && <code>key {pack.signedByKeyId}</code>}
                            </div>
                            <h3>{pack.name ?? pack.id}</h3>
                            {pack.description && <p>{pack.description}</p>}

                            <dl className="detail-list">
                              <div>
                                <dt>Pack ID</dt>
                                <dd>{pack.id}</dd>
                              </div>
                              <div>
                                <dt>Owner</dt>
                                <dd>{pack.owner ?? "-"}</dd>
                              </div>
                              <div>
                                <dt>Event types ({pack.eventTypes.length})</dt>
                                <dd>{pack.eventTypes.join(", ") || "None"}</dd>
                              </div>
                              <div>
                                <dt>What gets redacted</dt>
                                <dd>{pack.redactions.join(" ") || "Default Australian privacy policy."}</dd>
                              </div>
                              <div>
                                <dt>Sample checks</dt>
                                <dd>
                                  {pack.sampleResults.length === 0
                                    ? "No samples"
                                    : `${passedSamples} of ${pack.sampleResults.length} passed`}
                                </dd>
                              </div>
                            </dl>

                            {pack.sampleResults.length > 0 && (
                              <details className="source-approval__details">
                                <summary>Sample results (decisions only, post-redaction)</summary>
                                <ul>
                                  {pack.sampleResults.map((sample) => (
                                    <li key={sample.name}>
                                      <strong>{sample.name}</strong>: {sample.passed ? "passed" : "failed"} (expected{" "}
                                      <code>{sample.expectedDecision}</code>, got <code>{sample.actualDecision}</code>)
                                    </li>
                                  ))}
                                </ul>
                              </details>
                            )}
                          </div>

                          <div>
                            {!canOperate ? (
                              access.loading ? (
                                <p className="home-card__note" role="status">
                                  Checking your permissions…
                                </p>
                              ) : !access.error ? (
                                <div className="permission-note">
                                  <KeyRound aria-hidden="true" />
                                  <p>
                                    Viewing only. <code>Bower.Operator</code> or higher is required to request a pack
                                    install.
                                  </p>
                                </div>
                              ) : null
                            ) : data.groups.length === 0 ? (
                              <div className="permission-note">
                                <p>Approve at least one collector before installing packs to a group.</p>
                              </div>
                            ) : !isInstalling ? (
                              <button
                                className="button button--primary"
                                type="button"
                                disabled={busy}
                                onClick={() => startInstall(pack, defaultGroup)}
                              >
                                Install to group
                              </button>
                            ) : (
                              <form
                                className="approval-form"
                                onSubmit={(event) => {
                                  event.preventDefault();
                                  void submitInstall(pack, effectiveEnvironment);
                                }}
                              >
                                <label htmlFor={`group-${key}`}>Collector group</label>
                                <select
                                  id={`group-${key}`}
                                  autoFocus
                                  value={effectiveEnvironment}
                                  disabled={busy}
                                  onChange={(event) => {
                                    setTargetEnvironment(event.target.value);
                                    setError(null);
                                  }}
                                >
                                  {data.groups.map((group) => (
                                    <option key={group.environment} value={group.environment}>
                                      {group.environment} ({group.eligibleCollectors} collector
                                      {group.eligibleCollectors === 1 ? "" : "s"})
                                    </option>
                                  ))}
                                </select>

                                <div className="sheet-body" aria-label="Population diff preview">
                                  <strong>Population diff preview</strong>
                                  <p>
                                    Will assign pack hash <code>{pack.packHash?.slice(0, 12)}</code> to{" "}
                                    {selectedGroup?.eligibleCollectors ?? 0} collector
                                    {selectedGroup?.eligibleCollectors === 1 ? "" : "s"} in{" "}
                                    <strong>{effectiveEnvironment}</strong>, enabling {pack.eventTypes.length} event type
                                    {pack.eventTypes.length === 1 ? "" : "s"} ({pack.eventTypes.join(", ")}).
                                  </p>
                                </div>

                                <label htmlFor={`reason-${key}`}>Reason for change</label>
                                <textarea
                                  id={`reason-${key}`}
                                  value={reason}
                                  maxLength={500}
                                  required
                                  disabled={busy}
                                  aria-invalid={error ? true : undefined}
                                  aria-describedby={error ? "packs-error" : undefined}
                                  placeholder="Example: enable SSH gateway monitoring for production Linux hosts"
                                  onChange={(event) => {
                                    setReason(event.target.value);
                                    setError(null);
                                  }}
                                />
                                <div className="button-row">
                                  <button className="button button--primary" type="submit" disabled={busy}>
                                    {busy ? "Submitting…" : "Submit for approval"}
                                  </button>
                                  <button
                                    className="button button--secondary"
                                    type="button"
                                    disabled={busy}
                                    onClick={() => {
                                      setInstallingKey(null);
                                      setError(null);
                                    }}
                                  >
                                    Cancel
                                  </button>
                                </div>
                              </form>
                            )}
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>

              {refused.length > 0 && (
                <section className="sheet section-gap" aria-labelledby="refused-packs-heading">
                  <div className="section-heading">
                    <h2 id="refused-packs-heading">Refused packs (untrusted)</h2>
                    <span>Blocked by signature or integrity verification</span>
                  </div>
                  <div className="approval-list">
                    {refused.map((pack) => (
                      <article className="approval-item" key={pack.fileName}>
                        <div>
                          <span className="status-badge status-badge--revoked">
                            <ShieldAlert aria-hidden="true" /> Refused (untrusted)
                          </span>
                          <h3>{pack.fileName}</h3>
                          <p role="alert">{pack.refusalReason ?? "Pack failed signature verification."}</p>
                        </div>
                      </article>
                    ))}
                  </div>
                </section>
              )}
            </>
          );
        }}
      </ResourceState>

      <section className="sheet section-gap" aria-labelledby="pack-requests-heading">
        <div className="section-heading">
          <h2 id="pack-requests-heading">Pack install requests</h2>
          <span>Reviewed through Approvals</span>
        </div>
        <ResourceState loading={requests.loading} error={requests.error} data={requests.data} onRetry={() => void requests.reload()}>
          {(items) =>
            items.length === 0 ? (
              <EmptyState
                icon={<CheckCircle2 aria-hidden="true" />}
                title="No pack install requests yet"
                detail="Choose a verified pack above and select Install to group to create a four-eyes approval request."
              />
            ) : (
              <div className="responsive-table">
                <table>
                  <thead>
                    <tr>
                      <th>Pack</th>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Requested by</th>
                      <th>Reviewed by</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((item) => (
                      <tr key={item.id}>
                        <td data-label="Pack">
                          {item.packName} v{item.packVersion}
                        </td>
                        <td data-label="Target">{item.targetEnvironment ?? item.targetCollectorId}</td>
                        <td data-label="Status">
                          <span
                            className={`status-badge ${
                              item.status === "approved"
                                ? "status-badge--approved"
                                : item.status === "rejected"
                                  ? "status-badge--rejected"
                                  : "status-badge--pending"
                            }`}
                          >
                            {item.status}
                          </span>
                        </td>
                        <td data-label="Requested by">
                          {item.requestedByName} ({formatDate(item.requestedAt)})
                        </td>
                        <td data-label="Reviewed by">{item.reviewerName ?? "Awaiting approver"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </ResourceState>
      </section>
    </Page>
  );
}
