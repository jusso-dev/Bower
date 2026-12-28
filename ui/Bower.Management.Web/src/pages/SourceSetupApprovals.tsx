import { CheckCircle2, KeyRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useApi } from "../api";
import { SourcePlanView } from "../components/SourcePlanView";
import { EmptyState, ResourceState } from "../components/ui";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type { Access, SourceSetupRequestDetail, SourceSetupRequestSummary } from "../types";

/**
 * Source setup requests waiting for a decision. The API refuses a decision by the requester
 * (four-eyes); the console says so up front instead of offering a button that cannot work.
 */
export function SourceSetupApprovals({
  access,
  canApprove,
  refreshKey = 0,
  onStatus
}: {
  access: Access | null;
  canApprove: boolean;
  refreshKey?: number;
  onStatus?: (message: string) => void;
}) {
  const requests = useResource<SourceSetupRequestSummary[]>("/api/sources/requests");

  useEffect(() => {
    if (refreshKey > 0) {
      void requests.revalidate();
    }
  }, [refreshKey, requests.revalidate]);

  return (
    <section className="sheet section-gap" aria-labelledby="source-approvals-heading">
      <div className="section-heading">
        <h2 id="source-approvals-heading">Source setup requests</h2>
        <span>Two people: one asks, another decides</span>
      </div>
      {requests.refreshError && requests.data && (
        <div className="alert" role="status">
          Could not refresh source setup requests: {requests.refreshError}. Showing what was last loaded.
        </div>
      )}
      <ResourceState loading={requests.loading} error={requests.error} data={requests.data} onRetry={() => void requests.reload()}>
        {(items) => {
          const pending = Array.isArray(items)
            ? items.filter((item) => item.status === "pending-review")
            : [];
          return pending.length ? (
            <div className="approval-list">
              {pending.map((item) => (
                <SourceSetupApproval
                  key={item.id}
                  id={item.id}
                  access={access}
                  canApprove={canApprove}
                  refreshKey={refreshKey}
                  onDecided={(message) => {
                    onStatus?.(message);
                    void requests.revalidate();
                  }}
                />
              ))}
            </div>
          ) : (
            <EmptyState
              icon={<CheckCircle2 aria-hidden="true" />}
              title="No source setups waiting"
              detail="When someone sets up a source on the Sources page, it waits here for another person's decision."
            />
          );
        }}
      </ResourceState>
    </section>
  );
}

function SourceSetupApproval({
  id,
  access,
  canApprove,
  refreshKey = 0,
  onDecided
}: {
  id: string;
  access: Access | null;
  canApprove: boolean;
  refreshKey?: number;
  onDecided: (message: string) => void;
}) {
  const api = useApi();
  const request = useResource<SourceSetupRequestDetail>(`/api/sources/requests/${encodeURIComponent(id)}`);
  const [reason, setReason] = useState("");
  const [busyAction, setBusyAction] = useState<"approve" | "reject" | null>(null);
  const busyInFlight = useRef(false);
  const mounted = useRef(true);
  const [error, setError] = useState<string | null>(null);
  const busy = busyAction !== null;

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    if (refreshKey > 0) {
      void request.revalidate();
    }
  }, [refreshKey, request.revalidate]);

  async function decide(action: "approve" | "reject", label: string) {
    if (busyInFlight.current || busy) {
      return;
    }
    if (!reason.trim()) {
      setError("Enter a reason before recording the decision.");
      return;
    }
    busyInFlight.current = true;
    setBusyAction(action);
    setError(null);
    try {
      await api(`/api/sources/requests/${encodeURIComponent(id)}/${action}`, {
        method: "POST",
        body: JSON.stringify({ reason: reason.trim() })
      });
      if (mounted.current) {
        onDecided(
          action === "approve"
            ? `Recorded approval for ${label}.`
            : `Recorded rejection for ${label}.`
        );
      }
    } catch (decisionError) {
      if (mounted.current) {
        setError(decisionError instanceof Error ? decisionError.message : "Decision failed.");
      }
    } finally {
      busyInFlight.current = false;
      if (mounted.current) {
        setBusyAction(null);
      }
    }
  }

  return (
    <ResourceState loading={request.loading} error={request.error} data={request.data} onRetry={() => void request.reload()}>
      {(detail) => {
        const own = access !== null && access.objectId === detail.requestedByObjectId;
        return (
          <article className="approval-item approval-item--source">
            <div>
              <h3>
                {detail.typeTitle} on {detail.collectorId}
              </h3>
              <dl className="detail-list">
                <div>
                  <dt>Asked for by</dt>
                  <dd>
                    {detail.requestedByName}, {formatDate(detail.requestedAt)}
                  </dd>
                </div>
                <div>
                  <dt>Reason</dt>
                  <dd>{detail.reason}</dd>
                </div>
              </dl>
              <details className="source-approval__details">
                <summary>What will be installed</summary>
                <SourcePlanView plan={detail.plan} headingLevel={4} />
              </details>
              <p className="form-help">
                <Link className="inline-action" to={`/sources?request=${encodeURIComponent(detail.id)}`}>Open the request</Link>
              </p>
            </div>
            {!access ? null : !canApprove ? (
              <div className="permission-note">
                <KeyRound aria-hidden="true" />
                <p>
                  Viewing only. An Entra assignment for <code>Bower.Approver</code> or{" "}
                  <code>Bower.Administrator</code> is required to decide.
                </p>
              </div>
            ) : own ? (
              <div className="permission-note">
                <KeyRound aria-hidden="true" />
                <p>You asked for this source, so another approver must decide it.</p>
              </div>
            ) : (
              <form
                className="approval-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  void decide("approve", `${detail.typeTitle} on ${detail.collectorId}`);
                }}
              >
                {error && (
                  <div id={`source-error-${detail.id}`} className="alert alert--danger" role="alert">
                    {error}
                  </div>
                )}
                <label htmlFor={`source-reason-${detail.id}`}>Decision reason for this source</label>
                <textarea
                  id={`source-reason-${detail.id}`}
                  value={reason}
                  maxLength={500}
                  disabled={busy}
                  required
                  aria-invalid={error ? true : undefined}
                  aria-describedby={
                    error
                      ? `source-reason-help-${detail.id} source-error-${detail.id}`
                      : `source-reason-help-${detail.id}`
                  }
                  placeholder="Example: matches change BWR-210 and the firewall team's sender list"
                  onChange={(event) => {
                    setReason(event.target.value);
                    if (error) {
                      setError(null);
                    }
                  }}
                />
                <span className="approval-help" id={`source-reason-help-${detail.id}`}>
                  Required. Recorded in the management audit log.
                </span>
                <div className="button-row">
                  <button className="button button--primary" type="submit" disabled={busy}>
                    {busyAction === "approve" ? "Recording…" : "Approve source"}
                  </button>
                  <button
                    className="button button--danger"
                    type="button"
                    disabled={busy}
                    onClick={() => void decide("reject", `${detail.typeTitle} on ${detail.collectorId}`)}
                  >
                    {busyAction === "reject" ? "Recording…" : "Reject"}
                  </button>
                </div>
              </form>
            )}
          </article>
        );
      }}
    </ResourceState>
  );
}
