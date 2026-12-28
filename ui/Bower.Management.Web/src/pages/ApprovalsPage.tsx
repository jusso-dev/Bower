import { CheckCircle2, KeyRound, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useApi } from "../api";
import {
  Page,
  HistoryTable,
  StatusBadge,
  EmptyState,
  ResourceState
} from "../components/ui";
import { useAccess } from "../hooks/useAccess";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type { Approval, Collector } from "../types";
import { SourceSetupApprovals } from "./SourceSetupApprovals";
import { PackInstallApprovals } from "./PackInstallApprovals";

export function ApprovalsPage() {
  const api = useApi();
  const [childRefresh, setChildRefresh] = useState(0);
  const pending = useResource<Collector[]>("/api/collectors?status=Pending");
  const history = useResource<Approval[]>("/api/approvals");
  const access = useAccess();
  const canApprove = access.canApprove;
  const [busyAction, setBusyAction] = useState<{ id: string; action: "approve" | "reject" } | null>(null);
  const [invalidCollectorId, setInvalidCollectorId] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const mounted = useRef(true);
  const busyInFlight = useRef(false);
  const refreshInFlight = useRef(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function handleRefresh() {
    if (refreshInFlight.current || refreshing || pending.loading || history.loading) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      setChildRefresh((value) => value + 1);
      await Promise.all([pending.revalidate(), history.revalidate()]);
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  async function decide(
    formElement: HTMLFormElement,
    collector: Collector,
    action: "approve" | "reject"
  ) {
    if (busyInFlight.current || busyAction !== null) {
      return;
    }
    const form = new FormData(formElement);
    const reason = String(form.get("reason") ?? "").trim();
    if (!reason) {
      setStatusMessage(null);
      setInvalidCollectorId(collector.id);
      setActionError("Enter a reason before recording the decision.");
      return;
    }
    busyInFlight.current = true;
    setBusyAction({ id: collector.id, action });
    setInvalidCollectorId(null);
    setActionError(null);
    setStatusMessage(null);
    try {
      await api(`/api/approvals/${encodeURIComponent(collector.id)}/${action}`, {
        method: "POST",
        body: JSON.stringify({ reason })
      });
      if (!mounted.current) {
        return;
      }
      setStatusMessage(
        action === "approve"
          ? `Recorded approval for ${collector.machineName}.`
          : `Recorded rejection for ${collector.machineName}.`
      );
      await Promise.all([pending.revalidate(), history.revalidate()]);
    } catch (error) {
      if (!mounted.current) {
        return;
      }
      setActionError(error instanceof Error ? error.message : "Decision failed.");
    } finally {
      busyInFlight.current = false;
      if (mounted.current) {
        setBusyAction(null);
      }
    }
  }

  return (
    <Page
      title="Enrolment approvals"
      description="A collector cannot heartbeat as active, and a new source cannot be installed, until an authorised approver records a decision."
    >
      <div className="fleet-updated">
        <span>Collector enrolments, source setups and pack installs</span>
        <button
          className="button button--secondary"
          type="button"
          disabled={refreshing || pending.loading || history.loading}
          onClick={() => void handleRefresh()}
        >
          <RefreshCw aria-hidden="true" size={14} /> {refreshing ? "Refreshing…" : "Refresh"}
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
      {(pending.refreshError || history.refreshError) && (
        <div className="alert" role="status">
          Could not refresh approvals: {pending.refreshError ?? history.refreshError}
        </div>
      )}
      {statusMessage && <div className="alert" role="status">{statusMessage}</div>}
      {actionError && <div id="approvals-error" className="alert alert--danger" role="alert">{actionError}</div>}
      <ResourceState loading={pending.loading} error={pending.error} data={pending.data} onRetry={() => void pending.reload()}>
        {(collectors) =>
          collectors.length ? (
            <div className="approval-list">
              {collectors.map((collector) => (
                <article className="approval-item" key={collector.id}>
                  <div>
                    <StatusBadge status={collector.status} />
                    <h2>{collector.machineName}</h2>
                    <dl className="detail-list">
                      <div>
                        <dt>Collector ID</dt>
                        <dd>{collector.id}</dd>
                      </div>
                      <div>
                        <dt>Environment</dt>
                        <dd>{collector.environment}</dd>
                      </div>
                      <div>
                        <dt>Principal</dt>
                        <dd>{collector.principalObjectId}</dd>
                      </div>
                    </dl>
                  </div>
                  {canApprove ? (
                    <form
                      className="approval-form"
                      onSubmit={(event) => {
                        event.preventDefault();
                        void decide(event.currentTarget, collector, "approve");
                      }}
                    >
                    <label htmlFor={`reason-${collector.id}`}>Decision reason</label>
                    <textarea
                      id={`reason-${collector.id}`}
                      name="reason"
                      maxLength={500}
                      disabled={busyAction?.id === collector.id}
                      aria-invalid={invalidCollectorId === collector.id ? true : undefined}
                      aria-describedby={
                        invalidCollectorId === collector.id && actionError
                          ? `reason-help-${collector.id} approvals-error`
                          : `reason-help-${collector.id}`
                      }
                      placeholder="Example: matched approved server inventory request BWR-142"
                      required
                      onChange={() => {
                        if (invalidCollectorId === collector.id) {
                          setInvalidCollectorId(null);
                          setActionError(null);
                        }
                      }}
                    />
                    <span
                      className="approval-help"
                      id={`reason-help-${collector.id}`}
                    >
                      Required. Recorded in approval history and management audit.
                    </span>
                    <div className="button-row">
                      <button
                        className="button button--primary"
                        type="submit"
                        disabled={busyAction !== null}
                      >
                        {busyAction?.id === collector.id && busyAction.action === "approve"
                          ? "Recording…"
                          : "Approve"}
                      </button>
                      <button
                        className="button button--danger"
                        type="button"
                        disabled={busyAction !== null}
                        onClick={(event) => {
                          const form = event.currentTarget.form;
                          if (form) {
                            void decide(form, collector, "reject");
                          }
                        }}
                      >
                        {busyAction?.id === collector.id && busyAction.action === "reject"
                          ? "Recording…"
                          : "Reject"}
                      </button>
                    </div>
                    </form>
                  ) : access.loading ? (
                    <p className="home-card__note" role="status">
                      Checking your permissions…
                    </p>
                  ) : !access.error ? (
                    <div className="permission-note">
                      <KeyRound aria-hidden="true" />
                      <p>
                        Viewing only. An Entra assignment for{" "}
                        <code>Bower.Approver</code> or{" "}
                        <code>Bower.Administrator</code> is required to decide.
                      </p>
                    </div>
                  ) : null}
                </article>
              ))}
            </div>
          ) : (
            <EmptyState
              icon={<CheckCircle2 aria-hidden="true" />}
              title="Approval queue clear"
              detail="No collectors are waiting for a decision. To connect a new machine, follow Setup; return here to review its identity and record a reason."
              action={{ to: "/help#setup-checklist", label: "View setup checklist" }}
            />
          )
        }
      </ResourceState>

      <SourceSetupApprovals
        access={access.data}
        canApprove={canApprove}
        refreshKey={childRefresh}
        onStatus={(message) => {
          setActionError(null);
          setStatusMessage(message);
        }}
      />

      <PackInstallApprovals
        access={access.data}
        canApprove={canApprove}
        refreshKey={childRefresh}
        onStatus={(message) => {
          setActionError(null);
          setStatusMessage(message);
        }}
      />

      <section className="sheet section-gap">
        <div className="section-heading">
          <h2>Decision history</h2>
          <span>Latest 250</span>
        </div>
        <ResourceState loading={history.loading} error={history.error} data={history.data} onRetry={() => void history.reload()}>
          {(records) =>
            records.length ? (
              <HistoryTable
                headings={["When", "Collector", "Decision", "Actor", "Reason"]}
                rows={records.map((item) => [
                  formatDate(item.occurredAt),
                  item.collectorId,
                  item.action,
                  item.actorName,
                  item.reason
                ])}
              />
            ) : (
              <EmptyState
                title="No decisions recorded"
                detail="Review pending identities above if any are waiting. Your approval or rejection will appear here with who decided and why."
              />
            )
          }
        </ResourceState>
      </section>
    </Page>
  );
}
