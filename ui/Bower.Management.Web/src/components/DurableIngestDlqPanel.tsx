import { RefreshCw, RotateCcw, ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, useApi } from "../api";
import { useAccess } from "../hooks/useAccess";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type {
  DurableIngestDeadLetterResponse,
  DurableIngestReplayResponse
} from "../types";

function safeCount(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
}

export function DurableIngestDlqPanel({ refreshKey = 0 }: { refreshKey?: number } = {}) {
  const api = useApi();
  const access = useAccess();
  const canReplay = access.canOperate;
  const dlq = useResource<DurableIngestDeadLetterResponse>("/api/durable-ingest/dead-letters");
  const { revalidate: revalidateDlq } = dlq;
  const [selected, setSelected] = useState<number[]>([]);
  const [reasonFilter, setReasonFilter] = useState("");
  const [justification, setJustification] = useState("");
  const [replaying, setReplaying] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [feedback, setFeedback] = useState<{ heading: string; detail: string } | null>(null);
  const [replayError, setReplayError] = useState<string | null>(null);
  const replayInFlight = useRef(false);
  const refreshInFlight = useRef(false);
  const dlqConfigured = useRef(false);
  const lastRefreshKey = useRef(refreshKey);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    dlqConfigured.current = Boolean(dlq.data?.configured);
  }, [dlq.data?.configured]);

  useEffect(() => {
    if (refreshKey === lastRefreshKey.current) {
      return;
    }
    lastRefreshKey.current = refreshKey;
    if (dlqConfigured.current) {
      void revalidateDlq();
    }
  }, [refreshKey, revalidateDlq]);

  const toggleSequence = useCallback((sequenceNumber: number) => {
    setReplayError(null);
    setSelected((current) =>
      current.includes(sequenceNumber)
        ? current.filter((item) => item !== sequenceNumber)
        : [...current, sequenceNumber]
    );
  }, []);

  // Hide cleanly when durable Azure ingest is not configured or unavailable on an older API.
  if (!dlq.data || !dlq.data.configured) {
    return null;
  }

  const snapshot = dlq.data;
  const visibleItems = reasonFilter
    ? snapshot.items.filter((item) => item.reason === reasonFilter)
    : snapshot.items;
  const visibleSequences = new Set(visibleItems.map((item) => item.sequenceNumber));
  const activeSelected = selected.filter((sequenceNumber) => visibleSequences.has(sequenceNumber));
  const allVisibleSelected = visibleItems.length > 0 && activeSelected.length === visibleItems.length;

  function toggleAllVisible() {
    setReplayError(null);
    if (allVisibleSelected) {
      setSelected([]);
    } else {
      setSelected(visibleItems.map((item) => item.sequenceNumber));
    }
  }

  async function refreshQueue() {
    if (refreshInFlight.current) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      await dlq.revalidate();
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  async function handleReplay(event: React.FormEvent) {
    event.preventDefault();
    if (replayInFlight.current) {
      return;
    }
    const trimmed = justification.trim();
    if (trimmed.length < 3) {
      setFeedback(null);
      setReplayError("Enter a short justification (at least 3 characters) for the audit log.");
      return;
    }

    replayInFlight.current = true;
    setReplaying(true);
    setReplayError(null);
    setFeedback(null);
    try {
      const result = await api<DurableIngestReplayResponse>("/api/durable-ingest/dead-letters/replay", {
        method: "POST",
        body: JSON.stringify({
          sequenceNumbers: activeSelected.length > 0 ? activeSelected : null,
          reason: reasonFilter || null,
          maxCount: activeSelected.length > 0 ? activeSelected.length : 50,
          justification: trimmed
        })
      });
      if (!mounted.current) {
        return;
      }
      setSelected([]);
      setJustification("");
      if (result.outcomeAuditRecorded === false) {
        setFeedback({
          heading: "Replay attempt audited (outcome audit pending).",
          detail: `Replayed ${result.replayed} dead-letter message(s) (${result.skipped} skipped). The pre-dispatch attempt was logged, but writing the outcome audit row failed; check audit storage health.`
        });
      } else {
        setFeedback({
          heading: "Replay audited.",
          detail: `Replayed ${result.replayed} dead-letter message(s) (${result.skipped} skipped) and recorded the action in the audit log.`
        });
      }
      await dlq.revalidate();
    } catch (caught) {
      if (mounted.current) {
        setReplayError(caught instanceof ApiError ? caught.message : "Could not replay dead-letter messages.");
      }
    } finally {
      replayInFlight.current = false;
      if (mounted.current) {
        setReplaying(false);
      }
    }
  }

  return (
    <section className="sheet" aria-label="Azure durable ingest dead-letter queue">
      <div className="fleet-card__heading">
        <div>
          <h2>Azure durable ingest queue</h2>
          <p className="home-card__note">
            {snapshot.collectorHost} · Queue <code>{snapshot.queueName}</code> · Metadata only (event payloads are never shown)
          </p>
        </div>
        <button
          className="button button--secondary"
          type="button"
          disabled={refreshing || dlq.loading || replaying}
          onClick={() => void refreshQueue()}
        >
          <RefreshCw aria-hidden="true" size={14} /> {refreshing ? "Refreshing…" : "Refresh queue"}
        </button>
      </div>

      <dl className="metric-strip">
        <div>
          <dt>Active queue depth</dt>
          <dd>{safeCount(snapshot.activeMessages).toLocaleString()}</dd>
        </div>
        <div>
          <dt>Dead-lettered</dt>
          <dd>{safeCount(snapshot.deadLetterMessages).toLocaleString()}</dd>
        </div>
        <div>
          <dt>Scheduled</dt>
          <dd>{safeCount(snapshot.scheduledMessages).toLocaleString()}</dd>
        </div>
      </dl>

      {(snapshot.reasonCounts.length > 0 || (Boolean(reasonFilter) && snapshot.items.length > 0)) && (
        <div className="fleet-filters" aria-label="Dead-letter reason breakdown">
          <div className="fleet-field">
            <label htmlFor="dlq-reason-filter">Filter by reason code</label>
            <select
              id="dlq-reason-filter"
              value={reasonFilter}
              disabled={replaying}
              onChange={(event) => {
                setReasonFilter(event.target.value);
                setSelected([]);
                setReplayError(null);
              }}
            >
              <option value="">All reasons ({snapshot.items.length})</option>
              {reasonFilter && !snapshot.reasonCounts.some((entry) => entry.reason === reasonFilter) && (
                <option value={reasonFilter}>{reasonFilter} (0)</option>
              )}
              {snapshot.reasonCounts.map((entry) => (
                <option key={entry.reason} value={entry.reason}>
                  {entry.reason} ({safeCount(entry.count)})
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      {access.error && (
        <div className="alert alert--danger" role="alert">
          <ShieldAlert aria-hidden="true" size={16} />{" "}
          <strong>Permission check failed:</strong> {access.error}{" "}
          <button className="inline-action" type="button" onClick={() => access.reload()}>
            Retry permission check
          </button>
        </div>
      )}
      {dlq.refreshError && (
        <div className="alert alert--danger" role="alert">
          <ShieldAlert aria-hidden="true" size={16} />{" "}
          <span>Could not refresh dead-letter queue: {dlq.refreshError}</span>
        </div>
      )}
      {feedback && (
        <div className="alert" role="status">
          <strong>{feedback.heading}</strong> <span>{feedback.detail}</span>
        </div>
      )}
      {replayError && (
        <div id="dlq-replay-error" className="alert alert--danger" role="alert">
          <ShieldAlert aria-hidden="true" size={16} /> <span>{replayError}</span>
        </div>
      )}

      {visibleItems.length > 0 ? (
        <>
          <div className="responsive-table">
            <table>
              <thead>
                <tr>
                  {canReplay && (
                    <th>
                      <input
                        type="checkbox"
                        aria-label="Select all visible dead letters"
                        checked={allVisibleSelected}
                        disabled={replaying}
                        onChange={toggleAllVisible}
                      />
                    </th>
                  )}
                  <th>Reason</th>
                  <th>Event type</th>
                  <th>Enqueued</th>
                  <th>Attempts</th>
                  <th>Size (bytes)</th>
                </tr>
              </thead>
              <tbody>
                {visibleItems.map((item) => (
                  <tr key={item.sequenceNumber}>
                    {canReplay && (
                      <td data-label="Select">
                        <input
                          type="checkbox"
                          aria-label={`Select dead letter #${item.sequenceNumber}`}
                          checked={activeSelected.includes(item.sequenceNumber)}
                          disabled={replaying}
                          onChange={() => toggleSequence(item.sequenceNumber)}
                        />
                      </td>
                    )}
                    <td data-label="Reason"><code>{item.reason}</code></td>
                    <td data-label="Event type">{item.eventType ?? "unknown"}</td>
                    <td data-label="Enqueued">{formatDate(item.enqueuedAtUtc)}</td>
                    <td data-label="Attempts">{safeCount(item.deliveryCount)}</td>
                    <td data-label="Size (bytes)">{safeCount(item.sizeBytes).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {canReplay ? (
            <form onSubmit={(event) => void handleReplay(event)} className="fleet-filters">
              <div className="fleet-field">
                <label htmlFor="dlq-replay-justification">Audit justification</label>
                <input
                  id="dlq-replay-justification"
                  type="text"
                  maxLength={500}
                  value={justification}
                  disabled={replaying}
                  aria-invalid={Boolean(replayError)}
                  aria-describedby={replayError ? "dlq-replay-error" : undefined}
                  onChange={(event) => {
                    setJustification(event.target.value);
                    setReplayError(null);
                  }}
                  placeholder="Why these dead letters are safe to replay"
                />
              </div>
              <button className="button" type="submit" disabled={replaying}>
                <RotateCcw aria-hidden="true" size={14} />{" "}
                {replaying
                  ? "Replaying…"
                  : activeSelected.length > 0
                    ? `Replay selected (${activeSelected.length})`
                    : "Replay matching dead letters"}
              </button>
            </form>
          ) : access.loading ? (
            <p className="home-card__note" role="status">
              Checking your permissions…
            </p>
          ) : !access.error ? (
            <p className="home-card__note">
              Viewing only. Someone with <code>Bower.Operator</code> or <code>Bower.Administrator</code> is required to replay dead letters.
            </p>
          ) : null}
        </>
      ) : snapshot.items.length > 0 && reasonFilter ? (
        <div className="fleet-filters">
          <p className="home-card__note">No dead-lettered messages match the selected reason filter.</p>
          <button
            className="button button--secondary"
            type="button"
            disabled={replaying}
            onClick={() => {
              setReasonFilter("");
              setSelected([]);
              setReplayError(null);
            }}
          >
            Clear filter
          </button>
        </div>
      ) : (
        <p className="home-card__note">No dead-lettered messages in the Azure Service Bus queue.</p>
      )}
    </section>
  );
}
