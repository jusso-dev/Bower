import { Activity, CheckCircle2, CircleDashed, Copy, XCircle } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { guideForPath } from "./helpGuides";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { formatDate, shortHash } from "../lib/format";
import type { Collector, PrivacyProfileVersionStatus } from "../types";

/** Copies text to the clipboard (never browser storage) and says so politely. */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const requestIdRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    requestIdRef.current += 1;
    setState("idle");
  }, [text]);

  useEffect(() => {
    if (state !== "copied") {
      return undefined;
    }
    const timer = window.setTimeout(() => setState("idle"), 3000);
    return () => window.clearTimeout(timer);
  }, [state]);

  return (
    <span className="copy-button">
      <button
        className="button button--secondary"
        type="button"
        onClick={() => {
          const requestId = ++requestIdRef.current;
          const clipboard = navigator.clipboard;
          if (!clipboard || typeof clipboard.writeText !== "function") {
            setState("failed");
            return;
          }
          try {
            Promise.resolve(clipboard.writeText(text)).then(
              () => {
                if (mountedRef.current && requestIdRef.current === requestId) {
                  setState("copied");
                }
              },
              () => {
                if (mountedRef.current && requestIdRef.current === requestId) {
                  setState("failed");
                }
              }
            );
          } catch {
            if (mountedRef.current && requestIdRef.current === requestId) {
              setState("failed");
            }
          }
        }}
      >
        <Copy aria-hidden="true" />
        {label}
      </button>
      <span className="form-help" role="status" aria-live="polite">
        {state === "copied"
          ? "Copied."
          : state === "failed"
            ? "Copy is not available here: select the text and copy it."
            : ""}
      </span>
    </span>
  );
}

export function Brand() {
  return (
    <div className="brand" aria-label="Bower Management">
      <span className="brand-mark" aria-hidden="true">
        <i />
        <i />
        <i />
      </span>
      <span>
        <strong>Bower</strong>
        <small>Management</small>
      </span>
    </div>
  );
}

export function Page({
  title,
  description,
  children
}: {
  title: string;
  description: string;
  children: ReactNode;
}) {
  const guide = guideForPath(useLocation().pathname);
  useEffect(() => {
    document.title = `${title} - Bower Management`;
    return () => {
      document.title = "Bower Management";
    };
  }, [title]);
  return (
    <section className="page">
      <header className="page-heading">
        <div>
          <h1>{title}</h1>
          <p>{description}</p>
          {guide && <Link className="page-help" to={`/help#${guide.id}`}>Help with this page</Link>}
        </div>
        <span className="live-indicator">
          <span aria-hidden="true" />
          Tenant controlled
        </span>
      </header>
      {children}
    </section>
  );
}

export function CollectorTable({
  collectors,
  compact = false
}: {
  collectors: Collector[];
  /** Drops environment and source count where space is tight (fleet overview). */
  compact?: boolean;
}) {
  return (
    <div className="responsive-table">
      <table>
        <thead>
          <tr>
            <th>Machine</th>
            <th>Status</th>
            {!compact && <th>Environment</th>}
            {!compact && <th>Sources</th>}
            <th>Queue</th>
            <th>Delivery</th>
            <th>Policy</th>
            {!compact && <th>Privacy profile</th>}
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {collectors.map((collector) => (
            <tr key={collector.id}>
              <td data-label="Machine">
                <strong>{collector.machineName}</strong>
                <small>{collector.id}</small>
              </td>
              <td data-label="Status">
                <StatusBadge status={collector.status} />
              </td>
              {!compact && (
                <td data-label="Environment">
                  {collector.environment}
                  {collector.reportedEnvironment && <small>Registration denied for {collector.reportedEnvironment}</small>}
                </td>
              )}
              {!compact && <td data-label="Sources">{collector.sources.length}</td>}
              <td data-label="Queue">
                {(Number.isFinite(collector.queueDepth) ? collector.queueDepth : 0).toLocaleString()}
              </td>
              <td data-label="Delivery">
                <HealthLabel value={collector.deliveryStatus} />
                {typeof collector.deadLettered === "number" &&
                  Number.isFinite(collector.deadLettered) &&
                  collector.deadLettered > 0 && (
                    <small>{collector.deadLettered.toLocaleString()} dead-lettered</small>
                  )}
              </td>
              <td data-label="Policy">
                <PolicyLabel collector={collector} />
              </td>
              {!compact && (
                <td data-label="Privacy profile">
                  <PrivacyProfileLabel collector={collector} />
                </td>
              )}
              <td data-label="Last seen">{formatDate(collector.lastSeenAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function HistoryTable({ headings, rows }: { headings: string[]; rows: string[][] }) {
  return (
    <div className="responsive-table">
      <table>
        <thead>
          <tr>
            {headings.map((heading) => (
              <th key={heading}>{heading}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, rowIndex) => (
            <tr key={`${row[0]}-${rowIndex}`}>
              {row.map((cell, index) => (
                <td key={`${rowIndex}-${index}`} data-label={headings[index]}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function StatusBadge({ status }: { status: Collector["status"] }) {
  return (
    <span className={`status-badge status-badge--${status.toLowerCase()}`}>
      <span aria-hidden="true" />
      {status}
    </span>
  );
}

export function HealthLabel({ value }: { value: string }) {
  const healthy = value.toLowerCase() === "healthy";
  return (
    <span className={`health-label${healthy ? "" : " health-label--degraded"}`}>
      {healthy ? <CheckCircle2 aria-hidden="true" /> : <Activity aria-hidden="true" />}
      {value}
    </span>
  );
}

export function Metric({
  label,
  value,
  tone
}: {
  label: string;
  value: number;
  tone?: "warning" | "danger";
}) {
  const safeValue = Number.isFinite(value) ? value : 0;
  return (
    <div className={`metric${tone ? ` metric--${tone}` : ""}`}>
      <span>{label}</span>
      <strong>{safeValue.toLocaleString()}</strong>
    </div>
  );
}

export function CoverageRow({
  label,
  value,
  total,
  tone
}: {
  label: string;
  value: number;
  total: number;
  tone?: "warning";
}) {
  const safeValue = Number.isFinite(value) ? value : 0;
  const percent =
    Number.isFinite(value) && Number.isFinite(total) && total > 0
      ? Math.min(100, Math.max(0, Math.round((value / total) * 100)))
      : 0;
  return (
    <div className={`coverage-row${tone ? " coverage-row--warning" : ""}`}>
      <div>
        <span>{label}</span>
        <strong>{safeValue.toLocaleString()}</strong>
      </div>
      <progress max={100} value={percent} aria-label={`${label}: ${percent}%`} />
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  detail,
  action
}: {
  icon?: ReactNode;
  title: string;
  detail: string;
  action?: { to: string; label: string } | { onClick: () => void; label: string };
}) {
  return (
    <div className="empty-state">
      {icon}
      <h2>{title}</h2>
      <p>{detail}</p>
      {action &&
        ("to" in action ? (
          <Link to={action.to}>{action.label}</Link>
        ) : (
          <button className="button button--secondary" type="button" onClick={action.onClick}>
            {action.label}
          </button>
        ))}
    </div>
  );
}

export function ResourceState<T>({
  loading,
  error,
  data,
  onRetry,
  children
}: {
  loading: boolean;
  error: string | null;
  data: T | null;
  onRetry?: () => void;
  children: (value: T) => ReactNode;
}) {
  if (loading) {
    return (
      <div className="skeleton-stack" role="status" aria-busy="true" aria-label="Loading">
        <span />
        <span />
        <span />
      </div>
    );
  }
  if (error) {
    return (
      <div className="alert alert--danger" role="alert">
        <strong>Could not load this view.</strong>{" "}
        <span>{error}</span>
        {onRetry && (
          <div className="button-row">
            <button className="button button--secondary" type="button" onClick={onRetry}>
              Try again
            </button>
          </div>
        )}
      </div>
    );
  }
  return data === null ? null : children(data);
}

/** Recurring job state: Succeeded, Failed, Processing, Enqueued, Scheduled or not yet run. */
export function JobStateLabel({ value }: { value: string | null }) {
  if (!value) {
    return (
      <span className="health-label health-label--pending">
        <CircleDashed aria-hidden="true" />
        Not run yet
      </span>
    );
  }
  const state = value.toLowerCase();
  if (state === "succeeded") {
    return (
      <span className="health-label">
        <CheckCircle2 aria-hidden="true" />
        Succeeded
      </span>
    );
  }
  if (state === "failed" || state === "deleted") {
    return (
      <span className="health-label health-label--failed">
        <XCircle aria-hidden="true" />
        {value}
      </span>
    );
  }
  return (
    <span className="health-label health-label--pending">
      <Activity aria-hidden="true" />
      {value}
    </span>
  );
}

/** Whether a collector runs the policy bundle an administrator assigned. */
export function PolicyLabel({ collector }: { collector: Collector }) {
  const running = shortHash(collector.policyHash);
  if (collector.policyInSync === true) {
    return (
      <span className="policy-label policy-label--sync" title={collector.policyHash}>
        In sync · {running}
      </span>
    );
  }
  if (collector.policyInSync === false) {
    return (
      <span
        className="policy-label policy-label--drift"
        title={`Running ${collector.policyHash}, expected ${collector.desiredPolicyHash ?? ""}`}
      >
        Drift · {running}
      </span>
    );
  }
  return (
    <span className="policy-label policy-label--unset" title={collector.policyHash}>
      Unassigned · {running}
    </span>
  );
}

const versionStatusLabels: Record<PrivacyProfileVersionStatus, string> = {
  PendingReview: "Pending review",
  Approved: "Approved",
  Rejected: "Rejected"
};

/** Review state of an immutable privacy profile version. */
export function VersionStatusBadge({ status }: { status: PrivacyProfileVersionStatus }) {
  return (
    <span className={`status-badge status-badge--${status.toLowerCase()}`}>
      <span aria-hidden="true" />
      {versionStatusLabels[status] ?? status}
    </span>
  );
}

/** Whether a collector runs the privacy profile version an administrator assigned. */
export function PrivacyProfileLabel({ collector }: { collector: Collector }) {
  const desired = collector.desiredPrivacyProfile;
  const reported = collector.reportedPrivacyProfileHash ?? null;
  if (!desired || collector.privacyProfileInSync == null) {
    return (
      <span className="policy-label policy-label--wrap policy-label--unset" title={reported ?? undefined}>
        Unassigned
      </span>
    );
  }
  const assigned = `${desired.profileId}@${desired.version}`;
  if (collector.privacyProfileInSync) {
    return (
      <span className="policy-label policy-label--wrap policy-label--sync" title={desired.contentHash}>
        In sync · {assigned}
      </span>
    );
  }
  return (
    <span
      className="policy-label policy-label--wrap policy-label--drift"
      title={`Running ${reported ?? "an unreported privacy profile"}, expected ${desired.contentHash}`}
    >
      Drift · {assigned} · running {shortHash(reported)}
    </span>
  );
}
