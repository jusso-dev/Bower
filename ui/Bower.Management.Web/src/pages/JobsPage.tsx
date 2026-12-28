import { Play, Timer } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useApi } from "../api";
import { EmptyState, JobStateLabel, Page, ResourceState } from "../components/ui";
import { useAccess } from "../hooks/useAccess";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type { BackgroundJob, Collector } from "../types";

const jobDescriptions: Record<string, string> = {
  "collector-staleness":
    "Flags approved collectors that stopped reporting for 15 minutes and audits the change.",
  "collector-inactivity":
    "Suspends collector identities silent for 30 days; an administrator must reinstate them.",
  "alert-notifications":
    "Delivers alert notifications to configured webhook and email channels when fleet health changes.",
  "queue-retention":
    "Removes acknowledged events after the duplicate-detection window. Never touches undelivered events.",
  "queue-maintenance": "Checkpoints the SQLite write-ahead log and refreshes query statistics.",
  "queue-archive":
    "Copies accepted events into self-verifying gzip archive segments with chained manifests.",
  "temporary-file-sweep":
    "Removes abandoned temporary queue, archive and staging files left after an unclean stop.",
  "source-activity":
    "Persists source activity timestamps and checks expected sources for silence.",
  "wec-runtime-status":
    "Refreshes Windows Event Collector subscription runtime status on Windows hosts.",
  "management-heartbeat": "Registers the collector and reports queue, output and job health.",
  "managed-privacy-profile":
    "Syncs the signed privacy profile assigned to this collector from management.",
  "managed-endpoint-controls":
    "Syncs signed endpoint configuration and producer scope controls from management."
};

const schedules: Record<string, string> = {
  "* * * * *": "Every minute",
  "*/5 * * * *": "Every 5 minutes",
  "0 * * * *": "Hourly",
  "0 2 * * *": "Daily, 02:00 UTC",
  "0 3 * * *": "Daily, 03:00 UTC"
};

export function describeSchedule(cron: string): string {
  return schedules[cron] ?? cron;
}

export function JobsPage() {
  const api = useApi();
  const jobs = useResource<BackgroundJob[]>("/api/jobs");
  const collectors = useResource<Collector[]>("/api/collectors");
  const access = useAccess();
  const canRun = access.canAdminister;
  const [busyId, setBusyId] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [message, setMessage] = useState<{ tone: "positive" | "danger"; text: string } | null>(
    null
  );
  const mounted = useRef(true);
  const refreshInFlight = useRef(false);
  const runInFlight = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function refreshAll() {
    if (refreshInFlight.current || refreshing || jobs.loading || collectors.loading) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      await Promise.all([jobs.revalidate(), collectors.revalidate()]);
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  async function runNow(id: string) {
    if (runInFlight.current) {
      return;
    }
    runInFlight.current = true;
    setBusyId(id);
    setMessage(null);
    try {
      await api(`/api/jobs/${encodeURIComponent(id)}/trigger`, { method: "POST" });
      if (!mounted.current) {
        return;
      }
      setMessage({ tone: "positive", text: `Queued ${id}. The run is recorded in the audit log.` });
      await Promise.all([jobs.revalidate(), collectors.revalidate()]);
    } catch (error) {
      if (!mounted.current) {
        return;
      }
      setMessage({
        tone: "danger",
        text: error instanceof Error ? error.message : "Could not queue the job."
      });
    } finally {
      runInFlight.current = false;
      if (mounted.current) {
        setBusyId(null);
      }
    }
  }

  return (
    <Page
      title="Background jobs"
      description="Scheduled maintenance and health reporting. Event delivery never runs here; it stays in each collector's durable queue."
    >
      <div className="fleet-updated">
        <p>Management and collector job reports</p>
        <button
          className="button button--secondary"
          type="button"
          disabled={refreshing || jobs.loading || collectors.loading}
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

      {(jobs.refreshError || collectors.refreshError) && (
        <div className="alert" role="status">
          <strong>Job status may be out of date.</strong>{" "}
          <span>
            Could not refresh ({jobs.refreshError ?? collectors.refreshError}). Showing the last
            loaded snapshot.
          </span>
        </div>
      )}

      {message && (
        <div
          className={`alert alert--${message.tone}`}
          role={message.tone === "danger" ? "alert" : "status"}
        >
          {message.text}
        </div>
      )}

      <section className="sheet">
        <div className="section-heading">
          <h2>Management plane</h2>
          <span>In-process schedule · UTC</span>
        </div>
        <ResourceState
          loading={jobs.loading}
          error={jobs.error}
          data={jobs.data}
          onRetry={() => void jobs.reload()}
        >
          {(records) =>
            records.length ? (
              <div className="responsive-table">
                <table>
                  <thead>
                    <tr>
                      <th>Job</th>
                      <th>Schedule</th>
                      <th>Last run</th>
                      <th>State</th>
                      <th>Next run</th>
                      <th>
                        <span className="visually-hidden">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {records.map((job) => (
                      <tr key={job.id}>
                        <td data-label="Job">
                          <strong className="mono">{job.id}</strong>
                          <small className="job-description">
                            {jobDescriptions[job.id] ?? "Bower recurring job."}
                          </small>
                        </td>
                        <td data-label="Schedule">{describeSchedule(job.schedule)}</td>
                        <td data-label="Last run">
                          {job.lastRunAt ? formatDate(job.lastRunAt) : "-"}
                        </td>
                        <td data-label="State">
                          <JobStateLabel value={job.lastState} />
                        </td>
                        <td data-label="Next run">
                          {job.nextRunAt ? formatDate(job.nextRunAt) : "-"}
                        </td>
                        <td data-label="Actions">
                          {canRun ? (
                            <button
                              className="button button--secondary"
                              type="button"
                              aria-label={busyId === job.id ? `Queuing ${job.id}` : `Run now: ${job.id}`}
                              disabled={busyId !== null}
                              onClick={() => void runNow(job.id)}
                            >
                              <Play aria-hidden="true" />
                              {busyId === job.id ? "Queuing…" : "Run now"}
                            </button>
                          ) : access.loading ? (
                            <span className="muted">Checking…</span>
                          ) : access.error ? (
                            <span className="muted">Permissions unavailable</span>
                          ) : (
                            <span className="muted">Administrator only</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                icon={<Timer aria-hidden="true" />}
                title="No recurring jobs registered"
                detail="The management API registers its jobs at start-up. Restart the service if this stays empty."
              />
            )
          }
        </ResourceState>
      </section>

      <section className="sheet section-gap">
        <div className="section-heading">
          <h2>Collector jobs</h2>
          <span>Reported in heartbeats</span>
        </div>
        <ResourceState
          loading={collectors.loading}
          error={collectors.error}
          data={collectors.data}
          onRetry={() => void collectors.reload()}
        >
          {(records) => {
            const rows = records.flatMap((collector) =>
              (collector.jobs ?? []).map((job) => ({ collector, job }))
            );
            return rows.length ? (
              <div className="responsive-table">
                <table>
                  <thead>
                    <tr>
                      <th>Collector</th>
                      <th>Job</th>
                      <th>Schedule</th>
                      <th>Last run</th>
                      <th>State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map(({ collector, job }) => (
                      <tr key={`${collector.id}-${job.id}`}>
                        <td data-label="Collector">
                          <strong>{collector.machineName}</strong>
                          <small>{collector.id}</small>
                        </td>
                        <td data-label="Job">
                          <strong className="mono">{job.id}</strong>
                          <small className="job-description">
                            {jobDescriptions[job.id] ?? "Bower recurring job."}
                          </small>
                        </td>
                        <td data-label="Schedule">{describeSchedule(job.schedule)}</td>
                        <td data-label="Last run">
                          {job.lastRunAt ? formatDate(job.lastRunAt) : "-"}
                        </td>
                        <td data-label="State">
                          <JobStateLabel value={job.lastState} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                icon={<Timer aria-hidden="true" />}
                title="No collector job reports yet"
                detail="Approved collectors report maintenance jobs with each heartbeat. Check Collectors to see whether a machine is approved and reporting."
                action={{ to: "/collectors", label: "Check collectors" }}
              />
            );
          }}
        </ResourceState>
      </section>
    </Page>
  );
}
