import { FilePlus2, KeyRound, RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { useApi } from "../api";
import {
  EmptyState,
  HistoryTable,
  Page,
  PrivacyProfileLabel,
  ResourceState,
  StatusBadge,
  VersionStatusBadge
} from "../components/ui";
import { useAccess } from "../hooks/useAccess";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type {
  Collector,
  PrivacyProfileAssignment,
  PrivacyProfileVersionDetail,
  PrivacyProfileVersionSummary
} from "../types";
import { PrivacyProfileEditor, starterProfile } from "./PrivacyProfileEditor";
import { PrivacyProfileVersionPanel, versionDetailHeadingId } from "./PrivacyProfileVersionPanel";
import { GuidedPrivacyEditor } from "./GuidedPrivacyEditor";

function focusDetailHeading() {
  window.setTimeout(() => document.getElementById(versionDetailHeadingId)?.focus(), 0);
}

function groupByProfile(versions: PrivacyProfileVersionSummary[]) {
  const groups = new Map<string, PrivacyProfileVersionSummary[]>();
  for (const version of versions) {
    const group = groups.get(version.profileId);
    if (group) {
      group.push(version);
    } else {
      groups.set(version.profileId, [version]);
    }
  }
  return [...groups.entries()];
}

export function PrivacyProfilesPage() {
  const api = useApi();
  const [detailRefresh, setDetailRefresh] = useState(0);
  const versions = useResource<PrivacyProfileVersionSummary[]>("/api/privacy-profiles");
  const assignments = useResource<PrivacyProfileAssignment[]>(
    "/api/privacy-profiles/assignments"
  );
  const collectors = useResource<Collector[]>("/api/collectors");
  const access = useAccess();
  const [params, setParams] = useSearchParams();
  const selectedId = params.get("version");
  const [editor, setEditor] = useState<{ content: string; basedOn: string | null } | null>(
    null
  );
  const [opening, setOpening] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const refreshInFlight = useRef(false);
  const openInFlight = useRef(false);
  const mounted = useRef(true);
  const [guided, setGuided] = useState(false);
  const Editor = guided ? GuidedPrivacyEditor : PrivacyProfileEditor;
  const [message, setMessage] = useState<{ tone: "positive" | "danger"; text: string } | null>(
    null
  );
  const canAuthor = access.canOperate;

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function handleRefresh() {
    if (refreshInFlight.current || refreshing || versions.loading || collectors.loading || assignments.loading) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      setDetailRefresh((value) => value + 1);
      await Promise.all([versions.revalidate(), collectors.revalidate(), assignments.revalidate()]);
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  function select(id: string) {
    setParams({ version: id });
    focusDetailHeading();
  }

  async function openEditor(useForms = false) {
    if (openInFlight.current) {
      return;
    }
    setGuided(useForms);
    const sourceId = selectedId ?? versions.data?.[0]?.id ?? null;
    setMessage(null);
    if (!sourceId) {
      setEditor({ content: starterProfile, basedOn: null });
      return;
    }
    openInFlight.current = true;
    setOpening(true);
    try {
      const source = await api<PrivacyProfileVersionDetail>(
        `/api/privacy-profiles/versions/${encodeURIComponent(sourceId)}`
      );
      if (mounted.current) {
        setEditor({ content: source.content, basedOn: `${source.profileId}@${source.version}` });
      }
    } catch (error) {
      if (mounted.current) {
        setMessage({
          tone: "danger",
          text: error instanceof Error ? error.message : "Could not load the version to prefill."
        });
      }
    } finally {
      openInFlight.current = false;
      if (mounted.current) {
        setOpening(false);
      }
    }
  }

  function changed(text: string) {
    setMessage({ tone: "positive", text });
    setDetailRefresh((value) => value + 1);
    void Promise.all([versions.revalidate(), collectors.revalidate(), assignments.revalidate()]);
  }

  return (
    <Page
      title="Privacy profiles"
      description="Versioned privacy profiles with custom detectors. Every privacy profile version needs a second person to approve it before an administrator can assign it to collectors."
    >
      <div className="fleet-updated">
        <span>Versions, collector sync status and assignment history</span>
        <button
          className="button button--secondary"
          type="button"
          disabled={refreshing || versions.loading || collectors.loading || assignments.loading}
          onClick={() => void handleRefresh()}
        >
          <RefreshCw aria-hidden="true" size={14} /> {refreshing ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      {(versions.refreshError || collectors.refreshError || assignments.refreshError) && (
        <div className="alert" role="status">
          Could not refresh privacy profiles:{" "}
          {versions.refreshError ?? collectors.refreshError ?? assignments.refreshError}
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

      {access.error && (
        <div className="alert alert--danger" role="alert">
          Could not check your permissions. Editing is unavailable until this check succeeds.{" "}
          <button className="button button--secondary" type="button" onClick={() => void access.reload()}>
            Retry permission check
          </button>
        </div>
      )}

      {access.loading && (
        <p className="home-card__note" role="status">
          Checking your permissions…
        </p>
      )}

      {access.data &&
        (canAuthor ? (
          !editor && (
            <div className="button-row">
              <button className="button button--primary" type="button" disabled={opening || versions.loading} onClick={() => void openEditor(true)}>
                Edit with forms
              </button>
              <button
                className="button button--secondary"
                type="button"
                disabled={opening || versions.loading}
                onClick={() => void openEditor()}
              >
                <FilePlus2 aria-hidden="true" />
                {opening ? "Loading…" : "Submit new version"}
              </button>
            </div>
          )
        ) : (
          <div className="permission-note">
            <KeyRound aria-hidden="true" />
            <p>
              Viewing only. An Entra assignment for <code>Bower.Operator</code>,{" "}
              <code>Bower.Approver</code> or <code>Bower.Administrator</code> is required to
              submit a privacy profile version.
            </p>
          </div>
        ))}

      {editor && (
        <Editor
          initialContent={editor.content}
          basedOn={editor.basedOn}
          onCancel={() => setEditor(null)}
          onSubmitted={(detail) => {
            setEditor(null);
            changed(
              `Submitted ${detail.profileId}@${detail.version} for review. Another approver must approve it.`
            );
            select(detail.id);
          }}
        />
      )}

      <section className="section-gap" aria-labelledby="privacy-versions-title">
        <div className="subsection-heading">
          <div>
            <h2 id="privacy-versions-title">Privacy profile versions</h2>
            <p>Immutable submitted copies, newest first.</p>
          </div>
          <span>Latest 500</span>
        </div>
        <ResourceState loading={versions.loading} error={versions.error} data={versions.data} onRetry={() => void versions.reload()}>
          {(records) =>
            records.length ? (
              <div className="version-groups">
                {groupByProfile(records).map(([profileId, items]) => (
                  <section className="sheet" key={profileId} aria-label={profileId}>
                    <div className="section-heading">
                      <h3 className="mono">{profileId}</h3>
                      <span>
                        {items.length} version{items.length === 1 ? "" : "s"}
                      </span>
                    </div>
                    <VersionTable items={items} selectedId={selectedId} onSelect={select} />
                  </section>
                ))}
              </div>
            ) : (
              <EmptyState
                icon={<ShieldCheck aria-hidden="true" />}
                title="No privacy profile versions"
                detail="Ask an operator to choose Edit with forms or Submit new version above, then have it approved and assigned. Collectors keep their existing local or built-in protections until then."
              />
            )
          }
        </ResourceState>
      </section>

      {selectedId && (
        <PrivacyProfileVersionPanel
          key={selectedId}
          id={selectedId}
          access={access.data}
          collectors={collectors.data}
          refresh={detailRefresh}
          onChanged={changed}
        />
      )}

      <section className="sheet section-gap">
        <div className="section-heading">
          <h2>Collector sync status</h2>
          <span>Reported in heartbeats</span>
        </div>
        <ResourceState
          loading={collectors.loading}
          error={collectors.error}
          data={collectors.data}
          onRetry={() => void collectors.reload()}
        >
          {(records) =>
            records.length ? (
              <div className="responsive-table">
                <table>
                  <thead>
                    <tr>
                      <th>Collector</th>
                      <th>Status</th>
                      <th>Privacy profile</th>
                      <th>Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {records.map((collector) => (
                      <tr key={collector.id}>
                        <td data-label="Collector">
                          <strong>{collector.machineName}</strong>
                          <small>{collector.id}</small>
                        </td>
                        <td data-label="Status">
                          <StatusBadge status={collector.status} />
                        </td>
                        <td data-label="Privacy profile">
                          <PrivacyProfileLabel collector={collector} />
                        </td>
                        <td data-label="Last seen">{formatDate(collector.lastSeenAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                title="No collectors enrolled"
                detail="Connect and approve your first collector in Setup, then assign an approved privacy profile version here."
                action={{ to: "/help#setup-checklist", label: "View setup checklist" }}
              />
            )
          }
        </ResourceState>
        {access.data?.roles.includes("Bower.Administrator") && collectors.data && (
          <ClearAssignmentForm collectors={collectors.data} onChanged={changed} />
        )}
      </section>

      <section className="sheet section-gap">
        <div className="section-heading">
          <h2>Assignment history</h2>
          <span>Latest 250</span>
        </div>
        <ResourceState
          loading={assignments.loading}
          error={assignments.error}
          data={assignments.data}
          onRetry={() => void assignments.reload()}
        >
          {(records) =>
            records.length ? (
              <HistoryTable
                headings={["When", "Collector", "Action", "Privacy profile version", "Actor", "Reason"]}
                rows={records.map((item) => [
                  formatDate(item.occurredAt),
                  item.collectorId,
                  item.action === "assigned" ? "Assigned" : "Cleared",
                  item.profileId && item.version ? `${item.profileId}@${item.version}` : "-",
                  item.actorName ?? "-",
                  item.reason
                ])}
              />
            ) : (
              <EmptyState
                title="No assignments recorded"
                detail="Select an approved version and assign it to a collector above. Assignments are recorded here with who made the change and why."
              />
            )
          }
        </ResourceState>
      </section>
    </Page>
  );
}

function ClearAssignmentForm({
  collectors,
  onChanged
}: {
  collectors: Collector[];
  onChanged: (message: string) => void;
}) {
  const api = useApi();
  const assigned = collectors.filter((collector) => collector.desiredPrivacyProfile);
  const [collectorId, setCollectorId] = useState(assigned[0]?.id ?? "none");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const clearInFlight = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  if (!assigned.length) {
    return null;
  }
  const target = assigned.find((collector) => collector.id === collectorId) ?? assigned[0]!;

  async function clear(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (clearInFlight.current) {
      return;
    }
    const trimmed = reason.trim();
    if (!trimmed) {
      setError("Enter a reason before clearing.");
      return;
    }
    clearInFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      await api<Collector>(
        `/api/collectors/${encodeURIComponent(target.id)}/privacy-profile/clear`,
        { method: "POST", body: JSON.stringify({ reason: trimmed }) }
      );
      if (mounted.current) {
        setReason("");
        onChanged(
          `Cleared the privacy profile assignment on ${target.machineName}. It returns to the built-in default privacy profile on its next sync and restart.`
        );
      }
    } catch (requestError) {
      if (mounted.current) {
        setError(requestError instanceof Error ? requestError.message : "Clearing failed.");
      }
    } finally {
      clearInFlight.current = false;
      if (mounted.current) {
        setBusy(false);
      }
    }
  }

  return (
    <form
      className="approval-form"
      aria-labelledby="privacy-clear-title"
      onSubmit={(event) => void clear(event)}
    >
      <h3 id="privacy-clear-title">Clear assignment</h3>
      {error && (
        <div id="privacy-clear-error" className="alert alert--danger" role="alert">
          {error}
        </div>
      )}
      <label htmlFor="privacy-clear-collector">Collector</label>
      <select
        id="privacy-clear-collector"
        value={target.id}
        disabled={busy}
        onChange={(event) => setCollectorId(event.target.value)}
      >
        {assigned.map((collector) => (
          <option key={collector.id} value={collector.id}>
            {collector.machineName} · {collector.desiredPrivacyProfile!.profileId}@
            {collector.desiredPrivacyProfile!.version}
          </option>
        ))}
      </select>
      <label htmlFor="privacy-clear-reason">Clear reason</label>
      <textarea
        id="privacy-clear-reason"
        value={reason}
        maxLength={500}
        required
        disabled={busy}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? "privacy-clear-help privacy-clear-error" : "privacy-clear-help"}
        placeholder="Example: roll back employee-id masking per incident BWR-214"
        onChange={(event) => {
          setReason(event.target.value);
          if (error) {
            setError(null);
          }
        }}
      />
      <span className="approval-help" id="privacy-clear-help">
        Required. The collector returns to the built-in default privacy profile, not its
        local file.
      </span>
      <div className="button-row">
        <button className="button button--danger" type="submit" disabled={busy}>
          <ShieldOff aria-hidden="true" />
          {busy ? "Clearing…" : "Clear assignment"}
        </button>
      </div>
    </form>
  );
}

function VersionTable({
  items,
  selectedId,
  onSelect
}: {
  items: PrivacyProfileVersionSummary[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <div className="responsive-table">
      <table>
        <thead>
          <tr>
            <th>Version</th>
            <th>Status</th>
            <th>Author</th>
            <th>Created</th>
            <th>Reviewer</th>
            <th>Assigned collectors</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.id} className={item.id === selectedId ? "row--selected" : undefined}>
              <td data-label="Version">
                <button
                  className="text-button mono"
                  type="button"
                  aria-current={item.id === selectedId ? "true" : undefined}
                  onClick={() => onSelect(item.id)}
                >
                  {item.version}
                </button>
                <small title={item.changeSummary}>{item.changeSummary}</small>
              </td>
              <td data-label="Status">
                <VersionStatusBadge status={item.status} />
              </td>
              <td data-label="Author">{item.authorName ?? "-"}</td>
              <td data-label="Created">{formatDate(item.createdAt)}</td>
              <td data-label="Reviewer">
                {item.reviewerName ?? "-"}
                {item.reviewedAt && <small>{formatDate(item.reviewedAt)}</small>}
              </td>
              <td data-label="Assigned collectors">{item.assignedCollectors.toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
