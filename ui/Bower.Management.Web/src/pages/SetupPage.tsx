import { Download, KeyRound, RefreshCw, Send } from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useApi, useApiDownload } from "../api";
import { CheckList, GuidedStep, Stepper } from "../components/guided";
import { EmptyState, Page, ResourceState } from "../components/ui";
import { useResource } from "../hooks/useResource";
import { stepCopy } from "../lib/setupSteps";
import { formatDate } from "../lib/format";
import type {
  SetupCanaryRun,
  SetupCheckResult,
  SetupStatus,
  SetupStep,
  SetupStepId
} from "../types";

const POLL_MILLISECONDS = 5000;
/** Failed polls back off (10 s, 20 s, 40 s) up to this ceiling. */
const MAX_POLL_MILLISECONDS = 60000;

export function SetupPage() {
  const setup = useResource<SetupStatus>("/api/setup");
  const { revalidate } = setup;
  const [search] = useSearchParams();
  const requestedStep = search.get("step");
  const previousRequest = useRef<string | null>(null);
  const [selected, setSelected] = useState<SetupStepId | null>(null);
  const [failures, setFailures] = useState(0);
  const [polls, setPolls] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  const refreshInFlight = useRef(false);
  const mounted = useRef(true);
  const running = setup.data?.latestRun?.state === "running";
  const announcement = useAnnouncement(setup.data);
  const pollDelay = Math.min(POLL_MILLISECONDS * 2 ** failures, MAX_POLL_MILLISECONDS);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function handleRefresh() {
    if (refreshInFlight.current || setup.loading) {
      return;
    }
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      await revalidate();
    } finally {
      refreshInFlight.current = false;
      if (mounted.current) {
        setRefreshing(false);
      }
    }
  }

  // Open the first unfinished step once, then stay on the step the person chose, so saving
  // shows that step's new state instead of jumping ahead.
  useEffect(() => {
    if (setup.data && (selected === null || previousRequest.current !== requestedStep)) {
      previousRequest.current = requestedStep;
      setSelected(setup.data.steps.find(step => step.id === requestedStep)?.id ?? firstUnfinished(setup.data.steps));
    }
  }, [selected, setup.data, requestedStep]);

  // Every attempt re-arms the timer (polls changes), so one failed request never stops polling.
  useEffect(() => {
    if (!running) {
      setFailures(0);
      return undefined;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void revalidate().then((ok) => {
        if (cancelled) {
          return;
        }
        setFailures((count) => (ok ? 0 : count + 1));
        setPolls((count) => count + 1);
      });
    }, pollDelay);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [running, revalidate, pollDelay, polls]);

  return (
    <Page
      title="Set up Bower"
      description="Seven steps from an empty tenant to a test event Bower has found in Microsoft Sentinel. Progress is saved on the server, so you can stop and come back."
    >
      <p className="visually-hidden" role="status" aria-live="polite" aria-atomic="true" data-testid="setup-announcer">
        {announcement}
      </p>
      {setup.data && (
        <div className="fleet-updated">
          <span>Server-backed setup progress</span>
          <button
            className="button button--secondary"
            type="button"
            disabled={refreshing || setup.loading}
            onClick={() => void handleRefresh()}
          >
            <RefreshCw aria-hidden="true" size={14} /> {refreshing ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      )}
      {setup.refreshError && setup.data && (
        <div className="alert" role="status">
          Could not refresh setup progress. Showing what was last loaded
          {running ? `; trying again in ${Math.round(pollDelay / 1000)} seconds.` : "."}
        </div>
      )}
      <ResourceState loading={setup.loading} error={setup.error} data={setup.data} onRetry={() => void setup.reload()}>
        {(status) => {
          const current = selected ?? firstUnfinished(status.steps);
          const foundIndex = status.steps.findIndex((item) => item.id === current);
          const index = foundIndex >= 0 ? foundIndex : 0;
          const step = status.steps[index];
          const previous = status.steps[index - 1];
          const next = status.steps[index + 1];
          if (!step) {
            return <>
              <EmptyState title="No setup steps available" detail="Refresh setup progress. If this stays empty, ask your administrator to check the management service." />
              <button className="button button--secondary" type="button" onClick={() => void setup.reload()}>Refresh setup progress</button>
            </>;
          }
          const stepTitle = stepCopy[step.id]?.title ?? step.id;
          return (
            <>
              {!status.canChange && (
                <div className="permission-note setup-note">
                  <KeyRound aria-hidden="true" />
                  <p>
                    Viewing only. Someone with the <code>Bower.Administrator</code> app role makes
                    setup changes; you can follow progress here.
                  </p>
                </div>
              )}
              <div className="setup-layout">
                <Stepper
                  label="Setup steps"
                  current={step.id}
                  steps={status.steps.map((item) => ({
                    id: item.id,
                    title: stepCopy[item.id]?.title ?? item.id,
                    state: item.state
                  }))}
                  onSelect={(id) => setSelected(id as SetupStepId)}
                />
                <GuidedStep
                  id={step.id}
                  number={index + 1}
                  total={status.steps.length}
                  title={stepTitle}
                  state={step.state}
                  stateLabel={stateLabel(step, status.latestRun)}
                  why={stepCopy[step.id]?.why ?? ""}
                >
                  <CheckList label={`${stepTitle} checks`} checks={step.checks} />
                  <UpdatedLine step={step} />
                  <StepBody step={step} status={status} onChanged={revalidate} />
                  <div className="button-row guided-step__nav">
                    {previous && (
                      <button
                        className="button button--secondary"
                        type="button"
                        onClick={() => setSelected(previous.id)}
                      >
                        Back
                      </button>
                    )}
                    {next && (
                      <button
                        className="button button--secondary"
                        type="button"
                        onClick={() => setSelected(next.id)}
                      >
                        Next step
                      </button>
                    )}
                  </div>
                </GuidedStep>
              </div>
            </>
          );
        }}
      </ResourceState>
    </Page>
  );
}

const announcedStates: Record<SetupStep["state"], string> = {
  complete: "Done",
  attention: "Needs attention",
  blocked: "Waiting on earlier steps",
  "in-progress": "In progress",
  "not-started": "Not started"
};

/**
 * Polite announcement of what changed since the last load: a finished test event, or steps
 * whose state changed. Nothing is announced for the first load.
 */
function useAnnouncement(status: SetupStatus | null): string {
  const previous = useRef<SetupStatus | null>(null);
  const [message, setMessage] = useState("");
  useEffect(() => {
    const before = previous.current;
    previous.current = status;
    if (!before || !status || before === status) {
      return;
    }
    const parts: string[] = [];
    const run = status.latestRun;
    // A run that finished since the last load, including one that finished between polls.
    if (
      run &&
      run.state !== "running" &&
      (before.latestRun?.id !== run.id || before.latestRun.state === "running")
    ) {
      parts.push(`Test event finished. ${proofResult(run)}.`);
    }
    for (const step of status.steps) {
      const old = before.steps.find((item) => item.id === step.id);
      if (old && old.state !== step.state) {
        parts.push(`${stepCopy[step.id]?.title ?? step.id}: ${announcedStates[step.state] ?? step.state}.`);
      }
    }
    if (parts.length) {
      setMessage(parts.join(" "));
    }
  }, [status]);
  return message;
}

function firstUnfinished(steps: SetupStep[]): SetupStepId {
  return (steps.find((step) => step.state !== "complete") ?? steps.at(-1))?.id ?? "sign-in";
}

/** Proof wording: only a verified run says "Verified"; simulated always says so. */
function stateLabel(step: SetupStep, run: SetupCanaryRun | null): string | undefined {
  if (step.id !== "proof" || !run || run.state === "running") {
    return undefined;
  }
  if (run.mode === "verified") {
    return "Verified in Sentinel";
  }
  if (run.mode === "simulated") {
    return "Simulated, not proof";
  }
  return undefined;
}

function UpdatedLine({ step }: { step: SetupStep }) {
  if (!step.updatedBy || !step.updatedAt) {
    return null;
  }
  return (
    <p className="form-help">
      Last changed by {step.updatedBy}, {formatDate(step.updatedAt)}.
    </p>
  );
}

function StepBody({
  step,
  status,
  onChanged
}: {
  step: SetupStep;
  status: SetupStatus;
  onChanged: () => Promise<unknown>;
}) {
  switch (step.id) {
    case "entra":
      return (
        <p className="supporting-copy setup-copy">
          Bower can only check what the API sees: the tenant it trusts and the roles in tokens. Compare
          your app registrations with <code>deploy/entra/api-app-manifest.json</code> and{" "}
          <code>deploy/entra/spa-app-manifest.json</code>. Your own roles are on the{" "}
          <Link to="/access">Access</Link> page.
        </p>
      );
    case "destination":
      return <DestinationBody status={status} onChanged={onChanged} />;
    case "collector":
      return (
        <p className="supporting-copy setup-copy">
          Approval needs a reason and is recorded in approval history and the audit log. Open{" "}
          <Link to="/approvals">Approvals</Link> to review waiting collectors.
        </p>
      );
    case "probe":
      return <ProbeBody status={status} onChanged={onChanged} />;
    case "canary":
      return <CanaryBody step={step} status={status} onChanged={onChanged} />;
    case "proof":
      return <ProofBody run={status.latestRun} />;
    default:
      return null;
  }
}

function useAction(onChanged: () => Promise<unknown>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlight = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function run(action: () => Promise<unknown>): Promise<boolean> {
    if (inFlight.current) {
      return false;
    }
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      await action();
      await onChanged();
      return true;
    } catch (actionError) {
      if (mounted.current) {
        setError(actionError instanceof Error ? actionError.message : "The request failed.");
      }
      return false;
    } finally {
      inFlight.current = false;
      if (mounted.current) {
        setBusy(false);
      }
    }
  }
  return { busy, error, setError, run };
}

function ActionError({ id, error }: { id?: string; error: string | null }) {
  return error ? (
    <div id={id} className="alert alert--danger" role="alert">
      {error}
    </div>
  ) : null;
}

function DestinationBody({
  status,
  onChanged
}: {
  status: SetupStatus;
  onChanged: () => Promise<unknown>;
}) {
  const api = useApi();
  const download = useApiDownload();
  const save = useAction(onChanged);
  const [checking, setChecking] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const checkInFlight = useRef(false);
  const downloadInFlight = useRef(false);
  const mounted = useRef(true);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [result, setResult] = useState<SetupCheckResult | null>(null);
  const destination = status.destination;
  const serverWorkspaceId = destination?.workspaceId ?? "";
  const serverWorkspaceResourceId = destination?.workspaceResourceId ?? "";
  const serverDcrResourceId = destination?.dcrResourceId ?? "";
  const serverTable = destination?.table ?? "BowerSecurity_CL";
  const [workspaceId, setWorkspaceId] = useState(serverWorkspaceId);
  const [workspaceResourceId, setWorkspaceResourceId] = useState(serverWorkspaceResourceId);
  const [dcrResourceId, setDcrResourceId] = useState(serverDcrResourceId);
  const [table, setTable] = useState(serverTable);
  const [dirty, setDirty] = useState(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    if (!dirty) {
      setWorkspaceId(serverWorkspaceId);
      setWorkspaceResourceId(serverWorkspaceResourceId);
      setDcrResourceId(serverDcrResourceId);
      setTable(serverTable);
    }
  }, [dirty, serverWorkspaceId, serverWorkspaceResourceId, serverDcrResourceId, serverTable]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedWorkspaceId = workspaceId.trim();
    const trimmedWorkspaceResourceId = workspaceResourceId.trim();
    const trimmedDcrResourceId = dcrResourceId.trim();
    const trimmedTable = table.trim();
    if (!trimmedWorkspaceId) {
      save.setError("Enter a workspace ID before saving.");
      return;
    }
    const saved = await save.run(() =>
      api("/api/setup/destination", {
        method: "POST",
        body: JSON.stringify({
          workspaceId: trimmedWorkspaceId,
          workspaceResourceId: trimmedWorkspaceResourceId,
          dcrResourceId: trimmedDcrResourceId,
          table: trimmedTable
        })
      })
    );
    if (saved && mounted.current) {
      setDirty(false);
    }
  }

  async function check() {
    if (checkInFlight.current) {
      return;
    }
    checkInFlight.current = true;
    setChecking(true);
    setCheckError(null);
    try {
      const nextResult = await api<SetupCheckResult>("/api/setup/destination/check", { method: "POST" });
      if (mounted.current) {
        setResult(nextResult);
      }
    } catch (error) {
      if (mounted.current) {
        setResult(null);
        setCheckError(error instanceof Error ? error.message : "The check failed.");
      }
    } finally {
      checkInFlight.current = false;
      if (mounted.current) {
        setChecking(false);
      }
    }
  }

  async function downloadTemplate() {
    if (downloadInFlight.current) {
      return;
    }
    downloadInFlight.current = true;
    setDownloading(true);
    setCheckError(null);
    try {
      await download("/api/setup/dcr-template", "bower-dcr.json");
    } catch (error: unknown) {
      if (mounted.current) {
        setCheckError(error instanceof Error ? error.message : "The download failed.");
      }
    } finally {
      downloadInFlight.current = false;
      if (mounted.current) {
        setDownloading(false);
      }
    }
  }

  const canCheck =
    status.canChange &&
    status.canary.verifierConfigured &&
    Boolean(destination?.dcrResourceId || destination?.workspaceResourceId);

  return (
    <>
      {status.canChange ? (
        <form
          className="parser-form setup-form"
          onSubmit={(event) => void submit(event)}
        >
          <ActionError id="setup-destination-error" error={save.error} />
          <label htmlFor="setup-workspace-id">Workspace ID</label>
          <input
            id="setup-workspace-id"
            name="workspaceId"
            type="text"
            required
            disabled={save.busy}
            autoComplete="off"
            spellCheck={false}
            value={workspaceId}
            onChange={(event) => {
              setWorkspaceId(event.target.value);
              setDirty(true);
              if (save.error) {
                save.setError(null);
              }
            }}
            aria-invalid={save.error ? true : undefined}
            aria-describedby={
              save.error ? "setup-workspace-id-help setup-destination-error" : "setup-workspace-id-help"
            }
          />
          <p className="form-help" id="setup-workspace-id-help">
            Required. A GUID on the workspace's Overview page in the Azure portal.
          </p>
          <label htmlFor="setup-workspace-resource-id">Workspace resource ID (optional)</label>
          <input
            id="setup-workspace-resource-id"
            name="workspaceResourceId"
            type="text"
            disabled={save.busy}
            autoComplete="off"
            spellCheck={false}
            value={workspaceResourceId}
            onChange={(event) => {
              setWorkspaceResourceId(event.target.value);
              setDirty(true);
              if (save.error) {
                save.setError(null);
              }
            }}
            aria-describedby="setup-workspace-resource-id-help"
          />
          <p className="form-help" id="setup-workspace-resource-id-help">
            Starts with <code>/subscriptions/</code>. Lets Bower check the table and read its retention.
          </p>
          <label htmlFor="setup-dcr-resource-id">Data collection rule resource ID (optional)</label>
          <input
            id="setup-dcr-resource-id"
            name="dcrResourceId"
            type="text"
            disabled={save.busy}
            autoComplete="off"
            spellCheck={false}
            value={dcrResourceId}
            onChange={(event) => {
              setDcrResourceId(event.target.value);
              setDirty(true);
              if (save.error) {
                save.setError(null);
              }
            }}
            aria-describedby="setup-dcr-resource-id-help"
          />
          <p className="form-help" id="setup-dcr-resource-id-help">
            The rule your collector sends through. Lets Bower check it for drift.
          </p>
          <label htmlFor="setup-table">Table</label>
          <input
            id="setup-table"
            name="table"
            type="text"
            disabled={save.busy}
            autoComplete="off"
            spellCheck={false}
            value={table}
            onChange={(event) => {
              setTable(event.target.value);
              setDirty(true);
              if (save.error) {
                save.setError(null);
              }
            }}
          />
          <div className="button-row">
            <button className="button button--primary" type="submit" disabled={save.busy}>
              {save.busy ? "Saving…" : "Save destination"}
            </button>
          </div>
        </form>
      ) : (
        destination && (
          <dl className="detail-list">
            <div>
              <dt>Workspace ID</dt>
              <dd>{destination.workspaceId}</dd>
            </div>
            <div>
              <dt>Table</dt>
              <dd>{destination.table}</dd>
            </div>
          </dl>
        )
      )}

      <div className="setup-subsection">
        <h3>Check the rule and table</h3>
        <p className="form-help">
          Read-only. Bower reads the deployed rule and table with its verifier identity and compares
          them with what it sends, as <code>bower doctor</code> does.
        </p>
        <div className="button-row">
          {status.canChange && (
            <button
              className="button button--secondary"
              type="button"
              disabled={!canCheck || checking}
              onClick={() => void check()}
            >
              {checking ? "Checking…" : "Check the rule and table"}
            </button>
          )}
          <button
            className="button button--secondary"
            type="button"
            disabled={downloading}
            onClick={() => void downloadTemplate()}
          >
            <Download aria-hidden="true" />
            {downloading ? "Downloading…" : "Download DCR template"}
          </button>
        </div>
        {!status.canary.verifierConfigured && (
          <p className="form-help">
            The check needs a read-only verifier identity on the management server
            (<code>Bower:Setup:Canary:Credential</code>).
          </p>
        )}
        <p className="form-help">
          Bower never creates Azure resources. Deploy the template yourself, for example with{" "}
          <code>az deployment group create -g RESOURCE-GROUP -f bower-dcr.json -p workspaceName=WORKSPACE</code>.
        </p>
        <ActionError error={checkError} />
        {result && (
          <div role="status">
            <CheckList label="Rule and table check results" checks={result.checks} />
            <p className="form-help">Checked {formatDate(result.checkedAt)}.</p>
          </div>
        )}
      </div>
    </>
  );
}

function ProbeBody({ status, onChanged }: { status: SetupStatus; onChanged: () => Promise<unknown> }) {
  const api = useApi();
  const save = useAction(onChanged);
  const chosen = status.probe?.profile;
  const serverProfile = chosen ?? "generic";
  const [selectedProfile, setSelectedProfile] = useState(serverProfile);
  const [dirty, setDirty] = useState(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    if (!dirty) {
      setSelectedProfile(serverProfile);
    }
  }, [dirty, serverProfile]);

  if (!status.canChange) {
    const option = status.probeOptions.find((item) => item.profile === chosen);
    return option ? <p className="supporting-copy setup-copy">{option.description}</p> : null;
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedProfile) {
      return;
    }
    const saved = await save.run(() =>
      api("/api/setup/probe-profile", {
        method: "POST",
        body: JSON.stringify({ profile: selectedProfile })
      })
    );
    if (saved && mounted.current) {
      setDirty(false);
    }
  }

  return (
    <form
      className="setup-form"
      onSubmit={(event) => void submit(event)}
    >
      <ActionError error={save.error} />
      <fieldset className="choice-list" disabled={save.busy}>
        <legend>Test to run</legend>
        {status.probeOptions.map((option) => (
          <label key={option.profile} className="choice-list__item">
            <input
              type="radio"
              name="profile"
              value={option.profile}
              checked={option.profile === selectedProfile}
              onChange={() => {
                setSelectedProfile(option.profile);
                setDirty(true);
                if (save.error) {
                  save.setError(null);
                }
              }}
            />
            <span>
              <strong>{option.title}</strong>
              <span>{option.description}</span>
              <code>{option.profile}</code>
            </span>
          </label>
        ))}
      </fieldset>
      <div className="button-row">
        <button className="button button--primary" type="submit" disabled={save.busy}>
          {save.busy ? "Saving…" : "Save choice"}
        </button>
      </div>
    </form>
  );
}

function CanaryBody({
  step,
  status,
  onChanged
}: {
  step: SetupStep;
  status: SetupStatus;
  onChanged: () => Promise<unknown>;
}) {
  const api = useApi();
  const send = useAction(onChanged);
  const run = status.latestRun;
  const ready = step.state !== "blocked" && step.state !== "in-progress";

  return (
    <>
      {run && (
        <dl className="detail-list">
          <Detail label="Test">{run.profile}</Detail>
          <Detail label="Test event ID">{run.eventId ?? "Not sent"}</Detail>
          <Detail label="Requested">
            {run.requestedBy}, {formatDate(run.requestedAt)}
          </Detail>
        </dl>
      )}
      {status.canChange && (
        <>
          <ActionError error={send.error} />
          <div className="button-row">
            <button
              className="button button--primary"
              type="button"
              disabled={!ready || send.busy}
              onClick={() => void send.run(() => api("/api/setup/canary", { method: "POST" }))}
            >
              <Send aria-hidden="true" />
              {step.state === "in-progress"
                ? "Test in progress…"
                : run
                  ? "Send another test event"
                  : "Send test event"}
            </button>
          </div>
          <p className="form-help">
            The server waits up to {status.canary.timeoutMinutes} minutes for the event to appear in
            Sentinel. You can leave this page; progress is saved.
          </p>
        </>
      )}
    </>
  );
}

function ProofBody({ run }: { run: SetupCanaryRun | null }) {
  const download = useApiDownload();
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const downloadInFlight = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    setError(null);
  }, [run?.id]);

  if (!run || run.state === "running") {
    return null;
  }

  async function downloadBundle() {
    if (!run || downloadInFlight.current) {
      return;
    }
    downloadInFlight.current = true;
    setDownloading(true);
    setError(null);
    try {
      await download(
        `/api/setup/canary/runs/${encodeURIComponent(run.id)}/bundle`,
        `bower-evidence-${run.id}.json`
      );
    } catch (downloadError: unknown) {
      if (mounted.current) {
        setError(
          downloadError instanceof Error ? downloadError.message : "The download failed."
        );
      }
    } finally {
      downloadInFlight.current = false;
      if (mounted.current) {
        setDownloading(false);
      }
    }
  }

  return (
    <>
      <dl className="detail-list">
        <Detail label="Result">{proofResult(run)}</Detail>
        <Detail label="Test event ID">{run.eventId ?? "Not sent"}</Detail>
        <Detail label="Workspace and table">
          {run.workspaceId} · {run.table}
        </Detail>
        {run.mode === "verified" && typeof run.latencySeconds === "number" && Number.isFinite(run.latencySeconds) && (
          <Detail label="Time to arrive">{run.latencySeconds} seconds</Detail>
        )}
        {run.completedAt && <Detail label="Finished">{formatDate(run.completedAt)}</Detail>}
        <Detail label="Evidence signature">{run.hasSignature ? "Signed" : "Unsigned"}</Detail>
      </dl>
      {run.hasBundle && (
        <>
          <ActionError error={error} />
          <div className="button-row">
            <button
              className="button button--secondary"
              type="button"
              disabled={downloading}
              onClick={() => void downloadBundle()}
            >
              <Download aria-hidden="true" />
              {downloading
                ? "Downloading…"
                : run.mode === "simulated"
                  ? "Download simulated evidence bundle"
                  : "Download evidence bundle"}
            </button>
          </div>
          <p className="form-help">
            Metadata only. Check it with <code>bower evidence verify</code> and your public key.
          </p>
        </>
      )}
    </>
  );
}

function proofResult(run: SetupCanaryRun): string {
  if (run.mode === "verified") {
    return "Verified in Sentinel";
  }
  if (run.mode === "simulated") {
    return "Simulated: no Sentinel query ran, so this is not proof";
  }
  // Failed runs use the server's outcome text, which says whether Sentinel was queried at all.
  if (run.state === "interrupted" || run.collectorAccepted) {
    return `Not proven. ${run.message ?? "The test did not complete."}`;
  }
  return "Not sent";
}

function Detail({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

