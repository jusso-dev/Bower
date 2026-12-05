/**
 * This oracle owns `useResource`'s loading, reload, path-switching, and silent
 * background revalidation contract, checked on `{ data, loading, error, refreshError }`
 * after each action and settlement plus the boolean returned by `revalidate()`.
 * It owns `src/hooks/useResource.ts#useResource`.
 *
 * ```ts
 * const r = useResource(path, refresh)
 * // → { data: null, loading: true, error: null, refreshError: null } on mount
 * // → { data: value, loading: false, error: null, refreshError: null } when the latest load succeeds (204 → null)
 * // → { data: prevData, loading: false, error: null, refreshError: msg } and false when revalidate() fails
 * // → { data: value, loading: false, error: null, refreshError: null } and true when revalidate() succeeds
 * // → stale response from an earlier request or previous path leaves state unchanged (superseded revalidate() → false)
 * ```
 *
 * Why can a healthy resource screen suddenly display another machine's data or a
 * stale refresh warning? `useResource` drives pages that switch `path` in place
 * (such as `PrivacyProfileVersionPanel`) and pages that mix 60-second polling with
 * user-triggered refreshes (`HomePage`, `CollectorsPage`). Without tracking the
 * active request, a slow response from a previous `path` or an earlier poll settles
 * after a newer request and overwrites `data`, `error`, `refreshError`, or `loading`.
 *
 * Four moving parts govern the contract: the **active request** (the newest in-flight
 * fetch for the current `path`), an **explicit load** (mount, `path` change, `refresh`
 * increment, or `reload()`), **silent revalidation** (`revalidate()`), and the
 * **snapshot** (`{ data, loading, error, refreshError }`).
 *
 * 1. **Latest-request authority:** For every sequence of `path` changes, `refresh`
 *    increments, `reload()`, `revalidate()`, and settlement orders, a response from a
 *    previous `path` or an earlier request superseded by a newer one never writes
 *    `data`, `error`, or `refreshError` and never clears `loading`, and a superseded
 *    `revalidate()` resolves to `false`. Authority: `ui/Bower.Management.Web/AGENTS.md:9-11`,
 *    `src/pages/CollectorsPage.tsx:138`, and Decision by Justin Middler (GitHub jusso-dev),
 *    2026-12-05: ignore responses from superseded paths or older overlapping requests, and
 *    resolve a superseded `revalidate()` to `false`.
 * 2. **Explicit load lifecycle:** For every mount, `path` change, `refresh` increment,
 *    or `reload()`, `loading` becomes `true` and both `error` and `refreshError` clear
 *    to `null` while previous `data` stays in place until the new response succeeds; when
 *    that load settles as the active request, `loading` becomes `false`, setting `data`
 *    (normalizing empty `204`/`undefined` responses to `null`) on success or `error`
 *    (`"Unknown request failure."` for non-`Error` rejections) on failure. Authority:
 *    `src/hooks/useResource.ts:10-20`, `src/pages/HomePage.test.tsx:239-246`,
 *    `src/pages/CollectorsPage.test.tsx:89-95`, commit `761d65f`, and Decision by Justin
 *    Middler (GitHub jusso-dev), 2026-12-05: clear `refreshError` on loads, keep previous
 *    `data` until the new path responds, and normalize empty/undefined responses to `null`.
 * 3. **Silent background revalidation:** For every `revalidate()` settling as the active
 *    request, starting it does not set `loading` to `true`; on success `data` updates
 *    (normalizing empty responses to `null`), `loading` is `false`, both `error` and
 *    `refreshError` clear to `null`, and it resolves `true`; on failure `data` and
 *    `error` stay unchanged, `loading` is `false`, `refreshError` records the failure
 *    message (`"Unknown request failure."` for non-`Error` rejections), and it resolves
 *    `false`. Authority: `src/hooks/useResource.ts:24-28`, `src/pages/HomePage.test.tsx:248-277`,
 *    `src/pages/CollectorsPage.test.tsx:96-110`, commit `761d65f`, and Decision by Justin
 *    Middler (GitHub jusso-dev), 2026-12-05: normalize empty/undefined responses to `null`.
 * 4. **No unhandled throw:** For every valid `(path, refresh)` and any sequence of
 *    `reload()`, `revalidate()`, API rejections (including non-`Error` values), and
 *    unmounts while requests are in flight, `useResource`, `reload()`, and `revalidate()`
 *    never throw synchronously or leave an unhandled rejection. Authority:
 *    `src/hooks/useResource.ts:13-38`, `src/pages/HomePage.tsx:47`,
 *    `src/pages/CollectorsPage.tsx:40`.
 *
 * A pure state-machine model advances the active request sequence and predicts the exact
 * snapshot and `revalidate()` boolean at every step without calling production. Generated
 * and constructed histories cover path switches, same-path overlaps, `refresh` defaults
 * and bumps, `204` empty bodies, non-`Error` rejections, and mid-flight unmounts. The
 * driver renders `useResource` inside `AuthenticationProvider` with a deterministic
 * deferred `fetch` queue and observes the snapshot, fetch count, `revalidate()` return
 * values, and any thrown or unhandled errors at each step.
 *
 * Limits: runs under `AuthenticationProvider` in development mode without Entra token
 * refresh failures; `useApi` HTTP header and body parsing is outside this oracle's scope.
 */
import { act, cleanup, renderHook } from "@testing-library/react";
import fc from "fast-check";
import { createElement, type ReactNode } from "react";
import {
  differs,
  oracleProperty,
  pass,
  violation,
  type Observation,
  type Verdict
} from "@tanstack/oracles";
import { AuthenticationProvider } from "../auth";
import { useResource } from "./useResource";

// ---------------------------------------------------------------------------
// History grammar and resolution
// ---------------------------------------------------------------------------

const PATHS = ["/api/collectors/a", "/api/collectors/b", "/api/collectors/c"] as const;
type PathId = (typeof PATHS)[number];

const OUTCOMES = ["json", "empty204", "httpError", "nonErrorThrow"] as const;
type OutcomeKind = (typeof OUTCOMES)[number];

type RawStep =
  | { readonly kind: "switchPath"; readonly path: PathId }
  | { readonly kind: "bumpRefresh" }
  | { readonly kind: "passZeroRefresh" }
  | { readonly kind: "reload" }
  | { readonly kind: "revalidate" }
  | {
      readonly kind: "settle";
      readonly target: number;
      readonly outcome: OutcomeKind;
      readonly tag: number;
    }
  | { readonly kind: "unmount" };

interface ResourceHistory {
  readonly initialPath: PathId;
  readonly useDefaultRefresh: boolean;
  readonly initialRefresh: number;
  readonly steps: ReadonlyArray<RawStep>;
}

interface Payload {
  readonly path: PathId;
  readonly tag: number;
}

interface Snapshot {
  readonly data: Payload | null | undefined;
  readonly loading: boolean;
  readonly error: string | null;
  readonly refreshError: string | null;
}

type PlanStep =
  | {
      readonly kind: "switchPath";
      readonly path: PathId;
      readonly reqId: number | null;
    }
  | {
      readonly kind: "bumpRefresh";
      readonly refresh: number;
      readonly reqId: number;
    }
  | {
      readonly kind: "passZeroRefresh";
      readonly reqId: number | null;
    }
  | { readonly kind: "reload"; readonly reqId: number }
  | { readonly kind: "revalidate"; readonly reqId: number }
  | {
      readonly kind: "settle";
      readonly reqId: number;
      readonly outcome: OutcomeKind;
      readonly tag: number;
    }
  | { readonly kind: "unmount" };

interface ResourcePlan {
  readonly initialPath: PathId;
  readonly useDefaultRefresh: boolean;
  readonly initialRefresh: number;
  readonly steps: ReadonlyArray<PlanStep>;
  /** Remaining pending requests settled after the scenario so no promises leak. */
  readonly drain: ReadonlyArray<{
    readonly reqId: number;
    readonly outcome: OutcomeKind;
    readonly tag: number;
  }>;
}

const pathArb = fc.constantFrom<PathId>(...PATHS);
const outcomeArb = fc.constantFrom<OutcomeKind>(...OUTCOMES);

const rawStepArb: fc.Arbitrary<RawStep> = fc.oneof(
  fc.record({ kind: fc.constant("switchPath" as const), path: pathArb }),
  fc.record({ kind: fc.constant("bumpRefresh" as const) }),
  fc.record({ kind: fc.constant("passZeroRefresh" as const) }),
  fc.record({ kind: fc.constant("reload" as const) }),
  fc.record({ kind: fc.constant("revalidate" as const) }),
  fc.record({
    kind: fc.constant("settle" as const),
    target: fc.integer({ min: 0, max: 7 }),
    outcome: outcomeArb,
    tag: fc.integer({ min: 1, max: 20 })
  }),
  fc.record({ kind: fc.constant("unmount" as const) })
);

const historyArb: fc.Arbitrary<ResourceHistory> = fc.record({
  initialPath: pathArb,
  useDefaultRefresh: fc.boolean(),
  initialRefresh: fc.integer({ min: 0, max: 3 }),
  steps: fc.array(rawStepArb, { minLength: 0, maxLength: 12 })
});

/**
 * Turns a generated history into concrete request IDs so both the pure model
 * and the React driver agree on which in-flight request settles at each step.
 */
function resolvePlan(history: ResourceHistory): ResourcePlan {
  let currentPath: PathId = history.initialPath;
  let currentRefresh = history.useDefaultRefresh ? 0 : history.initialRefresh;
  let mounted = true;
  let nextReqId = 1;
  const pending: number[] = [1];
  const steps: PlanStep[] = [];

  for (const raw of history.steps) {
    if (raw.kind === "settle") {
      if (pending.length === 0) continue;
      const index = raw.target % pending.length;
      const reqId = pending.splice(index, 1)[0]!;
      steps.push({ kind: "settle", reqId, outcome: raw.outcome, tag: raw.tag });
      continue;
    }
    if (!mounted) continue;

    switch (raw.kind) {
      case "switchPath": {
        if (raw.path === currentPath) {
          steps.push({ kind: "switchPath", path: raw.path, reqId: null });
        } else {
          currentPath = raw.path;
          const reqId = ++nextReqId;
          pending.push(reqId);
          steps.push({ kind: "switchPath", path: raw.path, reqId });
        }
        break;
      }
      case "bumpRefresh": {
        currentRefresh += 1;
        const reqId = ++nextReqId;
        pending.push(reqId);
        steps.push({ kind: "bumpRefresh", refresh: currentRefresh, reqId });
        break;
      }
      case "passZeroRefresh": {
        if (currentRefresh === 0) {
          steps.push({ kind: "passZeroRefresh", reqId: null });
        } else {
          currentRefresh = 0;
          const reqId = ++nextReqId;
          pending.push(reqId);
          steps.push({ kind: "passZeroRefresh", reqId });
        }
        break;
      }
      case "reload": {
        const reqId = ++nextReqId;
        pending.push(reqId);
        steps.push({ kind: "reload", reqId });
        break;
      }
      case "revalidate": {
        const reqId = ++nextReqId;
        pending.push(reqId);
        steps.push({ kind: "revalidate", reqId });
        break;
      }
      case "unmount": {
        mounted = false;
        steps.push({ kind: "unmount" });
        break;
      }
    }
  }

  const drain = pending.map((reqId) => ({
    reqId,
    outcome: "json" as OutcomeKind,
    tag: reqId
  }));

  return {
    initialPath: history.initialPath,
    useDefaultRefresh: history.useDefaultRefresh,
    initialRefresh: history.initialRefresh,
    steps,
    drain
  };
}

// ---------------------------------------------------------------------------
// Independent pure model
// ---------------------------------------------------------------------------

interface StepExpectation {
  readonly checkpoint: string;
  readonly category: "mount" | "load-start" | "load-settle" | "revalidate-start" | "revalidate-settle" | "stale-settle" | "noop" | "unmount";
  readonly snapshot: Snapshot;
  readonly fetchCount: number;
  readonly revalidateReturn?: boolean;
}

interface ModelResult {
  readonly steps: ReadonlyArray<StepExpectation>;
  readonly reached: ReadonlySet<string>;
}

/**
 * Pure reference state machine for `useResource`: tracks the active request ID,
 * in-flight request kinds and paths, and the owed `{ data, loading, error, refreshError }`
 * snapshot at each checkpoint without touching React or production code.
 */
function runModel(plan: ResourcePlan): ModelResult {
  let path: PathId = plan.initialPath;
  let mounted = true;
  let activeReqId = 1;
  let fetchCount = 1;
  let data: Payload | null = null;
  let loading = true;
  let error: string | null = null;
  let refreshError: string | null = null;

  const inFlight = new Map<number, { kind: "load" | "revalidate"; path: PathId }>();
  inFlight.set(1, { kind: "load", path });

  const reached = new Set<string>();
  const steps: StepExpectation[] = [];

  const snapshot = (): Snapshot => ({ data, loading, error, refreshError });

  steps.push({
    checkpoint: "initial-render",
    category: "mount",
    snapshot: snapshot(),
    fetchCount: 0
  });
  steps.push({
    checkpoint: "mount",
    category: "mount",
    snapshot: snapshot(),
    fetchCount
  });

  for (let i = 0; i < plan.steps.length; i++) {
    const step = plan.steps[i]!;
    const checkpoint = `step-${i}-${step.kind}`;

    switch (step.kind) {
      case "switchPath": {
        if (step.reqId === null) {
          steps.push({ checkpoint, category: "noop", snapshot: snapshot(), fetchCount });
          break;
        }
        if (data !== null) reached.add("path-change-keeps-data");
        if (refreshError !== null) reached.add("load-clears-refresh-error");
        path = step.path;
        activeReqId = step.reqId;
        fetchCount += 1;
        inFlight.set(step.reqId, { kind: "load", path });
        loading = true;
        error = null;
        refreshError = null;
        steps.push({ checkpoint, category: "load-start", snapshot: snapshot(), fetchCount });
        break;
      }
      case "bumpRefresh": {
        if (refreshError !== null) reached.add("load-clears-refresh-error");
        activeReqId = step.reqId;
        fetchCount += 1;
        inFlight.set(step.reqId, { kind: "load", path });
        loading = true;
        error = null;
        refreshError = null;
        steps.push({ checkpoint, category: "load-start", snapshot: snapshot(), fetchCount });
        break;
      }
      case "passZeroRefresh": {
        if (step.reqId === null) {
          if (plan.useDefaultRefresh) reached.add("default-refresh-zero");
          steps.push({ checkpoint, category: "noop", snapshot: snapshot(), fetchCount });
          break;
        }
        if (refreshError !== null) reached.add("load-clears-refresh-error");
        activeReqId = step.reqId;
        fetchCount += 1;
        inFlight.set(step.reqId, { kind: "load", path });
        loading = true;
        error = null;
        refreshError = null;
        steps.push({ checkpoint, category: "load-start", snapshot: snapshot(), fetchCount });
        break;
      }
      case "reload": {
        if (refreshError !== null) reached.add("load-clears-refresh-error");
        activeReqId = step.reqId;
        fetchCount += 1;
        inFlight.set(step.reqId, { kind: "load", path });
        loading = true;
        error = null;
        refreshError = null;
        steps.push({ checkpoint, category: "load-start", snapshot: snapshot(), fetchCount });
        break;
      }
      case "revalidate": {
        activeReqId = step.reqId;
        fetchCount += 1;
        inFlight.set(step.reqId, { kind: "revalidate", path });
        steps.push({ checkpoint, category: "revalidate-start", snapshot: snapshot(), fetchCount });
        break;
      }
      case "unmount": {
        mounted = false;
        steps.push({ checkpoint, category: "unmount", snapshot: snapshot(), fetchCount });
        break;
      }
      case "settle": {
        const req = inFlight.get(step.reqId)!;
        inFlight.delete(step.reqId);
        const isActive = mounted && step.reqId === activeReqId;

        if (!mounted) {
          if (req.kind === "revalidate") {
            reached.add("unmount-supersedes-revalidate");
          }
          if (step.outcome === "json" || step.outcome === "empty204") {
            reached.add("unmount-mid-flight-resolve");
          } else {
            reached.add("unmount-mid-flight-reject");
          }
          steps.push({
            checkpoint,
            category: "stale-settle",
            snapshot: snapshot(),
            fetchCount,
            revalidateReturn: req.kind === "revalidate" ? false : undefined
          });
          break;
        }

        if (!isActive) {
          if (req.path !== path) {
            reached.add("stale-path-overwrite-attempt");
          } else {
            reached.add("stale-same-path-overwrite-attempt");
          }
          if (req.kind === "load" && loading) {
            reached.add("stale-load-before-newer-load");
          }
          if (req.kind === "revalidate") {
            reached.add("superseded-revalidate-return");
            if (step.outcome === "httpError" || step.outcome === "nonErrorThrow") {
              reached.add("superseded-revalidate-reject");
            }
          }
          steps.push({
            checkpoint,
            category: "stale-settle",
            snapshot: snapshot(),
            fetchCount,
            revalidateReturn: req.kind === "revalidate" ? false : undefined
          });
          break;
        }

        // Active request settles
        loading = false;
        if (req.kind === "load") {
          if (step.outcome === "json") {
            data = { path: req.path, tag: step.tag };
            error = null;
            refreshError = null;
          } else if (step.outcome === "empty204") {
            reached.add("load-empty-204");
            data = null;
            error = null;
            refreshError = null;
          } else if (step.outcome === "httpError") {
            error = `Error ${step.tag}`;
          } else {
            reached.add("load-non-error-rejection");
            error = "Unknown request failure.";
          }
          steps.push({ checkpoint, category: "load-settle", snapshot: snapshot(), fetchCount });
        } else {
          let ret: boolean;
          if (step.outcome === "json") {
            if (error !== null) reached.add("revalidate-clears-initial-error");
            if (refreshError !== null) reached.add("revalidate-clears-refresh-error");
            data = { path: req.path, tag: step.tag };
            error = null;
            refreshError = null;
            ret = true;
          } else if (step.outcome === "empty204") {
            if (error !== null) reached.add("revalidate-clears-initial-error");
            if (refreshError !== null) reached.add("revalidate-clears-refresh-error");
            reached.add("revalidate-empty-204");
            data = null;
            error = null;
            refreshError = null;
            ret = true;
          } else if (step.outcome === "httpError") {
            if (data !== null) reached.add("revalidate-keeps-data-on-error");
            refreshError = `Error ${step.tag}`;
            ret = false;
          } else {
            if (data !== null) reached.add("revalidate-keeps-data-on-error");
            reached.add("revalidate-non-error-rejection");
            refreshError = "Unknown request failure.";
            ret = false;
          }
          steps.push({
            checkpoint,
            category: "revalidate-settle",
            snapshot: snapshot(),
            fetchCount,
            revalidateReturn: ret
          });
        }
        break;
      }
    }
  }

  return { steps, reached };
}

// ---------------------------------------------------------------------------
// Production driver
// ---------------------------------------------------------------------------

interface ObservedStep {
  readonly snapshot: Snapshot;
  readonly fetchCount: number;
  readonly revalidateReturn?: boolean;
}

interface DeferredRequest {
  readonly id: number;
  readonly path: string;
  settle: (outcome: OutcomeKind, tag: number) => void;
}

async function flushMicrotasks() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
  }
}

function authWrapper({ children }: { children: ReactNode }) {
  return createElement(AuthenticationProvider, null, children);
}

/**
 * Drives the real `useResource` hook through `plan` with a deterministic deferred
 * `fetch` queue and records the hook's snapshot, fetch count, `revalidate()` return
 * values, and any thrown or rejected errors at every checkpoint.
 */
async function runDriver(
  plan: ResourcePlan,
  observe: (checkpoint: string, value: unknown) => void
): Promise<void> {
  const originalFetch = globalThis.fetch;
  const errors: string[] = [];
  const queue = new Map<number, DeferredRequest>();
  const pendingRevalidate = new Map<number, Promise<boolean>>();
  const pendingReload = new Map<number, Promise<void>>();
  let nextFetchId = 0;

  globalThis.fetch = ((input: RequestInfo | URL) => {
    const reqId = ++nextFetchId;
    const reqPath = new URL(String(input), "http://localhost").pathname;
    return new Promise<Response>((resolve, reject) => {
      queue.set(reqId, {
        id: reqId,
        path: reqPath,
        settle(outcome, tag) {
          if (outcome === "json") {
            resolve(
              new Response(JSON.stringify({ path: reqPath, tag }), {
                status: 200,
                headers: { "Content-Type": "application/json" }
              })
            );
          } else if (outcome === "empty204") {
            resolve(new Response(null, { status: 204 }));
          } else if (outcome === "httpError") {
            resolve(
              new Response(JSON.stringify({ error: `Error ${tag}` }), {
                status: 500,
                headers: { "Content-Type": "application/json" }
              })
            );
          } else {
            reject(`non-error-${tag}`);
          }
        }
      });
    });
  }) as typeof fetch;

  let mounted = true;
  let lastSnapshot: Snapshot = { data: null, loading: true, error: null, refreshError: null };
  let hookUnmount: (() => void) | null = null;

  try {
    let currentPath: PathId = plan.initialPath;
    let currentRefresh: number | undefined = plan.useDefaultRefresh
      ? undefined
      : plan.initialRefresh;

    let firstRenderSnapshot: Snapshot | null = null;
    const rendered = renderHook(
      (props: { path: PathId; refresh: number | undefined }) => {
        const value =
          props.refresh === undefined
            ? useResource<Payload>(props.path)
            : useResource<Payload>(props.path, props.refresh);
        if (firstRenderSnapshot === null) {
          firstRenderSnapshot = {
            data: value.data,
            loading: value.loading,
            error: value.error,
            refreshError: value.refreshError
          };
        }
        return value;
      },
      {
        wrapper: authWrapper,
        initialProps: { path: currentPath, refresh: currentRefresh }
      }
    );
    hookUnmount = rendered.unmount;

    const readSnapshot = (): Snapshot => {
      if (!mounted) return lastSnapshot;
      const current = rendered.result.current;
      lastSnapshot = {
        data: current.data,
        loading: current.loading,
        error: current.error,
        refreshError: current.refreshError
      };
      return lastSnapshot;
    };

    observe("initial-render", {
      snapshot: firstRenderSnapshot ?? readSnapshot(),
      fetchCount: 0
    } satisfies ObservedStep);

    await act(async () => {
      await flushMicrotasks();
    });
    observe("mount", {
      snapshot: readSnapshot(),
      fetchCount: nextFetchId
    } satisfies ObservedStep);

    for (let i = 0; i < plan.steps.length; i++) {
      const step = plan.steps[i]!;
      const checkpoint = `step-${i}-${step.kind}`;

      try {
        switch (step.kind) {
          case "switchPath": {
            currentPath = step.path;
            rendered.rerender({ path: currentPath, refresh: currentRefresh });
            await act(async () => {
              await flushMicrotasks();
            });
            observe(checkpoint, {
              snapshot: readSnapshot(),
              fetchCount: nextFetchId
            } satisfies ObservedStep);
            break;
          }
          case "bumpRefresh": {
            currentRefresh = step.refresh;
            rendered.rerender({ path: currentPath, refresh: currentRefresh });
            await act(async () => {
              await flushMicrotasks();
            });
            observe(checkpoint, {
              snapshot: readSnapshot(),
              fetchCount: nextFetchId
            } satisfies ObservedStep);
            break;
          }
          case "passZeroRefresh": {
            currentRefresh = 0;
            rendered.rerender({ path: currentPath, refresh: currentRefresh });
            await act(async () => {
              await flushMicrotasks();
            });
            observe(checkpoint, {
              snapshot: readSnapshot(),
              fetchCount: nextFetchId
            } satisfies ObservedStep);
            break;
          }
          case "reload": {
            let p: Promise<void> | undefined;
            await act(async () => {
              p = rendered.result.current.reload().catch((err: unknown) => {
                errors.push(`reload rejected: ${String(err)}`);
              });
              await flushMicrotasks();
            });
            if (p) pendingReload.set(step.reqId, p);
            observe(checkpoint, {
              snapshot: readSnapshot(),
              fetchCount: nextFetchId
            } satisfies ObservedStep);
            break;
          }
          case "revalidate": {
            let p: Promise<boolean> | undefined;
            await act(async () => {
              p = rendered.result.current.revalidate().catch((err: unknown) => {
                errors.push(`revalidate rejected: ${String(err)}`);
                return false;
              });
              await flushMicrotasks();
            });
            if (p) pendingRevalidate.set(step.reqId, p);
            observe(checkpoint, {
              snapshot: readSnapshot(),
              fetchCount: nextFetchId
            } satisfies ObservedStep);
            break;
          }
          case "unmount": {
            readSnapshot();
            mounted = false;
            rendered.unmount();
            hookUnmount = null;
            await act(async () => {
              await flushMicrotasks();
            });
            observe(checkpoint, {
              snapshot: lastSnapshot,
              fetchCount: nextFetchId
            } satisfies ObservedStep);
            break;
          }
          case "settle": {
            const deferred = queue.get(step.reqId);
            if (!deferred) {
              errors.push(`missing deferred request ${step.reqId}`);
              observe(checkpoint, {
                snapshot: readSnapshot(),
                fetchCount: nextFetchId
              } satisfies ObservedStep);
              break;
            }
            queue.delete(step.reqId);
            let revalidateReturn: boolean | undefined;
            await act(async () => {
              deferred.settle(step.outcome, step.tag);
              const rev = pendingRevalidate.get(step.reqId);
              if (rev) {
                pendingRevalidate.delete(step.reqId);
                revalidateReturn = await rev;
              }
              const rel = pendingReload.get(step.reqId);
              if (rel) {
                pendingReload.delete(step.reqId);
                await rel;
              }
              await flushMicrotasks();
            });
            const obs: ObservedStep =
              revalidateReturn === undefined
                ? { snapshot: readSnapshot(), fetchCount: nextFetchId }
                : { snapshot: readSnapshot(), fetchCount: nextFetchId, revalidateReturn };
            observe(checkpoint, obs);
            break;
          }
        }
      } catch (err) {
        errors.push(`step ${checkpoint} threw: ${String(err)}`);
      }
    }

    // Drain any remaining in-flight promises so nothing leaks past the driver.
    for (const item of plan.drain) {
      const deferred = queue.get(item.reqId);
      if (!deferred) continue;
      queue.delete(item.reqId);
      await act(async () => {
        deferred.settle(item.outcome, item.tag);
        const rev = pendingRevalidate.get(item.reqId);
        if (rev) {
          pendingRevalidate.delete(item.reqId);
          await rev;
        }
        const rel = pendingReload.get(item.reqId);
        if (rel) {
          pendingReload.delete(item.reqId);
          await rel;
        }
        await flushMicrotasks();
      });
    }
  } catch (err) {
    errors.push(`driver caught: ${String(err)}`);
  } finally {
    if (hookUnmount) {
      hookUnmount();
    }
    cleanup();
    globalThis.fetch = originalFetch;
  }

  observe("errors", errors);
}

// ---------------------------------------------------------------------------
// Trace helpers and per-law checks
// ---------------------------------------------------------------------------

function byCheckpoint(observations: ReadonlyArray<Observation>): Map<string, unknown> {
  const map = new Map<string, unknown>();
  for (const obs of observations) {
    map.set(obs.checkpoint, obs.value);
  }
  return map;
}

function checkCategories(
  lawName: string,
  categories: ReadonlySet<StepExpectation["category"]>,
  observations: ReadonlyArray<Observation>,
  expected: ModelResult
): Verdict {
  const recorded = byCheckpoint(observations);
  for (const step of expected.steps) {
    if (!categories.has(step.category)) continue;
    if (!recorded.has(step.checkpoint)) {
      return violation(step.checkpoint, "missing observation for checkpoint", lawName);
    }
    const actual = recorded.get(step.checkpoint) as ObservedStep;
    const owed: ObservedStep =
      step.revalidateReturn === undefined
        ? { snapshot: step.snapshot, fetchCount: step.fetchCount }
        : {
            snapshot: step.snapshot,
            fetchCount: step.fetchCount,
            revalidateReturn: step.revalidateReturn
          };
    const diff = differs(
      step.checkpoint,
      lawName,
      actual,
      owed,
      `hook state at ${step.checkpoint} differed from ${lawName}`
    );
    if (diff) return diff;
  }
  return pass;
}

function reachedFor(
  allowed: ReadonlySet<string>
): (plan: ResourcePlan, trace: ReadonlyArray<Observation>, expected: ModelResult) => Iterable<string> {
  return (_plan, _trace, expected) => {
    const out: string[] = [];
    for (const s of expected.reached) {
      if (allowed.has(s)) out.push(s);
    }
    return out;
  };
}

// ---------------------------------------------------------------------------
// Law 1: Latest-request authority
// ---------------------------------------------------------------------------

const law1States = new Set([
  "stale-path-overwrite-attempt",
  "stale-same-path-overwrite-attempt",
  "stale-load-before-newer-load",
  "superseded-revalidate-return",
  "superseded-revalidate-reject",
  "unmount-supersedes-revalidate"
]);

oracleProperty({
  id: "useResource.latest-request-authority",
  owns: ["src/hooks/useResource.ts#useResource"],
  law: {
    statement:
      "For every sequence of path changes, refresh increments, reload(), revalidate(), and settlement orders, a response from a previous path or an earlier request superseded by a newer request never writes data, error, or refreshError and never clears loading, and a superseded revalidate() resolves to false.",
    authority:
      "ui/Bower.Management.Web/AGENTS.md:9-11; src/pages/CollectorsPage.tsx:138; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: ignore responses from superseded paths or older overlapping requests, and resolve a superseded revalidate() to false.",
    limits:
      "Runs under AuthenticationProvider in development mode; HTTP transport and token refresh behavior in useApi are outside this oracle."
  },
  histories: {
    arbitrary: historyArb,
    runs: 30,
    fixedSeeds: [20261205],
    bases: 3,
    states: [...law1States],
    constructed: [
      {
        name: "stale path resolves after newer path",
        enters: ["stale-path-overwrite-attempt"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "switchPath", path: "/api/collectors/b" },
            { kind: "settle", target: 1, outcome: "json", tag: 2 },
            { kind: "settle", target: 0, outcome: "json", tag: 1 }
          ]
        })
      },
      {
        name: "stale load finishes while newer path load is still pending",
        enters: ["stale-path-overwrite-attempt", "stale-load-before-newer-load"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "switchPath", path: "/api/collectors/b" },
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "settle", target: 0, outcome: "json", tag: 2 }
          ]
        })
      },
      {
        name: "older revalidate resolves after newer revalidate on same path",
        enters: ["stale-same-path-overwrite-attempt", "superseded-revalidate-return"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "revalidate" },
            { kind: "settle", target: 1, outcome: "json", tag: 3 },
            { kind: "settle", target: 0, outcome: "json", tag: 2 }
          ]
        })
      },
      {
        name: "older revalidate fails after newer revalidate succeeds",
        enters: [
          "stale-same-path-overwrite-attempt",
          "superseded-revalidate-return",
          "superseded-revalidate-reject"
        ],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "revalidate" },
            { kind: "settle", target: 1, outcome: "json", tag: 3 },
            { kind: "settle", target: 0, outcome: "httpError", tag: 2 }
          ]
        })
      },
      {
        name: "unmount while revalidate is pending resolves it false",
        enters: ["unmount-supersedes-revalidate"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "unmount" },
            { kind: "settle", target: 0, outcome: "json", tag: 2 }
          ]
        })
      }
    ]
  },
  resolve: resolvePlan,
  model: (plan) => runModel(plan),
  reached: reachedFor(law1States),
  driver: runDriver,
  check: (_plan, observations, expected) =>
    checkCategories("latest-request-authority", new Set(["stale-settle"]), observations, expected),
  calibrations: [
    {
      name: "rejects stale path overwriting newer data",
      law: "latest-request-authority",
      history: { constructed: "stale path resolves after newer path" },
      corrupt: (trace) =>
        trace.map((obs) =>
          obs.checkpoint === "step-2-settle"
            ? {
                ...obs,
                value: {
                  ...(obs.value as ObservedStep),
                  snapshot: {
                    data: { path: "/api/collectors/a", tag: 1 },
                    loading: false,
                    error: null,
                    refreshError: null
                  }
                }
              }
            : obs
        )
    }
  ]
});

// ---------------------------------------------------------------------------
// Law 2: Explicit load lifecycle
// ---------------------------------------------------------------------------

const law2States = new Set([
  "load-clears-refresh-error",
  "path-change-keeps-data",
  "load-empty-204",
  "load-non-error-rejection",
  "default-refresh-zero"
]);

oracleProperty({
  id: "useResource.explicit-load-lifecycle",
  owns: ["src/hooks/useResource.ts#useResource"],
  law: {
    statement:
      "For every mount, path change, refresh increment, or reload(), loading becomes true and both error and refreshError clear to null while previous data stays in place until the new response succeeds; when that load settles as the active request, loading becomes false, setting data (normalizing empty 204/undefined responses to null) on success or error ('Unknown request failure.' for non-Error rejections) on failure.",
    authority:
      "src/hooks/useResource.ts:10-20; src/pages/HomePage.test.tsx:239-246; src/pages/CollectorsPage.test.tsx:89-95; commit 761d65f; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: clear refreshError on loads, keep previous data until the new path responds, and normalize empty/undefined responses to null.",
    limits:
      "Runs under AuthenticationProvider in development mode; HTTP transport and token refresh behavior in useApi are outside this oracle."
  },
  histories: {
    arbitrary: historyArb,
    runs: 30,
    fixedSeeds: [20261205],
    bases: 3,
    states: [...law2States],
    constructed: [
      {
        name: "reload clears prior refreshError",
        enters: ["load-clears-refresh-error"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "settle", target: 0, outcome: "httpError", tag: 2 },
            { kind: "reload" },
            { kind: "settle", target: 0, outcome: "json", tag: 3 }
          ]
        })
      },
      {
        name: "path switch keeps previous data until new path succeeds",
        enters: ["path-change-keeps-data"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "switchPath", path: "/api/collectors/b" },
            { kind: "settle", target: 0, outcome: "httpError", tag: 4 }
          ]
        })
      },
      {
        name: "load normalizes 204 empty response to null",
        enters: ["load-empty-204"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [{ kind: "settle", target: 0, outcome: "empty204", tag: 1 }]
        })
      },
      {
        name: "load maps non-Error rejection to fallback message",
        enters: ["load-non-error-rejection"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [{ kind: "settle", target: 0, outcome: "nonErrorThrow", tag: 1 }]
        })
      },
      {
        name: "omitted refresh defaults to 0 so passing 0 does not refetch",
        enters: ["default-refresh-zero"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          useDefaultRefresh: true,
          initialRefresh: 0,
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "passZeroRefresh" }
          ]
        })
      }
    ]
  },
  resolve: resolvePlan,
  model: (plan) => runModel(plan),
  reached: reachedFor(law2States),
  driver: runDriver,
  check: (_plan, observations, expected) =>
    checkCategories(
      "explicit-load-lifecycle",
      new Set(["mount", "load-start", "load-settle", "noop"]),
      observations,
      expected
    ),
  calibrations: [
    {
      name: "rejects stuck refreshError after reload succeeds",
      law: "explicit-load-lifecycle",
      history: { constructed: "reload clears prior refreshError" },
      corrupt: (trace) =>
        trace.map((obs) =>
          obs.checkpoint === "step-4-settle"
            ? {
                ...obs,
                value: {
                  ...(obs.value as ObservedStep),
                  snapshot: {
                    ...(obs.value as ObservedStep).snapshot,
                    refreshError: "Error 2"
                  }
                }
              }
            : obs
        )
    }
  ]
});

// ---------------------------------------------------------------------------
// Law 3: Silent background revalidation
// ---------------------------------------------------------------------------

const law3States = new Set([
  "revalidate-keeps-data-on-error",
  "revalidate-clears-initial-error",
  "revalidate-clears-refresh-error",
  "revalidate-empty-204",
  "revalidate-non-error-rejection"
]);

oracleProperty({
  id: "useResource.silent-revalidation",
  owns: ["src/hooks/useResource.ts#useResource"],
  law: {
    statement:
      "For every revalidate() settling as the active request, starting it does not set loading to true; on success data updates (normalizing empty 204/undefined responses to null), loading is false, both error and refreshError clear to null, and it resolves true; on failure data and error remain unchanged, loading is false, refreshError records the failure message ('Unknown request failure.' for non-Error rejections), and it resolves false.",
    authority:
      "src/hooks/useResource.ts:24-28; src/pages/HomePage.test.tsx:248-277; src/pages/CollectorsPage.test.tsx:96-110; commit 761d65f; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: normalize empty/undefined responses to null.",
    limits:
      "Runs under AuthenticationProvider in development mode; HTTP transport and token refresh behavior in useApi are outside this oracle."
  },
  histories: {
    arbitrary: historyArb,
    runs: 30,
    fixedSeeds: [20261205],
    bases: 3,
    states: [...law3States],
    constructed: [
      {
        name: "failed revalidate keeps last good data and sets refreshError",
        enters: ["revalidate-keeps-data-on-error"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "settle", target: 0, outcome: "httpError", tag: 2 }
          ]
        })
      },
      {
        name: "successful revalidate clears initial load error",
        enters: ["revalidate-clears-initial-error"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "httpError", tag: 1 },
            { kind: "revalidate" },
            { kind: "settle", target: 0, outcome: "json", tag: 2 }
          ]
        })
      },
      {
        name: "revalidate normalizes 204 empty response to null",
        enters: ["revalidate-empty-204"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "settle", target: 0, outcome: "empty204", tag: 2 }
          ]
        })
      },
      {
        name: "revalidate maps non-Error rejection to fallback message",
        enters: ["revalidate-keeps-data-on-error", "revalidate-non-error-rejection"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "settle", target: 0, outcome: "nonErrorThrow", tag: 2 }
          ]
        })
      },
      {
        name: "successful revalidate clears prior refreshError",
        enters: ["revalidate-keeps-data-on-error", "revalidate-clears-refresh-error"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "settle", target: 0, outcome: "json", tag: 1 },
            { kind: "revalidate" },
            { kind: "settle", target: 0, outcome: "httpError", tag: 2 },
            { kind: "revalidate" },
            { kind: "settle", target: 0, outcome: "json", tag: 3 }
          ]
        })
      }
    ]
  },
  resolve: resolvePlan,
  model: (plan) => runModel(plan),
  reached: reachedFor(law3States),
  driver: runDriver,
  check: (_plan, observations, expected) =>
    checkCategories(
      "silent-revalidation",
      new Set(["revalidate-start", "revalidate-settle"]),
      observations,
      expected
    ),
  calibrations: [
    {
      name: "rejects failed revalidate wiping last good data",
      law: "silent-revalidation",
      history: { constructed: "failed revalidate keeps last good data and sets refreshError" },
      corrupt: (trace) =>
        trace.map((obs) =>
          obs.checkpoint === "step-2-settle"
            ? {
                ...obs,
                value: {
                  ...(obs.value as ObservedStep),
                  snapshot: {
                    ...(obs.value as ObservedStep).snapshot,
                    data: null
                  }
                }
              }
            : obs
        )
    }
  ]
});

// ---------------------------------------------------------------------------
// Law 4: No unhandled throw
// ---------------------------------------------------------------------------

const law4States = new Set(["unmount-mid-flight-resolve", "unmount-mid-flight-reject"]);

oracleProperty({
  id: "useResource.no-unhandled-throw",
  owns: ["src/hooks/useResource.ts#useResource"],
  law: {
    statement:
      "For every valid (path, refresh) and any sequence of reload(), revalidate(), API rejections (including non-Error values), and unmounts while requests are in flight, useResource, reload(), and revalidate() never throw synchronously or leave an unhandled rejection.",
    authority:
      "src/hooks/useResource.ts:13-38; src/pages/HomePage.tsx:47; src/pages/CollectorsPage.tsx:40.",
    limits:
      "Runs under AuthenticationProvider in development mode; HTTP transport and token refresh behavior in useApi are outside this oracle."
  },
  histories: {
    arbitrary: historyArb,
    runs: 30,
    fixedSeeds: [20261205],
    bases: 3,
    states: [...law4States],
    constructed: [
      {
        name: "unmount while request is pending and then resolves",
        enters: ["unmount-mid-flight-resolve"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "unmount" },
            { kind: "settle", target: 0, outcome: "json", tag: 1 }
          ]
        })
      },
      {
        name: "unmount while request is pending and then rejects with non-Error",
        enters: ["unmount-mid-flight-reject"],
        build: (base): ResourceHistory => ({
          ...base,
          initialPath: "/api/collectors/a",
          steps: [
            { kind: "unmount" },
            { kind: "settle", target: 0, outcome: "nonErrorThrow", tag: 1 }
          ]
        })
      }
    ]
  },
  resolve: resolvePlan,
  model: (plan) => runModel(plan),
  reached: reachedFor(law4States),
  driver: runDriver,
  check: (_plan, observations) => {
    const recorded = byCheckpoint(observations);
    const errors = (recorded.get("errors") ?? []) as ReadonlyArray<string>;
    return differs(
      "errors",
      "no-unhandled-throw",
      errors,
      [],
      "unexpected throw or unhandled rejection during useResource history"
    ) ?? pass;
  },
  calibrations: [
    {
      name: "rejects recorded unhandled error",
      law: "no-unhandled-throw",
      history: { constructed: "unmount while request is pending and then rejects with non-Error" },
      corrupt: (trace) =>
        trace.map((obs) =>
          obs.checkpoint === "errors"
            ? { ...obs, value: ["revalidate rejected: boom"] }
            : obs
        )
    }
  ]
});
