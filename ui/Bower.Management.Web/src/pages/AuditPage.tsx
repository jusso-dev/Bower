import { RefreshCw, ScrollText, Search } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  Page,
  HistoryTable,
  EmptyState,
  ResourceState
} from "../components/ui";
import { useResource } from "../hooks/useResource";
import { formatDate } from "../lib/format";
import type { Audit } from "../types";

export function AuditPage() {
  const { data, loading, error, refreshError, reload, revalidate } = useResource<Audit[]>("/api/audit");
  const [actionFilter, setActionFilter] = useState("");
  const [search, setSearch] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const mounted = useRef(true);
  const refreshInFlight = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function handleRefresh() {
    if (refreshInFlight.current || loading || refreshing) {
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

  return (
    <Page
      title="Management audit"
      description="Enrolment and lifecycle decisions. Event payloads and credentials are never displayed."
    >
      <ResourceState loading={loading} error={error} data={data} onRetry={() => void reload()}>
        {(records) => {
          if (!records.length) {
            return (
              <>
                <div className="fleet-updated">
                  <p role="status">Showing 0 of 0 audit records</p>
                  <button
                    className="button button--secondary"
                    type="button"
                    disabled={refreshing}
                    onClick={() => void handleRefresh()}
                  >
                    <RefreshCw aria-hidden="true" size={14} /> {refreshing ? "Refreshing…" : "Refresh"}
                  </button>
                </div>
                {refreshError && (
                  <div className="alert alert--danger" role="alert">
                    Could not refresh audit records: {refreshError}
                  </div>
                )}
                <EmptyState
                  icon={<ScrollText aria-hidden="true" />}
                  title="No management actions recorded"
                  detail="Collector registrations and approval decisions appear here. Start with Setup to connect your first collector."
                  action={{ to: "/help#setup-checklist", label: "View setup checklist" }}
                />
              </>
            );
          }

          const actionCounts = new Map<string, number>();
          for (const record of records) {
            actionCounts.set(record.action, (actionCounts.get(record.action) ?? 0) + 1);
          }
          const actions = Array.from(actionCounts.entries()).sort(([left], [right]) => left.localeCompare(right));
          const query = search.trim().toLocaleLowerCase();
          const shown = records.filter((item) => {
            if (actionFilter && item.action !== actionFilter) {
              return false;
            }
            if (!query) {
              return true;
            }
            const haystack = `${item.action} ${item.targetId} ${item.actorName} ${item.initiatedByName ?? ""} ${item.actorObjectId}`.toLocaleLowerCase();
            return haystack.includes(query);
          });
          const hasFilter = Boolean(actionFilter || search);

          return (
            <>
              <div className="fleet-updated">
                <p role="status">
                  Showing {shown.length} of {records.length} audit records
                </p>
                <button
                  className="button button--secondary"
                  type="button"
                  disabled={refreshing}
                  onClick={() => void handleRefresh()}
                >
                  <RefreshCw aria-hidden="true" size={14} /> {refreshing ? "Refreshing…" : "Refresh"}
                </button>
              </div>
              {refreshError && (
                <div className="alert alert--danger" role="alert">
                  Could not refresh audit records: {refreshError}
                </div>
              )}
              <section className="sheet fleet-filters" aria-label="Filter audit records">
                <div className="fleet-field">
                  <label htmlFor="audit-action">Action</label>
                  <select
                    id="audit-action"
                    value={actionFilter}
                    onChange={(event) => setActionFilter(event.target.value)}
                  >
                    <option value="">All actions ({records.length})</option>
                    {actionFilter && !actionCounts.has(actionFilter) && (
                      <option value={actionFilter}>{actionFilter} (0)</option>
                    )}
                    {actions.map(([action, count]) => (
                      <option key={action} value={action}>
                        {action} ({count})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="fleet-field">
                  <label htmlFor="audit-search">Find an action, target or actor</label>
                  <input
                    id="audit-search"
                    type="search"
                    value={search}
                    onChange={(event) => setSearch(event.target.value)}
                    placeholder="Collector ID, actor or action"
                  />
                </div>
                {hasFilter && (
                  <button
                    className="text-button"
                    type="button"
                    onClick={() => {
                      setActionFilter("");
                      setSearch("");
                    }}
                  >
                    Clear filters
                  </button>
                )}
              </section>
              {shown.length ? (
                <section className="sheet section-gap">
                  <HistoryTable
                    headings={["When", "Action", "Target", "Actor", "Object ID"]}
                    rows={shown.map((item) => [
                      formatDate(item.occurredAt),
                      item.action,
                      item.targetId,
                      item.initiatedByName
                        ? `${item.actorName} (for ${item.initiatedByName})`
                        : item.actorName,
                      item.actorObjectId
                    ])}
                  />
                </section>
              ) : (
                <EmptyState
                  icon={<Search aria-hidden="true" />}
                  title="No matching audit records"
                  detail="Try a different action or search term, or clear the filters."
                  action={{
                    onClick: () => {
                      setActionFilter("");
                      setSearch("");
                    },
                    label: "Show all audit records"
                  }}
                />
              )}
            </>
          );
        }}
      </ResourceState>
    </Page>
  );
}
