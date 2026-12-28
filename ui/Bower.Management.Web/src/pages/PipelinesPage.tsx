import { GitBranch, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { PipelineFlowDiagram } from "../components/PipelineFlowDiagram";
import { Page, EmptyState, ResourceState } from "../components/ui";
import { useAccess } from "../hooks/useAccess";
import { useResource } from "../hooks/useResource";
import type { PipelineTemplate } from "../types";
import { CustomLogWorkbench } from "./CustomLogWorkbench";

export function PipelinesPage() {
  const access = useAccess();
  const canEdit = access.canOperate;
  const { data, loading, error, refreshError, reload, revalidate } = useResource<PipelineTemplate[]>(
    "/api/pipelines/templates"
  );
  const [refreshing, setRefreshing] = useState(false);
  const refreshInFlight = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function handleRefresh() {
    if (refreshInFlight.current || loading) {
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
      title="Pipeline builder"
      description="Inspect live five-stage collector flows, infer custom log parsers, validate transformed fields and use reusable pipeline templates."
    >
      {access.error && (
        <div className="alert alert--danger" role="alert">
          Could not check your permissions. Operator tools are unavailable until this check succeeds.
          <button className="button button--secondary" type="button" onClick={() => void access.reload()}>
            Retry permission check
          </button>
        </div>
      )}
      <PipelineFlowDiagram canOperate={canEdit} />
      <div className="section-gap">
        {canEdit ? (
          <CustomLogWorkbench />
        ) : access.loading ? (
          <p className="home-card__note" role="status">
            Checking your permissions…
          </p>
        ) : access.data ? (
          <p className="permission-note">
            Viewing only. An operator can sample redacted events and generate parser configuration. You can inspect live pipeline counters and read the available templates below.
          </p>
        ) : null}
      </div>
      {refreshError && data && (
        <div className="alert section-gap" role="status">
          Could not refresh pipeline templates: {refreshError}. Showing what was last loaded.
        </div>
      )}
      <ResourceState loading={loading} error={error} data={data} onRetry={() => void reload()}>
        {(templates) => (
          <section className="section-gap">
            <div className="subsection-heading">
              <h2>Pipeline templates</h2>
              <div className="button-row">
                <span>{templates.length} available</span>
                <button
                  className="button button--secondary"
                  type="button"
                  disabled={refreshing || loading}
                  onClick={() => void handleRefresh()}
                >
                  <RefreshCw aria-hidden="true" size={14} /> {refreshing ? "Refreshing…" : "Refresh templates"}
                </button>
              </div>
            </div>
            {templates.length ? (
              <div className="workbench-grid">
                {templates.map((template) => (
                  <section className="sheet" key={template.id}>
                    <div className="section-heading">
                      <h3>{template.name}</h3>
                      <span className="mono">{template.version}</span>
                    </div>
                    <div className="sheet-body">
                      <p>{template.description}</p>
                      <p className="muted">
                        {template.nodes.length} nodes · {template.edges.length} edges
                      </p>
                      <ol className="compact-list">
                        {template.nodes.map((node) => (
                          <li key={node.id}>
                            <span className="mono">{node.id}</span> · {node.kind} ·{" "}
                            {node.type}
                          </li>
                        ))}
                      </ol>
                    </div>
                  </section>
                ))}
              </div>
            ) : (
              <EmptyState
                icon={<GitBranch aria-hidden="true" />}
                title="No pipeline templates"
                detail="Ask an administrator to check that pipeline templates are available in the management service. To connect a supported source, start in Sources."
                action={{ to: "/sources", label: "Set up a source" }}
              />
            )}
          </section>
        )}
      </ResourceState>
    </Page>
  );
}
