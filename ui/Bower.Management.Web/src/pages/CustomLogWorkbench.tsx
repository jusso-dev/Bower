import { type ChangeEvent, useEffect, useRef, useState } from "react";
import { downloadBlob } from "../lib/format";
import { useApi } from "../api";
import { EmptyState } from "../components/ui";
import type { CustomLogGeneration, CustomLogParserConfiguration, CustomLogPreview } from "../types";

export function CustomLogWorkbench() {
  const api = useApi();
  const [sourceMode, setSourceMode] = useState<"sample" | "path">("sample");
  const [sample, setSample] = useState("");
  const [path, setPath] = useState("");
  const [generation, setGeneration] = useState<CustomLogGeneration | null>(null);
  const [configuration, setConfiguration] = useState("");
  const [preview, setPreview] = useState<CustomLogPreview | null>(null);
  const [busy, setBusy] = useState<"generate" | "preview" | null>(null);
  const busyInFlight = useRef(false);
  const fileReadGeneration = useRef(0);
  const mounted = useRef(true);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const input = {
    sample: sourceMode === "sample" ? sample : null,
    path: sourceMode === "path" ? path.trim() : null
  };

  function parseConfigurationJson(): CustomLogParserConfiguration | null {
    try {
      const parsed: unknown = JSON.parse(configuration.replace(/^\uFEFF/, ""));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setStatusMessage(null);
        setError("Parser configuration must be a JSON object.");
        return null;
      }
      return parsed as CustomLogParserConfiguration;
    } catch {
      setStatusMessage(null);
      setError("Parser configuration is not valid JSON.");
      return null;
    }
  }

  function validateInput(): boolean {
    if (sourceMode === "sample") {
      const normalizedSample = sample.replace(/^\uFEFF/, "");
      if (!normalizedSample.trim()) {
        setStatusMessage(null);
        setError("Paste or upload sample records before inferring.");
        return false;
      }
      if (new TextEncoder().encode(normalizedSample).length > 256 * 1024) {
        setStatusMessage(null);
        setError("Sample cannot exceed 256 KiB.");
        return false;
      }
    } else if (!path.trim()) {
      setStatusMessage(null);
      setError("Enter a server path before inferring.");
      return false;
    }
    return true;
  }

  async function generate() {
    if (busyInFlight.current || busy !== null) {
      return;
    }
    if (!validateInput()) {
      return;
    }

    busyInFlight.current = true;
    setBusy("generate");
    setError(null);
    setStatusMessage(null);
    setGeneration(null);
    setPreview(null);
    try {
      const result = await api<CustomLogGeneration>("/api/custom-logs/generate", {
        method: "POST",
        body: JSON.stringify(input)
      });
      if (!mounted.current) {
        return;
      }
      setGeneration(result);
      setConfiguration(JSON.stringify(result.configuration, null, 2));
      setPreview(result.preview);
      setStatusMessage(`Inferred ${result.format} parser with ${result.schema.fields.length} field(s).`);
    } catch (requestError) {
      if (mounted.current) {
        setError(
          requestError instanceof Error ? requestError.message : "Parser generation failed."
        );
      }
    } finally {
      busyInFlight.current = false;
      if (mounted.current) {
        setBusy(null);
      }
    }
  }

  async function validatePreview() {
    if (busyInFlight.current || busy !== null) {
      return;
    }
    if (!validateInput()) {
      return;
    }
    const parsedConfiguration = parseConfigurationJson();
    if (!parsedConfiguration) {
      return;
    }

    busyInFlight.current = true;
    setBusy("preview");
    setError(null);
    setStatusMessage(null);
    try {
      const result = await api<CustomLogPreview>("/api/custom-logs/preview", {
        method: "POST",
        body: JSON.stringify({ input, configuration: parsedConfiguration })
      });
      if (!mounted.current) {
        return;
      }
      setPreview(result);
      setStatusMessage(
        result.isValid
          ? `Preview validated: ${result.parsedLineCount} parsed, ${result.rejectedLineCount} rejected.`
          : `Preview needs review: ${result.parsedLineCount} parsed, ${result.rejectedLineCount} rejected.`
      );
    } catch (requestError) {
      if (mounted.current) {
        setError(
          requestError instanceof Error ? requestError.message : "Preview validation failed."
        );
      }
    } finally {
      busyInFlight.current = false;
      if (mounted.current) {
        setBusy(null);
      }
    }
  }

  async function selectFile(event: ChangeEvent<HTMLInputElement>) {
    const fileInput = event.target;
    const file = fileInput.files?.[0];
    if (!file) {
      return;
    }
    const readId = ++fileReadGeneration.current;
    if (file.size > 256 * 1024 + 3) {
      setStatusMessage(null);
      setError("Sample file cannot exceed 256 KiB.");
      fileInput.value = "";
      return;
    }
    setError(null);
    setStatusMessage(null);
    try {
      const contents = (await file.text()).replace(/^\uFEFF/, "");
      if (!mounted.current || fileReadGeneration.current !== readId) {
        return;
      }
      if (new TextEncoder().encode(contents).length > 256 * 1024) {
        setError("Sample file cannot exceed 256 KiB.");
        fileInput.value = "";
        return;
      }
      setSample(contents);
    } catch {
      if (mounted.current && fileReadGeneration.current === readId) {
        setError("Could not read the selected sample file.");
        fileInput.value = "";
      }
    }
  }

  function downloadPackage() {
    if (!generation) {
      return;
    }
    const parsedConfiguration = parseConfigurationJson();
    if (!parsedConfiguration) {
      return;
    }
    setError(null);
    const packageDocument = JSON.stringify(
      { configuration: parsedConfiguration, schema: generation.schema, tests: generation.tests },
      null,
      2
    );
    downloadBlob(
      new Blob([packageDocument], { type: "application/json" }),
      "bower-custom-log-parser.json"
    );
  }

  const canGenerate =
    busy === null &&
    (sourceMode === "sample" ? sample.trim().length > 0 : path.trim().length > 0);

  return (
    <section className="custom-log-workbench" aria-labelledby="custom-log-title">
      <div className="subsection-heading">
        <div>
          <h2 id="custom-log-title">AI-assisted custom log parser</h2>
          <p>
            Deterministic, local inference. Samples are bounded, processed in memory
            and never persisted.
          </p>
        </div>
        <span>Operator role required</span>
      </div>

      <div className="parser-grid">
        <section className="sheet">
          <div className="section-heading">
            <h2>1. Provide sample</h2>
            <span>256 KiB · 200 lines</span>
          </div>
          <div className="sheet-body parser-form">
            <fieldset className="source-switch" disabled={busy !== null}>
              <legend>Sample source</legend>
              <label>
                <input
                  type="radio"
                  name="source-mode"
                  checked={sourceMode === "sample"}
                  disabled={busy !== null}
                  onChange={() => {
                    fileReadGeneration.current += 1;
                    setSourceMode("sample");
                    setError(null);
                    setStatusMessage(null);
                  }}
                />
                Upload or paste
              </label>
              <label>
                <input
                  type="radio"
                  name="source-mode"
                  checked={sourceMode === "path"}
                  disabled={busy !== null}
                  onChange={() => {
                    fileReadGeneration.current += 1;
                    setSourceMode("path");
                    setError(null);
                    setStatusMessage(null);
                  }}
                />
                Server path
              </label>
            </fieldset>

            {sourceMode === "sample" ? (
              <>
                <label htmlFor="custom-log-file">Sample log file</label>
                <input
                  id="custom-log-file"
                  type="file"
                  accept=".log,.txt,.json,.jsonl,.csv,text/plain,application/json,text/csv"
                  disabled={busy !== null}
                  onChange={(event) => void selectFile(event)}
                />
                <label htmlFor="custom-log-sample">Sample records</label>
                <textarea
                  id="custom-log-sample"
                  value={sample}
                  disabled={busy !== null}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "custom-log-error" : undefined}
                  onChange={(event) => {
                    fileReadGeneration.current += 1;
                    setSample(event.target.value);
                    if (error) {
                      setError(null);
                    }
                  }}
                  placeholder='{"timestamp":"2026-07-29T10:00:00Z","severity":"warning","user":"alex","source_ip":"192.0.2.10","action":"login"}'
                  spellCheck={false}
                />
              </>
            ) : (
              <>
                <label htmlFor="custom-log-path">Path on Bower server</label>
                <input
                  id="custom-log-path"
                  type="text"
                  value={path}
                  disabled={busy !== null}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "custom-log-path-help custom-log-error" : "custom-log-path-help"}
                  onChange={(event) => {
                    setPath(event.target.value);
                    if (error) {
                      setError(null);
                    }
                  }}
                  placeholder="/var/log/example/security.log"
                  spellCheck={false}
                />
                <p className="form-help" id="custom-log-path-help">
                  Path must be under a root listed in{" "}
                  <code>BOWER_CUSTOM_LOG_ROOTS</code>. Symbolic links are rejected.
                </p>
              </>
            )}

            <button
              className="button button--primary"
              type="button"
              disabled={!canGenerate}
              onClick={() => void generate()}
            >
              {busy === "generate" ? "Inferring…" : "Infer parser and schema"}
            </button>
          </div>
        </section>

        <section className="sheet">
          <div className="section-heading">
            <h2>2. Review inference</h2>
            <span>
              {generation
                ? `${generation.format} · ${
                    Number.isFinite(generation.confidence)
                      ? Math.min(100, Math.max(0, Math.round(generation.confidence * 100)))
                      : 0
                  }%`
                : "Awaiting sample"}
            </span>
          </div>
          {generation ? (
            <div className="sheet-body">
              <ul className="compact-list">
                {generation.rationale.map((reason, index) => (
                  <li key={`${reason}-${index}`}>{reason}</li>
                ))}
              </ul>
              <div className="responsive-table section-gap">
                <table>
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Type</th>
                      <th>OCSF</th>
                      <th>ASIM</th>
                      <th>Required</th>
                    </tr>
                  </thead>
                  <tbody>
                    {generation.schema.fields.map((field) => (
                      <tr key={field.name}>
                        <td data-label="Source" className="mono">
                          {field.name}
                        </td>
                        <td data-label="Type">{field.type}</td>
                        <td data-label="OCSF" className="mono">
                          {field.ocsfPath ?? "unmapped"}
                        </td>
                        <td data-label="ASIM" className="mono">
                          {field.asimField ?? "unmapped"}
                        </td>
                        <td data-label="Required">{field.required ? "Yes" : "No"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <EmptyState
              title="No parser generated"
              detail="Provide representative records. Include at least two rows for CSV inference."
            />
          )}
        </section>
      </div>

      {statusMessage && (
        <div className="alert" role="status">
          {statusMessage}
        </div>
      )}

      {error && (
        <div id="custom-log-error" className="alert alert--danger" role="alert">
          <strong>Custom log parser request failed.</strong>
          <span>{error}</span>
        </div>
      )}

      {generation && (
        <div className="parser-grid section-gap">
          <section className="sheet">
            <div className="section-heading">
              <h2>3. Validate configuration</h2>
              <span>Version {generation.configuration.version}</span>
            </div>
            <div className="sheet-body parser-form">
              <label htmlFor="parser-configuration">Parser configuration</label>
              <textarea
                id="parser-configuration"
                className="configuration-editor"
                value={configuration}
                disabled={busy !== null}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "custom-log-error" : undefined}
                onChange={(event) => {
                  setConfiguration(event.target.value);
                  if (error) {
                    setError(null);
                  }
                }}
                spellCheck={false}
              />
              <div className="button-row">
                <button
                  className="button button--primary"
                  type="button"
                  disabled={busy !== null}
                  onClick={() => void validatePreview()}
                >
                  {busy === "preview" ? "Validating…" : "Validate live preview"}
                </button>
                <button
                  className="button button--secondary"
                  type="button"
                  disabled={busy !== null}
                  onClick={downloadPackage}
                >
                  Download config, schema and tests
                </button>
              </div>
            </div>
          </section>

          <section className="sheet">
            <div className="section-heading">
              <h2>Generated parser tests</h2>
              <span>{generation.tests.length} assertions</span>
            </div>
            <div className="sheet-body">
              <ol className="parser-tests">
                {generation.tests.map((test, index) => (
                  <li key={`${test.name}-${index}`}>
                    <strong>{test.name}</strong>
                    <span>
                      {test.shouldParse ? "accept" : "reject"}
                      {test.sourceLine ? ` · sample line ${test.sourceLine}` : ""}
                    </span>
                    {test.expectedFields.length > 0 && (
                      <code>{test.expectedFields.join(", ")}</code>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          </section>
        </div>
      )}

      {preview && (
        <section className="sheet section-gap">
          <div className="section-heading">
            <h2>Live transformation preview</h2>
            <span>
              {preview.isValid ? "Valid" : "Needs review"} · {preview.parsedLineCount}{" "}
              parsed · {preview.rejectedLineCount} rejected
            </span>
          </div>
          <div className="sheet-body">
            <p className="form-help">
              Identity, IP, path, message and unmapped values stay redacted. Preview
              proves parsing and mappings only; it does not deploy or prove Sentinel
              delivery.
            </p>
            {preview.issues.length > 0 && (
              <ul className="preview-issues">
                {preview.issues.map((issue, index) => (
                  <li key={`${issue}-${index}`}>{issue}</li>
                ))}
              </ul>
            )}
            <div className="preview-grid">
              {preview.rows.map((row) => (
                <article key={row.sourceLine} className="preview-row">
                  <h3>Source line {row.sourceLine}</h3>
                  <dl>
                    {Object.entries(row.fields).map(([name, field]) => (
                      <div key={name}>
                        <dt>
                          <code>{name}</code>
                          <span>{field.ocsfPath ?? field.asimField ?? "unmapped"}</span>
                        </dt>
                        <dd>{field.value}</dd>
                      </div>
                    ))}
                  </dl>
                </article>
              ))}
            </div>
          </div>
        </section>
      )}
    </section>
  );
}
