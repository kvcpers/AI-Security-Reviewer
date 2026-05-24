"use client";

import { useEffect, useMemo, useRef, useState } from "react";

type Severity = "critical" | "high" | "medium" | "low";

type Finding = {
  file_path: string;
  severity: Severity;
  vulnerability_type: string;
  line_reference: string;
  code_snippet: string;
  explanation: string;
  suggested_fix: string;
};

type FileSummary = { path: string; size: number; language: string };
type SkippedFile = { path: string; reason: string };

type Stage =
  | "idle"
  | "preparing"
  | "uploading"
  | "fetching_repo"
  | "fetching_tree"
  | "files_selected"
  | "analyzing"
  | "complete"
  | "error";

type FinalReport = {
  repo: string;
  findings: Finding[];
  scanned_files: FileSummary[];
  skipped_files: SkippedFile[];
  errors: string[];
};

type Mode = "github" | "upload";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE || "http://localhost:8000";

const GITHUB_STAGES: { key: Stage; label: string }[] = [
  { key: "fetching_repo", label: "Fetching repository metadata" },
  { key: "fetching_tree", label: "Fetching file tree" },
  { key: "files_selected", label: "Selecting files to analyze" },
  { key: "analyzing", label: "Analyzing files with LLM" },
  { key: "complete", label: "Scan complete" },
];

const UPLOAD_STAGES: { key: Stage; label: string }[] = [
  { key: "preparing", label: "Reading selected files" },
  { key: "uploading", label: "Uploading to scanner" },
  { key: "files_selected", label: "Selecting files to analyze" },
  { key: "analyzing", label: "Analyzing files with LLM" },
  { key: "complete", label: "Scan complete" },
];

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

// Must mirror backend EXTENSIONS — frontend pre-filter avoids uploading junk.
const SUPPORTED_EXTS = [
  ".py",
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".java",
  ".go",
];

// Mirrors backend SKIP_DIR_PARTS — same noise we'd skip anyway.
const SKIP_DIR_PARTS = new Set([
  "node_modules",
  "vendor",
  "third_party",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  "target",
  "bin",
  "obj",
  "__pycache__",
  "venv",
  ".venv",
  "env",
  ".git",
  ".idea",
  ".vscode",
  "site-packages",
  "tests",
  "test",
  "__tests__",
  "spec",
  "specs",
  "examples",
  "example",
  "docs",
  "doc",
  "fixtures",
  "mocks",
  "__mocks__",
]);

const MAX_FILE_BYTES = 80_000;
const MAX_UPLOAD_FILES = 500;

function hasSupportedExt(name: string): boolean {
  const lower = name.toLowerCase();
  return SUPPORTED_EXTS.some((ext) => lower.endsWith(ext));
}

function isInSkippedDir(relPath: string): boolean {
  const parts = relPath.toLowerCase().split("/");
  return parts.slice(0, -1).some((p) => SKIP_DIR_PARTS.has(p));
}

type ReadyFile = { path: string; content: string; size: number };

async function prepareUpload(fileList: FileList): Promise<{
  files: ReadyFile[];
  rejected: { path: string; reason: string }[];
}> {
  const files: ReadyFile[] = [];
  const rejected: { path: string; reason: string }[] = [];

  // Strip the common top-level folder prefix from webkitRelativePath so paths
  // look like "src/foo.py" rather than "my-project/src/foo.py".
  let prefix = "";
  const first = fileList[0];
  if (first) {
    const rel = (first as File & { webkitRelativePath?: string })
      .webkitRelativePath;
    if (rel && rel.includes("/")) prefix = rel.split("/")[0] + "/";
  }

  for (let i = 0; i < fileList.length; i++) {
    const f = fileList[i];
    const rel =
      (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
    let path = rel;
    if (prefix && path.startsWith(prefix)) path = path.slice(prefix.length);

    if (!hasSupportedExt(path)) continue; // silently skip — would flood the list
    if (isInSkippedDir(path)) {
      rejected.push({ path, reason: "in skipped directory" });
      continue;
    }
    if (f.size === 0) {
      rejected.push({ path, reason: "empty file" });
      continue;
    }
    if (f.size > MAX_FILE_BYTES) {
      rejected.push({ path, reason: `exceeds ${MAX_FILE_BYTES} bytes` });
      continue;
    }
    if (files.length >= MAX_UPLOAD_FILES) {
      rejected.push({ path, reason: "upload cap reached" });
      continue;
    }
    let text: string;
    try {
      text = await f.text();
    } catch {
      rejected.push({ path, reason: "could not read as text" });
      continue;
    }
    files.push({ path, content: text, size: f.size });
  }

  return { files, rejected };
}

export default function Home() {
  const [mode, setMode] = useState<Mode>("github");
  const [url, setUrl] = useState("");
  const [folderFiles, setFolderFiles] = useState<FileList | null>(null);
  const [folderLabel, setFolderLabel] = useState<string>("");
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const [stage, setStage] = useState<Stage>("idle");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [scanned, setScanned] = useState<FileSummary[]>([]);
  const [skipped, setSkipped] = useState<SkippedFile[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [progress, setProgress] = useState<{ completed: number; total: number } | null>(
    null,
  );
  const [report, setReport] = useState<FinalReport | null>(null);
  const sourceRef = useRef<EventSource | null>(null);

  useEffect(() => {
    return () => {
      sourceRef.current?.close();
    };
  }, []);

  const reset = () => {
    setStage("idle");
    setErrorMessage(null);
    setScanned([]);
    setSkipped([]);
    setFindings([]);
    setProgress(null);
    setReport(null);
  };

  const attachEventSource = (target: string) => {
    sourceRef.current?.close();
    const es = new EventSource(target);
    sourceRef.current = es;

    es.addEventListener("status", (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      if (data.stage === "fetching_repo") setStage("fetching_repo");
      else if (data.stage === "fetching_tree") setStage("fetching_tree");
    });

    es.addEventListener("files_selected", (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      setScanned(data.scanned || []);
      setSkipped(data.skipped || []);
      setStage(data.scanned?.length ? "analyzing" : "complete");
      if (data.scanned?.length) {
        setProgress({ completed: 0, total: data.scanned.length });
      }
    });

    es.addEventListener("file_complete", (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      setProgress({ completed: data.completed, total: data.total });
      if (Array.isArray(data.new_findings) && data.new_findings.length) {
        setFindings((prev) => [...prev, ...data.new_findings]);
      }
    });

    es.addEventListener("complete", (e) => {
      const data: FinalReport = JSON.parse((e as MessageEvent).data);
      setReport(data);
      setFindings(data.findings);
      setStage("complete");
      es.close();
      sourceRef.current = null;
    });

    es.addEventListener("error", (e) => {
      if (sourceRef.current !== es) return;
      const msg = (e as MessageEvent).data;
      if (msg) {
        try {
          const data = JSON.parse(msg);
          setErrorMessage(data.message || "Unknown error");
        } catch {
          setErrorMessage(String(msg));
        }
      } else {
        setErrorMessage(
          "Connection to the scanner was lost. Is the backend running?",
        );
      }
      setStage("error");
      es.close();
      sourceRef.current = null;
    });
  };

  const startGithubScan = () => {
    if (!url.trim()) return;
    reset();
    setStage("fetching_repo");
    attachEventSource(
      `${API_BASE}/scan?repo_url=${encodeURIComponent(url.trim())}`,
    );
  };

  const startUploadScan = async () => {
    if (!folderFiles || folderFiles.length === 0) return;
    reset();
    setStage("preparing");

    const { files, rejected } = await prepareUpload(folderFiles);
    if (files.length === 0) {
      setStage("error");
      setErrorMessage(
        "No analyzable source files found in the selected folder.",
      );
      return;
    }

    setStage("uploading");
    let jobId: string;
    try {
      const res = await fetch(`${API_BASE}/upload`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: folderLabel || "uploaded folder",
          files,
        }),
      });
      if (!res.ok) {
        const detail = await safeJson(res);
        throw new Error(detail?.detail || `Upload failed: HTTP ${res.status}`);
      }
      const data = await res.json();
      jobId = data.job_id;
    } catch (err) {
      setStage("error");
      setErrorMessage(err instanceof Error ? err.message : "Upload failed");
      return;
    }

    // Seed the skipped list with the client-side rejections so the user sees them.
    if (rejected.length > 0) {
      setSkipped(rejected.map((r) => ({ path: r.path, reason: r.reason })));
    }

    attachEventSource(`${API_BASE}/scan?job_id=${encodeURIComponent(jobId)}`);
  };

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (mode === "github") startGithubScan();
    else void startUploadScan();
  };

  const onFolderPicked = (e: React.ChangeEvent<HTMLInputElement>) => {
    const fl = e.target.files;
    if (!fl || fl.length === 0) {
      setFolderFiles(null);
      setFolderLabel("");
      return;
    }
    setFolderFiles(fl);
    const first = fl[0] as File & { webkitRelativePath?: string };
    const rel = first.webkitRelativePath || "";
    const top = rel.includes("/") ? rel.split("/")[0] : "selected files";
    setFolderLabel(top);
  };

  const isRunning =
    stage !== "idle" && stage !== "complete" && stage !== "error";

  const sortedFindings = useMemo(() => {
    const order: Record<Severity, number> = {
      critical: 0,
      high: 1,
      medium: 2,
      low: 3,
    };
    return [...findings].sort(
      (a, b) =>
        order[a.severity] - order[b.severity] ||
        a.file_path.localeCompare(b.file_path),
    );
  }, [findings]);

  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  const folderFileCount = folderFiles?.length ?? 0;
  const canSubmit =
    !isRunning &&
    ((mode === "github" && url.trim().length > 0) ||
      (mode === "upload" && folderFileCount > 0));

  return (
    <main className="container">
      <header className="header">
        <h1>AI Security Reviewer</h1>
        <p>
          Scan a public GitHub repository or a local folder for common security
          vulnerabilities.
        </p>
      </header>

      <div className="tabs">
        <button
          type="button"
          className={"tab" + (mode === "github" ? " active" : "")}
          onClick={() => !isRunning && setMode("github")}
          disabled={isRunning}
        >
          GitHub repo
        </button>
        <button
          type="button"
          className={"tab" + (mode === "upload" ? " active" : "")}
          onClick={() => !isRunning && setMode("upload")}
          disabled={isRunning}
        >
          Local folder
        </button>
      </div>

      <form className="form" onSubmit={onSubmit}>
        {mode === "github" ? (
          <input
            type="url"
            placeholder="https://github.com/owner/repo"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={isRunning}
            required
          />
        ) : (
          <div className="folder-picker">
            <input
              ref={folderInputRef}
              type="file"
              /* @ts-expect-error — webkitdirectory is non-standard but widely supported */
              webkitdirectory=""
              directory=""
              multiple
              onChange={onFolderPicked}
              disabled={isRunning}
              style={{ display: "none" }}
            />
            <button
              type="button"
              className="folder-button"
              onClick={() => folderInputRef.current?.click()}
              disabled={isRunning}
            >
              {folderFileCount > 0
                ? `Folder: ${folderLabel} (${folderFileCount} files)`
                : "Choose folder…"}
            </button>
            {folderFileCount > 0 && (
              <span className="folder-hint">
                Source files will be filtered before upload.
              </span>
            )}
          </div>
        )}
        <button type="submit" disabled={!canSubmit}>
          {isRunning
            ? "Scanning…"
            : mode === "github"
              ? "Scan repository"
              : "Scan folder"}
        </button>
      </form>

      {errorMessage && <div className="error">{errorMessage}</div>}

      {stage !== "idle" && (
        <ProgressPanel stage={stage} progress={progress} mode={mode} />
      )}

      {(scanned.length > 0 || skipped.length > 0) && stage !== "idle" && (
        <FileListPanel scanned={scanned} skipped={skipped} />
      )}

      {(findings.length > 0 || stage === "complete") && (
        <ResultsPanel
          counts={counts}
          findings={sortedFindings}
          stage={stage}
          report={report}
        />
      )}
    </main>
  );
}

async function safeJson(res: Response): Promise<any | null> {
  try {
    return await res.json();
  } catch {
    return null;
  }
}

function ProgressPanel({
  stage,
  progress,
  mode,
}: {
  stage: Stage;
  progress: { completed: number; total: number } | null;
  mode: Mode;
}) {
  const stages = mode === "github" ? GITHUB_STAGES : UPLOAD_STAGES;
  const stageIndex = stages.findIndex((s) => s.key === stage);
  return (
    <section className="panel">
      <h2>Progress</h2>
      <div className="progress-stages">
        {stages.map((s, i) => {
          let cls = "progress-stage";
          if (stage === "error") {
            if (i < stageIndex) cls += " done";
          } else if (i < stageIndex) cls += " done";
          else if (i === stageIndex) cls += " active";
          return (
            <div key={s.key} className={cls}>
              <span className="dot" />
              <span>{s.label}</span>
              {s.key === "analyzing" && progress && (
                <span style={{ marginLeft: "auto", color: "var(--muted)" }}>
                  {progress.completed} / {progress.total}
                </span>
              )}
            </div>
          );
        })}
      </div>
      {stage === "analyzing" && progress && progress.total > 0 && (
        <div className="progress-bar">
          <div
            className="fill"
            style={{
              width: `${Math.round((progress.completed / progress.total) * 100)}%`,
            }}
          />
        </div>
      )}
    </section>
  );
}

function FileListPanel({
  scanned,
  skipped,
}: {
  scanned: FileSummary[];
  skipped: SkippedFile[];
}) {
  const visibleSkipped = skipped.slice(0, 50);
  return (
    <section className="panel">
      <h2>Files</h2>
      <div className="two-col">
        <div>
          <h4 style={{ marginTop: 0, color: "var(--muted)", fontSize: 12 }}>
            Scanned ({scanned.length})
          </h4>
          {scanned.length === 0 ? (
            <p className="empty">No files selected for analysis.</p>
          ) : (
            <ul className="file-list">
              {scanned.map((f) => (
                <li key={f.path}>
                  <span className="lang">{f.language}</span>
                  <span>{f.path}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h4 style={{ marginTop: 0, color: "var(--muted)", fontSize: 12 }}>
            Skipped ({skipped.length})
          </h4>
          {skipped.length === 0 ? (
            <p className="empty">Nothing skipped.</p>
          ) : (
            <details open={skipped.length <= 20}>
              <summary>
                {skipped.length <= 50
                  ? "Show all"
                  : `Showing first 50 of ${skipped.length}`}
              </summary>
              <ul className="file-list">
                {visibleSkipped.map((f) => (
                  <li key={f.path} className="skipped">
                    <span>{f.path}</span>
                    <span className="reason">{f.reason}</span>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      </div>
    </section>
  );
}

function ResultsPanel({
  counts,
  findings,
  stage,
  report,
}: {
  counts: Record<Severity, number>;
  findings: Finding[];
  stage: Stage;
  report: FinalReport | null;
}) {
  const total = SEVERITIES.reduce((acc, s) => acc + (counts[s] || 0), 0);
  const { active, toggle, clear } = useSeverityFilter();

  const isFiltering = active.size > 0;
  const visibleFindings = isFiltering
    ? findings.filter((f) => active.has(f.severity))
    : findings;
  const visibleCount = visibleFindings.length;

  return (
    <section className="panel">
      <h2>
        Findings{" "}
        <span style={{ color: "var(--muted)", fontWeight: 400 }}>
          ({isFiltering ? `${visibleCount} of ${total}` : total})
        </span>
      </h2>

      <div className="severity-summary">
        {SEVERITIES.map((s) => {
          const isActive = active.has(s);
          const cls =
            "severity-pill" +
            (isActive ? " active" : "") +
            (isFiltering && !isActive ? " dimmed" : "");
          return (
            <button
              key={s}
              type="button"
              className={cls}
              onClick={() => toggle(s)}
              aria-pressed={isActive}
              title={
                isActive
                  ? `Hide ${SEVERITY_LABEL[s]} findings`
                  : `Show only ${SEVERITY_LABEL[s]} findings`
              }
            >
              <span className={`severity-badge ${s}`}>{SEVERITY_LABEL[s]}</span>
              <span className="count">{counts[s] || 0}</span>
            </button>
          );
        })}
        {isFiltering && (
          <button type="button" className="filter-reset" onClick={clear}>
            Clear filter
          </button>
        )}
      </div>

      {visibleFindings.length === 0 ? (
        <p className="empty">
          {isFiltering
            ? "No findings match the selected severities."
            : stage === "complete"
              ? "No vulnerabilities reported by the model."
              : "No findings yet — analysis still running."}
        </p>
      ) : (
        SEVERITIES.map((sev) => {
          if (isFiltering && !active.has(sev)) return null;
          const group = visibleFindings.filter((f) => f.severity === sev);
          if (group.length === 0) return null;
          return (
            <div key={sev} style={{ marginTop: 12 }}>
              <h3
                style={{
                  margin: "16px 0 8px",
                  fontSize: 13,
                  textTransform: "uppercase",
                  letterSpacing: "0.06em",
                  color: "var(--muted)",
                }}
              >
                {SEVERITY_LABEL[sev]} ({group.length})
              </h3>
              {group.map((f, i) => (
                <FindingCard key={`${f.file_path}-${i}`} finding={f} />
              ))}
            </div>
          );
        })
      )}

      {report?.errors && report.errors.length > 0 && (
        <details style={{ marginTop: 16 }}>
          <summary>{report.errors.length} non-fatal error(s) during scan</summary>
          <ul style={{ color: "var(--muted)", fontSize: 13 }}>
            {report.errors.map((err, i) => (
              <li key={i}>{err}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function FindingCard({ finding }: { finding: Finding }) {
  return (
    <div className="finding">
      <div className="finding-header">
        <span className={`severity-badge ${finding.severity}`}>
          {SEVERITY_LABEL[finding.severity]}
        </span>
        <span className="finding-title">{finding.vulnerability_type}</span>
        <span className="finding-path">
          {finding.file_path}
          {finding.line_reference ? `:${finding.line_reference}` : ""}
        </span>
      </div>
      <div className="finding-body">
        {finding.code_snippet && (
          <div>
            <h4>Code</h4>
            <pre className="code">{finding.code_snippet}</pre>
          </div>
        )}
        <div>
          <h4>Why it matters</h4>
          <p>{finding.explanation}</p>
        </div>
        <div>
          <h4>Suggested fix</h4>
          <p>{finding.suggested_fix}</p>
        </div>
      </div>
    </div>
  );
}

function useSeverityFilter() {
  const [active, setActive] = useState<Set<Severity>>(new Set());
  const toggle = (sev: Severity) => {
    setActive((prev) => {
      const next = new Set(prev);
      if (next.has(sev)) next.delete(sev);
      else next.add(sev);
      return next;
    });
  };
  const clear = () => setActive(new Set());
  return { active, toggle, clear };
}
