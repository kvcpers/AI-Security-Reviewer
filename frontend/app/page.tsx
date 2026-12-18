"use client";

import { useEffect, useMemo, useRef, useState } from "react";

type Severity = "critical" | "high" | "medium" | "low";
type Risk = "high" | "medium" | "low" | "info";
type VerdictLevel = "malicious" | "suspicious" | "low_risk" | "no_threats_found";

type Finding = {
  file_path: string;
  severity: Severity;
  category: string;
  vulnerability_type: string;
  line_reference: string;
  code_snippet: string;
  destination: string;
  explanation: string;
  suggested_fix: string;
  source: "ai" | "static";
};

type Endpoint = {
  host: string;
  risk: Risk;
  flags: string[];
  reasons: string[];
  sample: string;
  count: number;
  in_code: boolean;
  locations: { path: string; line: number }[];
};

type Verdict = {
  level: VerdictLevel;
  summary: string;
  reasons: string[];
  source: "ai" | "rules";
};

type ScanStats = {
  total_files: number;
  text_files: number;
  binary_files: number;
  bytes_scanned: number;
  pattern_hits: number;
  ai_reviewed: number;
  ai_eligible: number;
};

type FileSummary = {
  path: string;
  size: number;
  language: string;
  indicators: number;
  partial: boolean;
};
type SkippedFile = { path: string; reason: string };

type Stage =
  | "idle"
  | "preparing"
  | "uploading"
  | "fetching_repo"
  | "downloading"
  | "static_scan"
  | "analyzing"
  | "verdict"
  | "complete"
  | "error";

type FinalReport = {
  repo: string;
  verdict: Verdict | null;
  findings: Finding[];
  endpoints: Endpoint[];
  scanned_files: FileSummary[];
  skipped_files: SkippedFile[];
  stats: ScanStats;
  notes: string[];
  errors: string[];
};

type Progress = { completed: number; total: number };
type Mode = "github" | "upload";
type Scope = "all" | "threats" | "vulnerabilities";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE || "http://localhost:8000";

const SCAN_STAGES: { key: Stage; label: string }[] = [
  { key: "static_scan", label: "Pattern-scanning every file" },
  { key: "analyzing", label: "AI review of the highest-risk files" },
  { key: "verdict", label: "Writing the verdict" },
  { key: "complete", label: "Scan complete" },
];

const GITHUB_STAGES: { key: Stage; label: string }[] = [
  { key: "fetching_repo", label: "Fetching repository metadata" },
  { key: "downloading", label: "Downloading the full repository" },
  ...SCAN_STAGES,
];

const UPLOAD_STAGES: { key: Stage; label: string }[] = [
  { key: "preparing", label: "Reading the selected folder" },
  { key: "uploading", label: "Uploading to scanner" },
  ...SCAN_STAGES,
];

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

const CATEGORY_LABEL: Record<string, string> = {
  data_exfiltration: "Sends data out",
  credential_theft: "Credential theft",
  remote_code_execution: "Downloads & runs code",
  backdoor: "Backdoor / remote control",
  obfuscation: "Hidden / obfuscated code",
  install_hook: "Runs automatically",
  persistence: "Persistence",
  evasion: "Evasion",
  cryptominer: "Cryptominer",
  destructive: "Destructive",
  social_engineering: "Social engineering",
  suspicious_endpoint: "Suspicious server",
  suspicious_binary: "Opaque binary",
  vulnerability: "Vulnerability",
};

const VERDICT_LABEL: Record<VerdictLevel, string> = {
  malicious: "Malicious",
  suspicious: "Suspicious",
  low_risk: "Low risk",
  no_threats_found: "No threats found",
};

// Dependency and cache folders are far too large to upload from a browser.
// Everything else in the folder is sent, whatever its type.
const SKIP_DIR_PARTS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  ".next",
  ".nuxt",
  ".tox",
  ".mypy_cache",
  ".pytest_cache",
  ".gradle",
]);

const MAX_TEXT_BYTES = 1_000_000;
const MAX_UPLOAD_FILES = 6000;
const MAX_UPLOAD_BYTES = 60_000_000;
const SNIFF_BYTES = 8192;

function isInSkippedDir(relPath: string): boolean {
  const parts = relPath.split("/");
  return parts.slice(0, -1).some((p) => SKIP_DIR_PARTS.has(p.toLowerCase()));
}

type ReadyFile = {
  path: string;
  content: string;
  size: number;
  binary: boolean;
  head_hex: string;
  truncated: boolean;
};

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function readForUpload(f: File, path: string): Promise<ReadyFile> {
  const head = new Uint8Array(await f.slice(0, SNIFF_BYTES).arrayBuffer());
  const head_hex = toHex(head.subarray(0, 48));
  const utf16le = head[0] === 0xff && head[1] === 0xfe;
  const utf16be = head[0] === 0xfe && head[1] === 0xff;
  // Binary files are not uploaded; their first bytes are enough to tell an
  // executable or an encrypted archive from what the file name claims.
  if (!utf16le && !utf16be && head.includes(0)) {
    return { path, content: "", size: f.size, binary: true, head_hex, truncated: false };
  }
  const buf = await f.slice(0, MAX_TEXT_BYTES).arrayBuffer();
  const encoding = utf16le ? "utf-16le" : utf16be ? "utf-16be" : "utf-8";
  return {
    path,
    content: new TextDecoder(encoding).decode(buf),
    size: f.size,
    binary: false,
    head_hex,
    truncated: f.size > MAX_TEXT_BYTES,
  };
}

async function prepareUpload(fileList: FileList): Promise<{
  files: ReadyFile[];
  rejected: { path: string; reason: string }[];
  notes: string[];
}> {
  const files: ReadyFile[] = [];
  const rejected: { path: string; reason: string }[] = [];
  const notes: string[] = [];
  let inSkippedDirs = 0;
  let overCap = 0;
  let totalBytes = 0;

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

    if (isInSkippedDir(path)) {
      inSkippedDirs++;
      continue;
    }
    if (f.size === 0) continue;
    if (files.length >= MAX_UPLOAD_FILES || totalBytes >= MAX_UPLOAD_BYTES) {
      overCap++;
      continue;
    }
    try {
      const ready = await readForUpload(f, path);
      totalBytes += ready.content.length;
      files.push(ready);
    } catch {
      rejected.push({ path, reason: "could not be read" });
    }
  }

  if (inSkippedDirs > 0) {
    notes.push(
      `${inSkippedDirs} file(s) inside dependency or cache folders (node_modules, .git, virtualenvs, …) were not uploaded or scanned.`,
    );
  }
  if (overCap > 0) {
    notes.push(
      `${overCap} file(s) were left out because the folder exceeds the upload limit (${MAX_UPLOAD_FILES} files / ${MAX_UPLOAD_BYTES / 1_000_000} MB).`,
    );
  }
  return { files, rejected, notes };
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
  const [skippedTotal, setSkippedTotal] = useState(0);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [stats, setStats] = useState<ScanStats | null>(null);
  const [notes, setNotes] = useState<string[]>([]);
  const [clientNotes, setClientNotes] = useState<string[]>([]);
  const [staticProgress, setStaticProgress] = useState<Progress | null>(null);
  const [progress, setProgress] = useState<Progress | null>(null);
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
    setSkippedTotal(0);
    setFindings([]);
    setEndpoints([]);
    setStats(null);
    setNotes([]);
    setClientNotes([]);
    setStaticProgress(null);
    setProgress(null);
    setReport(null);
  };

  const attachEventSource = (target: string, preSkipped: SkippedFile[] = []) => {
    sourceRef.current?.close();
    const es = new EventSource(target);
    sourceRef.current = es;

    es.addEventListener("status", (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      if (data.stage === "static_scan") {
        setStaticProgress({ completed: data.completed, total: data.total });
      }
      if (
        data.stage === "fetching_repo" ||
        data.stage === "downloading" ||
        data.stage === "static_scan" ||
        data.stage === "verdict"
      ) {
        setStage(data.stage);
      }
    });

    es.addEventListener("static_complete", (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      setStats(data.stats || null);
      setEndpoints(data.endpoints || []);
      setFindings(data.findings || []);
      setNotes(data.notes || []);
    });

    es.addEventListener("files_selected", (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      const serverSkipped: SkippedFile[] = data.skipped || [];
      setScanned(data.scanned || []);
      setSkipped([...preSkipped, ...serverSkipped]);
      setSkippedTotal(
        preSkipped.length + (data.skipped_total ?? serverSkipped.length),
      );
      setStage("analyzing");
      setProgress({ completed: 0, total: data.scanned?.length || 0 });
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
      setEndpoints(data.endpoints);
      setStats(data.stats);
      setNotes(data.notes);
      setScanned(data.scanned_files);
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

    const { files, rejected, notes: uploadNotes } =
      await prepareUpload(folderFiles);
    if (files.length === 0) {
      setStage("error");
      setErrorMessage("No readable files found in the selected folder.");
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

    setClientNotes(uploadNotes);
    setStage("static_scan");
    attachEventSource(
      `${API_BASE}/scan?job_id=${encodeURIComponent(jobId)}`,
      rejected,
    );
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
        Number(a.source !== "ai") - Number(b.source !== "ai") ||
        a.file_path.localeCompare(b.file_path),
    );
  }, [findings]);

  const allNotes = useMemo(() => [...clientNotes, ...notes], [clientNotes, notes]);

  const folderFileCount = folderFiles?.length ?? 0;
  const canSubmit =
    !isRunning &&
    ((mode === "github" && url.trim().length > 0) ||
      (mode === "upload" && folderFileCount > 0));

  return (
    <main className="container">
      <header className="header">
        <h1>AI Repository Threat Scanner</h1>
        <p>
          Check a public GitHub repository or a local folder before you run it:
          which servers it talks to, whether it sends your data or credentials
          anywhere, and whether it downloads and runs hidden code.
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
                Every file is scanned except dependency and cache folders.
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

      {report?.verdict && <VerdictBanner verdict={report.verdict} />}

      {stage !== "idle" && (
        <ProgressPanel
          stage={stage}
          progress={progress}
          staticProgress={staticProgress}
          mode={mode}
        />
      )}

      {stats && <CoveragePanel stats={stats} notes={allNotes} />}

      {(findings.length > 0 || stage === "complete") && (
        <ResultsPanel findings={sortedFindings} stage={stage} report={report} />
      )}

      {stats && <EndpointsPanel endpoints={endpoints} />}

      {(scanned.length > 0 || skipped.length > 0) && stage !== "idle" && (
        <FileListPanel
          scanned={scanned}
          skipped={skipped}
          skippedTotal={skippedTotal}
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

function formatBytes(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
  if (n >= 1000) return `${Math.round(n / 1000)} KB`;
  return `${n} B`;
}

function VerdictBanner({ verdict }: { verdict: Verdict }) {
  return (
    <section className={`verdict verdict-${verdict.level}`}>
      <div className="verdict-head">
        <span className="verdict-level">{VERDICT_LABEL[verdict.level]}</span>
        <span className="verdict-source">
          {verdict.source === "ai" ? "AI assessment" : "Rule-based assessment"}
        </span>
      </div>
      <p className="verdict-summary">{verdict.summary}</p>
      {verdict.reasons.length > 0 && (
        <ul className="verdict-reasons">
          {verdict.reasons.map((r, i) => (
            <li key={i}>{r}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

function CoveragePanel({ stats, notes }: { stats: ScanStats; notes: string[] }) {
  return (
    <section className="panel">
      <h2>Coverage</h2>
      <div className="stat-row">
        <Stat value={stats.total_files.toLocaleString()} label="files in scope" />
        <Stat
          value={stats.text_files.toLocaleString()}
          label={`pattern-scanned (${formatBytes(stats.bytes_scanned)})`}
        />
        <Stat
          value={`${stats.ai_reviewed} / ${stats.ai_eligible}`}
          label="candidate files read by AI"
        />
        <Stat value={stats.binary_files.toLocaleString()} label="binary files" />
        <Stat value={stats.pattern_hits.toLocaleString()} label="pattern hits" />
      </div>
      {notes.length > 0 && (
        <ul className="notes">
          {notes.map((n, i) => (
            <li key={i}>{n}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Stat({ value, label }: { value: string; label: string }) {
  return (
    <div className="stat">
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
    </div>
  );
}

function EndpointsPanel({ endpoints }: { endpoints: Endpoint[] }) {
  const notable = endpoints.filter((e) => e.risk !== "info");
  const common = endpoints.filter((e) => e.risk === "info");
  return (
    <section className="panel">
      <h2>
        External servers{" "}
        <span style={{ color: "var(--muted)", fontWeight: 400 }}>
          ({endpoints.length})
        </span>
      </h2>
      <p className="panel-hint">
        Every host, IP and URL found anywhere in the repository, including ones
        that were hidden in base64, hex or reversed strings.
      </p>
      {notable.length === 0 ? (
        <p className="empty">
          No flagged or unrecognised servers were found.
        </p>
      ) : (
        <div className="endpoint-list">
          {notable.map((e) => (
            <EndpointRow key={e.host} endpoint={e} />
          ))}
        </div>
      )}
      {common.length > 0 && (
        <details style={{ marginTop: 12 }}>
          <summary>
            {common.length} well-known or local host(s) (GitHub, package
            registries, documentation sites, localhost…)
          </summary>
          <div className="endpoint-list">
            {common.map((e) => (
              <EndpointRow key={e.host} endpoint={e} />
            ))}
          </div>
        </details>
      )}
    </section>
  );
}

function EndpointRow({ endpoint: e }: { endpoint: Endpoint }) {
  const extra = e.count - e.locations.length;
  return (
    <div className="endpoint">
      <div className="endpoint-main">
        <span className={`severity-badge ${e.risk}`}>{e.risk}</span>
        <span className="endpoint-host">{e.host}</span>
        {e.flags
          .filter((f) => f !== "common")
          .map((f) => (
            <span key={f} className="chip">
              {f}
            </span>
          ))}
        {!e.in_code && <span className="chip muted">docs only</span>}
      </div>
      {e.reasons.length > 0 && (
        <div className="endpoint-reason">{e.reasons.join(". ")}.</div>
      )}
      <div className="endpoint-detail">
        <span className="endpoint-sample">{e.sample}</span>
        <span className="endpoint-where">
          {e.locations
            .slice(0, 3)
            .map((l) => `${l.path}:${l.line}`)
            .join(", ")}
          {extra > 0 || e.locations.length > 3
            ? ` (+${Math.max(extra, 0) + Math.max(e.locations.length - 3, 0)} more)`
            : ""}
        </span>
      </div>
    </div>
  );
}

function ProgressPanel({
  stage,
  progress,
  staticProgress,
  mode,
}: {
  stage: Stage;
  progress: Progress | null;
  staticProgress: Progress | null;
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
              {s.key === "static_scan" && staticProgress && (
                <span style={{ marginLeft: "auto", color: "var(--muted)" }}>
                  {staticProgress.completed.toLocaleString()} /{" "}
                  {staticProgress.total.toLocaleString()}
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
  skippedTotal,
}: {
  scanned: FileSummary[];
  skipped: SkippedFile[];
  skippedTotal: number;
}) {
  const visibleSkipped = skipped.slice(0, 50);
  const skippedCount = Math.max(skippedTotal, skipped.length);
  return (
    <section className="panel">
      <h2>Files</h2>
      <div className="two-col">
        <div>
          <h4 style={{ marginTop: 0, color: "var(--muted)", fontSize: 12 }}>
            Read by AI ({scanned.length})
          </h4>
          {scanned.length === 0 ? (
            <p className="empty">No files needed an AI review.</p>
          ) : (
            <ul className="file-list">
              {scanned.map((f) => (
                <li key={f.path}>
                  <span className="lang">{f.language}</span>
                  <span>{f.path}</span>
                  {f.partial && <span className="reason">excerpts</span>}
                  {!f.partial && f.indicators > 0 && (
                    <span className="reason">
                      {f.indicators} pattern hit{f.indicators === 1 ? "" : "s"}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h4 style={{ marginTop: 0, color: "var(--muted)", fontSize: 12 }}>
            Not read by AI ({skippedCount})
          </h4>
          {skipped.length === 0 ? (
            <p className="empty">
              Nothing with code in it was left out. Files not listed here were
              pattern-scanned and had nothing for the AI to look at.
            </p>
          ) : (
            <details open={skipped.length <= 20}>
              <summary>
                {skippedCount <= 50
                  ? "Show all"
                  : `Showing first 50 of ${skippedCount}`}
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
  findings: allFindings,
  stage,
  report,
}: {
  findings: Finding[];
  stage: Stage;
  report: FinalReport | null;
}) {
  const [scope, setScope] = useState<Scope>("all");
  const { active, toggle, clear } = useSeverityFilter();

  const threatCount = allFindings.filter(
    (f) => f.category !== "vulnerability",
  ).length;
  const vulnCount = allFindings.length - threatCount;
  const findings =
    scope === "all"
      ? allFindings
      : allFindings.filter(
          (f) => (f.category === "vulnerability") === (scope === "vulnerabilities"),
        );

  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const total = findings.length;

  const isFiltering = active.size > 0;
  const visibleFindings = isFiltering
    ? findings.filter((f) => active.has(f.severity))
    : findings;
  const visibleCount = visibleFindings.length;
  const scopes: { key: Scope; label: string }[] = [
    { key: "all", label: `All (${allFindings.length})` },
    { key: "threats", label: `Malicious behaviour (${threatCount})` },
    { key: "vulnerabilities", label: `Vulnerabilities (${vulnCount})` },
  ];

  return (
    <section className="panel">
      <h2>
        Findings{" "}
        <span style={{ color: "var(--muted)", fontWeight: 400 }}>
          ({isFiltering ? `${visibleCount} of ${total}` : total})
        </span>
      </h2>

      <div className="scope-tabs">
        {scopes.map((s) => (
          <button
            key={s.key}
            type="button"
            className={"scope-tab" + (scope === s.key ? " active" : "")}
            onClick={() => setScope(s.key)}
            aria-pressed={scope === s.key}
          >
            {s.label}
          </button>
        ))}
      </div>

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
              ? "Nothing was flagged in this view."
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
        <span className="chip">
          {CATEGORY_LABEL[finding.category] || finding.category}
        </span>
        {finding.source === "static" && (
          <span
            className="chip muted"
            title="Found by pattern matching, not confirmed by the AI review"
          >
            pattern match
          </span>
        )}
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
        {finding.destination && (
          <div>
            <h4>Server involved</h4>
            <pre className="code">{finding.destination}</pre>
          </div>
        )}
        <div>
          <h4>What it does</h4>
          <p>{finding.explanation}</p>
        </div>
        {finding.suggested_fix && (
          <div>
            <h4>What to do</h4>
            <p>{finding.suggested_fix}</p>
          </div>
        )}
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
