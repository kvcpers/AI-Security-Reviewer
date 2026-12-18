from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from .analyzer import Analyzer
from .config import get_settings
from .github_client import (
    GitHubClient,
    GitHubError,
    RateLimited,
    RepoNotFound,
    RepoPrivate,
    parse_repo_url,
)
from .models import (
    FileSummary,
    Finding,
    ScanReport,
    ScanStats,
    SkippedFile,
)
from .repo_files import TEXT_READ_CAP, ArchiveError, RepoFile, read_tarball
from .scanner import (
    aggregate_endpoints,
    apply_floor,
    hints_for,
    render_for_llm,
    rules_verdict,
    select_for_ai,
    static_findings,
)
from .static_rules import SEVERITY_RANK, FileScan, reportable, scan_file
from .uploads import UploadJob, UploadedFile, upload_store

# Never log scanned source code — at INFO we only log paths and counts.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("security-ai")

settings = get_settings()

app = FastAPI(title="AI Repository Threat Scanner", version="0.3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

_BINARY_RELEASE_RE = re.compile(
    r"\.(exe|msi|dll|scr|bat|cmd|ps1|zip|rar|7z|dmg|pkg|apk|jar|iso|appimage)$",
    re.IGNORECASE,
)
_SKIPPED_SENT_MAX = 300
_STATIC_BATCH = 150


def _sse(event: str, data: dict) -> dict[str, str]:
    return {"event": event, "data": json.dumps(data)}


@dataclass
class ScanSource:
    """Every file of the thing being scanned, already in memory."""

    label: str
    files: list[RepoFile]
    notes: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


async def _github_source(repo_url: str) -> AsyncIterator[dict | ScanSource]:
    """Yield SSE-event dicts for progress, then yield a single ScanSource."""
    settings = get_settings()
    try:
        ref = parse_repo_url(repo_url)
    except GitHubError as exc:
        yield _sse("error", {"message": str(exc)})
        return

    yield _sse("status", {"stage": "fetching_repo", "repo": ref.slug})

    async with GitHubClient(token=settings.github_token) as github:
        try:
            repo = await github.get_repo(ref)
        except RepoNotFound:
            yield _sse("error", {"message": f"Repository {ref.slug} not found"})
            return
        except RepoPrivate:
            yield _sse(
                "error",
                {"message": "This repository is private — only public repos are supported"},
            )
            return
        except RateLimited as exc:
            yield _sse("error", {"message": str(exc)})
            return
        except GitHubError as exc:
            yield _sse("error", {"message": f"GitHub error: {exc}"})
            return

        default_branch = repo.get("default_branch", "main")
        yield _sse("status", {"stage": "downloading", "branch": default_branch})

        try:
            archive = await github.download_tarball(
                ref, default_branch, max_bytes=settings.max_archive_mb * 1_000_000
            )
        except GitHubError as exc:
            yield _sse("error", {"message": f"Could not download the repository: {exc}"})
            return
        release_assets = await github.list_release_assets(ref)

    try:
        files, notes = await asyncio.to_thread(
            read_tarball,
            archive,
            settings.max_repo_files,
            settings.max_repo_mb * 1_000_000,
        )
    except ArchiveError as exc:
        yield _sse("error", {"message": str(exc)})
        return
    del archive

    notes.insert(
        0,
        f"Scanned the latest commit of the default branch ({default_branch}). "
        "Other branches, tags and commit history were not scanned.",
    )
    risky_assets = [a for a in release_assets if _BINARY_RELEASE_RE.search(a)]
    if risky_assets:
        shown = ", ".join(risky_assets[:6]) + ("…" if len(risky_assets) > 6 else "")
        notes.append(
            f"This repository's Releases page offers downloads ({shown}). Release files are "
            "uploaded separately from the source, were NOT scanned, and need not match the code shown here."
        )

    meta = {
        "name": ref.slug,
        "description": str(repo.get("description") or "")[:300],
        "stars": repo.get("stargazers_count"),
        "forks": repo.get("forks_count"),
        "created_at": repo.get("created_at"),
        "last_push": repo.get("pushed_at"),
        "is_fork": repo.get("fork"),
        "release_downloads": risky_assets[:12],
    }
    yield ScanSource(label=ref.slug, files=files, notes=notes, meta=meta)


async def _upload_source(job_id: str) -> AsyncIterator[dict | ScanSource]:
    job = await upload_store.consume(job_id)
    if job is None:
        yield _sse(
            "error",
            {"message": "Upload not found or expired — re-upload the folder and try again"},
        )
        return

    files = [
        RepoFile(
            path=f.path,
            size=f.size,
            content=None if f.binary else f.content,
            head=f.head,
            is_binary=f.binary,
            truncated=f.truncated,
        )
        for f in job.files
    ]
    yield ScanSource(label=job.label, files=files, meta={"name": job.label, "source": "local folder"})


def _scan_batch(batch: list[RepoFile], referenced: dict[str, str]) -> list[FileScan]:
    return [scan_file(f, referenced) for f in batch]


def _verdict_input(
    source: ScanSource, stats: ScanStats, findings: list[Finding], endpoints: list, notes: list[str]
) -> dict:
    ordered = sorted(
        findings,
        key=lambda f: (f.category == "vulnerability", -SEVERITY_RANK[f.severity], f.source != "ai"),
    )
    return {
        "repository": source.meta,
        "coverage": stats.model_dump(),
        "findings": [
            {
                "file": f.file_path,
                "severity": f.severity,
                "category": f.category,
                "title": f.vulnerability_type,
                "destination": f.destination,
                "source": f.source,
                "explanation": f.explanation[:320],
            }
            for f in ordered[:45]
        ],
        "findings_not_listed": max(0, len(ordered) - 45),
        "flagged_endpoints": [
            {
                "host": e.host,
                "risk": e.risk,
                "flags": e.flags,
                "used_in_code": e.in_code,
                "files": sorted({loc.path for loc in e.locations})[:4],
            }
            for e in endpoints
            if e.risk in ("high", "medium")
        ][:40],
        "notes": notes,
    }


async def _run_scan(
    source_factory: AsyncIterator[dict | ScanSource],
) -> AsyncIterator[dict[str, str]]:
    settings = get_settings()
    source: ScanSource | None = None
    async for item in source_factory:
        if isinstance(item, ScanSource):
            source = item
            break
        yield item  # an SSE event from the source setup (status / error)

    if source is None:
        return

    tasks: list[asyncio.Task] = []
    try:
        files = source.files
        by_path = {f.path: f for f in files}
        notes = list(source.notes)
        errors: list[str] = []

        # --- Stage 1: pattern-scan every file ---------------------------------
        total_files = len(files)
        yield _sse("status", {"stage": "static_scan", "completed": 0, "total": total_files})
        referenced: dict[str, str] = {}
        scans: list[FileScan] = []
        for start in range(0, total_files, _STATIC_BATCH):
            batch = files[start : start + _STATIC_BATCH]
            scans.extend(await asyncio.to_thread(_scan_batch, batch, referenced))
            yield _sse(
                "status",
                {"stage": "static_scan", "completed": len(scans), "total": total_files},
            )

        endpoints = aggregate_endpoints(scans)
        selection = select_for_ai(scans, by_path, referenced, settings.max_ai_files)
        selected_paths = {s.path for s in selection.selected}

        stats = ScanStats(
            total_files=total_files,
            text_files=sum(1 for f in files if f.content is not None),
            binary_files=sum(1 for f in files if f.is_binary),
            bytes_scanned=sum(len(f.content) for f in files if f.content is not None),
            pattern_hits=sum(len(reportable(s.indicators)) for s in scans),
            ai_reviewed=len(selection.selected),
            ai_eligible=selection.eligible,
        )

        truncated = sum(1 for f in files if f.truncated and f.content is not None)
        if truncated:
            notes.append(
                f"{truncated} file(s) larger than {TEXT_READ_CAP // 1_000_000} MB were only "
                "scanned up to that size."
            )
        if ".gitmodules" in by_path:
            notes.append(
                "This repository uses git submodules. Submodule code lives in other "
                "repositories and was not scanned; their URLs are in the endpoint list."
            )
        if selection.eligible > len(selection.selected):
            notes.append(
                f"The AI read the {len(selection.selected)} highest-risk files out of "
                f"{selection.eligible} candidates. The rest were pattern-scanned only. "
                "Raise MAX_AI_FILES (0 = no limit) for a deeper pass."
            )

        # Pattern hits in files the model will not read are final now.
        findings: list[Finding] = []
        for scan in scans:
            if scan.path not in selected_paths:
                findings.extend(static_findings(scan, None))

        scanned = [
            FileSummary(
                path=s.path,
                size=s.size,
                language=s.kind.language,
                indicators=len(reportable(s.indicators)),
            )
            for s in selection.selected
        ]
        skipped = [SkippedFile(path=p, reason=r) for p, r in selection.skipped]

        yield _sse(
            "static_complete",
            {
                "stats": stats.model_dump(),
                "endpoints": [e.model_dump() for e in endpoints],
                "findings": [f.model_dump() for f in findings],
                "notes": notes,
            },
        )
        yield _sse(
            "files_selected",
            {
                "scanned": [s.model_dump() for s in scanned],
                "skipped": [s.model_dump() for s in skipped[:_SKIPPED_SENT_MAX]],
                "skipped_total": len(skipped),
            },
        )

        # --- Stage 2: AI review of the riskiest files -------------------------
        analyzer = Analyzer(
            api_key=settings.openrouter_api_key,
            model=settings.openrouter_model,
            base_url=settings.openrouter_base_url,
            app_url=settings.openrouter_app_url,
            app_name=settings.openrouter_app_name,
        )
        total = len(selection.selected)
        sem = asyncio.Semaphore(max(1, settings.ai_concurrency))
        results_queue: asyncio.Queue[tuple[str, list[Finding], str | None]] = asyncio.Queue()
        partial_paths: set[str] = set()

        async def worker(scan: FileScan) -> None:
            async with sem:
                try:
                    content = by_path[scan.path].content or ""
                    rendered, partial = render_for_llm(
                        content, scan.indicators, settings.max_file_bytes
                    )
                    if partial:
                        partial_paths.add(scan.path)
                    context = list(scan.hints)
                    if partial:
                        context.append("This file is large; only excerpts are shown.")
                    if scan.kind.minified:
                        context.append("This file is minified or has very long lines.")
                    ai_findings, err = await analyzer.analyze_file(
                        scan.path, scan.kind.language, rendered, hints_for(scan), context
                    )
                    extra = static_findings(scan, None if err else ai_findings)
                    await results_queue.put((scan.path, ai_findings + extra, err))
                except Exception as exc:  # keep the scan alive whatever one file does
                    await results_queue.put(
                        (
                            scan.path,
                            static_findings(scan, None),
                            f"Review failed for {scan.path}: {exc.__class__.__name__}",
                        )
                    )

        tasks = [asyncio.create_task(worker(s)) for s in selection.selected]

        for completed in range(1, total + 1):
            path, file_findings, err = await results_queue.get()
            findings.extend(file_findings)
            if err:
                errors.append(err)
            yield _sse(
                "file_complete",
                {
                    "path": path,
                    "completed": completed,
                    "total": total,
                    "new_findings": [f.model_dump() for f in file_findings],
                },
            )

        for summary in scanned:
            summary.partial = summary.path in partial_paths

        findings.sort(
            key=lambda f: (
                f.category == "vulnerability",
                -SEVERITY_RANK[f.severity],
                f.source != "ai",
                f.file_path,
            )
        )

        # --- Stage 3: overall verdict -----------------------------------------
        yield _sse("status", {"stage": "verdict"})
        verdict = rules_verdict(findings)
        has_threat_signal = any(f.category != "vulnerability" for f in findings) or any(
            e.risk in ("high", "medium") and e.in_code for e in endpoints
        )
        if has_threat_signal or source.meta.get("release_downloads"):
            ai_verdict, err = await analyzer.verdict(
                _verdict_input(source, stats, findings, endpoints, notes)
            )
            if ai_verdict is not None:
                verdict = apply_floor(ai_verdict, findings)
            elif err:
                errors.append(err + " — showing a rule-based verdict instead.")

        report = ScanReport(
            repo=source.label,
            verdict=verdict,
            findings=findings,
            endpoints=endpoints,
            scanned_files=scanned,
            skipped_files=skipped[:_SKIPPED_SENT_MAX],
            stats=stats,
            notes=notes,
            errors=errors,
        )
        logger.info(
            "scan complete source=%s files=%d ai_reviewed=%d findings=%d endpoints=%d verdict=%s errors=%d",
            source.label,
            total_files,
            len(scanned),
            len(findings),
            len(endpoints),
            verdict.level,
            len(errors),
        )
        yield _sse("complete", report.model_dump())
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.exception("scan failed source=%s", source.label)
        yield _sse("error", {"message": f"Scan failed: {exc.__class__.__name__}"})
    finally:
        for task in tasks:
            task.cancel()


# ---------------------------------------------------------------------------
# Upload request schema
# ---------------------------------------------------------------------------


class UploadFilePayload(BaseModel):
    path: str = Field(..., max_length=400)
    content: str = ""
    size: int = Field(..., ge=0)
    binary: bool = False  # content omitted; only the first bytes are sent
    head_hex: str = Field(default="", max_length=128)
    truncated: bool = False


_UPLOAD_MAX_FILES = 8000
_UPLOAD_MAX_BYTES = 80_000_000


class UploadRequest(BaseModel):
    label: str = Field(default="uploaded folder", max_length=200)
    files: list[UploadFilePayload] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/upload")
async def upload(body: UploadRequest) -> dict:
    # Defensive caps so a misbehaving client can't OOM the server.
    if len(body.files) == 0:
        raise HTTPException(status_code=400, detail="No files supplied")
    if len(body.files) > _UPLOAD_MAX_FILES:
        raise HTTPException(
            status_code=400,
            detail=f"Too many files in one upload (max {_UPLOAD_MAX_FILES})",
        )

    files: list[UploadedFile] = []
    total_bytes = 0
    for f in body.files:
        # Enforce per-file size at the boundary even though the frontend pre-filters.
        if len(f.content) > TEXT_READ_CAP:
            continue
        total_bytes += len(f.content)
        if total_bytes > _UPLOAD_MAX_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"Upload exceeds {_UPLOAD_MAX_BYTES // 1_000_000} MB of text in total",
            )
        # Path safety: strip leading slashes and reject parent-dir escapes.
        cleaned = f.path.lstrip("/\\")
        if ".." in cleaned.split("/"):
            continue
        try:
            head = bytes.fromhex(f.head_hex)
        except ValueError:
            head = b""
        files.append(
            UploadedFile(
                path=cleaned,
                content=f.content,
                size=f.size,
                binary=f.binary,
                head=head,
                truncated=f.truncated,
            )
        )

    if not files:
        raise HTTPException(status_code=400, detail="No analyzable files after filtering")

    job = UploadJob(files=files, label=body.label or "uploaded folder")
    job_id = await upload_store.put(job)
    logger.info("upload staged job=%s files=%d bytes=%d", job_id, len(files), total_bytes)
    return {"job_id": job_id, "files_accepted": len(files)}


@app.get("/scan")
async def scan(repo_url: str | None = None, job_id: str | None = None) -> EventSourceResponse:
    """Stream a scan as SSE. Provide either ?repo_url=… or ?job_id=… (from /upload)."""
    settings = get_settings()
    if not settings.openrouter_api_key:
        raise HTTPException(
            status_code=500,
            detail="OPENROUTER_API_KEY is not configured on the server",
        )
    if (repo_url is None) == (job_id is None):
        raise HTTPException(
            status_code=400,
            detail="Provide exactly one of repo_url or job_id",
        )
    factory = _github_source(repo_url) if repo_url else _upload_source(job_id)  # type: ignore[arg-type]
    return EventSourceResponse(_run_scan(factory))
