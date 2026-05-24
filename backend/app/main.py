from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Awaitable, Callable, AsyncIterator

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
    TreeEntry,
    parse_repo_url,
)
from .models import FileSummary, Finding, ScanReport, SkippedFile
from .scanner import select_files
from .uploads import UploadJob, UploadedFile, upload_store

# Never log scanned source code — at INFO we only log paths and counts.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("security-ai")

settings = get_settings()

app = FastAPI(title="AI GitHub Security Reviewer", version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def _sse(event: str, data: dict) -> dict[str, str]:
    return {"event": event, "data": json.dumps(data)}


@dataclass
class ScanSource:
    """Abstraction over 'where files come from' so the scan loop is source-agnostic."""

    label: str
    entries: list[TreeEntry]
    fetch_content: Callable[[str], Awaitable[str]]
    cleanup: Callable[[], Awaitable[None]] | None = None


async def _github_source(repo_url: str) -> AsyncIterator[dict | ScanSource]:
    """Yield SSE-event dicts for progress, then yield a single ScanSource."""
    try:
        ref = parse_repo_url(repo_url)
    except GitHubError as exc:
        yield _sse("error", {"message": str(exc)})
        return

    yield _sse("status", {"stage": "fetching_repo", "repo": ref.slug})

    github = GitHubClient(token=get_settings().github_token)
    try:
        repo = await github.get_repo(ref)
    except RepoNotFound:
        await github.aclose()
        yield _sse("error", {"message": f"Repository {ref.slug} not found"})
        return
    except RepoPrivate:
        await github.aclose()
        yield _sse(
            "error",
            {"message": "This repository is private — only public repos are supported"},
        )
        return
    except RateLimited as exc:
        await github.aclose()
        yield _sse("error", {"message": str(exc)})
        return
    except GitHubError as exc:
        await github.aclose()
        yield _sse("error", {"message": f"GitHub error: {exc}"})
        return

    default_branch = repo.get("default_branch", "main")
    yield _sse("status", {"stage": "fetching_tree", "branch": default_branch})

    try:
        tree = await github.list_tree(ref, default_branch)
    except GitHubError as exc:
        await github.aclose()
        yield _sse("error", {"message": f"Could not fetch file tree: {exc}"})
        return

    async def fetch(path: str) -> str:
        return await github.get_file_content(ref, path)

    source = ScanSource(
        label=ref.slug,
        entries=tree,
        fetch_content=fetch,
        cleanup=github.aclose,
    )
    yield source


async def _upload_source(job_id: str) -> AsyncIterator[dict | ScanSource]:
    job = await upload_store.consume(job_id)
    if job is None:
        yield _sse(
            "error",
            {"message": "Upload not found or expired — re-upload the folder and try again"},
        )
        return

    # Build in-memory map for O(1) content lookup; entries fuel the selector.
    content_map: dict[str, str] = {f.path: f.content for f in job.files}
    entries = [TreeEntry(path=f.path, size=f.size, sha="") for f in job.files]

    async def fetch(path: str) -> str:
        try:
            return content_map[path]
        except KeyError as exc:  # should be impossible — selector only picks known paths
            raise GitHubError(f"file missing from upload: {path}") from exc

    yield ScanSource(label=job.label, entries=entries, fetch_content=fetch)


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

    try:
        selection = select_files(
            source.entries,
            max_files=settings.max_files,
            max_file_bytes=settings.max_file_bytes,
        )
        scanned = [
            FileSummary(path=c.entry.path, size=c.entry.size, language=c.language)
            for c in selection.selected
        ]
        skipped = [SkippedFile(path=p, reason=r) for p, r in selection.skipped]

        yield _sse(
            "files_selected",
            {
                "scanned": [s.model_dump() for s in scanned],
                "skipped": [s.model_dump() for s in skipped],
            },
        )

        if not selection.selected:
            report = ScanReport(repo=source.label, scanned_files=scanned, skipped_files=skipped)
            yield _sse("complete", report.model_dump())
            return

        analyzer = Analyzer(
            api_key=settings.openrouter_api_key,
            model=settings.openrouter_model,
            base_url=settings.openrouter_base_url,
            app_url=settings.openrouter_app_url,
            app_name=settings.openrouter_app_name,
        )

        findings: list[Finding] = []
        errors: list[str] = []
        total = len(selection.selected)
        sem = asyncio.Semaphore(4)
        results_queue: asyncio.Queue[tuple[str, list[Finding], str | None]] = asyncio.Queue()

        async def worker(path: str, language: str) -> None:
            async with sem:
                try:
                    content = await source.fetch_content(path)
                except GitHubError as exc:
                    await results_queue.put((path, [], f"Fetch failed for {path}: {exc}"))
                    return
                file_findings, err = await analyzer.analyze_file(path, language, content)
                await results_queue.put((path, file_findings, err))

        tasks = [
            asyncio.create_task(worker(c.entry.path, c.language))
            for c in selection.selected
        ]

        completed = 0
        for _ in range(total):
            path, file_findings, err = await results_queue.get()
            findings.extend(file_findings)
            if err:
                errors.append(err)
            completed += 1
            yield _sse(
                "file_complete",
                {
                    "path": path,
                    "completed": completed,
                    "total": total,
                    "new_findings": [f.model_dump() for f in file_findings],
                },
            )

        await asyncio.gather(*tasks, return_exceptions=True)

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: (severity_order.get(f.severity, 99), f.file_path))

        report = ScanReport(
            repo=source.label,
            findings=findings,
            scanned_files=scanned,
            skipped_files=skipped,
            errors=errors,
        )
        logger.info(
            "scan complete source=%s scanned=%d findings=%d errors=%d",
            source.label,
            len(scanned),
            len(findings),
            len(errors),
        )
        yield _sse("complete", report.model_dump())
    finally:
        if source.cleanup is not None:
            try:
                await source.cleanup()
            except Exception:  # pragma: no cover — best-effort
                pass


# ---------------------------------------------------------------------------
# Upload request schema
# ---------------------------------------------------------------------------


class UploadFilePayload(BaseModel):
    path: str = Field(..., max_length=400)
    content: str
    size: int = Field(..., ge=0)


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
    settings = get_settings()
    # Defensive caps so a misbehaving client can't OOM the server.
    if len(body.files) == 0:
        raise HTTPException(status_code=400, detail="No files supplied")
    if len(body.files) > 1000:
        raise HTTPException(status_code=400, detail="Too many files in one upload (max 1000)")

    files: list[UploadedFile] = []
    total_bytes = 0
    for f in body.files:
        # Enforce per-file size at the boundary even though the frontend pre-filters.
        if f.size > settings.max_file_bytes:
            continue
        total_bytes += f.size
        if total_bytes > 50_000_000:  # 50 MB hard ceiling for one upload
            raise HTTPException(status_code=400, detail="Upload exceeds 50 MB total")
        # Path safety: strip leading slashes and reject parent-dir escapes.
        cleaned = f.path.lstrip("/\\")
        if ".." in cleaned.split("/"):
            continue
        files.append(UploadedFile(path=cleaned, content=f.content, size=f.size))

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
