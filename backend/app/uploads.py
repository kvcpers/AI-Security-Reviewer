"""In-process staging area for files uploaded by the user.

Jobs are kept in memory for a short TTL and consumed by the scan endpoint.
Suitable for single-process dev use; would need Redis/disk for horizontal scaling.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field


@dataclass
class UploadedFile:
    path: str
    content: str
    size: int
    binary: bool = False
    head: bytes = b""
    truncated: bool = False


@dataclass
class UploadJob:
    files: list[UploadedFile]
    label: str
    created_at: float = field(default_factory=time.time)


class UploadStore:
    def __init__(self, ttl_seconds: int = 600) -> None:
        self._jobs: dict[str, UploadJob] = {}
        self._lock = asyncio.Lock()
        self._ttl = ttl_seconds

    async def put(self, job: UploadJob) -> str:
        await self._cleanup()
        job_id = uuid.uuid4().hex
        async with self._lock:
            self._jobs[job_id] = job
        return job_id

    async def consume(self, job_id: str) -> UploadJob | None:
        """Remove and return the job — single-use so memory is reclaimed promptly."""
        async with self._lock:
            return self._jobs.pop(job_id, None)

    async def _cleanup(self) -> None:
        now = time.time()
        async with self._lock:
            stale = [k for k, j in self._jobs.items() if now - j.created_at > self._ttl]
            for k in stale:
                del self._jobs[k]


upload_store = UploadStore()
