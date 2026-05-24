from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any

import httpx

GITHUB_API = "https://api.github.com"

_REPO_URL_RE = re.compile(
    r"^https?://github\.com/(?P<owner>[\w.\-]+)/(?P<repo>[\w.\-]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)


class GitHubError(Exception):
    """Base error for GitHub interactions surfaced to the API client."""


class RepoNotFound(GitHubError):
    pass


class RepoPrivate(GitHubError):
    pass


class RateLimited(GitHubError):
    pass


@dataclass(frozen=True)
class RepoRef:
    owner: str
    repo: str

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"


@dataclass
class TreeEntry:
    path: str
    size: int
    sha: str


def parse_repo_url(url: str) -> RepoRef:
    match = _REPO_URL_RE.match(url.strip())
    if not match:
        raise GitHubError("URL must look like https://github.com/<owner>/<repo>")
    return RepoRef(owner=match.group("owner"), repo=match.group("repo"))


class GitHubClient:
    def __init__(self, token: str, timeout: float = 20.0) -> None:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "security-ai-scanner",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.AsyncClient(
            base_url=GITHUB_API, headers=headers, timeout=timeout
        )

    async def __aenter__(self) -> "GitHubClient":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self._client.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _get(self, path: str, **kwargs: Any) -> httpx.Response:
        response = await self._client.get(path, **kwargs)
        if response.status_code == 404:
            raise RepoNotFound("Repository not found or inaccessible")
        if response.status_code == 403:
            remaining = response.headers.get("X-RateLimit-Remaining")
            if remaining == "0":
                raise RateLimited(
                    "GitHub API rate limit exceeded. Add a GITHUB_TOKEN or wait for reset."
                )
            raise GitHubError(f"GitHub returned 403: {response.text[:200]}")
        if response.status_code >= 400:
            raise GitHubError(
                f"GitHub API error {response.status_code}: {response.text[:200]}"
            )
        return response

    async def get_repo(self, ref: RepoRef) -> dict[str, Any]:
        response = await self._get(f"/repos/{ref.owner}/{ref.repo}")
        data = response.json()
        if data.get("private"):
            raise RepoPrivate("Repository is private — only public repos are supported")
        return data

    async def list_tree(self, ref: RepoRef, branch: str) -> list[TreeEntry]:
        response = await self._get(
            f"/repos/{ref.owner}/{ref.repo}/git/trees/{branch}",
            params={"recursive": "1"},
        )
        payload = response.json()
        entries: list[TreeEntry] = []
        for item in payload.get("tree", []):
            if item.get("type") != "blob":
                continue
            entries.append(
                TreeEntry(
                    path=item["path"],
                    size=int(item.get("size") or 0),
                    sha=item["sha"],
                )
            )
        return entries

    async def get_file_content(self, ref: RepoRef, path: str) -> str:
        response = await self._get(
            f"/repos/{ref.owner}/{ref.repo}/contents/{path}"
        )
        payload = response.json()
        if payload.get("encoding") != "base64":
            raise GitHubError(f"Unexpected file encoding for {path}")
        raw = base64.b64decode(payload["content"])
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")
