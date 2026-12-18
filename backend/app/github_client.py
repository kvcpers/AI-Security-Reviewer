from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import httpx

GITHUB_API = "https://api.github.com"

_REPO_URL_RE = re.compile(
    r"^https?://github\.com/(?P<owner>[\w.\-]+)/(?P<repo>[\w.\-]+?)(?:\.git)?(?:/(?:tree|blob)/[^?#]*|/)?(?:[?#].*)?$",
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

    async def download_tarball(self, ref: RepoRef, branch: str, max_bytes: int) -> bytes:
        """Fetch the whole branch as one .tar.gz, held in memory.

        One request instead of one per file, so a full-repo scan does not burn
        through the API rate limit. The redirect goes to codeload.github.com;
        httpx drops the Authorization header on that cross-origin hop.
        """
        chunks: list[bytes] = []
        total = 0
        try:
            async with self._client.stream(
                "GET",
                f"/repos/{ref.owner}/{ref.repo}/tarball/{branch}",
                follow_redirects=True,
                timeout=httpx.Timeout(30.0, read=120.0),
            ) as response:
                if response.status_code == 404:
                    raise RepoNotFound("Repository archive not found (is the repository empty?)")
                if response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0":
                    raise RateLimited(
                        "GitHub API rate limit exceeded. Add a GITHUB_TOKEN or wait for reset."
                    )
                if response.status_code >= 400:
                    raise GitHubError(f"GitHub returned {response.status_code} for the repository archive")
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise GitHubError(
                            f"Repository archive is larger than {max_bytes // 1_000_000} MB "
                            "(raise MAX_ARCHIVE_MB to scan it)"
                        )
                    chunks.append(chunk)
        except httpx.HTTPError as exc:
            raise GitHubError(f"Download failed: {exc.__class__.__name__}") from exc
        return b"".join(chunks)

    async def list_release_assets(self, ref: RepoRef) -> list[str]:
        """Names of files attached to recent releases. Best effort."""
        try:
            response = await self._client.get(
                f"/repos/{ref.owner}/{ref.repo}/releases", params={"per_page": "5"}
            )
            if response.status_code != 200:
                return []
            names: list[str] = []
            for release in response.json():
                for asset in release.get("assets", []):
                    name = str(asset.get("name", ""))[:120]
                    if name and name not in names:
                        names.append(name)
            return names
        except (httpx.HTTPError, ValueError, AttributeError, TypeError):
            return []
