"""Repository files held in memory, and how each one is classified.

Nothing here writes repo content to disk or executes it. A GitHub repo arrives
as one tarball that is walked member by member in memory; an uploaded folder
arrives as JSON. Both end up as a list of ``RepoFile``.
"""

from __future__ import annotations

import io
import re
import tarfile
from dataclasses import dataclass

# How much of each file is kept for scanning. Bigger files are truncated, and
# the truncation is reported, rather than skipped: a huge file is a fine place
# to hide something.
TEXT_READ_CAP = 2_000_000
HEAD_BYTES = 64


@dataclass
class RepoFile:
    path: str
    size: int
    content: str | None = None  # decoded text; None for binary or unread files
    head: bytes = b""  # first bytes, for magic-number checks
    is_binary: bool = False
    truncated: bool = False
    note: str = ""  # why there is no content, when there is none


class ArchiveError(Exception):
    pass


def decode_bytes(raw: bytes) -> tuple[str | None, bool]:
    """Return (text, is_binary). UTF-16 with a BOM counts as text: PowerShell
    scripts are often saved that way and would otherwise look binary."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16"), False
        except UnicodeDecodeError:
            return None, True
    if b"\x00" in raw[:8192]:
        return None, True
    return raw.decode("utf-8", errors="replace"), False


def read_tarball(
    data: bytes, max_files: int, max_total_bytes: int
) -> tuple[list[RepoFile], list[str]]:
    """Walk a .tar.gz in memory. Returns (files, notes)."""
    files: list[RepoFile] = []
    notes: list[str] = []
    total = 0
    over_budget = 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveError(f"Could not read repository archive: {exc}") from exc

    with tf:
        try:
            for member in tf:
                # GitHub prefixes every path with "<owner>-<repo>-<sha>/".
                path = member.name.split("/", 1)[1] if "/" in member.name else ""
                if not path or member.isdir():
                    continue
                if member.issym() or member.islnk():
                    files.append(
                        RepoFile(path=path, size=0, note=f"link to {member.linkname}")
                    )
                    continue
                if not member.isfile():
                    continue
                if len(files) >= max_files:
                    over_budget += 1
                    continue
                want = min(member.size, TEXT_READ_CAP)
                if total + want > max_total_bytes:
                    over_budget += 1
                    files.append(
                        RepoFile(path=path, size=member.size, note="repository size budget reached")
                    )
                    continue
                handle = tf.extractfile(member)
                raw = handle.read(want) if handle else b""
                total += len(raw)
                text, is_binary = decode_bytes(raw)
                files.append(
                    RepoFile(
                        path=path,
                        size=member.size,
                        content=text,
                        head=raw[:HEAD_BYTES],
                        is_binary=is_binary,
                        truncated=member.size > len(raw),
                    )
                )
        except (tarfile.TarError, OSError, EOFError) as exc:
            notes.append(f"Repository archive ended unexpectedly ({exc}); later files were not read.")

    if over_budget:
        notes.append(
            f"{over_budget} file(s) were not read because the repository exceeds the "
            "scan size budget (MAX_REPO_FILES / MAX_REPO_MB)."
        )
    return files, notes


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

CODE_EXTS: dict[str, str] = {
    ".py": "Python", ".pyw": "Python", ".pyx": "Python", ".ipynb": "Jupyter notebook",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".vue": "Vue", ".svelte": "Svelte", ".html": "HTML", ".htm": "HTML",
    ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala", ".groovy": "Groovy",
    ".gradle": "Gradle", ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP",
    ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++",
    ".cs": "C#", ".vb": "Visual Basic", ".fs": "F#", ".swift": "Swift", ".m": "Objective-C",
    ".mm": "Objective-C", ".dart": "Dart", ".lua": "Lua", ".pl": "Perl", ".pm": "Perl",
    ".r": "R", ".jl": "Julia", ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang",
    ".hs": "Haskell", ".nim": "Nim", ".zig": "Zig", ".sol": "Solidity", ".sql": "SQL",
    ".tf": "Terraform", ".asm": "Assembly", ".s": "Assembly",
}

SCRIPT_EXTS: dict[str, str] = {
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".fish": "Shell", ".ksh": "Shell",
    ".command": "Shell", ".ps1": "PowerShell", ".psm1": "PowerShell", ".psd1": "PowerShell",
    ".bat": "Batch", ".cmd": "Batch", ".vbs": "VBScript", ".vbe": "VBScript",
    ".jse": "JScript", ".wsf": "Windows Script", ".hta": "HTA", ".reg": "Registry file",
    ".applescript": "AppleScript", ".ahk": "AutoHotkey", ".au3": "AutoIt",
    ".service": "systemd unit", ".desktop": "Desktop entry", ".pth": "Python .pth",
}

# Files that run or steer a build/install, matched on the file name.
MANIFEST_NAMES: set[str] = {
    "package.json", "setup.py", "setup.cfg", "pyproject.toml", "pipfile", "cargo.toml",
    "build.rs", "go.mod", "gemfile", "rakefile", "pom.xml", "build.gradle",
    "build.gradle.kts", "settings.gradle", "makefile", "gnumakefile", "cmakelists.txt",
    "justfile", "taskfile.yml", "binding.gyp", "composer.json", ".npmrc", ".yarnrc",
    ".yarnrc.yml", "pip.conf", "vagrantfile", "procfile", ".gitmodules", ".mcp.json",
    "devcontainer.json", "tasks.json", "launch.json", "sitecustomize.py",
    "usercustomize.py", "conftest.py", "tox.ini", "noxfile.py", "manifest.in",
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
    ".gitattributes", ".envrc",
}

LOCKFILE_NAMES: set[str] = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "poetry.lock", "pipfile.lock", "uv.lock", "cargo.lock", "go.sum", "gemfile.lock",
    "composer.lock", "flake.lock", "pubspec.lock", "packages.lock.json", "mix.lock",
}

CONFIG_EXTS: set[str] = {
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".env",
    ".properties", ".plist", ".csproj", ".vcxproj", ".sln", ".props", ".targets",
    ".gemspec", ".podspec", ".nuspec", ".cmake", ".mk", ".bazel", ".bzl", ".nix",
}
DOC_EXTS: set[str] = {".md", ".mdx", ".rst", ".txt", ".adoc", ".org", ".tex"}
DATA_EXTS: set[str] = {
    ".csv", ".tsv", ".svg", ".map", ".css", ".scss", ".sass", ".less", ".snap", ".po",
    ".pot", ".lock", ".sum", ".log", ".geojson", ".ndjson", ".jsonl",
}

VENDORED_PARTS: set[str] = {
    "node_modules", "vendor", "third_party", "third-party", "site-packages",
    "bower_components", "dist", "build", "out", ".next", ".nuxt", "target",
    "__pycache__", "venv", ".venv", "pods",
}

_CI_RE = re.compile(
    r"(^|/)(\.github/(workflows|actions)/|\.circleci/|\.gitlab-ci\.yml$|\.travis\.yml$|"
    r"azure-pipelines\.ya?ml$|jenkinsfile$|\.husky/|\.githooks/|\.buildkite/|"
    r"bitbucket-pipelines\.yml$|\.drone\.yml$|\.devcontainer/|\.vscode/|\.claude/|\.cursor/)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FileKind:
    kind: str  # code | script | manifest | ci | config | doc | data | other
    language: str
    vendored: bool
    minified: bool


def _ext(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def classify(path: str, content: str | None) -> FileKind:
    lower = path.lower()
    parts = lower.split("/")
    name = parts[-1]
    ext = _ext(name)
    vendored = any(p in VENDORED_PARTS for p in parts[:-1])

    minified = False
    if content:
        sample = content[:20_000]
        newlines = sample.count("\n") + 1
        minified = name.endswith((".min.js", ".bundle.js", ".min.css")) or (
            len(sample) > 3000 and len(sample) / newlines > 400
        )

    if name in LOCKFILE_NAMES:
        return FileKind("data", "Lockfile", vendored, False)
    if _CI_RE.search(lower):
        return FileKind("ci", SCRIPT_EXTS.get(ext) or CODE_EXTS.get(ext) or "CI / tooling config", vendored, minified)
    if (
        name in MANIFEST_NAMES
        or name.startswith(("dockerfile", "requirements"))
        or name.endswith((".dockerfile", ".gemspec"))
    ):
        return FileKind("manifest", CODE_EXTS.get(ext, "Build / install manifest"), vendored, minified)
    if ext in SCRIPT_EXTS:
        return FileKind("script", SCRIPT_EXTS[ext], vendored, minified)
    if ext in CODE_EXTS:
        return FileKind("code", CODE_EXTS[ext], vendored, minified)
    if content and content.startswith("#!"):
        return FileKind("script", "Script", vendored, minified)
    if ext in DOC_EXTS or name in {"readme", "license", "licence", "notice", "authors", "changelog"}:
        return FileKind("doc", "Documentation", vendored, False)
    if ext in CONFIG_EXTS:
        return FileKind("config", "Config", vendored, minified)
    if ext in DATA_EXTS:
        return FileKind("data", "Data", vendored, False)
    return FileKind("other", "Text", vendored, minified)
