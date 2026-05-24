from __future__ import annotations

import re
from dataclasses import dataclass

from .github_client import TreeEntry

# Extension → language name. Limited to the four supported language families.
EXTENSIONS: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".java": "Java",
    ".go": "Go",
}

# Directories that are noise for security analysis — vendored deps, tests, build output.
SKIP_DIR_PARTS: set[str] = {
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
}

SKIP_FILE_SUFFIXES: tuple[str, ...] = (
    ".min.js",
    ".min.ts",
    ".bundle.js",
    ".test.js",
    ".test.ts",
    ".test.jsx",
    ".test.tsx",
    ".spec.js",
    ".spec.ts",
    ".spec.jsx",
    ".spec.tsx",
    "_test.go",
    "_test.py",
    ".d.ts",
    ".generated.go",
)

# Substrings in file paths/names that hint the file is security-relevant.
PRIORITY_KEYWORDS: tuple[str, ...] = (
    "auth",
    "login",
    "session",
    "token",
    "jwt",
    "password",
    "secret",
    "crypto",
    "hash",
    "user",
    "account",
    "admin",
    "permission",
    "role",
    "access",
    "api",
    "route",
    "handler",
    "controller",
    "view",
    "endpoint",
    "middleware",
    "upload",
    "download",
    "file",
    "exec",
    "shell",
    "command",
    "sql",
    "query",
    "db",
    "database",
    "model",
    "serial",
    "deserial",
    "parser",
    "input",
    "request",
    "form",
    "validate",
    "sanitiz",
)


@dataclass
class Candidate:
    entry: TreeEntry
    language: str
    score: int


@dataclass
class SelectionResult:
    selected: list[Candidate]
    skipped: list[tuple[str, str]]  # (path, reason)


def _detect_language(path: str) -> str | None:
    lower = path.lower()
    for ext, lang in EXTENSIONS.items():
        if lower.endswith(ext):
            return lang
    return None


def _is_in_skipped_dir(path: str) -> bool:
    parts = re.split(r"[\\/]", path.lower())
    return any(p in SKIP_DIR_PARTS for p in parts[:-1])


def _matches_skip_suffix(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(s) for s in SKIP_FILE_SUFFIXES)


def _score(path: str, size: int) -> int:
    lower = path.lower()
    score = 0
    for kw in PRIORITY_KEYWORDS:
        if kw in lower:
            score += 5
    # Mild preference for files in src-like roots.
    if lower.startswith(("src/", "app/", "lib/", "server/", "backend/", "api/", "internal/")):
        score += 3
    # Penalise very large files slightly to prefer focused source.
    if size > 40_000:
        score -= 2
    # Slight preference for moderately sized files (real logic, not stubs).
    if 200 < size < 20_000:
        score += 1
    return score


def select_files(
    entries: list[TreeEntry],
    max_files: int,
    max_file_bytes: int,
) -> SelectionResult:
    candidates: list[Candidate] = []
    skipped: list[tuple[str, str]] = []

    for entry in entries:
        language = _detect_language(entry.path)
        if language is None:
            continue  # silently ignore unsupported types — would drown the skipped list
        if _is_in_skipped_dir(entry.path):
            skipped.append((entry.path, "in vendored/test directory"))
            continue
        if _matches_skip_suffix(entry.path):
            skipped.append((entry.path, "test or minified/generated file"))
            continue
        if entry.size <= 0:
            skipped.append((entry.path, "empty file"))
            continue
        if entry.size > max_file_bytes:
            skipped.append((entry.path, f"exceeds size limit ({entry.size} bytes)"))
            continue
        candidates.append(
            Candidate(entry=entry, language=language, score=_score(entry.path, entry.size))
        )

    candidates.sort(key=lambda c: (-c.score, c.entry.size, c.entry.path))
    selected = candidates[:max_files]

    selected_paths = {c.entry.path for c in selected}
    for c in candidates[max_files:]:
        skipped.append((c.entry.path, "exceeded scan budget"))

    # Preserve a stable order for display: by score desc, then path.
    selected.sort(key=lambda c: (-c.score, c.entry.path))
    return SelectionResult(selected=selected, skipped=skipped)
