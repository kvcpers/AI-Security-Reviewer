"""Glue between the pattern scan and the AI review.

- pick which files the model reads, highest pattern-scan score first
- render a file for the model (line numbers, hidden whitespace made visible,
  excerpts for files too big to send whole)
- turn pattern hits the model never saw into findings
- aggregate the external-endpoint inventory
- compute the rule-based verdict used as a fallback and as a floor
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Endpoint, EndpointLocation, Finding, Verdict
from .repo_files import RepoFile
from .static_rules import (
    FLAG_DESCRIPTIONS,
    SEVERITY_RANK,
    FileScan,
    Indicator,
    reportable,
)

_RANK_TO_SEVERITY = {4: "critical", 3: "high", 2: "medium", 1: "low"}
_RISK_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_README_RE = re.compile(r"^readme(\.\w+)?$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Choosing files for AI review
# ---------------------------------------------------------------------------


@dataclass
class Selection:
    selected: list[FileScan]
    skipped: list[tuple[str, str]]  # (path, reason)
    eligible: int


def _eligible(scan: FileScan, f: RepoFile, referenced: bool) -> bool:
    if f.content is None or not f.content.strip():
        return False
    flagged = bool(reportable(scan.indicators))
    if flagged or referenced:
        return True
    kind = scan.kind
    if kind.kind in ("code", "script", "manifest", "ci"):
        # Dependencies and build output are only worth the model's time when
        # the pattern scan found something in them.
        return not (kind.vendored or kind.minified)
    if kind.kind == "doc":
        return "/" not in scan.path and bool(_README_RE.match(scan.path))
    if kind.kind == "other":
        return scan.score >= 3 and not kind.vendored
    return False


def select_for_ai(
    scans: list[FileScan],
    files: dict[str, RepoFile],
    referenced: dict[str, str],
    max_ai_files: int,
) -> Selection:
    candidates: list[FileScan] = []
    skipped: list[tuple[str, str]] = []

    for scan in scans:
        f = files[scan.path]
        if f.content is None and not f.is_binary and f.note:
            skipped.append((scan.path, f.note))
            continue
        if scan.path in referenced:
            scan.score += 15
            scan.hints.append(referenced[scan.path])
        if "/" not in scan.path and _README_RE.match(scan.path):
            scan.score += 3
        if _eligible(scan, f, scan.path in referenced):
            candidates.append(scan)

    candidates.sort(key=lambda s: (-s.score, s.size, s.path))
    limit = max_ai_files if max_ai_files > 0 else len(candidates)
    selected = candidates[:limit]
    for scan in candidates[limit:]:
        skipped.append((scan.path, "pattern-scanned only (AI review budget reached)"))
    return Selection(selected=selected, skipped=skipped, eligible=len(candidates))


# ---------------------------------------------------------------------------
# Rendering a file for the model
# ---------------------------------------------------------------------------

_WS_RUN = re.compile(r"(?<=\S)[ \t]{40,}(?=\S)")
_LONG_LINE = 1200
_HEAD, _TAIL, _AROUND = 500, 250, 320


def _render_line(line: str, cols: list[int]) -> str:
    if len(line) <= _LONG_LINE:
        return _WS_RUN.sub(lambda m: f" ⟪{len(m.group(0))} spaces⟫ ", line)
    # Keep the start, the end, and a window around every pattern hit.
    spans = [(0, _HEAD), (len(line) - _TAIL, len(line))]
    spans += [(max(0, c - _AROUND), min(len(line), c + _AROUND)) for c in cols[:8]]
    spans.sort()
    merged: list[list[int]] = []
    for lo, hi in spans:
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    out: list[str] = []
    prev = 0
    for lo, hi in merged:
        if lo > prev:
            out.append(f" ⟪+{lo - prev} chars omitted⟫ ")
        out.append(_WS_RUN.sub(lambda m: f" ⟪{len(m.group(0))} spaces⟫ ", line[lo:hi]))
        prev = hi
    return "".join(out)


def render_for_llm(content: str, indicators: list[Indicator], max_bytes: int) -> tuple[str, bool]:
    """Return (numbered text, partial). ``partial`` means excerpts only."""
    lines = content.split("\n")
    cols_by_line: dict[int, list[int]] = {}
    for ind in indicators:
        for line_no, col in ind.positions:
            cols_by_line.setdefault(line_no, []).append(col)

    rendered = [
        f"{i:>5}| {_render_line(line, cols_by_line.get(i, []))}"
        for i, line in enumerate(lines, start=1)
    ]
    if sum(len(r) + 1 for r in rendered) <= max_bytes:
        return "\n".join(rendered), False

    # Too large to send whole: the top of the file plus windows around hits,
    # most severe first, until the budget is used.
    keep: set[int] = set()
    budget = max_bytes

    def take(lo: int, hi: int) -> None:
        nonlocal budget
        for n in range(max(1, lo), min(len(lines), hi) + 1):
            if n in keep:
                continue
            cost = len(rendered[n - 1]) + 1
            if cost > budget:
                return
            keep.add(n)
            budget -= cost

    take(1, 40)
    flagged = sorted(
        (i for i in indicators if i.category != "capability"),
        key=lambda i: -SEVERITY_RANK[i.severity],
    )
    for ind in flagged:
        for line_no in ind.lines:
            take(line_no - 25, line_no + 25)
    for ind in indicators:
        if ind.category == "capability":
            for line_no in ind.lines[:3]:
                take(line_no - 10, line_no + 10)
    take(len(lines) - 30, len(lines))
    take(41, len(lines))  # spend whatever is left reading on from the top

    out: list[str] = []
    prev = 0
    for n in sorted(keep):
        if n != prev + 1:
            out.append(f"      ⟪lines {prev + 1}-{n - 1} not shown⟫")
        out.append(rendered[n - 1])
        prev = n
    if prev < len(lines):
        out.append(f"      ⟪lines {prev + 1}-{len(lines)} not shown⟫")
    return "\n".join(out), True


def hints_for(scan: FileScan) -> list[str]:
    hints: list[str] = []
    for ind in reportable(scan.indicators)[:14]:
        where = ", ".join(str(n) for n in ind.lines[:4]) or "whole file"
        more = f" (+{ind.count - len(ind.lines)} more)" if ind.count > len(ind.lines) else ""
        hints.append(f"line {where}{more}: {ind.title} [{ind.severity}]")
    caps = [i.title.lower() for i in scan.indicators if i.category == "capability"]
    if caps:
        hints.append("capabilities seen in this file: " + ", ".join(caps))
    return hints


# ---------------------------------------------------------------------------
# Pattern hits -> findings
# ---------------------------------------------------------------------------

_INT_RE = re.compile(r"\d+")


def _finding_lines(finding: Finding) -> tuple[int, int] | None:
    nums = [int(n) for n in _INT_RE.findall(finding.line_reference)[:2]]
    if not nums:
        return None
    return min(nums), max(nums)


def _to_finding(scan: FileScan, ind: Indicator, severity: str, suffix: str) -> Finding:
    occurrences = f" Matched {ind.count} times in this file." if ind.count > 1 else ""
    return Finding(
        file_path=scan.path,
        severity=severity,  # type: ignore[arg-type]
        category=ind.category,
        vulnerability_type=ind.title,
        line_reference=str(ind.line) if ind.line else "",
        code_snippet=ind.snippet[:400],
        destination=ind.snippet[:300] if ind.rule_id.startswith("endpoint-") else "",
        explanation=f"{ind.why}{occurrences}{suffix}",
        suggested_fix="Read this part of the file before running anything from the repository.",
        source="static",
    )


def static_findings(scan: FileScan, ai_findings: list[Finding] | None) -> list[Finding]:
    """Findings from pattern hits.

    ``ai_findings`` is None when the model never reviewed the file: every hit
    of medium severity or above is reported as-is. When the model did review
    it, only high-severity hits it left unmentioned are kept, one level lower,
    so a file cannot talk the model out of a finding without a trace.
    """
    if ai_findings is None:
        return [
            _to_finding(scan, ind, ind.severity, " Pattern match; this file was not reviewed by the AI.")
            for ind in reportable(scan.indicators, "medium")
        ]

    covered_categories = {f.category for f in ai_findings}
    ranges = [r for r in (_finding_lines(f) for f in ai_findings) if r is not None]
    out: list[Finding] = []
    for ind in reportable(scan.indicators, "high"):
        if ind.category in covered_categories:
            continue
        if any(lo - 8 <= line <= hi + 8 for line in ind.lines for lo, hi in ranges):
            continue
        lowered = _RANK_TO_SEVERITY[SEVERITY_RANK[ind.severity] - 1]
        out.append(
            _to_finding(
                scan, ind, lowered,
                " Pattern match; the AI read this file and did not report it, so it may be a false positive.",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Endpoint inventory
# ---------------------------------------------------------------------------


def aggregate_endpoints(scans: list[FileScan], limit: int = 400) -> list[Endpoint]:
    by_host: dict[str, Endpoint] = {}
    for scan in scans:
        in_doc = scan.kind.kind == "doc"
        for hit in scan.endpoints:
            ep = by_host.get(hit.host)
            if ep is None:
                ep = by_host[hit.host] = Endpoint(host=hit.host, risk=hit.risk, sample=hit.url)
            ep.count += 1
            if _RISK_RANK[hit.risk] > _RISK_RANK[ep.risk]:
                ep.risk = hit.risk
                ep.sample = hit.url
            for flag in hit.flags:
                if flag not in ep.flags:
                    ep.flags.append(flag)
            if not in_doc:
                if not ep.in_code:
                    # Prefer showing where code uses it over where docs mention it.
                    ep.locations.clear()
                ep.in_code = True
            if len(ep.locations) < 6 and (not in_doc or not ep.in_code):
                ep.locations.append(EndpointLocation(path=scan.path, line=hit.line))

    endpoints = list(by_host.values())
    for ep in endpoints:
        # A flagged host should not also read as "common" or "unrecognized".
        if len(ep.flags) > 1:
            ep.flags = [f for f in ep.flags if f not in ("common", "unrecognized")] or ep.flags
        ep.reasons = [FLAG_DESCRIPTIONS[f] for f in ep.flags if f in FLAG_DESCRIPTIONS and f != "common"]
    endpoints.sort(key=lambda e: (-_RISK_RANK[e.risk], not e.in_code, -e.count, e.host))
    return endpoints[:limit]


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------

_LEVEL_RANK = {"no_threats_found": 0, "low_risk": 1, "suspicious": 2, "malicious": 3}


def rules_verdict(findings: list[Finding]) -> Verdict:
    threats = [f for f in findings if f.category != "vulnerability"]

    def any_at(source: str, minimum: str) -> bool:
        floor = SEVERITY_RANK[minimum]
        return any(f.source == source and SEVERITY_RANK[f.severity] >= floor for f in threats)

    top = sorted(threats, key=lambda f: -SEVERITY_RANK[f.severity])[:5]
    reasons = [f"{f.vulnerability_type} ({f.file_path})" for f in top]

    if any_at("ai", "critical"):
        return Verdict(
            level="malicious",
            summary="The AI review found behaviour rated critical. Do not run this repository until you have read the flagged code.",
            reasons=reasons,
        )
    if any_at("ai", "high") or any_at("static", "high"):
        return Verdict(
            level="suspicious",
            summary="High-severity signs of hidden or hostile behaviour were found. Read the flagged code before running anything.",
            reasons=reasons,
        )
    if threats:
        return Verdict(
            level="low_risk",
            summary="Only lower-severity flags were raised. They are listed below so you can check them against what the project is supposed to do.",
            reasons=reasons,
        )
    return Verdict(
        level="no_threats_found",
        summary="Nothing pointing to data theft, hidden downloads or remote control was found in the files scanned. This is not a guarantee: see the coverage notes for what was and was not examined.",
    )


def apply_floor(ai: Verdict, findings: list[Finding]) -> Verdict:
    """Never let the model's summary land below what the evidence supports.

    The verdict prompt sees repository-derived text, so a low verdict is only
    accepted when no high-severity threat finding contradicts it.
    """
    floor = rules_verdict(findings)
    floor_level = "suspicious" if floor.level == "malicious" else floor.level
    if _LEVEL_RANK[ai.level] >= _LEVEL_RANK[floor_level] or floor_level != "suspicious":
        return ai
    return Verdict(
        level="suspicious",
        summary=(
            "High-severity findings remain that the overall assessment did not account for, "
            "so this is rated suspicious. " + ai.summary
        ),
        reasons=floor.reasons,
        source="rules",
    )
