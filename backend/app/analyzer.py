from __future__ import annotations

import json
import re
from typing import Any

from openai import AsyncOpenAI
from openai import OpenAIError

from .models import Finding, Verdict
from .prompts import (
    CATEGORIES,
    SYSTEM_PROMPT,
    VERDICT_SYSTEM_PROMPT,
    build_user_prompt,
    build_verdict_prompt,
)

_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.DOTALL)
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}
_VALID_LEVELS = {"malicious", "suspicious", "low_risk", "no_threats_found"}


class Analyzer:
    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str,
        app_url: str = "",
        app_name: str = "",
    ) -> None:
        default_headers: dict[str, str] = {}
        if app_url:
            default_headers["HTTP-Referer"] = app_url
        if app_name:
            default_headers["X-Title"] = app_name
        self._client = AsyncOpenAI(
            api_key=api_key,
            base_url=base_url,
            default_headers=default_headers or None,
        )
        self._model = model

    async def _complete(self, system: str, user: str, max_tokens: int) -> str:
        response = await self._client.chat.completions.create(
            model=self._model,
            max_tokens=max_tokens,
            temperature=0,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        if not response.choices:
            return ""
        return (response.choices[0].message.content or "").strip()

    async def analyze_file(
        self,
        file_path: str,
        language: str,
        content: str,
        hints: list[str] | None = None,
        context: list[str] | None = None,
    ) -> tuple[list[Finding], str | None]:
        """Review a single file.

        Returns (findings, error_message). On success error_message is None.
        Never raises — errors are surfaced so the scan can continue.
        """
        prompt = build_user_prompt(file_path, language, content, hints or [], context or [])
        try:
            text = await self._complete(SYSTEM_PROMPT, prompt, max_tokens=3000)
        except OpenAIError as exc:
            return [], f"LLM request failed for {file_path}: {exc.__class__.__name__}"
        except Exception as exc:  # pragma: no cover — defensive
            return [], f"Unexpected LLM error for {file_path}: {exc.__class__.__name__}"

        if not text:
            return [], f"Empty LLM response for {file_path}"
        return _parse_findings(text, file_path)

    async def verdict(self, summary: dict) -> tuple[Verdict | None, str | None]:
        """Ask for the overall verdict. Returns (verdict, error_message)."""
        try:
            text = await self._complete(
                VERDICT_SYSTEM_PROMPT, build_verdict_prompt(summary), max_tokens=1200
            )
        except OpenAIError as exc:
            return None, f"LLM request failed for the overall verdict: {exc.__class__.__name__}"
        except Exception as exc:  # pragma: no cover — defensive
            return None, f"Unexpected LLM error for the overall verdict: {exc.__class__.__name__}"

        payload = _extract_json(text)
        if payload is None:
            return None, "Could not parse the overall verdict"
        level = str(payload.get("level", "")).lower().strip()
        if level not in _VALID_LEVELS:
            return None, "Overall verdict had an unknown level"
        reasons = payload.get("reasons")
        return (
            Verdict(
                level=level,  # type: ignore[arg-type]
                summary=str(payload.get("summary", ""))[:1500],
                reasons=[str(r)[:400] for r in reasons[:6]] if isinstance(reasons, list) else [],
                source="ai",
            ),
            None,
        )


def _parse_findings(text: str, file_path: str) -> tuple[list[Finding], str | None]:
    payload = _extract_json(text)
    if payload is None:
        return [], f"Could not parse JSON for {file_path}"

    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        return [], f"Malformed findings list for {file_path}"

    findings: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "")).lower().strip()
        if severity not in _VALID_SEVERITIES:
            severity = "low"
        category = str(item.get("category", "")).lower().strip().replace(" ", "_")
        if category not in CATEGORIES:
            category = "vulnerability"
        try:
            findings.append(
                Finding(
                    file_path=file_path,
                    severity=severity,  # type: ignore[arg-type]
                    category=category,
                    vulnerability_type=str(item.get("vulnerability_type", "Unknown"))[:160],
                    line_reference=str(item.get("line_reference", ""))[:40],
                    code_snippet=str(item.get("code_snippet", ""))[:400],
                    destination=str(item.get("destination") or "")[:300],
                    explanation=str(item.get("explanation", ""))[:2000],
                    suggested_fix=str(item.get("suggested_fix", ""))[:2000],
                    source="ai",
                )
            )
        except Exception:
            # Skip individual malformed findings rather than aborting the file.
            continue
    return findings, None


def _extract_json(text: str) -> dict[str, Any] | None:
    # Strip a ```json fence if the model wrapped its output despite instructions.
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        data = json.loads(cleaned)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        pass
    match = _JSON_BLOCK_RE.search(cleaned)
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None
