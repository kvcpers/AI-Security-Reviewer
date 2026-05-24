from __future__ import annotations

import json
import re
from typing import Any

from openai import AsyncOpenAI
from openai import OpenAIError

from .models import Finding
from .prompts import SYSTEM_PROMPT, build_user_prompt

_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.DOTALL)
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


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

    async def analyze_file(
        self, file_path: str, language: str, content: str
    ) -> tuple[list[Finding], str | None]:
        """Run analysis on a single file.

        Returns (findings, error_message). On success error_message is None.
        Never raises — errors are surfaced so the scan can continue.
        """
        prompt = build_user_prompt(file_path, language, content)
        try:
            response = await self._client.chat.completions.create(
                model=self._model,
                max_tokens=2048,
                temperature=0,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
            )
        except OpenAIError as exc:
            return [], f"LLM request failed for {file_path}: {exc.__class__.__name__}"
        except Exception as exc:  # pragma: no cover — defensive
            return [], f"Unexpected LLM error for {file_path}: {exc.__class__.__name__}"

        if not response.choices:
            return [], f"Empty LLM response for {file_path}"

        text = (response.choices[0].message.content or "").strip()
        findings, parse_error = _parse_findings(text, file_path)
        return findings, parse_error


def _parse_findings(text: str, file_path: str) -> tuple[list[Finding], str | None]:
    if not text:
        return [], None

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
        try:
            findings.append(
                Finding(
                    file_path=file_path,
                    severity=severity,  # type: ignore[arg-type]
                    vulnerability_type=str(item.get("vulnerability_type", "Unknown"))[:120],
                    line_reference=str(item.get("line_reference", ""))[:40],
                    code_snippet=str(item.get("code_snippet", ""))[:400],
                    explanation=str(item.get("explanation", ""))[:2000],
                    suggested_fix=str(item.get("suggested_fix", ""))[:2000],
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
