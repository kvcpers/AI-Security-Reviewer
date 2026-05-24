from typing import Literal

from pydantic import BaseModel, Field, HttpUrl

Severity = Literal["critical", "high", "medium", "low"]


class ScanRequest(BaseModel):
    repo_url: HttpUrl


class Finding(BaseModel):
    file_path: str
    severity: Severity
    vulnerability_type: str
    line_reference: str = ""
    code_snippet: str = ""
    explanation: str
    suggested_fix: str


class FileSummary(BaseModel):
    path: str
    size: int
    language: str


class SkippedFile(BaseModel):
    path: str
    reason: str


class ScanReport(BaseModel):
    repo: str
    findings: list[Finding] = Field(default_factory=list)
    scanned_files: list[FileSummary] = Field(default_factory=list)
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
