from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low"]
VerdictLevel = Literal["malicious", "suspicious", "low_risk", "no_threats_found"]


class Finding(BaseModel):
    file_path: str
    severity: Severity
    category: str = "vulnerability"
    vulnerability_type: str
    line_reference: str = ""
    code_snippet: str = ""
    destination: str = ""
    explanation: str
    suggested_fix: str = ""
    # "ai": reported by the model after reading the file.
    # "static": a pattern match the model did not review or did not confirm.
    source: Literal["ai", "static"] = "ai"


class EndpointLocation(BaseModel):
    path: str
    line: int


class Endpoint(BaseModel):
    host: str
    risk: Literal["high", "medium", "low", "info"]
    flags: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    sample: str = ""
    count: int = 0
    in_code: bool = False  # appears somewhere other than documentation
    locations: list[EndpointLocation] = Field(default_factory=list)


class FileSummary(BaseModel):
    path: str
    size: int
    language: str
    indicators: int = 0
    partial: bool = False  # only excerpts were sent to the model


class SkippedFile(BaseModel):
    path: str
    reason: str


class Verdict(BaseModel):
    level: VerdictLevel
    summary: str
    reasons: list[str] = Field(default_factory=list)
    source: Literal["ai", "rules"] = "rules"


class ScanStats(BaseModel):
    total_files: int = 0
    text_files: int = 0
    binary_files: int = 0
    bytes_scanned: int = 0
    pattern_hits: int = 0
    ai_reviewed: int = 0
    ai_eligible: int = 0


class ScanReport(BaseModel):
    repo: str
    verdict: Verdict | None = None
    findings: list[Finding] = Field(default_factory=list)
    endpoints: list[Endpoint] = Field(default_factory=list)
    scanned_files: list[FileSummary] = Field(default_factory=list)
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    stats: ScanStats = Field(default_factory=ScanStats)
    notes: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
