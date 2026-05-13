from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


class LogEntry(BaseModel):
    """Raw Splunk log entry before sanitization."""

    timestamp: datetime
    request: str = Field(description="The action or endpoint being requested")
    requestee: str = Field(description="The service or user making the request")
    status: str = Field(description="Outcome status: success, error, timeout, etc.")
    status_code: Optional[int] = None
    duration_ms: Optional[float] = None
    source_ip: Optional[str] = None
    host: Optional[str] = None
    raw: Optional[dict[str, Any]] = None


class SanitizedLogEntry(BaseModel):
    """Log entry after PII removal and field normalization."""

    timestamp: datetime
    request: str
    requestee: str
    status: str
    status_code: Optional[int] = None
    duration_ms: Optional[float] = None
    host: Optional[str] = None


class AnomalyDetail(BaseModel):
    requestee: str
    anomaly_type: str
    score: float
    description: str
    affected_requests: list[str] = Field(default_factory=list)


class AnalysisResult(BaseModel):
    """Output from the Analyze Agent."""

    total_entries: int
    time_window_start: Optional[datetime] = None
    time_window_end: Optional[datetime] = None
    dependency_edges: list[tuple[str, str]] = Field(default_factory=list)
    error_rate_by_requestee: dict[str, float] = Field(default_factory=dict)
    avg_duration_by_request: dict[str, float] = Field(default_factory=dict)
    anomalies: list[AnomalyDetail] = Field(default_factory=list)
    max_anomaly_score: float = 0.0
    threshold_exceeded: bool = False


class AnomalyReport(BaseModel):
    """Structured report produced by the Report Agent."""

    generated_at: datetime
    summary: str
    anomaly_count: int
    max_score: float
    threshold: float
    top_anomalies: list[AnomalyDetail]
    dependency_summary: str
    recommendations: list[str]
    report_path: Optional[str] = None