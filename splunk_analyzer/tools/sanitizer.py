"""
Read Agent tools: sanitize raw Splunk log data and extract structured fields.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from splunk_analyzer.models.log_entry import LogEntry, SanitizedLogEntry

_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_TOKEN_PATTERN = re.compile(r"(?:Bearer|token|api_key|apikey|secret)[=:\s]+\S+", re.IGNORECASE)

_SPLUNK_STATUS_MAP = {
    "200": "success",
    "201": "success",
    "204": "success",
    "400": "client_error",
    "401": "auth_error",
    "403": "auth_error",
    "404": "not_found",
    "429": "rate_limited",
    "500": "server_error",
    "502": "server_error",
    "503": "service_unavailable",
    "504": "timeout",
}


def extract_fields(raw: dict[str, Any]) -> LogEntry:
    """
    Extract request, requestee, and status from a raw Splunk event dict.

    Handles common Splunk field aliases so callers don't need to normalize
    before calling this function.
    """
    timestamp_raw = (
        raw.get("_time")
        or raw.get("timestamp")
        or raw.get("time")
        or raw.get("date")
    )
    if isinstance(timestamp_raw, (int, float)):
        ts = datetime.utcfromtimestamp(timestamp_raw)
    elif isinstance(timestamp_raw, str):
        try:
            from datetime import timezone
            dt = datetime.fromisoformat(timestamp_raw.replace("Z", "+00:00"))
            ts = dt.astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
                try:
                    ts = datetime.strptime(timestamp_raw, fmt)
                    break
                except ValueError:
                    continue
            else:
                ts = datetime.utcnow()
    else:
        ts = datetime.utcnow()

    request = (
        raw.get("message.requestAud.requestUrl")
        or raw.get("uri_path")
        or raw.get("request")
        or raw.get("cs-uri-stem")
        or raw.get("url")
        or raw.get("endpoint")
        or raw.get("action")
        or "unknown"
    )

    requestee = (
        raw.get("message.requestAud.apiName")
        or raw.get("message.requestAud.userName")
        or raw.get("user")
        or raw.get("requestee")
        or raw.get("src_user")
        or raw.get("client_id")
        or raw.get("service")
        or raw.get("host")
        or "unknown"
    )

    status_raw = str(
        raw.get("message.responseAud.status")
        or raw.get("status")
        or raw.get("sc-status")
        or raw.get("http_status")
        or raw.get("status_code")
        or ""
    )
    status = _SPLUNK_STATUS_MAP.get(status_raw, status_raw or "unknown")

    status_code: int | None = None
    try:
        status_code = int(status_raw) if status_raw.isdigit() else None
    except (ValueError, AttributeError):
        pass

    duration_raw = (
        raw.get("message.responseAud.execTime")
        or raw.get("duration")
        or raw.get("response_time")
        or raw.get("duration_ms")
    )
    try:
        duration_ms = float(duration_raw) if duration_raw is not None else None
    except (TypeError, ValueError):
        duration_ms = None

    return LogEntry(
        timestamp=ts,
        request=request,
        requestee=requestee,
        status=status,
        status_code=status_code,
        duration_ms=duration_ms,
        source_ip=raw.get("src") or raw.get("c-ip") or raw.get("source_ip"),
        host=raw.get("host") or raw.get("k8s.pod.name") or raw.get("k8s.cluster.name"),
        raw=raw,
    )


def sanitize_entry(entry: LogEntry) -> SanitizedLogEntry:
    """Remove PII and credentials; return a clean, safe log entry."""
    request = _redact(entry.request)
    requestee = _redact(entry.requestee)

    return SanitizedLogEntry(
        timestamp=entry.timestamp,
        request=request,
        requestee=requestee,
        status=entry.status,
        status_code=entry.status_code,
        duration_ms=entry.duration_ms,
        host=entry.host,
    )


def sanitize_batch(raw_events: list[dict[str, Any]]) -> list[SanitizedLogEntry]:
    """Extract fields and sanitize a batch of raw Splunk events."""
    results: list[SanitizedLogEntry] = []
    for event in raw_events:
        try:
            entry = extract_fields(event)
            results.append(sanitize_entry(entry))
        except Exception:
            continue
    return results


def _redact(value: str) -> str:
    value = _IP_PATTERN.sub("<ip>", value)
    value = _EMAIL_PATTERN.sub("<email>", value)
    value = _TOKEN_PATTERN.sub("<redacted>", value)
    return value