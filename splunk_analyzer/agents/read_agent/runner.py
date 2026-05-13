"""
Runtime for the Read Agent — implements the behaviour described in AGENT.md.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from splunk_analyzer.models.log_entry import SanitizedLogEntry
from splunk_analyzer.tools.sanitizer import sanitize_batch

logger = logging.getLogger(__name__)


class ReadAgentRunner:
    """Executes the Read Agent as defined in AGENT.md."""

    def run_from_file(self, path: str | Path) -> list[SanitizedLogEntry]:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Log file not found: {path}")
        raw_text = p.read_text(encoding="utf-8")
        events = self._parse_json(raw_text)
        logger.info("[read-agent] loaded %d events from %s", len(events), path)
        return self._process(events)

    def run_from_events(self, events: list[dict[str, Any]]) -> list[SanitizedLogEntry]:
        logger.info("[read-agent] received %d raw events", len(events))
        return self._process(events)

    def run_from_json(self, json_str: str) -> list[SanitizedLogEntry]:
        events = self._parse_json(json_str)
        logger.info("[read-agent] parsed %d events from JSON string", len(events))
        return self._process(events)

    def _process(self, events: list[dict[str, Any]]) -> list[SanitizedLogEntry]:
        sanitized = sanitize_batch(events)
        skipped = len(events) - len(sanitized)
        if skipped:
            logger.warning("[read-agent] %d events skipped (parse errors)", skipped)
        logger.info("[read-agent] produced %d sanitized entries", len(sanitized))
        return sanitized

    def _parse_json(self, text: str) -> list[dict[str, Any]]:
        text = text.strip()
        # Try newline-delimited JSON first (Splunk export format)
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) > 1 or (len(lines) == 1 and not text.startswith("[")):
            try:
                parsed_lines = [json.loads(ln) for ln in lines]
                # Unwrap Splunk REST export envelope: {"preview":..., "result":{...}}
                if parsed_lines and isinstance(parsed_lines[0], dict) and "result" in parsed_lines[0]:
                    return [ln["result"] for ln in parsed_lines if "result" in ln]
                return parsed_lines
            except json.JSONDecodeError:
                pass
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Cannot parse log data as JSON: {exc}") from exc
        if isinstance(parsed, dict):
            return parsed.get("results", parsed.get("events", [parsed]))
        if isinstance(parsed, list):
            return parsed
        raise ValueError(f"Unexpected JSON structure: {type(parsed)}")