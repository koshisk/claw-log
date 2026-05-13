"""
Orchestrator — chains ReadAgent → AnalyzeAgent → ReportAgent.

Agent definitions live in agents/*/AGENT.md.
Agent runtimes live in agents/*/runner.py.

Flow:
  1. read-agent   reads + sanitizes Splunk log events
  2. analyze-agent builds dependency graph + runs anomaly detection
  3. report-agent  generates a Markdown report IF max_anomaly_score ≥ threshold
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from splunk_analyzer.agents.read_agent.runner import ReadAgentRunner
from splunk_analyzer.agents.analyze_agent.runner import AnalyzeAgentRunner
from splunk_analyzer.agents.report_agent.runner import ReportAgentRunner
from splunk_analyzer.models.log_entry import AnalysisResult, AnomalyReport

logger = logging.getLogger(__name__)


class SplunkAnalyzerOrchestrator:
    """
    Wires the three agents together.

    Args:
        anomaly_threshold:  Score at or above which the Report Agent fires.
        report_dir:         Directory for persisted Markdown reports.
    """

    def __init__(
        self,
        anomaly_threshold: float = 2.5,
        report_dir: str | Path = Path(__file__).parent / "reports",
    ):
        self._read = ReadAgentRunner()
        self._analyze = AnalyzeAgentRunner(anomaly_threshold=anomaly_threshold)
        self._report = ReportAgentRunner(report_dir=report_dir, threshold=anomaly_threshold)

    def run_from_file(self, path: str | Path) -> tuple[AnalysisResult, AnomalyReport | None]:
        return self._pipeline(self._read.run_from_file(path))

    def run_from_events(self, events: list[dict[str, Any]]) -> tuple[AnalysisResult, AnomalyReport | None]:
        return self._pipeline(self._read.run_from_events(events))

    def run_from_json(self, json_str: str) -> tuple[AnalysisResult, AnomalyReport | None]:
        return self._pipeline(self._read.run_from_json(json_str))

    def _pipeline(self, entries):
        result = self._analyze.run(entries)
        report: AnomalyReport | None = None
        if result.threshold_exceeded:
            logger.warning(
                "Threshold exceeded (%.2f ≥ %.2f) — triggering report-agent",
                result.max_anomaly_score, self._analyze.anomaly_threshold,
            )
            report = self._report.run(result)
        else:
            logger.info(
                "Score %.2f below threshold %.2f — report-agent not triggered",
                result.max_anomaly_score, self._analyze.anomaly_threshold,
            )
        return result, report