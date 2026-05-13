"""
Runtime for the Analyze Agent — implements the behaviour described in AGENT.md.
"""
from __future__ import annotations

import logging
from collections import defaultdict

from splunk_analyzer.models.log_entry import AnalysisResult, SanitizedLogEntry
from splunk_analyzer.tools.anomaly_detector import detect_anomalies
from splunk_analyzer.tools.dependency_graph import build_dependency_graph, graph_summary

logger = logging.getLogger(__name__)

DEFAULT_THRESHOLD = 2.5


class AnalyzeAgentRunner:
    """Executes the Analyze Agent as defined in AGENT.md."""

    def __init__(self, anomaly_threshold: float = DEFAULT_THRESHOLD):
        self.anomaly_threshold = anomaly_threshold

    def run(self, entries: list[SanitizedLogEntry]) -> AnalysisResult:
        if not entries:
            logger.warning("[analyze-agent] received empty entry list")
            return AnalysisResult(total_entries=0)

        logger.info("[analyze-agent] analyzing %d entries", len(entries))

        timestamps = [e.timestamp for e in entries]

        graph = build_dependency_graph(entries)
        logger.info("[analyze-agent] dependency graph:\n%s", graph_summary(graph))

        error_rate_by_requestee: dict[str, float] = {}
        for node in graph.nodes():
            out_edges = list(graph.out_edges(node, data=True))
            if not out_edges:
                continue
            total = sum(d.get("weight", 1) for _, _, d in out_edges)
            errors = sum(d.get("error_count", 0) for _, _, d in out_edges)
            error_rate_by_requestee[node] = errors / total if total else 0.0

        dur_sums: dict[str, list[float]] = defaultdict(list)
        for e in entries:
            if e.duration_ms is not None:
                dur_sums[e.request].append(e.duration_ms)
        avg_duration = {r: sum(v) / len(v) for r, v in dur_sums.items()}

        anomalies = detect_anomalies(entries, zscore_threshold=self.anomaly_threshold)
        max_score = max((a.score for a in anomalies), default=0.0)
        threshold_exceeded = max_score >= self.anomaly_threshold

        if anomalies:
            logger.warning(
                "[analyze-agent] %d anomalies (max=%.2f, threshold=%.2f)",
                len(anomalies), max_score, self.anomaly_threshold,
            )
        else:
            logger.info("[analyze-agent] no anomalies above threshold")

        return AnalysisResult(
            total_entries=len(entries),
            time_window_start=min(timestamps),
            time_window_end=max(timestamps),
            dependency_edges=list(graph.edges()),
            error_rate_by_requestee=error_rate_by_requestee,
            avg_duration_by_request=avg_duration,
            anomalies=anomalies,
            max_anomaly_score=max_score,
            threshold_exceeded=threshold_exceeded,
        )