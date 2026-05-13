"""
Runtime for the Report Agent — implements the behaviour described in AGENT.md.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from splunk_analyzer.models.log_entry import AnalysisResult, AnomalyReport

logger = logging.getLogger(__name__)

DEFAULT_REPORT_DIR = Path(__file__).parent.parent.parent / "reports"


class ReportAgentRunner:
    """Executes the Report Agent as defined in AGENT.md."""

    def __init__(
        self,
        report_dir: str | Path = DEFAULT_REPORT_DIR,
        threshold: float = 2.5,
    ):
        self.report_dir = Path(report_dir)
        self.threshold = threshold

    def run(self, result: AnalysisResult) -> AnomalyReport:
        now = datetime.now(tz=timezone.utc)
        top = sorted(result.anomalies, key=lambda a: a.score, reverse=True)[:10]

        report = AnomalyReport(
            generated_at=now,
            summary=self._summary(result, top),
            anomaly_count=len(result.anomalies),
            max_score=result.max_anomaly_score,
            threshold=self.threshold,
            top_anomalies=top,
            dependency_summary=self._dep_summary(result),
            recommendations=self._recommendations(result),
        )

        path = self._write(report, now)
        report.report_path = str(path)
        logger.info("[report-agent] report written → %s", path)
        return report

    def _summary(self, r: AnalysisResult, top: list) -> str:
        window = ""
        if r.time_window_start and r.time_window_end:
            window = (
                f" from {r.time_window_start.strftime('%Y-%m-%d %H:%M')} UTC"
                f" to {r.time_window_end.strftime('%Y-%m-%d %H:%M')} UTC"
            )
        return (
            f"Analyzed {r.total_entries} log entries{window}. "
            f"Detected {len(r.anomalies)} anomalies (max score {r.max_anomaly_score:.2f}, "
            f"threshold {self.threshold}). "
            f"Dominant type: {top[0].anomaly_type if top else 'none'}."
        )

    def _dep_summary(self, r: AnalysisResult) -> str:
        if not r.dependency_edges:
            return "No dependency edges recorded."
        nodes = {n for edge in r.dependency_edges for n in edge}
        parts = [
            f"{len(nodes)} unique services across {len(r.dependency_edges)} dependency paths."
        ]
        if r.error_rate_by_requestee:
            worst = max(r.error_rate_by_requestee.items(), key=lambda x: x[1])
            parts.append(f"Highest error rate: {worst[0]} at {worst[1]:.1%}.")
        return " ".join(parts)

    def _recommendations(self, r: AnalysisResult) -> list[str]:
        recs: list[str] = []
        for a in sorted(r.anomalies, key=lambda x: x.score, reverse=True)[:5]:
            if a.anomaly_type == "error_rate_spike":
                recs.append(
                    f"Investigate elevated error rate for '{a.requestee}' "
                    f"(score {a.score:.1f}). Affected: "
                    f"{', '.join(a.affected_requests[:3]) or 'N/A'}."
                )
            elif a.anomaly_type == "latency_spike":
                recs.append(
                    f"Profile slow responses from '{a.requestee}' (score {a.score:.1f}). "
                    f"{a.description}"
                )
            elif a.anomaly_type == "traffic_burst":
                recs.append(
                    f"Review traffic surge from '{a.requestee}' (score {a.score:.1f}). "
                    f"Consider rate limiting or auto-scaling."
                )
        high_err = [(s, v) for s, v in r.error_rate_by_requestee.items() if v > 0.2]
        if high_err:
            recs.append(
                "Services >20% error rate: "
                + ", ".join(f"{s} ({v:.0%})" for s, v in high_err)
                + ". Implement circuit-breaker or fallback."
            )
        return recs

    def _write(self, report: AnomalyReport, now: datetime) -> Path:
        self.report_dir.mkdir(parents=True, exist_ok=True)
        filename = f"anomaly_report_{now.strftime('%Y%m%d_%H%M%S')}.md"
        path = self.report_dir / filename
        path.write_text(self._render(report), encoding="utf-8")
        return path

    def _render(self, r: AnomalyReport) -> str:
        lines = [
            "# Splunk Anomaly Report",
            "",
            f"**Generated:** {r.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Anomaly Count:** {r.anomaly_count}",
            f"**Max Score:** {r.max_score:.2f}  *(threshold: {r.threshold})*",
            "",
            "## Summary",
            "",
            r.summary,
            "",
            "## Dependency Overview",
            "",
            r.dependency_summary,
            "",
            "## Top Anomalies",
            "",
        ]
        if r.top_anomalies:
            lines += [
                "| Requestee | Type | Score | Description |",
                "|-----------|------|-------|-------------|",
            ]
            for a in r.top_anomalies:
                lines.append(
                    f"| {a.requestee} | {a.anomaly_type} | {a.score:.2f} "
                    f"| {a.description.replace('|', chr(9127))} |"
                )
        else:
            lines.append("No anomalies above threshold.")
        lines += ["", "## Recommendations", ""]
        for i, rec in enumerate(r.recommendations, 1):
            lines.append(f"{i}. {rec}")
        if not r.recommendations:
            lines.append("No specific recommendations.")
        return "\n".join(lines) + "\n"