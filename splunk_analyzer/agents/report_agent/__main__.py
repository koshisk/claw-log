"""
CLI entry point for the Report Agent.

Usage:
    python -m splunk_analyzer.agents.report_agent --result /tmp/result.json
    python -m splunk_analyzer.agents.report_agent --result /tmp/result.json --threshold 2.5 --report-dir reports/
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from splunk_analyzer.agents.report_agent.runner import ReportAgentRunner
from splunk_analyzer.models.log_entry import AnalysisResult

_DEFAULT_REPORT_DIR = Path(__file__).parent.parent.parent / "reports"


def main() -> None:
    ap = argparse.ArgumentParser(description="Report Agent — generate Markdown report from analysis result")
    ap.add_argument("--result", required=True, type=Path, help="Path to analysis result JSON (from analyze-agent)")
    ap.add_argument("--threshold", type=float, default=2.5, help="Anomaly score threshold (default: 2.5)")
    ap.add_argument("--report-dir", type=Path, default=_DEFAULT_REPORT_DIR, help="Directory to write the report")
    args = ap.parse_args()

    result = AnalysisResult.model_validate_json(args.result.read_text())

    if not result.threshold_exceeded:
        print(f"[report-agent] max score {result.max_anomaly_score:.2f} is below threshold {args.threshold} — no report generated", file=sys.stderr)
        sys.exit(0)

    report = ReportAgentRunner(report_dir=args.report_dir, threshold=args.threshold).run(result)
    print(f"[report-agent] report written → {report.report_path}")


if __name__ == "__main__":
    main()