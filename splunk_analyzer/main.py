"""
Entry point for the Splunk Analyzer pipeline.

Usage:
    python -m splunk_analyzer.main [--log-file PATH] [--threshold FLOAT]

If no log file is given, it defaults to sample_logs/sample.json.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from splunk_analyzer.orchestrator import SplunkAnalyzerOrchestrator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    datefmt="%H:%M:%S",
)

DEFAULT_LOG_FILE = Path(__file__).parent / "sample_logs" / "sample.json"
DEFAULT_THRESHOLD = 2.5


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Splunk Log Analyzer")
    parser.add_argument(
        "--log-file", type=Path, default=DEFAULT_LOG_FILE,
        help="Path to JSON log file (default: sample_logs/sample.json)",
    )
    parser.add_argument(
        "--threshold", type=float, default=DEFAULT_THRESHOLD,
        help="Anomaly score threshold for report generation (default: 2.5)",
    )
    parser.add_argument(
        "--report-dir", type=Path,
        default=Path(__file__).parent / "reports",
        help="Directory for generated reports",
    )
    args = parser.parse_args(argv)

    orchestrator = SplunkAnalyzerOrchestrator(
        anomaly_threshold=args.threshold,
        report_dir=args.report_dir,
    )

    result, report = orchestrator.run_from_file(args.log_file)

    print("\n" + "=" * 60)
    print("ANALYSIS COMPLETE")
    print("=" * 60)
    print(f"  Entries analyzed : {result.total_entries}")
    print(f"  Anomalies found  : {len(result.anomalies)}")
    print(f"  Max anomaly score: {result.max_anomaly_score:.2f}  (threshold: {args.threshold})")
    print(f"  Threshold exceeded: {result.threshold_exceeded}")

    if result.anomalies:
        print("\nTop anomalies:")
        for a in sorted(result.anomalies, key=lambda x: x.score, reverse=True)[:5]:
            print(f"  [{a.score:5.2f}] {a.anomaly_type:22s}  requestee={a.requestee}")

    if report:
        print(f"\nReport generated: {report.report_path}")
    else:
        print("\nNo report generated (threshold not exceeded).")

    print("=" * 60 + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())