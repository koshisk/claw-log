"""
CLI entry point for the Analyze Agent.

Usage:
    python -m splunk_analyzer.agents.analyze_agent --entries /tmp/entries.json
    python -m splunk_analyzer.agents.analyze_agent --entries /tmp/entries.json --threshold 2.5 --out /tmp/result.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from splunk_analyzer.agents.analyze_agent.runner import AnalyzeAgentRunner
from splunk_analyzer.models.log_entry import SanitizedLogEntry


def main() -> None:
    ap = argparse.ArgumentParser(description="Analyze Agent — detect anomalies in sanitized entries")
    ap.add_argument("--entries", required=True, type=Path, help="Path to sanitized entries JSON (from read-agent)")
    ap.add_argument("--threshold", type=float, default=2.5, help="Anomaly score threshold (default: 2.5)")
    ap.add_argument("--out", type=Path, default=None, help="Write analysis result JSON to file (default: stdout)")
    args = ap.parse_args()

    raw = json.loads(args.entries.read_text())
    entries = [SanitizedLogEntry.model_validate(e) for e in raw]

    result = AnalyzeAgentRunner(anomaly_threshold=args.threshold).run(entries)
    output = result.model_dump_json(indent=2)

    if args.out:
        args.out.write_text(output)
        print(f"[analyze-agent] {len(result.anomalies)} anomalies written to {args.out}", file=sys.stderr)
    else:
        print(output)


if __name__ == "__main__":
    main()