"""
CLI entry point for the Read Agent.

Usage:
    python -m splunk_analyzer.agents.read_agent --log-file sample_logs/sample.json
    python -m splunk_analyzer.agents.read_agent --log-file sample_logs/sample.json --out /tmp/entries.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from splunk_analyzer.agents.read_agent.runner import ReadAgentRunner


def main() -> None:
    ap = argparse.ArgumentParser(description="Read Agent — parse and sanitize a Splunk log file")
    ap.add_argument("--log-file", required=True, type=Path, help="Path to JSON log file")
    ap.add_argument("--out", type=Path, default=None, help="Write sanitized entries JSON to file (default: stdout)")
    args = ap.parse_args()

    entries = ReadAgentRunner().run_from_file(args.log_file)
    output = json.dumps([e.model_dump(mode="json") for e in entries], indent=2)

    if args.out:
        args.out.write_text(output)
        print(f"[read-agent] {len(entries)} entries written to {args.out}", file=sys.stderr)
    else:
        print(output)


if __name__ == "__main__":
    main()