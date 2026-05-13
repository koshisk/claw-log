#!/usr/bin/env python3
"""
HTTP wrapper around the Splunk Analyzer pipeline — routes through the
OpenClaw splunk-analyzer agent so every request is processed by the LLM.

Usage:
    PYTHONPATH=/sandbox python /sandbox/splunk_analyzer/server.py
    PYTHONPATH=/sandbox python /sandbox/splunk_analyzer/server.py --port 8765

Endpoints:
    GET  /health
    GET  /analyze[?log_file=path&threshold=2.5]   — agent analyzes a file already on disk
    POST /analyze   body: {"log_file": "...", "threshold": 2.5}
    GET  /report    Latest saved report from disk
    POST /report    Upload log content, agent runs pipeline + returns LLM report.
                    - application/json body: raw JSON log array
                    - multipart/form-data: field name "log_file"
                    Query params: threshold=2.5
"""
from __future__ import annotations

import argparse
import email
import email.policy
import json
import logging
import shutil
import subprocess
import sys
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

logger = logging.getLogger(__name__)

_BASE = Path(__file__).parent
_SAMPLE_LOGS = _BASE / "sample_logs"
_REPORT_DIR  = _BASE / "reports"
_DEFAULT_LOG = _SAMPLE_LOGS / "severe_anomalies.json"
_DEFAULT_PORT = 8765
_OPENCLAW = shutil.which("openclaw") or "openclaw"


def _run_agent(log_file: str, threshold: float) -> dict:
    """Invoke the splunk-analyzer OpenClaw agent and return its JSON result."""
    message = (
        f"Analyze {log_file} with threshold {threshold} and generate a report"
    )
    proc = subprocess.run(
        [_OPENCLAW, "agent", "--agent", "splunk-analyzer", "--message", message, "--json"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"openclaw exited {proc.returncode}")

    data = json.loads(proc.stdout)
    text = data.get("result", {}).get("payloads", [{}])[0].get("text", "")
    meta = data.get("result", {}).get("meta", {}).get("agentMeta", {})
    return {
        "agent": "splunk-analyzer",
        "model": meta.get("model"),
        "duration_ms": data.get("result", {}).get("meta", {}).get("durationMs"),
        "report": text,
    }


class _Handler(BaseHTTPRequestHandler):

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/health":
            self._json(200, {"status": "ok"})

        elif parsed.path == "/analyze":
            log_file = params.get("log_file", [str(_DEFAULT_LOG)])[0]
            threshold = float(params.get("threshold", [2.5])[0])
            self._analyze_path(log_file, threshold)

        elif parsed.path == "/report":
            self._latest_report()

        else:
            self._json(404, {"error": "unknown endpoint"})

    def do_POST(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length) if length else b""

        if parsed.path == "/analyze":
            body = json.loads(raw_body) if raw_body else {}
            self._analyze_path(body.get("log_file"), float(body.get("threshold", 2.5)))

        elif parsed.path == "/report":
            threshold = float(params.get("threshold", [2.5])[0])
            self._handle_upload(raw_body, threshold)

        else:
            self._json(404, {"error": "unknown endpoint"})

    # ------------------------------------------------------------------

    def _analyze_path(self, log_file: str | None, threshold: float):
        log_path = Path(log_file) if log_file else _DEFAULT_LOG
        if not log_path.is_absolute():
            log_path = _BASE / log_path
        if not log_path.exists():
            self._json(404, {"error": f"log file not found: {log_path}"})
            return
        # Pass a workspace-relative path so the agent can resolve it
        rel = log_path.relative_to(_BASE)
        try:
            self._json(200, _run_agent(str(rel), threshold))
        except Exception as exc:
            self._json(500, {"error": str(exc)})

    def _handle_upload(self, raw_body: bytes, threshold: float):
        content_type = self.headers.get("Content-Type", "")
        tmp_path = None
        try:
            if "multipart/form-data" in content_type:
                log_bytes = self._extract_multipart_field(content_type, raw_body, "log_file")
                if log_bytes is None:
                    self._json(400, {"error": 'multipart field "log_file" not found'})
                    return
            else:
                log_bytes = raw_body

            # Validate JSON before passing to agent
            json.loads(log_bytes)

            tmp_name = f"upload_{uuid.uuid4().hex[:8]}.json"
            tmp_path = _SAMPLE_LOGS / tmp_name
            tmp_path.write_bytes(log_bytes)

            result = _run_agent(f"sample_logs/{tmp_name}", threshold)
            self._json(200, result)

        except (ValueError, UnicodeDecodeError) as exc:
            self._json(400, {"error": f"invalid log content: {exc}"})
        except Exception as exc:
            self._json(500, {"error": str(exc)})
        finally:
            if tmp_path and tmp_path.exists():
                tmp_path.unlink()

    @staticmethod
    def _extract_multipart_field(content_type: str, body: bytes, field: str) -> bytes | None:
        msg = email.message_from_bytes(
            f"Content-Type: {content_type}\r\n\r\n".encode() + body,
            policy=email.policy.compat32,
        )
        for part in msg.walk():
            cd = part.get("Content-Disposition", "")
            if f'name="{field}"' in cd or f"name={field}" in cd:
                return part.get_payload(decode=True)
        return None

    def _latest_report(self):
        reports = sorted(_REPORT_DIR.glob("*.md"),
                         key=lambda p: p.stat().st_mtime, reverse=True)
        if not reports:
            self._json(404, {"error": "no reports found — POST /report to generate one"})
            return
        latest = reports[0]
        self._json(200, {"report_path": latest.name, "content": latest.read_text()})

    def _json(self, status: int, data: dict):
        body = json.dumps(data, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=_DEFAULT_PORT)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()

    httpd = HTTPServer((args.host, args.port), _Handler)
    base = f"http://{args.host}:{args.port}"
    print(f"Splunk Analyzer API  →  {base}  (agent: splunk-analyzer / {_OPENCLAW})")
    print(f"  GET  {base}/health")
    print(f"  GET  {base}/analyze[?log_file=path&threshold=2.5]")
    print(f"  POST {base}/analyze   {{\"log_file\": \"...\", \"threshold\": 2.5}}")
    print(f"  GET  {base}/report    latest saved report from disk")
    print(f"  POST {base}/report    raw JSON body  (or multipart field 'log_file') [?threshold=2.5]")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass