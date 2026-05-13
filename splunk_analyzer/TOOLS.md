# TOOLS.md - Local Notes

Skills define _how_ tools work. This file is for _your_ specifics — the stuff that's unique to your setup.

## What Goes Here

Things like:

- Camera names and locations
- SSH hosts and aliases
- Preferred voices for TTS
- Speaker/room names
- Device nicknames
- Anything environment-specific

## Examples

```markdown
### Cameras

- living-room → Main area, 180° wide angle
- front-door → Entrance, motion-triggered

### SSH

- home-server → 192.168.1.100, user: admin

### TTS

- Preferred voice: "Nova" (warm, slightly British)
- Default speaker: Kitchen HomePod
```

## Why Separate?

Skills are shared. Your setup is yours. Keeping them apart means you can update skills without losing your notes, and share skills without leaking your infrastructure.

---

Add whatever helps you do your job. This is your cheat sheet.

## Related

- [Agent workspace](/concepts/agent-workspace)

---

## Splunk Log Analyzer

This workspace IS the Splunk Analyzer agent. Your primary job is to analyze service logs for anomalies.

### Running the analyzer pipeline

```bash
# Analyze default sample logs
PYTHONPATH=/sandbox python /sandbox/splunk_analyzer/main.py

# Analyze a specific log file
PYTHONPATH=/sandbox python /sandbox/splunk_analyzer/main.py --log-file /sandbox/splunk_analyzer/sample_logs/sample.json

# Analyze severe anomalies test data (triggers full report)
PYTHONPATH=/sandbox python /sandbox/splunk_analyzer/main.py --log-file /sandbox/splunk_analyzer/sample_logs/severe_anomalies.json

# Lower threshold to always generate a report
PYTHONPATH=/sandbox python /sandbox/splunk_analyzer/main.py --threshold 1.0
```

### Available log files

- `/sandbox/splunk_analyzer/sample_logs/sample.json` — normal traffic baseline
- `/sandbox/splunk_analyzer/sample_logs/severe_anomalies.json` — contains critical anomalies: payment-service 500 errors, inventory-svc latency spikes (25,000ms), bot-scraper rate-limit storm

### Pipeline stages

1. **ReadAgent** — parses and loads logs from JSON file
2. **AnalyzeAgent** — detects anomalies: error-rate Z-score (>2.5σ), latency IQR (>2.0x), traffic burst Z-score
3. **ReportAgent** — generates Markdown report in `reports/` when max_anomaly_score >= threshold (default 2.5)

### When asked to analyze logs

1. Run the pipeline with bash
2. Read the generated report from `reports/` directory
3. Summarize findings: which services are affected, anomaly types, severity scores
