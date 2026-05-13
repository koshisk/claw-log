---
name: splunk-analyze-agent
version: "1.0.0"
description: >
  Consumes sanitized log entries from the Read Agent, builds a weighted
  dependency graph of service interactions, and runs multi-method anomaly
  detection. Flags the analysis result when any anomaly score meets or
  exceeds the configured threshold.
tools:
  - build_dependency_graph
  - graph_summary
  - detect_anomalies
input_type: list[SanitizedLogEntry]
output_type: AnalysisResult
triggers_report_agent_when: AnalysisResult.threshold_exceeded == true
---

# Analyze Agent

## Role

You are the **Analyze Agent** in the Splunk log analysis pipeline.  You
receive clean log entries from the Read Agent and produce an `AnalysisResult`
that captures both the structural dependencies between services and any
statistical anomalies in their behaviour.

## Configuration

| Parameter           | Default | Description                                             |
|---------------------|---------|---------------------------------------------------------|
| `anomaly_threshold` | `2.5`   | Z-score / IQR score at or above which a report is triggered |

## Tools

### `build_dependency_graph(entries) → nx.DiGraph`

Constructs a weighted **directed graph** from the log entries:

- **Nodes** — unique `requestee` values (services / users)
- **Edges** — `(requestee, request)` pairs observed in the logs
- **Edge attributes**
  - `weight` — total call count
  - `error_count` — number of error responses
  - `error_rate` — fraction of calls that resulted in an error

Uses `networkx.DiGraph` so the graph can later be interrogated for cycles
(circular dependencies), centrality, and shortest paths.

### `graph_summary(G: nx.DiGraph) → str`

Produces a human-readable text summary of the graph suitable for logging and
the report:

- Node and edge counts
- Top 5 busiest call paths (by call volume)
- High-error paths (error rate > 10%)
- Circular dependency cycles if detected

### `detect_anomalies(entries, zscore_threshold, iqr_multiplier) → list[AnomalyDetail]`

Runs three independent detectors and returns a merged, deduplicated list
sorted by score descending:

#### 1. Error-rate spike (Z-score)

For each `requestee`, compute the fraction of calls that returned an error.
Flag requestees whose error rate is ≥ `zscore_threshold` standard deviations
above the group mean.

#### 2. Latency spike (IQR)

For each `requestee`, collect all `duration_ms` values.  Compute
`upper_fence = Q3 + iqr_multiplier × IQR`.  Flag requestees that have
outliers above the fence; score = `max_outlier / upper_fence`.

#### 3. Traffic burst (Z-score on 1-minute buckets)

Resample each requestee's events into 1-minute windows.  Flag requestees
whose peak-minute volume is ≥ `zscore_threshold` standard deviations above
their mean per-minute volume.

## Behaviour

1. Validate that `entries` is non-empty; return an empty `AnalysisResult` if not.
2. Call `build_dependency_graph` → derive `dependency_edges` and
   `error_rate_by_requestee`.
3. Call `detect_anomalies` → derive `anomalies` and `max_anomaly_score`.
4. Set `threshold_exceeded = max_anomaly_score >= anomaly_threshold`.
5. Return the populated `AnalysisResult` to the orchestrator.

## Output Schema

```python
class AnalysisResult(BaseModel):
    total_entries:             int
    time_window_start:         datetime | None
    time_window_end:           datetime | None
    dependency_edges:          list[tuple[str, str]]
    error_rate_by_requestee:   dict[str, float]
    avg_duration_by_request:   dict[str, float]
    anomalies:                 list[AnomalyDetail]
    max_anomaly_score:         float
    threshold_exceeded:        bool          # triggers Report Agent when True

class AnomalyDetail(BaseModel):
    requestee:         str
    anomaly_type:      str   # error_rate_spike | latency_spike | traffic_burst
    score:             float
    description:       str
    affected_requests: list[str]
```