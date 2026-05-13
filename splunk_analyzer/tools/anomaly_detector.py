"""
Analyze Agent tool: detect anomalies in sanitized log entries.

Three detection methods:
  1. Error-rate spike    — Z-score on per-requestee error rate
  2. Latency spike       — IQR outlier on response duration
  3. Traffic burst       — Z-score on per-minute request volume
"""
from __future__ import annotations

from collections import defaultdict

import numpy as np
import pandas as pd

from splunk_analyzer.models.log_entry import AnomalyDetail, SanitizedLogEntry

_ZSCORE_THRESHOLD = 2.5
_IQR_MULTIPLIER = 2.0


def detect_anomalies(
    entries: list[SanitizedLogEntry],
    zscore_threshold: float = _ZSCORE_THRESHOLD,
    iqr_multiplier: float = _IQR_MULTIPLIER,
) -> list[AnomalyDetail]:
    """
    Run all anomaly detectors and return a merged, deduplicated list of
    AnomalyDetail objects sorted by score descending.
    """
    if not entries:
        return []

    anomalies: list[AnomalyDetail] = []
    anomalies.extend(_error_rate_anomalies(entries, zscore_threshold))
    anomalies.extend(_latency_anomalies(entries, iqr_multiplier))
    anomalies.extend(_traffic_burst_anomalies(entries, zscore_threshold))

    seen: set[str] = set()
    deduped: list[AnomalyDetail] = []
    for a in sorted(anomalies, key=lambda x: x.score, reverse=True):
        key = f"{a.requestee}:{a.anomaly_type}"
        if key not in seen:
            seen.add(key)
            deduped.append(a)

    return deduped


def _error_rate_anomalies(
    entries: list[SanitizedLogEntry],
    threshold: float,
) -> list[AnomalyDetail]:
    counts: dict[str, int] = defaultdict(int)
    errors: dict[str, int] = defaultdict(int)
    affected: dict[str, set[str]] = defaultdict(set)

    for e in entries:
        counts[e.requestee] += 1
        is_error = (e.status_code or 0) >= 400 or e.status not in ("success",)
        if is_error:
            errors[e.requestee] += 1
            affected[e.requestee].add(e.request)

    if len(counts) < 2:
        return []

    rates = {r: errors.get(r, 0) / c for r, c in counts.items()}
    values = np.array(list(rates.values()))
    mean, std = float(np.mean(values)), float(np.std(values))
    if std == 0:
        return []

    results: list[AnomalyDetail] = []
    for requestee, rate in rates.items():
        z = (rate - mean) / std
        # Absolute-rate override: small datasets (few requestees) produce low Z-scores
        # even for obviously broken services. If rate > 30% with ≥3 samples, treat it
        # as anomalous regardless of Z-score.
        abs_score = (rate - 0.3) * 10 if rate > 0.3 and counts[requestee] >= 3 else 0.0
        effective_score = max(z, abs_score)
        if effective_score >= threshold:
            results.append(
                AnomalyDetail(
                    requestee=requestee,
                    anomaly_type="error_rate_spike",
                    score=round(effective_score, 3),
                    description=(
                        f"Error rate {rate:.1%} is {z:.1f}σ above the mean "
                        f"({mean:.1%}). Total errors: {errors[requestee]}."
                    ),
                    affected_requests=list(affected[requestee])[:10],
                )
            )
    return results


def _latency_anomalies(
    entries: list[SanitizedLogEntry],
    iqr_multiplier: float,
) -> list[AnomalyDetail]:
    durations: dict[str, list[float]] = defaultdict(list)
    affected: dict[str, set[str]] = defaultdict(set)

    for e in entries:
        if e.duration_ms is not None:
            durations[e.requestee].append(e.duration_ms)
            affected[e.requestee].add(e.request)

    results: list[AnomalyDetail] = []
    for requestee, durs in durations.items():
        if len(durs) < 4:
            continue
        arr = np.array(durs)
        # Use only the lower 75% of sorted values to compute the baseline IQR.
        # Plain IQR on all values fails when multiple outliers inflate Q3,
        # pushing the upper fence above the spikes (masking effect).
        arr_sorted = np.sort(arr)
        n_baseline = max(4, int(len(arr) * 0.75))
        baseline = arr_sorted[:n_baseline]
        q1, q3 = float(np.percentile(baseline, 25)), float(np.percentile(baseline, 75))
        iqr = q3 - q1
        if iqr == 0:
            continue
        upper_fence = q3 + iqr_multiplier * iqr
        outliers = arr[arr > upper_fence]
        if len(outliers) == 0:
            continue
        score = float(np.max(outliers) / (upper_fence + 1e-9))
        results.append(
            AnomalyDetail(
                requestee=requestee,
                anomaly_type="latency_spike",
                score=round(score, 3),
                description=(
                    f"{len(outliers)} requests exceeded the latency fence "
                    f"({upper_fence:.0f}ms). Max observed: {np.max(outliers):.0f}ms."
                ),
                affected_requests=list(affected[requestee])[:10],
            )
        )
    return results


def _traffic_burst_anomalies(
    entries: list[SanitizedLogEntry],
    threshold: float,
) -> list[AnomalyDetail]:
    if not entries:
        return []

    df = pd.DataFrame(
        {"requestee": e.requestee, "ts": e.timestamp} for e in entries
    )
    df["ts"] = pd.to_datetime(df["ts"])
    df = df.set_index("ts").sort_index()

    results: list[AnomalyDetail] = []
    for requestee, group in df.groupby("requestee"):
        counts = group.resample("1min").size()
        if len(counts) < 3:
            continue
        values = counts.values.astype(float)
        mean, std = float(np.mean(values)), float(np.std(values))
        if std == 0:
            continue
        max_val = float(np.max(values))
        z = (max_val - mean) / std
        if z >= threshold:
            results.append(
                AnomalyDetail(
                    requestee=str(requestee),
                    anomaly_type="traffic_burst",
                    score=round(z, 3),
                    description=(
                        f"Peak traffic of {max_val:.0f} req/min is {z:.1f}σ above "
                        f"the mean ({mean:.1f} req/min)."
                    ),
                    affected_requests=[],
                )
            )
    return results