"""
Analyze Agent tool: build a directed dependency graph from sanitized log entries.

Nodes  = services / requestees
Edges  = (requestee → request endpoint), weighted by call count.
"""
from __future__ import annotations

from collections import defaultdict

import networkx as nx

from splunk_analyzer.models.log_entry import SanitizedLogEntry


def build_dependency_graph(entries: list[SanitizedLogEntry]) -> nx.DiGraph:
    """
    Build a weighted directed graph where each edge (requestee → request)
    represents observed traffic.  Edge weight = number of calls.
    """
    G = nx.DiGraph()
    call_counts: dict[tuple[str, str], int] = defaultdict(int)
    error_counts: dict[tuple[str, str], int] = defaultdict(int)

    for e in entries:
        key = (e.requestee, e.request)
        call_counts[key] += 1
        if e.status not in ("success",) and (e.status_code or 0) >= 400:
            error_counts[key] += 1

    for (src, dst), count in call_counts.items():
        errors = error_counts.get((src, dst), 0)
        error_rate = errors / count if count else 0.0
        G.add_edge(src, dst, weight=count, error_count=errors, error_rate=error_rate)

    return G


def graph_summary(G: nx.DiGraph) -> str:
    """Return a human-readable summary of the dependency graph."""
    if G.number_of_nodes() == 0:
        return "Empty graph — no log entries processed."

    lines = [
        f"Nodes (services/requestees): {G.number_of_nodes()}",
        f"Edges (request paths): {G.number_of_edges()}",
    ]

    top_edges = sorted(
        G.edges(data=True),
        key=lambda e: e[2].get("weight", 0),
        reverse=True,
    )[:5]
    lines.append("Top 5 busiest paths:")
    for src, dst, data in top_edges:
        lines.append(
            f"  {src} → {dst}  calls={data['weight']}  "
            f"err_rate={data['error_rate']:.1%}"
        )

    high_error = [
        (src, dst, d)
        for src, dst, d in G.edges(data=True)
        if d.get("error_rate", 0) > 0.1
    ]
    if high_error:
        lines.append(f"High-error paths (>10% error rate): {len(high_error)}")
        for src, dst, d in sorted(high_error, key=lambda x: x[2]["error_rate"], reverse=True)[:3]:
            lines.append(f"  {src} → {dst}  err_rate={d['error_rate']:.1%}")

    try:
        cycles = list(nx.simple_cycles(G))
        if cycles:
            lines.append(f"Circular dependency cycles detected: {len(cycles)}")
    except Exception:
        pass

    return "\n".join(lines)