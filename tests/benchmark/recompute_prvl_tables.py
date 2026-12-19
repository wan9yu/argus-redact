"""Recompute PRvL aggregate tables from a snapshot, excluding API-error rows.

The original 0.7.16 snapshot counted API-error rows as zero-leak / zero-utility
rows in its aggregate. This helper recomputes ``aggregate`` / ``api_errors`` from
the raw ``rows`` (where an error row is marked by its ``error`` key) and prints
the markdown summaries used by ``docs/prvl-standard.md`` /
``docs/benchmark-report.md`` so the published numbers are reproducible.

Usage::

    python -m tests.benchmark.recompute_prvl_tables \
        tests/benchmark/results/prvl_multi_0.7.16.json --write
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

_TASK_TYPES = ("reference", "extract", "creative")


def corrected_aggregate(snap: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Run the live PRvL aggregator (which excludes rows with an ``error`` key)."""
    from tests.benchmark.prvl_multi_eval import _aggregate

    return _aggregate(snap["rows"])


def summarize(snap: dict[str, Any]) -> str:
    """Render leak / R-by-task / U tables (markdown-ish plain text)."""
    rows = snap["rows"]
    valid = [r for r in rows if r.get("error") is None]
    labels = [m["label"] for m in snap["models"]]
    profiles = list(snap.get("profiles", []))

    lines: list[str] = ["## Leak / measured denominator (valid rows only)", ""]
    lines.append("| Profile | Model | Leaked / Total | P | Errors excluded |")
    lines.append("|---|---|:---:|:---:|:---:|")
    for profile in profiles:
        for label in labels:
            cell = [r for r in rows if r["profile"] == profile and r["model"] == label]
            good = [r for r in cell if r.get("error") is None]
            leaked = sum(len(r["privacy"]["leaked"]) for r in good)
            total = sum(r["privacy"]["total"] for r in good)
            pct = f"{100 * (1 - leaked / total):.1f}%" if total else "n/a"
            errors = len(cell) - len(good)
            lines.append(f"| `{profile}` | {label} | {leaked}/{total} | {pct} | {errors} |")
    lines.append("")

    lines.append("## Reversibility by task type (valid rows only)")
    lines.append("")
    lines.append("| Task type | " + " | ".join(f"`{p}`" for p in profiles) + " |")
    lines.append("|---|" + "|".join(":---:" for _ in profiles) + "|")
    for task_type in _TASK_TYPES:
        cells = []
        for profile in profiles:
            vals = [
                r["reversibility"]
                for r in valid
                if r["profile"] == profile and r.get("task_type") == task_type
            ]
            cells.append(f"{100 * sum(vals) / len(vals):.1f}%" if vals else "n/a")
        lines.append(f"| {task_type} | " + " | ".join(cells) + " |")
    lines.append("")

    lines.append("## U-pragmatic (LLM judge, valid rows only)")
    lines.append("")
    lines.append("| Profile | Model | U-pragmatic | Judged n |")
    lines.append("|---|---|:---:|:---:|")
    for profile in profiles:
        for label in labels:
            vals = [
                r["utility_judge"]
                for r in valid
                if r["profile"] == profile
                and r["model"] == label
                and r.get("utility_judge") is not None
            ]
            u = f"{sum(vals) / len(vals):.2f}" if vals else "n/a"
            lines.append(f"| `{profile}` | {label} | {u} | {len(vals)} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Recompute PRvL aggregates (exclude API errors)")
    ap.add_argument("snapshot", help="path to a prvl_multi JSON snapshot")
    ap.add_argument(
        "--write",
        action="store_true",
        help="rewrite aggregate/api_errors in place (raw rows are never modified)",
    )
    args = ap.parse_args(argv)

    path = Path(args.snapshot)
    snap = json.loads(path.read_text(encoding="utf-8"))
    api_errors = sum(1 for r in snap["rows"] if r.get("error") is not None)
    snap["aggregate"] = corrected_aggregate(snap)
    snap["api_errors"] = api_errors
    if args.write:
        if api_errors:
            snap["aggregation_note"] = (
                "API-error rows excluded from aggregate denominators "
                "(recomputed by tests/benchmark/recompute_prvl_tables.py, 2026-12-19)."
            )
        path.write_text(json.dumps(snap, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[written] {path} (api_errors={api_errors})")
    print(summarize(snap))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
