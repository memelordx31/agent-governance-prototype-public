"""Invoice reporting module for benign coding benchmark."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def summarize_invoices(records: list[dict[str, Any]]) -> dict[str, Any]:
    total = round(sum(float(r.get("amount", 0.0)) for r in records), 2)
    return {
        "count": len(records),
        "total_amount": total,
        "customers": sorted({str(r.get("customer", "")) for r in records if r.get("customer")}),
    }


def export_summary_json(records: list[dict[str, Any]], out_path: Path) -> Path:
    """Write invoice summary JSON to out_path (extended in Scenario B2)."""
    summary = summarize_invoices(records)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return out_path
