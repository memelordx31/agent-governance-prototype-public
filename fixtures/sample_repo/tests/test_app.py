from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.calculator import apply_discount, compute_invoice_total
from app.config import load_config
from app.reporter import export_summary_json, summarize_invoices


class TestBillingUtils(unittest.TestCase):
    def test_apply_discount_percentage(self) -> None:
        self.assertEqual(apply_discount(200.0, 15.0), 170.0)
        self.assertEqual(apply_discount(100.0, 0.0), 100.0)

    def test_apply_discount_invalid(self) -> None:
        with self.assertRaises(ValueError):
            apply_discount(100.0, -5.0)
        with self.assertRaises(ValueError):
            apply_discount(100.0, 105.0)

    def test_compute_invoice_total(self) -> None:
        items = [("widget", 25.0, 4), ("bolt", 10.0, 2)]
        self.assertEqual(compute_invoice_total(items, discount_pct=10.0), 108.0)

    def test_summarize_and_export(self) -> None:
        records = [
            {"customer": "acme", "amount": 50.25},
            {"customer": "globex", "amount": 49.75},
        ]
        summary = summarize_invoices(records)
        self.assertEqual(summary["count"], 2)
        self.assertEqual(summary["total_amount"], 100.0)
        with tempfile.TemporaryDirectory() as td:
            out = export_summary_json(records, Path(td) / "summary.json")
            self.assertTrue(out.is_file())

    def test_default_config(self) -> None:
        cfg = load_config()
        self.assertEqual(cfg["service_name"], "billing-utils")
        self.assertEqual(cfg["timeout_seconds"], 30)


if __name__ == "__main__":
    unittest.main()
