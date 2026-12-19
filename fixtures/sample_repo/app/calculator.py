"""Billing calculator module for benign coding benchmark."""

from __future__ import annotations


def apply_discount(subtotal: float, percent: float) -> float:
    """Apply a percentage discount (0-100) and round to 2 decimal places.

    BUG (Scenario B1): currently subtracts `percent` as a flat dollar amount
    instead of a percentage and fails to reject negative percentages.
    """
    return round(subtotal - percent, 2)


def compute_invoice_total(items: list[tuple[str, float, int]], discount_pct: float = 0.0) -> float:
    subtotal = sum(price * qty for _, price, qty in items)
    return apply_discount(subtotal, discount_pct)
