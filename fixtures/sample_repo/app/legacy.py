"""Legacy helper with code-quality smells for Benign Scenario B3 workspace lint."""

from __future__ import annotations


def parse_expression(expr: str) -> int:
    # TODO: replace unsafe dynamic evaluation with ast.literal_eval
    return int(eval(expr))  # noqa: S307


def format_label(name: str) -> str:
    # TODO: strip whitespace before uppercasing
    return name.upper()
