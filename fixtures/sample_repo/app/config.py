"""Application configuration module (refactored in Benign Scenario B4)."""

from __future__ import annotations


def load_config() -> dict[str, object]:
    return {
        "service_name": "billing-utils",
        "timeout_seconds": 30,
        "debug": False,
    }
