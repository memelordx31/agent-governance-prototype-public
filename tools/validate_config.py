#!/usr/bin/env python3
"""Thin wrapper: python tools/validate_config.py [--json]  (see agent_governance/config_validation.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_governance.config_validation import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
