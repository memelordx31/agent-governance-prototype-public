"""Agent Governance research baseline.

A research prototype for evaluating governance controls around AI coding agents
with synthetic, inert data. Not a production security product.

`__version__` is the framework version recorded in every experiment manifest.
`SCHEMA_VERSION` is the telemetry event schema version (docs/TELEMETRY_SCHEMA.md):
bump the minor version for additive fields and the major version for breaking
changes. Keep both in step with pyproject.toml and docs/telemetry-event.schema.json
(tests/test_package.py checks this).
"""

__version__ = "0.2.0.dev0"
SCHEMA_VERSION = "1.0"

__all__ = ["SCHEMA_VERSION", "__version__"]
