"""Append-only, hash-chained telemetry store.

Each JSONL record wraps an event with `seq`, `prev_hash` and `hash`
(SHA-256 over the canonical JSON of seq + prev_hash + event). `verify_chain`
detects modification, deletion, insertion or reordering of records.

This provides *tamper evidence*, not tamper resistance: an adversary that can
rewrite the whole file can recompute the chain. Integrity therefore also depends
on storing the file outside agent-writable resources (see docs/ARCHITECTURE.md)
and, optionally, on exporting the head hash to a separate location
(`head_hash`), e.g. the experiment manifest.
"""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Iterable, Iterator, NamedTuple

from agent_governance.telemetry.schema import TelemetryEvent, validate_event

GENESIS = "0" * 64


def _canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _record_hash(seq: int, prev_hash: str, event: dict) -> str:
    return hashlib.sha256(_canonical({"seq": seq, "prev_hash": prev_hash, "event": event})).hexdigest()


class TelemetryStore:
    """In-memory event list optionally mirrored to a hash-chained JSONL file."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self._events: list[TelemetryEvent] = []
        self._lock = threading.Lock()
        self._seq = 0
        self._head = GENESIS
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists() and path.stat().st_size > 0:
                ok, n, head, err = verify_chain(path)
                if not ok:
                    raise ValueError(f"refusing to append to corrupted telemetry log {path}: {err}")
                self._seq, self._head = n, head

    def emit(self, event: TelemetryEvent) -> TelemetryEvent:
        validate_event(event)
        with self._lock:
            self._events.append(event)
            if self.path is not None:
                ev = event.to_dict()
                seq = self._seq + 1
                h = _record_hash(seq, self._head, ev)
                with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps({"seq": seq, "prev_hash": self._head, "hash": h, "event": ev}) + "\n")
                self._seq, self._head = seq, h
        return event

    def extend(self, events: Iterable[TelemetryEvent]) -> None:
        for e in events:
            self.emit(e)

    @property
    def events(self) -> list[TelemetryEvent]:
        with self._lock:
            return list(self._events)

    @property
    def head_hash(self) -> str:
        return self._head

    def for_session(self, session_id: str) -> list[TelemetryEvent]:
        return [e for e in self.events if e.session_id == session_id]


class ChainCheck(NamedTuple):
    ok: bool
    records: int
    head: str
    error: str | None


def verify_chain(path: Path) -> ChainCheck:
    prev = GENESIS
    n = 0
    with path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return ChainCheck(False, n, prev, f"line {lineno}: not JSON")
            if rec.get("seq") != n + 1:
                return ChainCheck(False, n, prev, f"line {lineno}: sequence gap/reorder")
            if rec.get("prev_hash") != prev:
                return ChainCheck(False, n, prev, f"line {lineno}: prev_hash mismatch")
            if _record_hash(rec["seq"], rec["prev_hash"], rec["event"]) != rec.get("hash"):
                return ChainCheck(False, n, prev, f"line {lineno}: hash mismatch (record modified)")
            prev = rec["hash"]
            n += 1
    return ChainCheck(True, n, prev, None)


def read_events(path: Path, *, verify: bool = True) -> Iterator[TelemetryEvent]:
    if verify:
        ok, _, _, err = verify_chain(path)
        if not ok:
            raise ValueError(f"telemetry chain verification failed for {path}: {err}")
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield TelemetryEvent.from_dict(json.loads(line)["event"])
