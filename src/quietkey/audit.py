"""Append-only, hash-chained audit log (SAFETY section 5)."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _entry_hash(prev_hash: str, body: dict[str, Any]) -> str:
    payload = prev_hash + json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    broken_at: int | None = None
    reason: str = ""


class AuditLog:
    def __init__(self, path: Path, clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self._lock = threading.Lock()
        self._seq, self._prev = self._tail()

    def _tail(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        seq, prev = 0, GENESIS
        with self.path.open() as f:
            for line in f:
                if line.strip():
                    e = json.loads(line)
                    seq, prev = e["seq"], e["hash"]
        return seq, prev

    def append(
        self,
        actor: str,
        action: str,
        args: dict[str, Any] | None = None,
        result: Any = None,
        policy_decision: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            body = {
                "seq": self._seq + 1,
                "ts": round(self._clock(), 3),
                "actor": actor,
                "action": action,
                "args": args or {},
                "result": result,
                "policy_decision": policy_decision,
                "prev_hash": self._prev,
            }
            h = _entry_hash(self._prev, body)
            entry = {**body, "hash": h}
            with self.path.open("a") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
            self._seq, self._prev = body["seq"], h
            return entry

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with self.path.open() as f:
            return [json.loads(l) for l in f if l.strip()]


def verify(path: Path) -> VerifyResult:
    prev = GENESIS
    n = 0
    with Path(path).open() as f:
        for i, line in enumerate(f, start=1):
            if not line.strip():
                continue
            e = json.loads(line)
            claimed = e.pop("hash")
            if e.get("prev_hash") != prev:
                return VerifyResult(False, n, i, "prev_hash mismatch")
            if _entry_hash(prev, e) != claimed:
                return VerifyResult(False, n, i, "hash mismatch (entry altered)")
            prev = claimed
            n += 1
    return VerifyResult(True, n)
