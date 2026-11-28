"""Open-incident registry, so the same leak reported twice is handled once (S14)."""

from __future__ import annotations

import json
import threading
from pathlib import Path

_LOCK = threading.Lock()


class Registry:
    def __init__(self, path: Path):
        self.path = Path(path)

    def _load(self) -> dict[str, dict]:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def _save(self, d: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(d, indent=2, sort_keys=True))

    def open_incident_for(self, fp: str) -> str | None:
        e = self._load().get(fp)
        return e["incident"] if e and e["status"] == "open" else None

    def open(self, fp: str, incident: str) -> None:
        with _LOCK:
            d = self._load()
            d[fp] = {"incident": incident, "status": "open"}
            self._save(d)

    def close(self, fp: str, incident: str, decision: str) -> None:
        with _LOCK:
            d = self._load()
            if d.get(fp, {}).get("incident") == incident:
                d[fp] = {"incident": incident, "status": "closed", "decision": decision}
                self._save(d)
