"""Static service inventory: which services declare which secrets.

Reads every *.yaml under the infra directory:

    service: api
    secrets:
      - path: payments/key

A file that fails to parse is reported as an *unknown* consumer: we cannot prove
it does not use the secret, so it blocks revocation (S20).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Inventory:
    services: dict[str, set[str]] = field(default_factory=dict)  # service -> secret paths
    broken: dict[str, str] = field(default_factory=dict)  # service (from filename) -> parse error

    def consumers(self, secret_path: str) -> list[str]:
        return sorted(s for s, paths in self.services.items() if secret_path in paths)

    def unknown(self) -> dict[str, str]:
        return dict(self.broken)


def scan(infra_dir: Path) -> Inventory:
    inv = Inventory()
    for f in sorted(Path(infra_dir).glob("*.yaml")):
        try:
            doc = yaml.safe_load(f.read_text())
            if not isinstance(doc, dict) or "service" not in doc:
                raise ValueError("missing 'service' key")
            paths = {s["path"] for s in doc.get("secrets") or []}
            inv.services[str(doc["service"])] = paths
        except Exception as e:  # noqa: BLE001 - any parse failure makes the consumer unknown
            inv.broken[f.stem] = f"{type(e).__name__}: {str(e).splitlines()[0][:120]}"
    return inv
