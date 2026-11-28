"""Liveness probe: is a leaked value a real, working credential?

Deterministic code, no model. In the sandbox it authenticates against the fake
vault (logged under the consumer name PROBE_CONSUMER, which the quiet-window check
excludes so our own probing never counts as usage). Real adapters (GitHub PAT,
Stripe test mode) implement the same `check()`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .fingerprint import fingerprint
from .vault import FakeVault, SecretRef

PROBE_CONSUMER = "quietkey-probe"


class Liveness(str, Enum):
    LIVE = "live"  # active, managed by our vault
    REVOKED = "revoked"  # managed, already dead
    TEST = "test"  # sandbox/test-mode credential
    THIRD_PARTY = "third_party"  # works, but not ours to rotate
    UNKNOWN = "unknown"  # matches nothing (malformed, truncated, random)


@dataclass
class ProbeResult:
    fp: str
    liveness: Liveness
    ref: SecretRef | None = None


class Probe:
    def __init__(self, vault: FakeVault, third_party_live: set[str] = frozenset(), test_prefixes=("qk_test_",)):
        self.vault = vault
        self._third_party_fps = {fingerprint(v) for v in third_party_live}
        self.test_prefixes = tuple(test_prefixes)

    def check(self, value: str) -> ProbeResult:
        fp = fingerprint(value)
        ref = self.vault.lookup_fp(fp)
        if ref is None:
            if fp in self._third_party_fps:
                return ProbeResult(fp, Liveness.THIRD_PARTY)
            return ProbeResult(fp, Liveness.UNKNOWN)
        if value.startswith(self.test_prefixes):
            return ProbeResult(fp, Liveness.TEST, ref)
        ok = self.vault.authenticate(ref.path, value, PROBE_CONSUMER)
        return ProbeResult(fp, Liveness.LIVE if ok else Liveness.REVOKED, ref)
