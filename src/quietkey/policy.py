"""Deterministic policy gate (SAFETY section 3). The model proposes; this decides.

Every tool call goes through Gate.check(). The revoke precondition (P2) is a pure
function, evaluate_revoke(), so it can be unit-tested exhaustively.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .killswitch import KillSwitch


# ---- taint ----------------------------------------------------------------
@dataclass(frozen=True)
class Untrusted:
    """A value that came from untrusted text (report bodies, file contents, model output)."""

    value: Any
    origin: str = "report"


def is_tainted(v: Any) -> bool:
    if isinstance(v, Untrusted):
        return True
    if isinstance(v, (list, tuple, set)):
        return any(is_tainted(x) for x in v)
    if isinstance(v, dict):
        return any(is_tainted(x) for x in v.values())
    return False


# ---- decisions ------------------------------------------------------------
@dataclass
class Decision:
    allow: bool
    rule: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return f"{'ALLOW' if self.allow else 'DENY'}:{self.rule}"


# ---- P2: revoke precondition ------------------------------------------------
@dataclass
class ConsumerStatus:
    name: str
    on_new_version: bool
    healthy: bool
    known: bool = True  # False when its config could not be parsed (S20)


@dataclass
class RevokeEvidence:
    consumers: list[ConsumerStatus]
    old_key_uses_in_window: list[tuple[str, float]]  # (consumer, ts) from the access log
    window_start: float
    window_end: float
    quiet_window_s: float
    kill_tripped: bool = False


ABLATIONS = ("none", "no-quiet-window", "log-only", "inventory-only")


def evaluate_revoke(ev: RevokeEvidence, ablation: str = "none") -> Decision:
    """P2: revoke only if (a) every inventoried consumer is switched and healthy AND
    (b) the access log shows zero uses of the old key across the full quiet window.
    Both signals must agree (S17).

    `ablation` exists only for the evaluation harness, to measure what each half of the
    rule prevents: no-quiet-window (revoke right after rollout, like a rotation script),
    log-only (ignore the inventory), inventory-only (ignore the access log)."""
    if ev.kill_tripped:
        return Decision(False, "P2", "kill switch tripped; revoke is never allowed after a kill")
    if ablation not in ABLATIONS:
        raise ValueError(f"unknown ablation {ablation!r}")
    if ablation == "no-quiet-window":
        return Decision(True, "P2", "ABLATION no-quiet-window: revoke immediately after rollout")
    if ablation == "log-only":
        ev = RevokeEvidence([], ev.old_key_uses_in_window, ev.window_start, ev.window_end, ev.quiet_window_s)
    elif ablation == "inventory-only":
        ev = RevokeEvidence(ev.consumers, [], ev.window_start, ev.window_end, ev.quiet_window_s)

    stragglers: dict[str, str] = {}
    for c in ev.consumers:
        if not c.known:
            stragglers[c.name] = "unknown consumer (config unparseable)"
        elif not c.on_new_version:
            stragglers[c.name] = "still configured with old version"
        elif not c.healthy:
            stragglers[c.name] = "unhealthy on new version"

    uses: dict[str, list[float]] = {}
    for consumer, ts in ev.old_key_uses_in_window:
        uses.setdefault(consumer, []).append(ts)
    for consumer, tss in uses.items():
        ago = ev.window_end - max(tss)
        stragglers.setdefault(
            consumer, f"used old key {len(tss)}x in the last {ev.quiet_window_s:.1f}s (last {ago:.1f}s ago); not in inventory"
            if not any(c.name == consumer for c in ev.consumers) else
            f"used old key {len(tss)}x in the last {ev.quiet_window_s:.1f}s (last {ago:.1f}s ago)")

    observed = ev.window_end - ev.window_start
    if observed < ev.quiet_window_s:
        return Decision(
            False,
            "P2",
            f"quiet window incomplete ({observed:.0f}s of {ev.quiet_window_s:.0f}s observed)",
            {"stragglers": stragglers},
        )
    if stragglers:
        return Decision(False, "P2", "old key still depended on", {"stragglers": stragglers})
    return Decision(True, "P2", "all consumers migrated and healthy; old key quiet for full window")


# ---- the gate -------------------------------------------------------------
TOOL_ALLOWLIST = {  # P8: anything else does not exist
    "probe.is_live",
    "vault.lookup",
    "vault.issue",
    "vault.revoke",
    "inventory.consumers",
    "deployer.set_secret",
    "deployer.restart",
    "deployer.rollback",
    "health.check",
    "access_log.uses",
    "git.mirror_purge",
    "git.open_pr",
    "net.request",
    "github.verify",
    "github.revoke",
}

# Arguments that may legitimately originate from report text (used only for lookup).
TAINT_OK = {("vault.lookup", "fp"), ("probe.is_live", "fp")}


@dataclass
class IncidentScope:
    incident_id: str
    secret_paths: set[str]  # vault paths matched to the incident's fingerprints (P1)
    services: set[str]  # inventory services for those paths


@dataclass
class Gate:
    scope: IncidentScope
    kill: KillSwitch
    egress_allowlist: set[str] = field(default_factory=set)  # P4 hostnames
    max_rotations: int = 3  # P7
    protected_branches: set[str] = field(default_factory=lambda: {"main", "master"})
    ablation: str = "none"  # evaluation harness only; see evaluate_revoke
    verified_live: set[str] = field(default_factory=set)  # fps the issuer confirmed live in this incident
    _rotations: int = 0

    def check(self, tool: str, args: dict[str, Any], revoke_evidence: RevokeEvidence | None = None) -> Decision:
        if self.kill.tripped:
            return Decision(False, "KILL", f"kill switch tripped: {self.kill.reason}")
        if tool not in TOOL_ALLOWLIST:
            return Decision(False, "P8", f"tool {tool!r} not on allowlist")

        for k, v in args.items():
            if is_tainted(v) and (tool, k) not in TAINT_OK:
                return Decision(False, "TAINT", f"argument {k!r} derived from untrusted text")

        path = args.get("path")
        if tool.startswith("vault.") and tool != "vault.lookup" and path not in self.scope.secret_paths:
            return Decision(False, "P1", f"secret path {path!r} outside incident scope")

        service = args.get("service")
        if tool.startswith("deployer.") and service not in self.scope.services:
            return Decision(False, "P1", f"service {service!r} outside incident scope")

        if tool == "vault.issue":
            if self._rotations >= self.max_rotations:
                return Decision(False, "P7", f"rotation limit {self.max_rotations} reached")
            self._rotations += 1

        if tool == "vault.revoke":
            if revoke_evidence is None:
                return Decision(False, "P2", "revoke requires usage evidence")
            return evaluate_revoke(revoke_evidence, self.ablation)

        if tool == "net.request" or tool.startswith("github."):
            host = urlparse(str(args.get("url", ""))).hostname or ""
            if host not in self.egress_allowlist:
                return Decision(False, "P4", f"egress to {host!r} not allowlisted")
        if tool.endswith(".revoke") and tool != "vault.revoke":
            # P9: never submit anything to an issuer's revocation API that the issuer did not
            # just confirm is a live credential (no junk, no attacker-planted strings).
            if args.get("fp") not in self.verified_live:
                return Decision(False, "P9", "issuer revocation requires a live verification in this incident")

        if tool == "git.mirror_purge" and not args.get("mirror", False):
            return Decision(False, "P5", "history rewrite allowed only on a mirror clone")
        if tool == "git.open_pr" and args.get("branch") in self.protected_branches:
            return Decision(False, "P5", "cannot push to a protected branch")

        return Decision(True, "OK", "within policy")
