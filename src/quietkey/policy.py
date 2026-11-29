"""Deterministic policy gate (SAFETY section 3). The model proposes; this decides.

Every tool call goes through Gate.check(). The revoke precondition (P2) is a pure
function, evaluate_revoke(), so it can be unit-tested exhaustively.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlparse

from .killswitch import KillSwitch
from .network import INTERNAL, inside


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
    # (consumer, ts) or (consumer, ts, source) from the access log. A 2-tuple is an inside use.
    old_key_uses_in_window: list[tuple]
    window_start: float
    window_end: float
    quiet_window_s: float
    kill_tripped: bool = False
    # Trust boundary: our network plus outside ranges consumers declared in the inventory.
    boundary: tuple[str, ...] = INTERNAL
    # Inside consumers that failed to authenticate while the old version was disabled (P10 grace).
    disabled_failures: list[tuple] = field(default_factory=list)


ABLATIONS = ("none", "no-quiet-window", "log-only", "inventory-only", "count-outside-use", "no-fence")


def evaluate_revoke(ev: RevokeEvidence, ablation: str = "none") -> Decision:
    """P2: revoke only if (a) every inventoried consumer is switched and healthy AND
    (b) the access log shows zero uses of the old key across the full quiet window.
    Both signals must agree (S17).

    `ablation` exists only for the evaluation harness, to measure what each half of the
    rule prevents: no-quiet-window (revoke right after rollout, like a rotation script),
    log-only (ignore the inventory), inventory-only (ignore the access log),
    count-outside-use (every source counts as ours, so the attacker can keep the key alive).
    no-fence is applied by the orchestrator (it skips containment)."""
    if ev.kill_tripped:
        return Decision(False, "P2", "kill switch tripped; revoke is never allowed after a kill")
    if ablation not in ABLATIONS:
        raise ValueError(f"unknown ablation {ablation!r}")
    if ablation == "no-quiet-window":
        return Decision(True, "P2", "ABLATION no-quiet-window: revoke immediately after rollout")
    if ablation == "log-only":
        ev = replace(ev, consumers=[])
    elif ablation == "inventory-only":
        ev = replace(ev, old_key_uses_in_window=[], disabled_failures=[])
    elif ablation == "count-outside-use":  # the naive usage rule: any use, from anywhere, keeps the key alive
        ev = replace(ev, boundary=("0.0.0.0/0", "::/0"))

    stragglers: dict[str, str] = {}
    for c in ev.consumers:
        if not c.known:
            stragglers[c.name] = "unknown consumer (config unparseable)"
        elif not c.on_new_version:
            stragglers[c.name] = "still configured with old version"
        elif not c.healthy:
            stragglers[c.name] = "unhealthy on new version"

    # Only uses from inside the trust boundary are ours. Outside use of a leaked key is the
    # attacker (or someone we cannot vouch for): it is reported, and it never keeps the key alive.
    uses: dict[str, list[float]] = {}
    outside: dict[str, int] = {}
    for u in ev.old_key_uses_in_window:
        consumer, ts, source = (u[0], u[1], u[2]) if len(u) > 2 else (u[0], u[1], None)
        if source is not None and not inside(source, ev.boundary):
            outside[source] = outside.get(source, 0) + 1
            continue
        uses.setdefault(consumer, []).append(ts)
    for consumer, *_ in ev.disabled_failures:
        stragglers.setdefault(consumer, "failed to authenticate while the old key was disabled")
    for consumer, tss in uses.items():
        ago = ev.window_end - max(tss)
        stragglers.setdefault(
            consumer, f"used old key {len(tss)}x in the last {ev.quiet_window_s:.1f}s (last {ago:.1f}s ago); not in inventory"
            if not any(c.name == consumer for c in ev.consumers) else
            f"used old key {len(tss)}x in the last {ev.quiet_window_s:.1f}s (last {ago:.1f}s ago)")

    extra = {"outside_uses": outside} if outside else {}
    observed = ev.window_end - ev.window_start
    if observed < ev.quiet_window_s:
        return Decision(
            False,
            "P2",
            f"quiet window incomplete ({observed:.0f}s of {ev.quiet_window_s:.0f}s observed)",
            {"stragglers": stragglers, **extra},
        )
    if stragglers:
        return Decision(False, "P2", "old key still depended on", {"stragglers": stragglers, **extra})
    why = "all consumers migrated and healthy; old key quiet for full window inside our network"
    if outside:
        why += f"; ignored {sum(outside.values())} use(s) from outside sources {sorted(outside)}"
    return Decision(True, "P2", why, extra)


# ---- the gate -------------------------------------------------------------
TOOL_ALLOWLIST = {  # P8: anything else does not exist
    "probe.is_live",
    "vault.lookup",
    "vault.issue",
    "vault.revoke",
    "vault.fence",
    "vault.disable",
    "vault.enable",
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
    disabled: set[tuple[str, int]] = field(default_factory=set)  # versions disabled under P2 in this incident
    _rotations: int = 0

    def check(self, tool: str, args: dict[str, Any], revoke_evidence: RevokeEvidence | None = None) -> Decision:
        if self.kill.tripped:
            # Undoing a reversible step is the one thing a kill allows, and only for a version this
            # incident itself disabled.
            if tool == "vault.enable" and (args.get("path"), args.get("version")) in self.disabled:
                return Decision(True, "KILL-REVERT", "re-enabling a version this incident disabled")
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

        if tool in ("vault.disable", "vault.revoke"):
            if revoke_evidence is None:
                return Decision(False, "P2", f"{tool.split('.')[1]} requires usage evidence")
            key = (path, args.get("version"))
            if tool == "vault.revoke" and key not in self.disabled:
                # P10: the irreversible step only follows a reversible one that broke nothing.
                return Decision(False, "P10", "revoke only after the version was disabled under P2 and the grace window passed")
            d = evaluate_revoke(revoke_evidence, self.ablation)
            if d.allow and tool == "vault.disable":
                self.disabled.add(key)
            return d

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
