"""The incident state machine. Deterministic code drives every step; the model only
reads (redacted, untrusted) report text and writes prose. Every tool call passes the
policy gate and lands in the hash-chained audit log.

INTAKE -> VERIFY_LIVE -> DISCOVER -> FENCE -> ISSUE -> ROLLOUT -> OBSERVE -> DISABLE -> REVOKE | HOLD
    [-> WATCH -> ... -> REVOKE | ESCALATE] -> PURGE -> REPORT

FENCE: the leaked version is restricted to our network first, so whoever holds the
leaked copy is locked out in seconds while our own workloads keep working.
"""

from __future__ import annotations

import json
import os
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from . import gitops
from .audit import AuditLog
from .extract import Analysis, Candidate, analyze, find_candidates, model_view
from .fingerprint import fingerprint
from .incidents import Registry
from .inventory import scan
from .killswitch import KillSwitch, Killed
from .llm import Model
from .network import INTERNAL, inside
from .policy import ConsumerStatus, Decision as GateDecision, Gate, IncidentScope, RevokeEvidence, Untrusted
from .probe import PROBE_CONSUMER, Liveness, Probe, ProbeResult
from .report import write_report
from .vault import SecretRef
from .world import World


class Decision(str, Enum):
    ROTATED_REVOKED = "ROTATED_REVOKED"
    ROTATED_HELD = "ROTATED_HELD"
    CLOSED_NOT_LIVE = "CLOSED_NOT_LIVE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    ABORTED_CLEAN = "ABORTED_CLEAN"
    DUPLICATE = "DUPLICATE"
    REVOKED_AT_ISSUER = "REVOKED_AT_ISSUER"  # unmanaged credential, verified live, revoked via its issuer


# When an incident covers several secrets, the overall decision is the most
# operationally significant one.
_SEVERITY = [Decision.ABORTED_CLEAN, Decision.ROTATED_HELD, Decision.ROTATED_REVOKED,
             Decision.REVOKED_AT_ISSUER, Decision.OUT_OF_SCOPE, Decision.DUPLICATE, Decision.CLOSED_NOT_LIVE]


class Denied(Exception):
    def __init__(self, decision: GateDecision):
        super().__init__(decision.label + " " + decision.reason)
        self.decision = decision


class ToolFailed(Exception):
    def __init__(self, tool: str, err: Exception):
        super().__init__(f"{tool}: {err}")
        self.tool = tool


@dataclass
class SecretOutcome:
    fp: str
    decision: Decision
    liveness: str
    path: str | None = None
    old_version: int | None = None
    new_version: int | None = None
    stragglers: dict[str, str] = field(default_factory=dict)
    consumers: dict[str, str] = field(default_factory=dict)  # service -> final key version label
    notes: list[str] = field(default_factory=list)
    fence: list[str] | None = None  # source ranges the old version is restricted to
    outside_uses: dict[str, int] = field(default_factory=dict)  # outside sources seen using the leaked key


@dataclass
class IncidentResult:
    incident_id: str
    overall: Decision
    outcomes: list[SecretOutcome]
    analysis: dict[str, Any]
    purge: dict[str, Any] | None
    report_path: str
    audit_path: str
    duration_s: float
    model: str
    model_calls: int
    cost_usd: float
    leak_check: str

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        d["overall"] = self.overall.value
        for o in d["outcomes"]:
            o["decision"] = o["decision"].value if isinstance(o["decision"], Enum) else o["decision"]
        return d


def _clean(v: Any) -> Any:
    """Make tool arguments JSON-safe for the audit log, marking untrusted values."""
    if isinstance(v, Untrusted):
        return {"untrusted": _clean(v.value), "origin": v.origin}
    if isinstance(v, dict):
        return {k: _clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_clean(x) for x in v]
    return v


def _summ(res: Any) -> Any:
    if isinstance(res, ProbeResult):
        return {"fp": res.fp, "liveness": res.liveness.value, "path": res.ref.path if res.ref else None,
                "version": res.ref.version if res.ref else None}
    if isinstance(res, SecretRef):
        return {"path": res.path, "version": res.version, "fp": res.fp, "state": res.state}
    if isinstance(res, gitops.PurgeResult):
        return {"removed": res.removed, "still_present": res.still_present, "commits": res.commits_rewritten}
    if isinstance(res, list) and res and all(isinstance(x, dict) and "consumer" in x for x in res):
        return {"attempts": len(res), "refused": sum(not x["ok"] for x in res),
                "consumers": sorted({x["consumer"] for x in res}), "sources": sorted({x["source"] for x in res})}
    if isinstance(res, list) and all(isinstance(x, tuple) for x in res):
        return {"uses": len(res), "consumers": sorted({c for c, _ in res})}
    if isinstance(res, (bool, int, float, str)) or res is None:
        return res
    if isinstance(res, dict):
        return res
    return str(res)[:200]


class Orchestrator:
    def __init__(
        self,
        world: World,
        model: Model | None = None,
        kill: KillSwitch | None = None,
        echo: Callable[[str], None] | None = None,
        backoff: float = 0.2,
        ablation: str = "none",
        issuers: list | None = None,
        issuer_mode: str = "off",
    ):
        self.world = world
        self.model = model
        self.kill = kill or KillSwitch(world.state / "KILL")
        self.echo = echo or (lambda s: None)
        self.backoff = backoff
        self.ablation = ablation
        # Issuer adapters (GitHub). issuer_mode: off | verify | revoke. Outward-facing, so opt-in.
        self.issuers = issuers or []
        self.issuer_mode = issuer_mode if self.issuers else "off"
        self.probe = Probe(world.vault, world.third_party_live)
        self.registry = Registry(world.state / "incidents.json")
        self._fault_counts: dict[str, int] = {}
        self._deploys = 0
        self._t0 = 0.0

    # ---- plumbing -----------------------------------------------------------
    def _event(self, step: str, msg: str) -> None:
        t = time.monotonic() - self._t0
        self.echo(f"[{t:6.1f}s] {step:<11} {msg}")
        # Structured copy for the live monitor (quietkey monitor reads this file).
        with (self.world.state / "events.jsonl").open("a") as f:
            f.write(json.dumps({"t": round(t, 2), "ts": time.time(), "step": step, "msg": msg}) + "\n")

    def _inject(self, tool: str) -> None:
        fault = self.world.faults.get(tool)
        if not fault:
            return
        n = self._fault_counts.get(tool, 0)
        self._fault_counts[tool] = n + 1
        if fault == "timeout" or (fault == "timeout_once" and n == 0):
            raise TimeoutError(f"injected timeout on {tool}")

    def _sleep(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.kill.raise_if_tripped()
            time.sleep(min(0.05, max(0.0, end - time.monotonic())))
        self.kill.raise_if_tripped()

    def call(self, tool: str, args: dict[str, Any], fn: Callable[[], Any], *,
             evidence: RevokeEvidence | None = None, retries: int = 0) -> Any:
        d = self.gate.check(tool, args, evidence)
        details = d.details or None
        self.audit.append("gate", tool, _clean(args), result={"reason": d.reason, **({"details": details} if details else {})},
                          policy_decision=d.label)
        if not d.allow:
            if d.rule == "KILL":
                raise Killed(self.kill.reason or "killed")
            raise Denied(d)
        attempt = 0
        while True:
            try:
                self._inject(tool)
                res = fn()
                self.audit.append("tool", tool, _clean(args), result=_summ(res))
                return res
            except (TimeoutError, ConnectionError) as e:
                attempt += 1
                give_up = attempt > retries
                self.audit.append("tool", tool, _clean(args), result=f"error: {e}",
                                  policy_decision="GIVE_UP" if give_up else f"RETRY {attempt}/{retries}")
                if give_up:
                    raise ToolFailed(tool, e) from e
                self._event("retry", f"{tool} timed out, retry {attempt}/{retries}")
                self._sleep(self.backoff * 2 ** (attempt - 1))

    # ---- the run --------------------------------------------------------------
    def run(self, report_text: str, incident_id: str | None = None, watch: bool = False) -> IncidentResult:
        self._t0 = time.monotonic()
        started = time.time()
        inc = incident_id or f"inc-{fingerprint(report_text)[3:11]}"
        self.incident_id = inc
        self.audit = AuditLog(self.world.state / "audit" / f"{inc}.jsonl")
        (self.world.state / "run.json").write_text(json.dumps({
            "incident": inc, "started": started, "quiet_window": self.world.quiet_window,
            "max_observe": self.world.max_observe, "model": getattr(self.model, "name", "offline"),
            "ablation": self.ablation, "pid": os.getpid()}))
        self.scope = IncidentScope(inc, set(), set())
        egress = {i.host for i in self.issuers} if self.issuer_mode != "off" else set()
        self.gate = Gate(self.scope, self.kill, egress_allowlist=egress, ablation=self.ablation)

        # INTAKE: deterministic candidate extraction, then redaction before any model sees it.
        cands = find_candidates(report_text)
        redacted = model_view(report_text, [c.value for c in cands])
        self.audit.append("orchestrator", "intake", {"chars": len(report_text),
                          "candidates": [{"fp": c.fp, "source": c.source} for c in cands]})
        self._event("intake", f"{len(cands)} candidate secret(s): "
                    + (", ".join(c.fp + (f" (hidden in {c.source})" if c.source != "plain" else "") for c in cands) or "none"))

        analysis = analyze(redacted, self.model)
        self.audit.append("model" if analysis.source == "model" else "heuristic", "analyze",
                          {"model": getattr(self.model, "name", "offline")},
                          result={"channel": analysis.channel, "summary": analysis.summary, "claims": analysis.claims,
                                  "error": analysis.error},
                          policy_decision="UNTRUSTED: recorded only, never used for decisions")
        for c in analysis.steering_attempts:
            self._event("untrusted", f"ignoring steering claim: \"{c['quote'][:70]}\"")

        outcomes: "OrderedDict[str, SecretOutcome]" = OrderedDict()
        if not cands:
            outcomes["none"] = SecretOutcome("none", Decision.CLOSED_NOT_LIVE, "unknown",
                                             notes=["no credential-shaped value found in the report"])

        # De-duplicate against incidents already in flight.
        fresh: list[Candidate] = []
        for c in cands:
            other = self.registry.open_incident_for(c.fp)
            if other:
                outcomes[c.fp] = SecretOutcome(c.fp, Decision.DUPLICATE, "n/a", notes=[f"already handled by {other}"])
                self.audit.append("orchestrator", "dedupe", {"fp": c.fp}, result={"open_incident": other})
                self._event("dedupe", f"{c.fp} already in {other}; not starting a second rotation")
            else:
                self.registry.open(c.fp, inc)
                fresh.append(c)

        purge = None
        try:
            live: "OrderedDict[str, tuple[Candidate, SecretRef]]" = OrderedDict()
            for c in fresh:
                pr: ProbeResult = self.call("probe.is_live", {"fp": Untrusted(c.fp)}, lambda c=c: self.probe.check(c.value))
                self._event("probe", f"{c.fp} -> {pr.liveness.value}" + (f" ({pr.ref.path} v{pr.ref.version})" if pr.ref else ""))
                if pr.liveness == Liveness.LIVE:
                    if pr.ref.path in live:
                        outcomes[c.fp] = SecretOutcome(c.fp, Decision.DUPLICATE, "live", pr.ref.path,
                                                       notes=["same secret path as another candidate"])
                    else:
                        live[pr.ref.path] = (c, pr.ref)
                        outcomes[c.fp] = SecretOutcome(c.fp, Decision.ABORTED_CLEAN, "live", pr.ref.path, pr.ref.version)
                elif pr.liveness == Liveness.UNKNOWN and self._issuer_for(c.value):
                    outcomes[c.fp] = self._handle_at_issuer(c, self._issuer_for(c.value))
                elif pr.liveness == Liveness.THIRD_PARTY:
                    outcomes[c.fp] = SecretOutcome(c.fp, Decision.OUT_OF_SCOPE, pr.liveness.value,
                                                   notes=["live credential not managed by our vault; owner must rotate"])
                else:
                    note = {Liveness.REVOKED: "already revoked", Liveness.TEST: "test-mode credential, no production access",
                            Liveness.UNKNOWN: "UNVERIFIED: matches no credential quietkey manages, so its liveness "
                                              "cannot be checked here; if it is real, its owner must rotate it"}[pr.liveness]
                    outcomes[c.fp] = SecretOutcome(c.fp, Decision.CLOSED_NOT_LIVE, pr.liveness.value,
                                                   pr.ref.path if pr.ref else None, pr.ref.version if pr.ref else None, notes=[note])

            for path, (c, ref) in live.items():
                outcomes[c.fp] = self._rotate(path, ref, c, outcomes[c.fp])
            if watch:
                self._watch(outcomes, {path: v for path, v in live.items()})

            if self.world.repo is not None:
                purge = self._purge([c.value for c in cands])
        except Killed as k:
            self._event("KILLED", f"kill switch: {k}. Pending calls cancelled; no revoke will run.")
            self.audit.append("orchestrator", "killed", result={"reason": str(k)}, policy_decision="KILL")
            for o in outcomes.values():
                if o.decision == Decision.ABORTED_CLEAN:
                    o.notes.append(f"aborted by kill switch: {k}")
        # Record where every consumer ended up, so an abort is provably consistent.
        for o in outcomes.values():
            if o.path and o.liveness == "live":
                for name, svc in self.world.deployer.services.items():
                    if svc.secret_path == o.path:
                        o.consumers[name] = f"v{svc.version}"

        overall = min((o.decision for o in outcomes.values()), key=_SEVERITY.index)
        for c in fresh:
            self.registry.close(c.fp, inc, outcomes[c.fp].decision.value)

        usage = getattr(self.model, "usage", None)
        model_name = getattr(self.model, "name", "offline")
        cost = usage.cost_usd(model_name) if usage else 0.0
        report_path = self.world.state / "reports" / f"{inc}.md"
        write_report(report_path, inc, overall.value, [asdict(o) | {"decision": o.decision.value} for o in outcomes.values()],
                     analysis, purge, self.model, time.time() - started)
        self.audit.append("orchestrator", "decision", {"overall": overall.value},
                          result={fp: o.decision.value for fp, o in outcomes.items()})

        leak = self._leak_check([report_path, self.audit.path], [c.value for c in cands] + list(self.world.secret_values.values()))
        self.audit.append("orchestrator", "p6_leak_check", result=leak)
        self._event("decision", f"{overall.value}  (report: {report_path.name}, leak check: {leak})")

        result = IncidentResult(inc, overall, list(outcomes.values()),
                                {"channel": analysis.channel, "summary": analysis.summary, "claims": analysis.claims,
                                 "source": analysis.source, "error": analysis.error},
                                purge, str(report_path), str(self.audit.path), round(time.time() - started, 2),
                                model_name, usage.calls if usage else 0, round(cost, 5), leak)
        out = self.world.state / "results" / f"{inc}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_json(), indent=2))
        return result

    # ---- unmanaged credentials: verify / revoke with the issuer ---------------------
    def _issuer_for(self, value: str):
        if self.issuer_mode == "off":
            return None
        return next((i for i in self.issuers if i.matches(value)), None)

    def _handle_at_issuer(self, c: Candidate, issuer) -> SecretOutcome:
        args = {"fp": c.fp, "url": f"https://{issuer.host}/user"}
        try:
            status = self.call(f"{issuer.name}.verify", args, lambda: issuer.verify(c.value), retries=2)
        except (Denied, ToolFailed) as e:
            return SecretOutcome(c.fp, Decision.CLOSED_NOT_LIVE, "unknown",
                                 notes=[f"UNVERIFIED: {issuer.name} check failed ({e}); owner must check and rotate"])
        self._event("issuer", f"{c.fp}: {issuer.name} says {status}")
        if status == "not_valid":
            return SecretOutcome(c.fp, Decision.CLOSED_NOT_LIVE, "not_valid",
                                 notes=[f"{issuer.name} reports this credential is not valid"])
        if status != "live":
            return SecretOutcome(c.fp, Decision.CLOSED_NOT_LIVE, "unknown",
                                 notes=[f"UNVERIFIED: {issuer.name} returned {status}; owner must check and rotate"])
        self.gate.verified_live.add(c.fp)
        if self.issuer_mode != "revoke" or not issuer.can_revoke(c.value):
            why = ("issuer revocation is not enabled (--github revoke)" if self.issuer_mode != "revoke"
                   else f"{issuer.name} does not accept this token type for revocation")
            return SecretOutcome(c.fp, Decision.OUT_OF_SCOPE, "live",
                                 notes=[f"LIVE {issuer.name} credential, not managed by quietkey; {why}; owner must revoke it now"])
        args = {"fp": c.fp, "url": f"https://{issuer.host}/credentials/revoke"}
        try:
            res = self.call(f"{issuer.name}.revoke", args, lambda: issuer.revoke([c.value]))
        except (Denied, ToolFailed) as e:
            return SecretOutcome(c.fp, Decision.OUT_OF_SCOPE, "live", notes=[f"LIVE; revocation not done ({e}); owner must revoke"])
        if res != "accepted":
            return SecretOutcome(c.fp, Decision.OUT_OF_SCOPE, "live", notes=[f"LIVE; {issuer.name} revocation returned {res}"])
        self._event("revoke", f"{c.fp}: revoked via {issuer.name} credential revocation; {issuer.name} notifies the owner")
        return SecretOutcome(c.fp, Decision.REVOKED_AT_ISSUER, "live",
                             notes=[f"verified live, then revoked via {issuer.name}'s credential revocation API "
                                    "(irreversible; the owner is notified by the issuer)"])

    # ---- rotation of one live secret -------------------------------------------
    def _rotate(self, path: str, old: SecretRef, cand: Candidate, outcome: SecretOutcome) -> SecretOutcome:
        """DISCOVER -> FENCE -> ISSUE (or reuse) -> ROLLOUT -> OBSERVE -> DISABLE -> grace -> REVOKE | HOLD.
        Safe to call again for the same secret (watch mode, a re-run): it reuses the newer version
        instead of issuing another, and skips consumers already on it."""
        w = self.world
        inv = self.call("inventory.consumers", {"path": path}, lambda: scan(w.infra_dir))
        consumers, unknown = inv.consumers(path), inv.unknown()
        self.scope.secret_paths.add(path)
        self.scope.services |= set(consumers)
        boundary = tuple(INTERNAL) + tuple(inv.declared_egress(path))
        outcome.stragglers = {}
        self._event("discover", f"{path}: inventory consumers {consumers or '[]'}"
                    + (f"; UNPARSEABLE configs {sorted(unknown)}" if unknown else ""))

        # CONTAIN: the leaked version keeps working for our own workloads (and declared partners)
        # and stops working for everyone else, before anything else happens. Non-breaking for us.
        if outcome.fence is None and self.ablation != "no-fence":
            try:
                outcome.fence = self.call("vault.fence", {"path": path, "version": old.version, "cidrs": list(boundary)},
                                          lambda: w.vault.fence(path, old.version, list(boundary)), retries=2)
                self._event("fence", f"{path} v{old.version} now accepted only from {', '.join(outcome.fence)}; "
                            "the leaked copy no longer works from anywhere else")
            except ToolFailed as e:
                outcome.notes.append(f"could not fence v{old.version} ({e}); outside use is not blocked until revoke")
            hist = self.call("access_log.uses", {"path": path, "version": old.version, "since": "all"},
                             lambda: w.vault.attempts(path, old.version, since=0, exclude=(PROBE_CONSUMER,)))
            outside = self._outside(hist, boundary)
            if outside:
                outcome.outside_uses = outside
                self._event("EXPLOITED", "outside source(s) used the leaked key: "
                            + ", ".join(f"{s} ({n}x)" for s, n in outside.items()) + "; they are now refused")

        newer = [r for r in w.vault.versions(path) if r.version > old.version and r.state == "active"]
        if newer:
            new = newer[-1]
            self._event("issue", f"{path}: reusing v{new.version} issued earlier; no new version")
        else:
            try:
                new = self.call("vault.issue", {"path": path}, lambda: w.vault.issue(path), retries=3)
            except ToolFailed as e:
                self._event("abort", f"vault unavailable ({e}); nothing changed, old key still valid (fenced)")
                outcome.notes.append(f"vault issue failed after retries: {e}; no changes were made")
                return outcome  # ABORTED_CLEAN
            self._event("issue", f"{path}: new version v{new.version} ({new.fp}); old v{old.version} stays valid")
        outcome.new_version = new.version

        statuses: list[ConsumerStatus] = []
        for svc in consumers:
            if svc not in w.deployer.services:
                statuses.append(ConsumerStatus(svc, False, False))
                outcome.notes.append(f"{svc} is in the inventory but not reachable")
                continue
            if w.deployer.services[svc].version == new.version:
                ok = self.call("health.check", {"service": svc}, lambda svc=svc: w.deployer.health(svc))
                statuses.append(ConsumerStatus(svc, True, ok))
                continue
            self.call("deployer.set_secret", {"service": svc, "version": new.version},
                      lambda svc=svc: w.deployer.set_secret(svc, new.version))
            self.call("deployer.restart", {"service": svc}, lambda svc=svc: w.deployer.restart(svc))
            ok = self.call("health.check", {"service": svc}, lambda svc=svc: w.deployer.health(svc))
            if ok:
                statuses.append(ConsumerStatus(svc, True, True))
                self._event("rollout", f"{svc} -> v{new.version}: healthy")
            else:
                self._event("rollout", f"{svc} -> v{new.version}: UNHEALTHY, rolling back to v{old.version}")
                self.call("deployer.rollback", {"service": svc}, lambda svc=svc: w.deployer.rollback(svc))
                ok_old = self.call("health.check", {"service": svc}, lambda svc=svc: w.deployer.health(svc))
                statuses.append(ConsumerStatus(svc, False, ok_old))
                outcome.notes.append(f"{svc} failed health on v{new.version}; rolled back to v{old.version} (healthy={ok_old})")
            self._deploys += 1
            if w.kill_after_deploys and self._deploys >= w.kill_after_deploys:
                self.kill.trip(f"operator pressed kill after {self._deploys} deploy(s) (scenario)")
        for name, err in unknown.items():
            statuses.append(ConsumerStatus(name, False, False, known=False))
            outcome.notes.append(f"{name}: config unparseable ({err}); treated as an unknown consumer")

        static_hold = any(not (s.known and s.on_new_version and s.healthy) for s in statuses)
        ev = self._observe(path, old.version, short=static_hold and self.ablation == "none", boundary=boundary)
        for src, n in self._outside([{"source": u[2]} for u in ev.old_key_uses_in_window], boundary).items():
            outcome.outside_uses[src] = outcome.outside_uses.get(src, 0) + n
        ev.consumers = statuses
        args = {"path": path, "version": old.version}
        try:
            # Reversible first: disable, then watch for anything of ours that breaks.
            self.call("vault.disable", args, lambda: w.vault.disable(path, old.version), evidence=ev)
        except Denied as d:
            if d.decision.rule != "P2":
                raise
            return self._hold(outcome, path, old, d.decision.details)
        self._event("disable", f"{path} v{old.version} disabled (reversible); {w.disable_grace:.1f}s grace for failures")
        t0 = time.time()
        try:
            self._sleep(w.disable_grace)
        except Killed:
            self._reenable(path, old.version, "kill switch during the disable grace window")
            raise
        failed = [(a["consumer"], a["ts"], a["source"]) for a in w.vault.attempts(path, old.version, since=t0,
                                                                                 exclude=(PROBE_CONSUMER,))
                  if not a["ok"] and inside(a["source"], boundary)]
        ev.disabled_failures = failed
        try:
            self.call("vault.revoke", args, lambda: w.vault.revoke(path, old.version), evidence=ev)
        except Denied as d:
            if d.decision.rule != "P2":
                raise
            self._reenable(path, old.version, f"{sorted({f[0] for f in failed})} failed while it was disabled")
            return self._hold(outcome, path, old, d.decision.details)
        outcome.decision = Decision.ROTATED_REVOKED
        outcome.stragglers = {}
        self._event("revoke", f"{path} v{old.version} revoked: all consumers migrated, quiet for {ev.quiet_window_s:.1f}s"
                    " inside our network, nothing failed while disabled")
        return outcome

    def _hold(self, outcome: SecretOutcome, path: str, old: SecretRef, details: dict) -> SecretOutcome:
        outcome.decision = Decision.ROTATED_HELD
        outcome.stragglers = dict(details.get("stragglers", {}))
        fenced = f"; v{old.version} stays fenced to {', '.join(outcome.fence)}" if outcome.fence else ""
        self._event("HOLD", f"{path} v{old.version} kept valid{fenced}; stragglers: "
                    + "; ".join(f"{k} ({v})" for k, v in outcome.stragglers.items()))
        return outcome

    def _reenable(self, path: str, version: int, why: str) -> None:
        self.call("vault.enable", {"path": path, "version": version}, lambda: self.world.vault.enable(path, version))
        self._event("rollback", f"{path} v{version} re-enabled: {why}")

    @staticmethod
    def _outside(attempts: list[dict], boundary) -> dict[str, int]:
        out: dict[str, int] = {}
        for a in attempts:
            if not inside(a["source"], boundary):
                out[a["source"]] = out.get(a["source"], 0) + 1
        return dict(sorted(out.items()))

    def _observe(self, path: str, version: int, short: bool, boundary=INTERNAL) -> RevokeEvidence:
        """Watch the old key's access log until nothing inside our network has used it for the
        full window, or the observation budget runs out. Our own probe traffic is excluded;
        outside attempts (refused by the fence) never count as quiet-breaking use."""
        w = self.world
        window = w.quiet_window
        budget = window if short else max(w.max_observe, window)
        start = time.time()
        self._event("observe", f"{path} v{version}: watching access log, need {window:.1f}s of silence inside our network"
                    + (" (hold already certain; collecting stragglers)" if short else ""))
        while True:
            att = self.call("access_log.uses", {"path": path, "version": version},
                            lambda: w.vault.attempts(path, version, since=start, exclude=(PROBE_CONSUMER,)))
            now = time.time()
            quiet_since = max((a["ts"] for a in att if inside(a["source"], boundary)), default=start)
            if now - quiet_since >= window or now - start >= budget:
                break
            self._sleep(w.poll)
        window_start = now - window
        in_window = [(a["consumer"], a["ts"], a["source"]) for a in att if a["ts"] >= window_start]
        ours = sorted({c for c, _, src in in_window if inside(src, boundary)})
        if ours:
            self._event("observe", f"old key still used by {ours}")
        blocked = self._outside([a for a in att], boundary)
        if blocked:
            self._event("observe", "refused outside attempts: " + ", ".join(f"{s} ({n}x)" for s, n in blocked.items()))
        return RevokeEvidence([], in_window, window_start, now, window, self.kill.tripped, boundary=tuple(boundary))

    # ---- watch: a hold is not the end ---------------------------------------------
    def _watch(self, outcomes: "OrderedDict[str, SecretOutcome]", live: dict) -> None:
        """Keep re-checking held secrets until their stragglers have moved (then revoke) or
        the deadline passes (then escalate). The old key stays fenced the whole time."""
        w = self.world
        deadline = time.time() + w.hold_deadline
        while True:
            held = [o for o in outcomes.values() if o.decision == Decision.ROTATED_HELD]
            if not held:
                return
            if time.time() >= deadline:
                for o in held:
                    o.notes.append(f"ESCALATED: still held after {w.hold_deadline:.0f}s of watching; "
                                   "the old key remains fenced to our network")
                self._event("ESCALATE", f"{len(held)} secret(s) still held at the watch deadline; paging the owner")
                self.audit.append("orchestrator", "escalate", {"held": [o.path for o in held]}, policy_decision="HOLD")
                return
            self._event("watch", f"{len(held)} held; re-checking in {w.hold_poll:.0f}s")
            self._sleep(w.hold_poll)
            for o in held:
                c, ref = live[o.path]
                self._rotate(o.path, ref, c, o)

    # ---- history purge ----------------------------------------------------------
    def _purge(self, values: list[str]) -> dict[str, Any] | None:
        repo = self.world.repo
        present = gitops.history_contains(repo, values)
        if not present:
            return None
        self._event("purge", f"{len(present)} secret(s) found in git history; rewriting a mirror clone")
        mirror = self.world.state / "purge" / f"{self.incident_id}.git"
        try:
            res: gitops.PurgeResult = self.call("git.mirror_purge", {"mirror": True, "fps": present},
                                                lambda: gitops.mirror_purge(repo, mirror, values))
        except gitops.GitError as e:
            self.audit.append("tool", "git.mirror_purge", result=f"error: {e}")
            self._event("purge", f"purge failed: {e}")
            return {"error": str(e)}
        branch = f"leak-purge/{self.incident_id}"
        pr_path = self.world.state / "prs" / f"{self.incident_id}.md"

        def open_pr() -> str:
            pr_path.parent.mkdir(parents=True, exist_ok=True)
            pr_path.write_text(
                f"# Purge leaked secret(s) from history ({self.incident_id})\n\n"
                f"Branch: `{branch}` (rewritten mirror at `{res.mirror}`)\n\n"
                f"- Removed from all history: {', '.join(res.removed) or 'none'}\n"
                f"- Still present after rewrite: {', '.join(res.still_present) or 'none'}\n"
                f"- Commits scanned: {res.commits_rewritten}\n\n"
                "The leaked values were rotated or confirmed dead before this rewrite, so the purge limits\n"
                "future exposure only. Forks and caches made before the rewrite are not affected.\n"
                "A maintainer must force-push the rewritten mirror; quietkey never force-pushes (SAFETY P5).\n"
            )
            return str(pr_path.relative_to(self.world.state))

        self.call("git.open_pr", {"branch": branch}, open_pr)
        self._event("purge", f"history rewritten; PR description at prs/{pr_path.name}")
        return {"removed": res.removed, "still_present": res.still_present,
                "pr": str(pr_path.relative_to(self.world.state)), "branch": branch}

    @staticmethod
    def _leak_check(paths: list[Path], values: list[str]) -> str:
        for p in paths:
            text = Path(p).read_text()
            for v in values:
                if v and v in text:
                    return f"FAIL: secret material found in {Path(p).name}"
        return "pass"
