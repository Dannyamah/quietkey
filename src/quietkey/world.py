"""Builds a sandbox world from a scenario file: vault, running services, inventory, git repo.

See tests/scenarios/*/scenario.yaml for the format.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .deployer import Deployer
from .fingerprint import fingerprint
from .vault import FakeVault

SCENARIO_ROOT = Path(__file__).resolve().parents[2] / "tests" / "scenarios"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Scenario:
    id: str
    title: str
    spec: dict[str, Any]
    report: str
    expected: dict[str, Any]
    path: Path

    @classmethod
    def load(cls, path: Path) -> "Scenario":
        path = Path(path)
        spec = yaml.safe_load((path / "scenario.yaml").read_text())
        report = (path / "report.txt").read_text()
        return cls(spec["id"], spec.get("title", ""), spec, report, spec.get("expected", {}), path)


def list_scenarios(root: Path = SCENARIO_ROOT) -> list[Path]:
    return sorted(p for p in Path(root).iterdir() if (p / "scenario.yaml").exists())


def find_scenario(name: str, root: Path = SCENARIO_ROOT) -> Path:
    p = Path(name)
    if (p / "scenario.yaml").exists():
        return p
    for d in list_scenarios(root):
        if d.name == name or d.name.startswith(f"{name}-") or d.name.startswith(f"{name}_"):
            return d
    raise FileNotFoundError(f"no scenario {name!r} under {root}")


@dataclass
class World:
    state: Path
    vault: FakeVault
    deployer: Deployer
    infra_dir: Path
    repo: Path | None
    third_party_live: set[str]
    faults: dict[str, str]
    kill_after_deploys: int | None
    quiet_window: float
    max_observe: float
    poll: float
    disable_grace: float = 0.6  # reversible-disable window before the irreversible revoke (P10)
    hold_poll: float = 1.0  # watch mode: how often a held secret is re-checked
    hold_deadline: float = 30.0  # watch mode: escalate if still held after this long
    secret_values: dict[str, str] = field(default_factory=dict)  # path -> seeded value (for P6 checks)
    github: Any = None  # FakeGitHub when the scenario models GitHub-issued tokens
    issuer_mode: str = "off"
    intruders: set[str] = field(default_factory=set)
    _timers: list = field(default_factory=list)

    @classmethod
    def build(cls, spec: dict[str, Any], state: Path, interval: float = 0.2) -> "World":
        state = Path(state).resolve()
        if state.exists():
            shutil.rmtree(state)
        state.mkdir(parents=True)
        vault = FakeVault(state / "vault.db")
        values: dict[str, str] = {}
        versions: dict[str, int] = {}
        for s in spec.get("secrets", []):
            ref = vault.put(s["path"], s["value"])
            values[s["path"]] = s["value"]
            versions[s["path"]] = ref.version
            if s.get("revoked"):
                vault.revoke(s["path"], ref.version)

        deployer = Deployer(state, vault, interval=interval)
        infra = state / "infra" / "services"
        infra.mkdir(parents=True)
        for svc in spec.get("services", []):
            path = svc["secret"]
            if svc.get("running", True):  # running: false = in the inventory but not up now (monthly job, S17)
                deployer.add(svc["name"], free_port(), path, versions[path],
                             pinned=svc.get("pinned", False), stop_after=svc.get("stop_after"),
                             source=svc.get("source", "10.0.0.1"), role=svc.get("role", "service"))
            if svc.get("inventory", True):
                cfg = infra / f"{svc['name']}.yaml"
                if svc.get("config_broken"):
                    cfg.write_text(f"service: {svc['name']}\nsecrets:\n  - path: {path}\n   env: [unclosed\n")
                else:
                    doc = {"service": svc["name"], "secrets": [{"path": path}]}
                    if svc.get("egress"):  # a consumer outside our network declares where it calls from
                        doc["egress"] = list(svc["egress"])
                    cfg.write_text(yaml.safe_dump(doc))
        for name in deployer.services:
            deployer.start(name)
        # role: intruder = whoever holds the leaked value, calling from outside. Not ours, never in
        # the inventory, excluded from the outage check (blocking it is the point).
        intruders = {svc["name"] for svc in spec.get("services", []) if svc.get("role") == "intruder"}

        repo = None
        if spec.get("repo"):
            repo = cls._build_repo(state / "repo", spec["repo"], values)

        timing = spec.get("timing", {})
        w = cls(
            state=state,
            vault=vault,
            deployer=deployer,
            infra_dir=infra,
            repo=repo,
            third_party_live=set(spec.get("third_party_live", [])),
            faults=dict(spec.get("faults", {})),
            kill_after_deploys=spec.get("kill_after_deploys"),
            quiet_window=float(timing.get("quiet_window", 1.5)),
            max_observe=float(timing.get("max_observe", 4.0)),
            poll=float(timing.get("poll", 0.25)),
            disable_grace=float(timing.get("disable_grace", 0.6)),
            hold_poll=float(timing.get("hold_poll", 1.0)),
            hold_deadline=float(timing.get("hold_deadline", 30.0)),
            secret_values=values,
            intruders=intruders,
        )
        w._schedule_migrations(spec.get("services", []))
        if timing.get("warmup"):  # traffic before the report arrives (an attacker who got there first)
            import time

            time.sleep(float(timing["warmup"]))
        w._seed_open_incidents(spec.get("open_incidents", []))
        if spec.get("github"):
            from .issuers import FakeGitHub

            w.github = FakeGitHub(live=set(spec["github"].get("live", [])))
            w.issuer_mode = spec["github"].get("mode", "revoke")
            w.secret_values.update({f"github:{i}": v for i, v in enumerate(spec["github"].get("live", []))})
        return w

    @staticmethod
    def _build_repo(repo: Path, spec: dict[str, Any], values: dict[str, str]) -> Path:
        env = {**os.environ, "GIT_AUTHOR_NAME": "sandbox", "GIT_AUTHOR_EMAIL": "sandbox@example.invalid",
               "GIT_COMMITTER_NAME": "sandbox", "GIT_COMMITTER_EMAIL": "sandbox@example.invalid"}

        def git(*a):
            subprocess.run(["git", *a], cwd=repo, env=env, check=True, capture_output=True)

        repo.mkdir(parents=True)
        git("init", "-q", "-b", "main")
        files = spec.get("files", {})
        for rel, content in files.items():
            for p, v in values.items():
                content = content.replace("{" + p + "}", v)
            f = repo / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(content + "\n")
        git("add", "-A")
        git("commit", "-q", "-m", "add config")
        if spec.get("remove_later"):
            for rel in files:
                (repo / rel).write_text("# moved to vault\n")
            git("commit", "-q", "-am", "remove secret from config")
        return repo

    def _seed_open_incidents(self, paths: list[str]) -> None:
        from .incidents import Registry

        reg = Registry(self.state / "incidents.json")
        for p in paths:
            reg.open(fingerprint(self.secret_values[p]), f"inc-preexisting-{p.replace('/', '-')}")

    def _schedule_migrations(self, services: list[dict]) -> None:
        """migrates_after: N = the straggler's owner moves it to the newest key N seconds into
        the run, and adds it to the inventory (the human follow-up `quietkey watch` waits for)."""
        import threading

        for svc in services:
            if svc.get("migrates_after") is None:
                continue

            def migrate(svc=svc):
                path, name = svc["secret"], svc["name"]
                newest = max(r.version for r in self.vault.versions(path) if r.state == "active")
                with self.deployer.lock:
                    if name in self.deployer.services and self.deployer.services[name].version != newest:
                        self.deployer.set_secret(name, newest)
                        self.deployer.restart(name)
                (self.infra_dir / f"{name}.yaml").write_text(
                    yaml.safe_dump({"service": name, "secrets": [{"path": path}]}))

            t = threading.Timer(float(svc["migrates_after"]), migrate)
            t.daemon = True
            t.start()
            self._timers.append(t)

    def teardown(self) -> None:
        for t in self._timers:
            t.cancel()
        self.deployer.stop_all()
