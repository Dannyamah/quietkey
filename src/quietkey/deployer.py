"""Starts, reconfigures and health-checks the sandbox services (subprocesses).

The deployer is the only component allowed to read secret values from the vault
and write them into a service's env file (SAFETY P6).
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .vault import FakeVault


@dataclass
class Service:
    name: str
    port: int
    secret_path: str
    version: int
    pinned_value: str | None = None  # S09: hard-coded copy of the original secret
    stop_after: float | None = None  # S16: stops using the secret after N seconds
    source: str = "10.0.0.1"  # where its requests come from (S27+: an outside intruder)
    role: str = "service"  # "intruder" = the attacker holding the leaked copy (sandbox only, for display)
    proc: subprocess.Popen | None = None
    history: list[int] = field(default_factory=list)  # previous versions, for rollback


class Deployer:
    def __init__(self, state_dir: Path, vault: FakeVault, interval: float = 1.0):
        self.state = Path(state_dir)
        (self.state / "services").mkdir(parents=True, exist_ok=True)
        self.vault = vault
        self.interval = interval
        self.services: dict[str, Service] = {}
        self.lock = threading.RLock()  # a scenario's "owner migrates the straggler" timer also deploys

    def _save_status(self) -> None:
        """Service versions for the live monitor. No secret values."""
        with self.lock:
            status = {n: {"secret_path": s.secret_path, "version": s.version, "port": s.port, "source": s.source, "role": s.role,
                          "running": bool(s.proc and s.proc.poll() is None)} for n, s in self.services.items()}
            tmp = self.state / "services.json.tmp"
            tmp.write_text(json.dumps(status))
            tmp.replace(self.state / "services.json")

    def _env_path(self, name: str) -> Path:
        return self.state / "services" / f"{name}.env"

    def _write_env(self, svc: Service) -> None:
        value = self.vault.value(svc.secret_path, svc.version)
        lines = [f"SECRET_PATH={svc.secret_path}", f"SECRET={value}"]
        if svc.pinned_value is not None:
            lines.append(f"PINNED={svc.pinned_value}")
        lines.append(f"SOURCE={svc.source}")
        self._env_path(svc.name).write_text("\n".join(lines) + "\n")

    def add(
        self,
        name: str,
        port: int,
        secret_path: str,
        version: int,
        pinned: bool = False,
        stop_after: float | None = None,
        source: str = "10.0.0.1",
        role: str = "service",
    ) -> Service:
        svc = Service(name, port, secret_path, version, stop_after=stop_after, source=source, role=role)
        if pinned:
            svc.pinned_value = self.vault.value(secret_path, version)
        self.services[name] = svc
        self._write_env(svc)
        self._save_status()
        return svc

    def start(self, name: str) -> None:
        svc = self.services[name]
        cmd = [sys.executable, "-m", "quietkey.sim.service", "--name", name,
               "--state", str(self.state), "--port", str(svc.port), "--interval", str(self.interval)]
        if svc.stop_after is not None:
            cmd += ["--stop-after", str(svc.stop_after)]
        svc.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._save_status()

    def stop(self, name: str) -> None:
        svc = self.services[name]
        if svc.proc and svc.proc.poll() is None:
            svc.proc.terminate()
            try:
                svc.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                svc.proc.kill()
                svc.proc.wait()
        svc.proc = None
        self._save_status()

    def restart(self, name: str) -> None:
        with self.lock:
            self.stop(name)
            self.start(name)

    def set_secret(self, name: str, version: int) -> None:
        with self.lock:
            svc = self.services[name]
            svc.history.append(svc.version)
            svc.version = version
            self._write_env(svc)
            self._save_status()

    def rollback(self, name: str) -> int:
        svc = self.services[name]
        if not svc.history:
            raise RuntimeError(f"nothing to roll back for {name}")
        svc.version = svc.history.pop()
        self._write_env(svc)
        self.restart(name)
        return svc.version

    def health(self, name: str, timeout: float = 3.0, wait_up: float = 5.0) -> bool:
        svc = self.services[name]
        deadline = time.monotonic() + wait_up
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{svc.port}/health", timeout=timeout) as r:
                    return bool(json.loads(r.read()).get("ok", False))
            except urllib.error.HTTPError:
                return False  # 503: secret rejected
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                if time.monotonic() > deadline:
                    return False
                time.sleep(0.05)

    def stop_all(self) -> None:
        for name in list(self.services):
            self.stop(name)
