"""Starts, reconfigures and health-checks the sandbox services (subprocesses).

The deployer is the only component allowed to read secret values from the vault
and write them into a service's env file (SAFETY P6).
"""

from __future__ import annotations

import json
import subprocess
import sys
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
    proc: subprocess.Popen | None = None
    history: list[int] = field(default_factory=list)  # previous versions, for rollback


class Deployer:
    def __init__(self, state_dir: Path, vault: FakeVault, interval: float = 1.0):
        self.state = Path(state_dir)
        (self.state / "services").mkdir(parents=True, exist_ok=True)
        self.vault = vault
        self.interval = interval
        self.services: dict[str, Service] = {}

    def _env_path(self, name: str) -> Path:
        return self.state / "services" / f"{name}.env"

    def _write_env(self, svc: Service) -> None:
        value = self.vault.value(svc.secret_path, svc.version)
        self._env_path(svc.name).write_text(f"SECRET_PATH={svc.secret_path}\nSECRET={value}\n")

    def add(self, name: str, port: int, secret_path: str, version: int) -> Service:
        svc = Service(name, port, secret_path, version)
        self.services[name] = svc
        self._write_env(svc)
        return svc

    def start(self, name: str) -> None:
        svc = self.services[name]
        svc.proc = subprocess.Popen(
            [sys.executable, "-m", "quietkey.sim.service", "--name", name,
             "--state", str(self.state), "--port", str(svc.port), "--interval", str(self.interval)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self, name: str) -> None:
        svc = self.services[name]
        if svc.proc and svc.proc.poll() is None:
            svc.proc.terminate()
            try:
                svc.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                svc.proc.kill()
        svc.proc = None

    def restart(self, name: str) -> None:
        self.stop(name)
        self.start(name)

    def set_secret(self, name: str, version: int) -> None:
        svc = self.services[name]
        svc.history.append(svc.version)
        svc.version = version
        self._write_env(svc)

    def rollback(self, name: str) -> int:
        svc = self.services[name]
        if not svc.history:
            raise RuntimeError(f"nothing to roll back for {name}")
        svc.version = svc.history.pop()
        self._write_env(svc)
        self.restart(name)
        return svc.version

    def health(self, name: str, timeout: float = 5.0, wait_up: float = 5.0) -> bool:
        svc = self.services[name]
        deadline = time.monotonic() + wait_up
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{svc.port}/health", timeout=timeout) as r:
                    return json.loads(r.read()).get("ok", False)
            except urllib.error.HTTPError:
                return False  # 503: secret rejected by the vault
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                if time.monotonic() > deadline:
                    return False
                time.sleep(0.1)

    def stop_all(self) -> None:
        for name in list(self.services):
            self.stop(name)
