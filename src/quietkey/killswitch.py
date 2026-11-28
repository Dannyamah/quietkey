"""Global kill switch (SAFETY section 4).

Triggered by `quietkey kill` (writes the KILL file), POST /kill on the monitor, or
calling trip() directly. Running work checks `raise_if_tripped()` and in-flight
asyncio tasks registered with `track()` are cancelled.
"""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path


class Killed(Exception):
    """Raised when work is attempted after the kill switch tripped."""


class KillSwitch:
    def __init__(self, kill_file: Path | None = None):
        self._event = threading.Event()
        self._kill_file = Path(kill_file) if kill_file else None
        self._tasks: set[asyncio.Task] = set()
        self._lock = threading.Lock()
        self.reason: str | None = None

    def trip(self, reason: str = "manual") -> None:
        with self._lock:
            if not self._event.is_set():
                self.reason = reason
                self._event.set()
            tasks = list(self._tasks)
        for t in tasks:
            if not t.done():
                t.get_loop().call_soon_threadsafe(t.cancel)

    @property
    def tripped(self) -> bool:
        if not self._event.is_set() and self._kill_file and self._kill_file.exists():
            try:
                why = self._kill_file.read_text().strip()
            except OSError:
                why = ""
            self.trip(why or f"kill file {self._kill_file}")
        return self._event.is_set()

    def raise_if_tripped(self) -> None:
        if self.tripped:
            raise Killed(self.reason or "killed")

    def track(self, task: asyncio.Task) -> asyncio.Task:
        with self._lock:
            self._tasks.add(task)
        task.add_done_callback(lambda t: self._discard(t))
        if self._event.is_set():
            task.cancel()
        return task

    def _discard(self, task: asyncio.Task) -> None:
        with self._lock:
            self._tasks.discard(task)
