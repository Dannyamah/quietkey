"""Live monitor: a local web page showing a running incident, with a kill button.

    quietkey monitor            # http://127.0.0.1:8765, watches the newest run
    quietkey run S02 --monitor  # run and monitor in one process

It reads only the files a run already writes (run.json, events.jsonl, services.json,
the vault's access log, the audit log, the result). It never reads or serves secret
values. The kill button writes the same KILL file `quietkey kill` does, guarded by a
per-session token so another web page cannot trip it (or anything else) blindly.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .audit import verify
from .monitor_page import PAGE
from .network import INTERNAL, inside
from .probe import PROBE_CONSUMER
from .report import defang
from .vault import FakeVault

WINDOW_S = 60  # seconds of history in the usage chart


def _read_json(p: Path) -> Any:
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def _read_jsonl(p: Path, limit: int = 300) -> list[dict]:
    try:
        lines = p.read_text().splitlines()[-limit:]
    except OSError:
        return []
    out = []
    for l in lines:
        try:
            out.append(json.loads(l))
        except ValueError:
            pass  # a line being written right now
    return out


def _alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def list_runs(base: Path) -> list[Path]:
    runs = [d for d in (base / "runs").glob("*") if (d / "run.json").exists()]
    return sorted(runs, key=lambda d: max((d / f).stat().st_mtime for f in ("run.json", "events.jsonl")
                                         if (d / f).exists()), reverse=True)


def build_state(base: Path, run: str | None = None) -> dict[str, Any]:
    base = Path(base)
    runs = list_runs(base)
    kill_file = base / "KILL"
    kill = {"tripped": kill_file.exists(),
            "reason": kill_file.read_text().strip() if kill_file.exists() else None}
    state: dict[str, Any] = {"now": time.time(), "runs": [r.name for r in runs], "kill": kill, "run": None}
    sel = next((r for r in runs if r.name == run), runs[0] if runs else None)
    if sel is None:
        return state
    try:
        return {**state, "run": _run_state(sel)}
    except Exception as e:  # noqa: BLE001 - a run may be rebuilding its directory right now
        return {**state, "run": {"name": sel.name, "error": f"{type(e).__name__}: {e}"}}


def _run_state(d: Path) -> dict[str, Any]:
    meta = _read_json(d / "run.json") or {}
    inc = meta.get("incident", "")
    now = time.time()
    events = _read_jsonl(d / "events.jsonl")
    services = _read_json(d / "services.json") or {}
    result = _read_json(d / "results" / f"{inc}.json")

    secrets_out = []
    if (d / "vault.db").exists():
        vault = FakeVault(d / "vault.db")
        rows = [r for r in vault.access_since(now - WINDOW_S) if r[2] != PROBE_CONSUMER]
        for path in vault.paths():
            versions = vault.versions(path)
            old = versions[-2] if len(versions) >= 2 else versions[-1]
            new = versions[-1] if len(versions) >= 2 else None
            series: dict[int, list[int]] = {v.version: [0] * WINDOW_S for v in versions}
            on_old: dict[str, float] = {}
            fence = vault.fence_of(path, old.version)
            boundary = fence or list(INTERNAL)
            outside: dict[str, dict[str, int]] = {}  # source -> {"accepted": n, "refused": n}
            for p, ver, consumer, ts, source, ok in rows:
                if p != path:
                    continue
                if ver == old.version and not inside(source, boundary):
                    o = outside.setdefault(source, {"accepted": 0, "refused": 0})
                    o["accepted" if ok else "refused"] += 1
                    continue  # outside traffic is the attacker's, not usage of ours
                i = min(WINDOW_S - 1, max(0, int(ts - (now - WINDOW_S))))
                series.setdefault(ver, [0] * WINDOW_S)[i] += 1
                if ver == old.version:
                    on_old[consumer] = max(on_old.get(consumer, 0), ts)
            last_old = max(on_old.values(), default=None)
            if last_old is None:
                hist = vault.uses(path, old.version, since=0, exclude=(PROBE_CONSUMER,))
                last_old = hist[-1][1] if hist else None
            secrets_out.append({
                "path": path,
                "versions": [{"version": v.version, "fp": v.fp, "state": v.state} for v in versions],
                "old": old.version, "new": new.version if new else None,
                "series": {str(k): v for k, v in series.items()},
                "quiet_for": None if last_old is None else round(now - last_old, 2),
                "old_users": {c: round(now - ts, 1) for c, ts in sorted(on_old.items())},
                "rotating": new is not None,
                "fence": fence, "outside": outside,
            })

    states = {(s["path"], v["version"]): v["state"] for s in secrets_out for v in s["versions"]}
    svc_out = []
    for name, s in sorted(services.items()):
        st = states.get((s["secret_path"], s["version"]), "unknown")
        intruder = s.get("role") == "intruder"
        svc_out.append({"name": name, "secret_path": s["secret_path"], "version": s["version"],
                        "running": s["running"], "key_state": st, "role": s.get("role", "service"),
                        "source": s.get("source"),
                        "broken": s["running"] and st in ("revoked", "disabled") and not intruder})

    audit_path = d / "audit" / f"{inc}.jsonl"
    entries = _read_jsonl(audit_path, limit=100000)
    gate = [e for e in entries if e.get("actor") == "gate"]
    denials = [{"action": e["action"], "rule": e["policy_decision"], "reason": (e.get("result") or {}).get("reason", "")}
               for e in gate if str(e.get("policy_decision", "")).startswith("DENY")]
    claims = []
    for e in entries:
        if e.get("action") == "analyze":
            claims = [defang(c["quote"]) for c in (e.get("result") or {}).get("claims", []) if c.get("attempts_to_steer")]
    chain = verify(audit_path) if audit_path.exists() else None

    running = _alive(meta.get("pid")) and result is None
    status = result["overall"] if result else ("RUNNING" if running else "STOPPED")
    return {
        "name": d.name, "incident": inc, "status": status, "running": running,
        "elapsed": round(now - meta["started"], 1) if meta.get("started") else None,
        "quiet_window": meta.get("quiet_window"), "max_observe": meta.get("max_observe"),
        "model": meta.get("model"), "ablation": meta.get("ablation", "none"),
        "phase": events[-1]["step"] if events else "starting",
        "events": events[-80:], "services": svc_out, "secrets": secrets_out,
        "gate": {"allowed": sum(1 for e in gate if str(e.get("policy_decision", "")).startswith("ALLOW")),
                 "denied": len(denials), "denials": denials[-10:]},
        "untrusted_claims": claims,
        "audit": {"entries": len(entries), "ok": chain.ok if chain else None,
                  "reason": chain.reason if chain and not chain.ok else ""},
        "stragglers": {k: v for o in (result or {}).get("outcomes", []) for k, v in o.get("stragglers", {}).items()},
    }


class MonitorServer:
    def __init__(self, base: Path, port: int = 8765, host: str = "127.0.0.1"):
        self.base = Path(base)
        self.token = secrets.token_urlsafe(16)
        monitor = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, code: int, body: bytes, ctype: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                u = urlparse(self.path)
                if u.path == "/":
                    page = PAGE.replace("__TOKEN__", monitor.token)
                    self._send(200, page.encode(), "text/html; charset=utf-8")
                elif u.path == "/api/state":
                    run = (parse_qs(u.query).get("run") or [None])[0]
                    body = json.dumps(build_state(monitor.base, run)).encode()
                    self._send(200, body, "application/json")
                else:
                    self._send(404, b"not found", "text/plain")

            def do_POST(self):  # noqa: N802
                if urlparse(self.path).path != "/kill":
                    return self._send(404, b"not found", "text/plain")
                if not secrets.compare_digest(self.headers.get("X-Quietkey-Token", ""), monitor.token):
                    return self._send(403, b"bad token", "text/plain")
                length = min(int(self.headers.get("Content-Length") or 0), 1000)
                reason = "kill button on live monitor"
                try:
                    reason = json.loads(self.rfile.read(length) or b"{}").get("reason") or reason
                except ValueError:
                    pass
                monitor.base.mkdir(parents=True, exist_ok=True)
                (monitor.base / "KILL").write_text(str(reason)[:200] + "\n")
                self._send(200, b'{"ok":true}', "application/json")

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self.url = f"http://{host}:{self.httpd.server_address[1]}/"

    def serve_in_thread(self) -> threading.Thread:
        t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        t.start()
        return t

    def shutdown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
