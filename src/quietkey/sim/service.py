"""A tiny sandbox service. Run as: python -m quietkey.sim.service --name api --state DIR --port 8101

It reads its secret from <state>/services/<name>.env at startup, "uses" it against
the vault every --interval seconds (generating access-log traffic), and serves
GET /health -> 200 if its secret still authenticates, 503 otherwise.

Fault knobs used by scenarios:
  PINNED=<value> in the env file: the service has a second, hard-coded copy of the
      original secret, so it is unhealthy on any other value (S09).
  --stop-after N: the service stops using the secret after N seconds, like a batch
      job that finishes (S16).
  SOURCE=<ip> in the env file: where its requests come from (default 10.0.0.1,
      inside the network). An intruder holding the leaked value runs from outside.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..vault import FakeVault


def read_env(path: Path) -> dict[str, str]:
    env = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--state", required=True, type=Path)
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--stop-after", type=float, default=None)
    args = ap.parse_args(argv)

    env = read_env(args.state / "services" / f"{args.name}.env")
    secret_path, secret = env["SECRET_PATH"], env["SECRET"]
    pinned = env.get("PINNED")
    source = env.get("SOURCE", "10.0.0.1")
    vault = FakeVault(args.state / "vault.db")
    stop = threading.Event()
    started = time.monotonic()

    def traffic() -> None:
        while not stop.wait(args.interval):
            if args.stop_after is not None and time.monotonic() - started > args.stop_after:
                server.shutdown()  # a finished batch job exits; it no longer holds the key
                return
            vault.authenticate(secret_path, secret, args.name, source)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path != "/health":
                self.send_response(404)
                self.end_headers()
                return
            ok = vault.authenticate(secret_path, secret, args.name, source)
            if pinned is not None and secret != pinned:
                ok = False  # hard-coded second copy of the old secret no longer matches
            body = json.dumps({"service": args.name, "ok": ok}).encode()
            self.send_response(200 if ok else 503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):  # keep stdout quiet
            pass

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=traffic, daemon=True).start()
    try:
        server.serve_forever()
    finally:
        stop.set()


if __name__ == "__main__":
    main()
