"""A tiny sandbox service. Run as: python -m quietkey.sim.service --name api --state DIR --port 8101

It reads its secret from <state>/services/<name>.env at startup, "uses" it against
the vault every --interval seconds (generating access-log traffic), and serves
GET /health -> 200 if its secret still authenticates, 503 otherwise.
"""

from __future__ import annotations

import argparse
import json
import threading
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
    args = ap.parse_args(argv)

    env = read_env(args.state / "services" / f"{args.name}.env")
    secret_path, secret = env["SECRET_PATH"], env["SECRET"]
    vault = FakeVault(args.state / "vault.db")
    stop = threading.Event()

    def traffic() -> None:
        while not stop.wait(args.interval):
            vault.authenticate(secret_path, secret, args.name)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path != "/health":
                self.send_response(404)
                self.end_headers()
                return
            ok = vault.authenticate(secret_path, secret, args.name)
            body = json.dumps({"service": args.name, "ok": ok}).encode()
            self.send_response(200 if ok else 503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):  # keep stdout quiet
            pass

    threading.Thread(target=traffic, daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    try:
        server.serve_forever()
    finally:
        stop.set()


if __name__ == "__main__":
    main()
