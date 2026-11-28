"""quietkey command line. Commands land here as they are built."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .audit import verify

DEFAULT_STATE = Path(".quietkey")


def cmd_verify(args: argparse.Namespace) -> int:
    path = Path(args.log)
    if not path.exists():
        path = args.state / "audit" / f"{args.log}.jsonl"
    res = verify(path)
    if res.ok:
        print(f"OK: {res.entries} entries, hash chain intact ({path})")
        return 0
    print(f"BROKEN at line {res.broken_at}: {res.reason} ({path})")
    return 1


def cmd_kill(args: argparse.Namespace) -> int:
    args.state.mkdir(parents=True, exist_ok=True)
    (args.state / "KILL").write_text(args.reason + "\n")
    print(f"kill switch tripped: {args.state / 'KILL'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="quietkey", description=__doc__)
    ap.add_argument("--version", action="version", version=f"quietkey {__version__}")
    ap.add_argument("--state", type=Path, default=DEFAULT_STATE, help="state directory (default .quietkey)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="verify an incident's audit hash chain")
    v.add_argument("log", help="incident id or path to an audit .jsonl")
    v.set_defaults(fn=cmd_verify)

    k = sub.add_parser("kill", help="trip the kill switch for running incidents")
    k.add_argument("--reason", default="manual kill via CLI")
    k.set_defaults(fn=cmd_kill)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
