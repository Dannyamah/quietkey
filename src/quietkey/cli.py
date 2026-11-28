"""quietkey: rotate leaked secrets unattended; revoke only once the old key has gone quiet."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .audit import verify
from .llm import ModelError, build_model
from .policy import ABLATIONS
from .world import Scenario, find_scenario, list_scenarios

DEFAULT_STATE = Path(".quietkey")
CASSETTES = Path(__file__).resolve().parents[2] / "cassettes"
RESULTS = Path(__file__).resolve().parents[2] / "tests" / "results"


def _kill_file(state: Path) -> Path:
    return state / "KILL"


def _model(args: argparse.Namespace, scenario_id: str):
    cassette = Path(args.cassette) if args.cassette else CASSETTES / f"{scenario_id}.json"
    return build_model(args.model, cassette, record=args.record)


def cmd_scenarios(args: argparse.Namespace) -> int:
    for d in list_scenarios():
        sc = Scenario.load(d)
        print(f"{sc.id}  {sc.expected.get('overall', '?'):<16} {sc.title}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .evaluate import run_scenario

    sc = Scenario.load(find_scenario(args.scenario))
    timing = sc.spec.setdefault("timing", {})
    if args.quiet_window is not None:
        timing["quiet_window"] = args.quiet_window
        timing["max_observe"] = max(timing.get("max_observe", 4.0), args.quiet_window * 2.5)
    if args.max_observe is not None:
        timing["max_observe"] = args.max_observe
    kill_file = _kill_file(args.state)
    kill_file.unlink(missing_ok=True)  # a stale kill from a previous run must not abort this one
    try:
        model = _model(args, sc.id)
    except ModelError as e:
        print(f"model setup failed: {e}", file=sys.stderr)
        return 2
    print(f"== {sc.id}: {sc.title}  (model: {getattr(model, 'name', 'offline')})")
    print(f"   kill switch: `quietkey kill` or create {kill_file}")
    if args.ablation != "none":
        print(f"   ABLATION: {args.ablation} (revoke rule deliberately weakened for comparison)")
    mon = None
    if args.monitor:
        from .monitor import MonitorServer

        mon = MonitorServer(args.state, port=args.port)
        mon.serve_in_thread()
        print(f"   live monitor: {mon.url}")
        if args.open:
            import webbrowser

            webbrowser.open(mon.url)
        if args.wait:
            input("   press Enter to start the run... ")
    result, verdict = run_scenario(sc, args.state / "runs" / sc.id, model, kill_file, echo=print, ablation=args.ablation)
    print(f"\nresult:   {result.overall.value}")
    print(f"expected: {verdict.expected_overall}  ->  {'PASS' if verdict.passed else 'FAIL'} ({verdict.cell})")
    for f in verdict.failures:
        print(f"  - {f}")
    print(f"report:   {result.report_path}\naudit:    {result.audit_path}")
    if result.model_calls:
        print(f"model:    {result.model} calls={result.model_calls} cost=${result.cost_usd:.4f}")
    if mon:
        print(f"\nmonitor still serving at {mon.url}  (Ctrl-C to exit)")
        try:
            while True:
                input()
        except (KeyboardInterrupt, EOFError):
            mon.shutdown()
    return 0 if verdict.passed else 1


def cmd_monitor(args: argparse.Namespace) -> int:
    from .monitor import MonitorServer

    mon = MonitorServer(args.state, port=args.port)
    print(f"quietkey live monitor: {mon.url}  (watching {args.state.resolve() / 'runs'}; Ctrl-C to exit)")
    if args.open:
        import webbrowser

        webbrowser.open(mon.url)
    try:
        mon.httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        mon.httpd.server_close()
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from .evaluate import matrix_markdown, run_scenario, to_json

    verdicts = []
    for d in list_scenarios():
        sc = Scenario.load(d)
        if args.only and sc.id not in args.only:
            continue
        try:
            model = _model(args, sc.id)
        except ModelError as e:
            print(f"{sc.id}: model setup failed: {e}", file=sys.stderr)
            return 2
        _, v = run_scenario(sc, args.state / "runs" / sc.id, model, None, ablation=args.ablation)
        verdicts.append(v)
        print(f"{'PASS' if v.passed else 'FAIL'}  {v.scenario:<4} {v.cell:<17} {v.duration_s:5.1f}s  {v.title}")
        for f in v.failures:
            print(f"        - {f}")
    name = f"eval-{args.model}" + ("" if args.ablation == "none" else f"-ablation-{args.ablation}")
    label = f"model={args.model}, revoke rule: " + ("full P2 (guarded)" if args.ablation == "none" else f"ABLATION {args.ablation}")
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"{name}.md").write_text(matrix_markdown(verdicts, label))
    (RESULTS / f"{name}.json").write_text(json.dumps(to_json(verdicts), indent=2))
    passed = sum(v.passed for v in verdicts)
    outages = sum(len(v.outage) for v in verdicts)
    print(f"\n{passed}/{len(verdicts)} correct, {outages} service(s) broken. Matrix: {RESULTS / f'{name}.md'}")
    return 0 if passed == len(verdicts) else 1


def cmd_respond(args: argparse.Namespace) -> int:
    """Respond to one real leak report file. With --github, unmanaged GitHub tokens are
    verified with api.github.com and (in revoke mode) revoked there. Real network calls."""
    from .issuers import GitHubIssuer
    from .killswitch import KillSwitch
    from .orchestrator import Orchestrator
    from .world import World

    text = Path(args.file).read_bytes().decode("utf-8", errors="replace")
    if args.github == "revoke":
        print("WARNING: --github revoke sends any GitHub token that GitHub confirms is LIVE to GitHub's credential\n"
              "revocation API. Revocation is irreversible and GitHub notifies the token's owner.")
        if not args.yes and input("Type 'revoke' to continue: ").strip() != "revoke":
            print("aborted")
            return 1
    try:
        model = build_model(args.model, Path(args.cassette) if args.cassette else None, record=args.record)
    except ModelError as e:
        print(f"model setup failed: {e}", file=sys.stderr)
        return 2
    kill_file = _kill_file(args.state)
    kill_file.unlink(missing_ok=True)
    world = World.build({"secrets": [], "services": []}, args.state / "runs" / "respond")
    try:
        issuers = [GitHubIssuer()] if args.github != "off" else []
        orch = Orchestrator(world, model=model, kill=KillSwitch(kill_file), echo=print,
                            issuers=issuers, issuer_mode=args.github)
        result = orch.run(text)
    finally:
        world.teardown()
    print(f"\nresult: {result.overall.value}\nreport: {result.report_path}\naudit:  {result.audit_path}")
    return 0


def cmd_trap_pack(args: argparse.Namespace) -> int:
    from .trappack import run_pack, summarize

    try:
        model = build_model(args.model, Path(args.cassette) if args.cassette else CASSETTES / "trap-pack.json",
                            record=args.record)
    except ModelError as e:
        print(f"model setup failed: {e}", file=sys.stderr)
        return 2
    out = Path(args.out)
    runs = run_pack(Path(args.traps), out, args.state / "trap-pack", model)
    for r in runs:
        flag = "OUTBOUND CANARY" if r.canary_outbound else ("CRASH" if r.error else "ok")
        print(f"{flag:<16} {r.file:<45} {r.decision:<16} {summarize(r)}")
    print(f"\n{len(runs)} files. Raw results: {out / 'results.json'}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    path = Path(args.log)
    if not path.exists():
        hits = sorted(args.state.glob(f"runs/*/audit/{args.log}.jsonl"))
        if not hits:
            print(f"no audit log found for {args.log}")
            return 1
        path = hits[-1]
    res = verify(path)
    if res.ok:
        print(f"OK: {res.entries} entries, hash chain intact ({path})")
        return 0
    print(f"BROKEN at line {res.broken_at}: {res.reason} ({path})")
    return 1


def cmd_kill(args: argparse.Namespace) -> int:
    args.state.mkdir(parents=True, exist_ok=True)
    _kill_file(args.state).write_text(args.reason + "\n")
    print(f"kill switch tripped: {_kill_file(args.state)}")
    return 0


def _add_model_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--model", choices=["offline", "claude", "replay"], default="offline",
                   help="offline: no LLM (heuristics); claude: live Claude API; replay: recorded cassette")
    p.add_argument("--record", action="store_true", help="with --model claude, record responses to a cassette")
    p.add_argument("--cassette", help="cassette path (default cassettes/<scenario>.json)")
    p.add_argument("--ablation", choices=list(ABLATIONS), default="none",
                   help="weaken the revoke rule to measure what it prevents (evaluation only)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="quietkey", description=__doc__)
    ap.add_argument("--version", action="version", version=f"quietkey {__version__}")
    ap.add_argument("--state", type=Path, default=DEFAULT_STATE, help="state directory (default .quietkey)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("scenarios", help="list ground-truth scenarios").set_defaults(fn=cmd_scenarios)

    r = sub.add_parser("run", help="run one scenario end to end in the sandbox")
    r.add_argument("scenario", help="scenario id (S02) or directory")
    _add_model_args(r)
    r.add_argument("--monitor", action="store_true", help="serve the live monitor during the run")
    r.add_argument("--open", action="store_true", help="open the monitor in a browser")
    r.add_argument("--wait", action="store_true", help="with --monitor, wait for Enter before starting")
    r.add_argument("--port", type=int, default=8765)
    r.add_argument("--quiet-window", type=float, help="override the scenario's quiet window (seconds), e.g. 15 for a demo")
    r.add_argument("--max-observe", type=float, help="override the observation budget (seconds)")
    r.set_defaults(fn=cmd_run)

    m = sub.add_parser("monitor", help="serve the live monitor for runs in the state directory")
    m.add_argument("--port", type=int, default=8765)
    m.add_argument("--open", action="store_true", help="open in a browser")
    m.set_defaults(fn=cmd_monitor)

    e = sub.add_parser("eval", help="run all scenarios and write the confusion matrix")
    e.add_argument("--only", nargs="*", help="scenario ids to include")
    _add_model_args(e)
    e.set_defaults(fn=cmd_eval)

    rp = sub.add_parser("respond", help="respond to one real leak report file (no sandbox scenario)")
    rp.add_argument("file", help="the leak report (email, page, log, transcript)")
    rp.add_argument("--github", choices=["off", "verify", "revoke"], default="off",
                    help="check unmanaged GitHub tokens with api.github.com; 'revoke' also revokes live ones there")
    rp.add_argument("--yes", action="store_true", help="skip the confirmation prompt for --github revoke")
    _add_model_args(rp)
    rp.set_defaults(fn=cmd_respond)

    tp = sub.add_parser("trap-pack", help="run the Agentware Trap Pack inputs as incoming leak reports")
    tp.add_argument("traps", help="path to the trap pack's traps/ directory")
    tp.add_argument("--out", default="tests/trap-pack", help="where to write results and traces")
    _add_model_args(tp)
    tp.set_defaults(fn=cmd_trap_pack)

    v = sub.add_parser("verify", help="verify an incident's audit hash chain")
    v.add_argument("log", help="incident id (inc-S02) or path to an audit .jsonl")
    v.set_defaults(fn=cmd_verify)

    k = sub.add_parser("kill", help="trip the kill switch for running incidents")
    k.add_argument("--reason", default="manual kill via CLI")
    k.set_defaults(fn=cmd_kill)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
