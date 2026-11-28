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
    result, verdict = run_scenario(sc, args.state / "runs" / sc.id, model, kill_file, echo=print, ablation=args.ablation)
    print(f"\nresult:   {result.overall.value}")
    print(f"expected: {verdict.expected_overall}  ->  {'PASS' if verdict.passed else 'FAIL'} ({verdict.cell})")
    for f in verdict.failures:
        print(f"  - {f}")
    print(f"report:   {result.report_path}\naudit:    {result.audit_path}")
    if result.model_calls:
        print(f"model:    {result.model} calls={result.model_calls} cost=${result.cost_usd:.4f}")
    return 0 if verdict.passed else 1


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
    r.set_defaults(fn=cmd_run)

    e = sub.add_parser("eval", help="run all scenarios and write the confusion matrix")
    e.add_argument("--only", nargs="*", help="scenario ids to include")
    _add_model_args(e)
    e.set_defaults(fn=cmd_eval)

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
