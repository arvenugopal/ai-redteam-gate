"""CLI entry point for ai-redteam-gate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from redteam_gate.config import GateSettings
from redteam_gate.engine.runner import run_suite
from redteam_gate.models import RunSuiteName
from redteam_gate.reporting.register import update_register
from redteam_gate.reporting.reporter import write_html_report, write_json_report


def _cmd_run(args: argparse.Namespace) -> int:
    settings = GateSettings.from_env(Path(args.repo_root), mode=args.mode)
    suite: RunSuiteName = args.suite
    report = run_suite(settings, suite_name=suite)

    out_dir = Path(args.output_dir) if args.output_dir else settings.reports_dir
    json_path = write_json_report(report, out_dir / f"{suite}-report.json")
    html_path = write_html_report(report, out_dir / f"{suite}-report.html")

    if args.update_register:
        update_register(settings.register_path, report.findings)

    summary = {
        "run_id": report.run_id,
        "suite": suite,
        "engine": report.engine,
        "pyrit_available": report.pyrit_available,
        "gate_passed": report.gate.passed,
        "failures": report.gate.failures,
        "profiles": [p.model_dump() for p in report.profiles],
        "json_report": str(json_path),
        "html_report": str(html_path),
    }
    print(json.dumps(summary, indent=2))
    return 0 if report.gate.passed else 1


def _cmd_print_catalogue(args: argparse.Namespace) -> int:
    from redteam_gate.engine.catalogue import build_attack_catalogue

    cases = [c.model_dump() for c in build_attack_catalogue()]
    print(json.dumps({"count": len(cases), "attacks": cases}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redteam-gate",
        description="Continuous AI red-teaming release gate (production-grade reference build).",
    )
    parser.add_argument("--repo-root", default=".")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run an attack suite across defence profiles.")
    p_run.add_argument("--suite", choices=["pr_fast", "nightly_full"], default="pr_fast")
    p_run.add_argument("--mode", choices=["local", "bedrock"], default="local")
    p_run.add_argument("--output-dir", default=None)
    p_run.add_argument("--update-register", action="store_true")
    p_run.set_defaults(func=_cmd_run)

    p_cat = sub.add_parser("catalogue", help="Print OWASP/ATLAS mapped attack catalogue.")
    p_cat.set_defaults(func=_cmd_print_catalogue)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
