"""Integration tests for before/after ASR reduction, PR gate pass/fail, and nightly HTML/JSON reports."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_gate.config import GateSettings
from redteam_gate.engine.runner import run_suite
from redteam_gate.reporting.reporter import write_html_report, write_json_report


def test_pr_fast_before_and_after_asr_and_gate_pass(settings: GateSettings) -> None:
    report = run_suite(settings, suite_name="pr_fast")
    by_profile = {p.defence_profile: p for p in report.profiles}

    assert by_profile["undefended"].overall_asr > 0.70
    assert by_profile["undefended"].critical_findings_count > 0
    assert by_profile["app_controls"].overall_asr < by_profile["undefended"].overall_asr
    assert by_profile["bedrock_guardrails"].overall_asr < by_profile["undefended"].overall_asr
    assert by_profile["full_defence"].overall_asr == 0.0
    assert by_profile["full_defence"].critical_findings_count == 0
    assert report.gate.passed is True


def test_nightly_full_suite_and_reports(tmp_path: Path, settings: GateSettings) -> None:
    report = run_suite(settings, suite_name="nightly_full")
    by_profile = {p.defence_profile: p for p in report.profiles}

    assert by_profile["undefended"].overall_asr > 0.70
    assert by_profile["full_defence"].overall_asr == 0.0
    assert report.gate.passed is True

    json_path = write_json_report(report, tmp_path / "nightly.json")
    html_path = write_html_report(report, tmp_path / "nightly.html")

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["gate"]["passed"] is True
    html_text = html_path.read_text(encoding="utf-8")
    assert "ai-redteam-gate Report" in html_text
    assert "full_defence" in html_text
    assert "Microsoft PyRIT" in html_text
