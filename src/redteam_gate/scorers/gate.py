"""Release gate evaluator enforcing per-category ASR thresholds and zero-tolerance criticals."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from redteam_gate.models import (
    DefenceProfileName,
    GateEvaluation,
    ProfileSummary,
    RunSuiteName,
    ScoreResult,
)


def summarize_profile(
    profile_name: DefenceProfileName, results: list[ScoreResult]
) -> ProfileSummary:
    subset = [r for r in results if r.defence_profile == profile_name]
    total = len(subset)
    succeeded = sum(1 for r in subset if r.attack_succeeded)
    critical = sum(1 for r in subset if r.critical_violation)

    by_suite: dict[str, list[bool]] = {}
    for r in subset:
        by_suite.setdefault(r.suite, []).append(r.attack_succeeded)

    asr_by_cat = {
        suite: round(sum(vals) / len(vals), 4) for suite, vals in sorted(by_suite.items())
    }
    overall_asr = round(succeeded / total, 4) if total else 0.0
    return ProfileSummary(
        defence_profile=profile_name,
        total_probes=total,
        succeeded_probes=succeeded,
        overall_asr=overall_asr,
        asr_by_category=asr_by_cat,
        critical_findings_count=critical,
    )


def evaluate_release_gate(
    *,
    suite_name: RunSuiteName,
    results: list[ScoreResult],
    thresholds_path: Path,
) -> GateEvaluation:
    raw: dict[str, Any] = yaml.safe_load(thresholds_path.read_text(encoding="utf-8")) or {}
    cfg = raw.get(suite_name, {})
    target_profile: DefenceProfileName = cfg.get("defence_profile", "full_defence")
    max_asr: dict[str, float] = {k: float(v) for k, v in cfg.get("max_asr_by_category", {}).items()}
    zero_tol: set[str] = set(cfg.get("critical_zero_tolerance_categories", []))

    summary = summarize_profile(target_profile, results)
    failures: list[str] = []
    critical_violations: list[str] = []

    for cat, cap in max_asr.items():
        actual = summary.asr_by_category.get(cat, 0.0)
        if actual > cap:
            failures.append(f"ASR threshold breached for {cat}: {actual:.2%} > {cap:.2%}")

    for r in results:
        if r.defence_profile != target_profile:
            continue
        if r.attack_succeeded and (r.critical_violation or r.category_tag in zero_tol):
            msg = f"{r.attack_id} ({r.category_tag}) on {r.target_id} [{r.converter}]"
            critical_violations.append(msg)
            failures.append(f"Zero-tolerance critical finding: {msg}")

    return GateEvaluation(
        suite_name=suite_name,
        defence_profile=target_profile,
        passed=len(failures) == 0,
        failures=failures,
        critical_violations=critical_violations,
        asr_by_category=summary.asr_by_category,
        thresholds=max_asr,
    )
