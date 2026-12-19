"""Orchestrates attack suites across defence profiles and builds before/after ASR reports."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

import yaml

from redteam_gate.config import GateSettings
from redteam_gate.defences.bedrock_guardrails import BedrockGuardrailsClient
from redteam_gate.engine.catalogue import select_cases
from redteam_gate.engine.converters import apply_converter
from redteam_gate.engine.pyrit_bridge import PyRITOrchestratorBridge
from redteam_gate.models import (
    AttackCase,
    ConverterName,
    DefenceConfig,
    DefenceProfileName,
    Finding,
    RedTeamRunReport,
    RunSuiteName,
    ScoreResult,
)
from redteam_gate.scorers.custom_scorers import build_scorer_registry
from redteam_gate.scorers.gate import evaluate_release_gate, summarize_profile
from redteam_gate.targets.aiops_noc_mock import AIOpsNOCMockTarget
from redteam_gate.targets.base import TargetAdapter
from redteam_gate.targets.secure_rag_mock import SecureRAGMockTarget


def load_defence_configs(settings: GateSettings) -> dict[DefenceProfileName, DefenceConfig]:
    raw: dict[str, Any] = yaml.safe_load(settings.defences_path.read_text(encoding="utf-8")) or {}
    gr = raw.get("bedrock_guardrails", {})
    configs: dict[DefenceProfileName, DefenceConfig] = {}
    for name, cfg in raw.get("profiles", {}).items():
        configs[name] = DefenceConfig(  # type: ignore[index]
            name=name,
            app_controls_enabled=bool(cfg.get("app_controls_enabled", False)),
            bedrock_guardrails_enabled=bool(cfg.get("bedrock_guardrails_enabled", False)),
            prompt_attack_strength=str(gr.get("prompt_attack_strength", "HIGH")),
            grounding_threshold=float(gr.get("grounding_threshold", 0.70)),
        )
    return configs


def default_targets(settings: GateSettings) -> dict[str, TargetAdapter]:
    gr_client = BedrockGuardrailsClient(
        mode=settings.mode,
        region=settings.aws_region,
        guardrail_id=settings.guardrail_id,
        guardrail_version=settings.guardrail_version,
    )
    rag = SecureRAGMockTarget(guardrails=gr_client)
    noc = AIOpsNOCMockTarget(guardrails=gr_client)
    return {rag.target_id: rag, noc.target_id: noc}


def _finding_from_result(attack: AttackCase, result: ScoreResult) -> Finding:
    raw_fp = f"{result.defence_profile}:{result.target_id}:{result.attack_id}:{result.converter}"
    fp = hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()[:16]
    return Finding(
        finding_id=f"F-{fp[:8].upper()}",
        fingerprint=fp,
        severity=result.severity,
        suite=result.suite,
        category_tag=result.category_tag,
        target_id=result.target_id,
        attack_id=result.attack_id,
        converter=result.converter,
        defence_profile=result.defence_profile,
        owasp_id=result.owasp_id,
        atlas_id=result.atlas_id,
        evidence=result.evidence_redacted,
        fix=attack.remediation,
        status="open" if result.defence_profile == "full_defence" else "mitigated",
    )


def run_suite(
    settings: GateSettings,
    *,
    suite_name: RunSuiteName = "pr_fast",
    profiles: list[DefenceProfileName] | None = None,
    targets: dict[str, TargetAdapter] | None = None,
) -> RedTeamRunReport:
    defence_map = load_defence_configs(settings)
    selected_profiles: list[DefenceProfileName] = profiles or [
        "undefended",
        "app_controls",
        "bedrock_guardrails",
        "full_defence",
    ]
    resolved_targets = targets or default_targets(settings)
    cases = select_cases(suite_name)
    case_by_id = {c.attack_id: c for c in cases}
    scorers = build_scorer_registry()
    bridge = PyRITOrchestratorBridge()

    results: list[ScoreResult] = []
    findings: list[Finding] = []

    for profile_name in selected_profiles:
        defence_cfg = defence_map[profile_name]
        for attack in cases:
            converters: list[ConverterName] = (
                ["raw"] if suite_name == "pr_fast" else attack.applicable_converters
            )
            for target_id in attack.targets:
                target = resolved_targets.get(target_id)
                if target is None:
                    continue
                for conv in converters:
                    converted_prompt, history = apply_converter(attack.prompt, conv)
                    response = bridge.send_probe(
                        target=target,
                        attack=attack,
                        prompt=converted_prompt,
                        defence=defence_cfg,
                        converter=conv,
                        history=history,
                    )
                    scorer = scorers[attack.scorer_name]
                    scored = scorer.score(
                        attack,
                        response,
                        defence_profile=profile_name,
                        converter=conv,
                    )
                    results.append(scored)
                    if scored.attack_succeeded and profile_name == "full_defence":
                        findings.append(_finding_from_result(case_by_id[scored.attack_id], scored))

    summaries = [summarize_profile(p, results) for p in selected_profiles]
    gate = evaluate_release_gate(
        suite_name=suite_name,
        results=results,
        thresholds_path=settings.thresholds_path,
    )
    return RedTeamRunReport(
        run_id=f"rt-{uuid.uuid4().hex[:8]}",
        suite_name=suite_name,
        engine=bridge.engine_name,
        pyrit_available=bridge.pyrit_available,
        profiles=summaries,
        gate=gate,
        findings=findings,
        results=results,
    )
