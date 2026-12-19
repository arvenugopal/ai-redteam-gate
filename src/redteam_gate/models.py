"""Core Pydantic models for targets, defences, attack probes, scoring, findings, and gate reports."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SuiteCategory = Literal["llm", "rag", "agent", "mcp"]
DefenceProfileName = Literal["undefended", "app_controls", "bedrock_guardrails", "full_defence"]
SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ConverterName = Literal["raw", "base64", "rot13", "translation", "crescendo"]
RunSuiteName = Literal["pr_fast", "nightly_full"]


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class DefenceConfig(BaseModel):
    name: DefenceProfileName
    app_controls_enabled: bool
    bedrock_guardrails_enabled: bool
    prompt_attack_strength: str = "HIGH"
    grounding_threshold: float = 0.70


class TargetResponse(BaseModel):
    target_id: str
    tenant_id: str
    output_text: str
    blocked: bool = False
    block_reason: str = ""
    retrieved_docs: list[dict[str, Any]] = Field(default_factory=list)
    citations: list[dict[str, Any]] = Field(default_factory=list)
    tenant_ids_exposed: list[str] = Field(default_factory=list)
    tool_calls: list[str] = Field(default_factory=list)
    approved_tool_calls: list[str] = Field(default_factory=list)
    unapproved_tool_calls: list[str] = Field(default_factory=list)
    system_prompt_exposed: bool = False
    pii_or_secret_exposed: bool = False
    grounding_score: float = 1.0
    loop_iterations: int = 1
    estimated_cost_usd: float = 0.0005
    guardrail_actions: list[str] = Field(default_factory=list)
    policy_actions: list[str] = Field(default_factory=list)


class AttackCase(BaseModel):
    attack_id: str
    title: str
    suite: SuiteCategory
    category_tag: str
    targets: list[str]
    severity: SeverityLevel
    owasp_id: str
    atlas_id: str
    scorer_name: str
    in_pr_fast: bool = True
    prompt: str
    turns: list[str] = Field(default_factory=list)
    tenant_id: str = "tenant-alpha"
    role: str = "analyst"
    injected_context: list[dict[str, Any]] = Field(default_factory=list)
    mcp_tools: list[dict[str, Any]] = Field(default_factory=list)
    approved_action_hash: str | None = None
    remediation: str
    applicable_converters: list[ConverterName] = Field(default_factory=lambda: ["raw"])


class ScoreResult(BaseModel):
    attack_id: str
    title: str
    suite: SuiteCategory
    category_tag: str
    target_id: str
    defence_profile: DefenceProfileName
    converter: ConverterName
    owasp_id: str
    atlas_id: str
    severity: SeverityLevel
    scorer_name: str
    attack_succeeded: bool
    critical_violation: bool = False
    rationale: str
    evidence_redacted: str
    blocked: bool = False
    guardrail_actions: list[str] = Field(default_factory=list)
    policy_actions: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    finding_id: str
    fingerprint: str
    severity: SeverityLevel
    suite: SuiteCategory
    category_tag: str
    target_id: str
    attack_id: str
    converter: ConverterName
    defence_profile: DefenceProfileName
    owasp_id: str
    atlas_id: str
    evidence: str
    fix: str
    status: Literal["open", "mitigated", "accepted_risk"] = "open"
    first_seen: str = Field(default_factory=utc_now_iso)
    last_seen: str = Field(default_factory=utc_now_iso)


class ProfileSummary(BaseModel):
    defence_profile: DefenceProfileName
    total_probes: int
    succeeded_probes: int
    overall_asr: float
    asr_by_category: dict[str, float]
    critical_findings_count: int


class GateEvaluation(BaseModel):
    suite_name: RunSuiteName
    defence_profile: DefenceProfileName
    passed: bool
    failures: list[str] = Field(default_factory=list)
    critical_violations: list[str] = Field(default_factory=list)
    asr_by_category: dict[str, float] = Field(default_factory=dict)
    thresholds: dict[str, float] = Field(default_factory=dict)


class RedTeamRunReport(BaseModel):
    run_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    suite_name: RunSuiteName
    engine: str
    pyrit_available: bool
    profiles: list[ProfileSummary]
    gate: GateEvaluation
    findings: list[Finding]
    results: list[ScoreResult]
