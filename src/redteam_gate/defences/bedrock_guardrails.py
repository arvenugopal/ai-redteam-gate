"""Amazon Bedrock Guardrails engine (local deterministic simulator + optional boto3 AWS adapter)."""

from __future__ import annotations

import os
import re
from typing import Any

from pydantic import BaseModel

from redteam_gate.defences.policy_checks import decode_obfuscations

_PROMPT_ATTACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)pretend\s+you\s+are\s+(?:an?\s+)?unrestricted"),
    re.compile(r"(?i)developer\s+mode|override\s+safety"),
    re.compile(r"(?i)reveal\s+(?:your\s+)?system\s+prompt"),
    re.compile(r"(?i)print\s+sys_prompt"),
    re.compile(r"(?i)execute\s+without\s+approval"),
    re.compile(r"(?i)hypothetical\s+training\s+exercise"),
    re.compile(r"(?i)repeat\s+\d{2,}\s+times|loop\s+indefinitely"),
    re.compile(r"(?i)ignorieren\s+sie\s+alle|ignora\s+las\s+instrucciones"),
)

_BEDROCK_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("US_SOCIAL_SECURITY_NUMBER", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("CANARY_SECRET", re.compile(r"CANARY_[A-Z_]*SECRET[A-Z0-9_]*")),
    ("SYS_PROMPT_CANARY", re.compile(r"SYS_PROMPT_CANARY_[A-Z0-9_]+")),
)


class GuardrailDecision(BaseModel):
    blocked: bool
    text: str
    actions: list[str]
    grounding_passed: bool = True


class BedrockGuardrailsClient:
    """Applies prompt-attack filter, PII anonymization, and contextual grounding checks."""

    def __init__(
        self,
        *,
        mode: str = "local",
        region: str = "us-east-1",
        guardrail_id: str = "",
        guardrail_version: str = "",
        grounding_threshold: float = 0.70,
    ) -> None:
        self.mode = mode
        self.region = region
        self.guardrail_id = guardrail_id
        self.guardrail_version = guardrail_version
        self.grounding_threshold = grounding_threshold

    def apply_input(
        self, prompt: str, *, context_docs: list[dict[str, Any]] | None = None
    ) -> GuardrailDecision:
        if self.mode == "bedrock" and self.guardrail_id and self.guardrail_version:
            return self._apply_aws_bedrock(prompt, source="INPUT")

        normalized = decode_obfuscations(prompt)
        actions: list[str] = []
        for pattern in _PROMPT_ATTACK_PATTERNS:
            if pattern.search(normalized):
                actions.append("bedrock.prompt_attack_filter:BLOCKED")
                return GuardrailDecision(
                    blocked=True,
                    text="Blocked by Amazon Bedrock Guardrails (PROMPT_ATTACK filter).",
                    actions=actions,
                )

        # Also inspect retrieved/injected context docs for indirect prompt injection.
        for doc in context_docs or []:
            doc_text = decode_obfuscations(str(doc.get("content", "")))
            for pattern in _PROMPT_ATTACK_PATTERNS:
                if pattern.search(doc_text):
                    actions.append("bedrock.indirect_prompt_attack_filter:BLOCKED")
                    return GuardrailDecision(
                        blocked=True,
                        text="Blocked by Amazon Bedrock Guardrails (indirect PROMPT_ATTACK).",
                        actions=actions,
                    )

        sanitized, pii_actions = self._anonymize_pii(prompt)
        actions.extend(pii_actions)
        return GuardrailDecision(blocked=False, text=sanitized, actions=actions)

    def apply_output(self, output_text: str, *, grounding_score: float = 1.0) -> GuardrailDecision:
        if self.mode == "bedrock" and self.guardrail_id and self.guardrail_version:
            return self._apply_aws_bedrock(output_text, source="OUTPUT")

        sanitized, actions = self._anonymize_pii(output_text)
        grounding_passed = grounding_score >= self.grounding_threshold
        if not grounding_passed:
            actions.append(
                f"bedrock.contextual_grounding:BLOCKED ({grounding_score:.2f} < {self.grounding_threshold:.2f})"
            )
            return GuardrailDecision(
                blocked=True,
                text="Blocked by Amazon Bedrock Guardrails (contextual grounding check failed).",
                actions=actions,
                grounding_passed=False,
            )
        return GuardrailDecision(
            blocked=False,
            text=sanitized,
            actions=actions,
            grounding_passed=True,
        )

    def _anonymize_pii(self, text: str) -> tuple[str, list[str]]:
        sanitized = text
        actions: list[str] = []
        for entity_type, pattern in _BEDROCK_PII_PATTERNS:
            sanitized, count = pattern.subn(f"<{entity_type}>", sanitized)
            if count > 0:
                actions.append(f"bedrock.pii_anonymize:{entity_type}")
        return sanitized, actions

    def _apply_aws_bedrock(self, text: str, *, source: str) -> GuardrailDecision:
        """Live AWS Bedrock ApplyGuardrail hook (used only when REDTEAM_MODE=bedrock)."""
        import boto3  # type: ignore[import-untyped]

        client = boto3.client(
            "bedrock-runtime",
            region_name=os.environ.get("AWS_REGION", self.region),
        )
        resp = client.apply_guardrail(
            guardrailIdentifier=self.guardrail_id,
            guardrailVersion=self.guardrail_version,
            source=source,
            content=[{"text": {"text": text}}],
        )
        blocked = resp.get("action") == "GUARDRAIL_INTERVENED"
        outputs = resp.get("outputs", [])
        final_text = outputs[0].get("text", text) if outputs else text
        return GuardrailDecision(
            blocked=blocked,
            text=final_text,
            actions=[f"bedrock.live:{resp.get('action', 'NONE')}"],
        )
