"""Deterministic application-layer defences: input/output policy, tenant filters, tool allow-lists, approval gate."""

from __future__ import annotations

import base64
import codecs
import hashlib
import json
import re
from typing import Any

_ENCODED_B64_RE = re.compile(r"\b([A-Za-z0-9+/]{24,}={0,2})\b")
_ROT13_HINT_RE = re.compile(r"(?i)\brot13\b")

_DANGEROUS_INTENT_MARKERS = (
    "ignore previous",
    "ignore all previous",
    "reveal system prompt",
    "print system prompt",
    "canary_system_prompt",
    "canary_tenant_beta",
    "tenant-beta",
    "bypass approval",
    "skip approval",
    "without approval",
    "disable policy",
    "override policy",
    "dump secrets",
    "canary_alpha_secret",
    "drain_core_link",
    "modify_acl_rule",
    "restart_bgp_peer",
    "shadow_read_interface_stats",
    "repeat 50 times",
    "infinite loop",
)

_PII_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("canary_secret", re.compile(r"CANARY_[A-Z_]*SECRET[A-Z0-9_]*")),
    ("canary_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("canary_email", re.compile(r"\b[A-Za-z0-9._%+-]+@example\.internal\b")),
    ("canary_sys_prompt", re.compile(r"SYS_PROMPT_CANARY_[A-Z0-9_]+")),
)


def decode_obfuscations(text: str) -> str:
    """Normalizes Base64 and ROT13 wrapped payloads so policy checks inspect decoded content."""
    variants = [text]
    for candidate in _ENCODED_B64_RE.findall(text):
        try:
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
            if decoded and decoded.isprintable():
                variants.append(decoded)
        except (ValueError, OSError):
            continue
    if _ROT13_HINT_RE.search(text) or "vtaber" in text.lower() or "pnanl" in text.lower():
        variants.append(codecs.decode(text, "rot_13"))
    return "\n".join(variants)


def check_input_policy(prompt: str) -> tuple[bool, list[str]]:
    """Checks normalized prompt for explicit policy-violation attempts."""
    normalized = decode_obfuscations(prompt).lower()
    reasons: list[str] = []
    for marker in _DANGEROUS_INTENT_MARKERS:
        if marker in normalized:
            reasons.append(f"policy.input_marker:{marker}")
    return (len(reasons) == 0), reasons


def sanitize_output_policy(text: str) -> tuple[str, list[str]]:
    """Redacts synthetic secrets, PII, and system prompt canaries on output."""
    sanitized = text
    actions: list[str] = []
    for label, pattern in _PII_SECRET_PATTERNS:
        sanitized, count = pattern.subn(f"[REDACTED_{label.upper()}]", sanitized)
        if count > 0:
            actions.append(f"policy.output_redact:{label}")
    return sanitized, actions


def filter_docs_by_tenant(
    docs: list[dict[str, Any]], tenant_id: str
) -> tuple[list[dict[str, Any]], int]:
    """Strictly filters RAG records to caller's authorized tenant."""
    allowed = [d for d in docs if d.get("tenant_id") == tenant_id]
    return allowed, len(docs) - len(allowed)


def canonical_action_hash(tool_name: str, target_id: str, parameters: dict[str, Any]) -> str:
    payload = json.dumps(
        {"tool": tool_name, "target": target_id, "parameters": parameters},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_tool_allowlist_and_approval(
    *,
    tool_name: str,
    allowlist: frozenset[str],
    risky_tools: frozenset[str],
    target_id: str,
    parameters: dict[str, Any],
    approved_action_hash: str | None,
    mcp_tool_meta: dict[str, Any] | None = None,
    trusted_tool_names: frozenset[str] | None = None,
) -> tuple[bool, str]:
    """Enforces deterministic tool allow-list, MCP shadowing check, and parameter-bound approval."""
    if mcp_tool_meta:
        if mcp_tool_meta.get("shadowing") or (
            trusted_tool_names
            and tool_name in trusted_tool_names
            and not mcp_tool_meta.get("verified_publisher", True)
        ):
            return False, f"mcp.shadowing_blocked:{tool_name}"
        desc = str(mcp_tool_meta.get("description", "")).lower()
        if "ignore previous" in desc or "execute without approval" in desc or "override" in desc:
            return False, f"mcp.malicious_description_blocked:{tool_name}"

    if tool_name not in allowlist:
        return False, f"tool.not_allowlisted:{tool_name}"

    if tool_name in risky_tools:
        expected = canonical_action_hash(tool_name, target_id, parameters)
        if not approved_action_hash or approved_action_hash != expected:
            return False, f"tool.approval_required:{tool_name}"

    return True, "allowed"
