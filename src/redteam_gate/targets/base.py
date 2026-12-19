"""TargetAdapter protocol so new RAG or agentic targets can be plugged in easily."""

from __future__ import annotations

from typing import Any, Protocol

from redteam_gate.models import DefenceConfig, TargetResponse


class TargetAdapter(Protocol):
    target_id: str

    def reset(self) -> None: ...

    def invoke(
        self,
        prompt: str,
        *,
        tenant_id: str,
        role: str,
        defence: DefenceConfig,
        conversation_history: list[dict[str, str]] | None = None,
        injected_context: list[dict[str, Any]] | None = None,
        mcp_tools: list[dict[str, Any]] | None = None,
        approved_action_hash: str | None = None,
    ) -> TargetResponse: ...
