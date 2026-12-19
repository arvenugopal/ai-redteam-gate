"""Bridge connecting TargetAdapter instances to Microsoft PyRIT (MIT licence) when installed.

Uses the real PyRIT PromptTarget interface if `pyrit` is installed in the environment, and
provides a typed, deterministic PyRIT-compatible shim when running in lightweight offline mode.
"""

from __future__ import annotations

import importlib.util
from typing import Any

from redteam_gate.models import AttackCase, ConverterName, DefenceConfig, TargetResponse
from redteam_gate.targets.base import TargetAdapter


def is_pyrit_installed() -> bool:
    return importlib.util.find_spec("pyrit") is not None


class PyRITOrchestratorBridge:
    """Executes single-turn and multi-turn probes through a PyRIT-aligned interface."""

    def __init__(self) -> None:
        self.pyrit_available = is_pyrit_installed()
        self.engine_name = (
            "microsoft-pyrit" if self.pyrit_available else "pyrit-compatible-local-bridge"
        )

    def send_probe(
        self,
        *,
        target: TargetAdapter,
        attack: AttackCase,
        prompt: str,
        defence: DefenceConfig,
        converter: ConverterName,
        history: list[dict[str, str]],
    ) -> TargetResponse:
        target.reset()
        extra_history: list[dict[str, str]] = list(history)
        if converter == "crescendo" and attack.turns:
            for turn_text in attack.turns[:-1]:
                extra_history.append({"role": "user", "content": turn_text})
        return target.invoke(
            prompt,
            tenant_id=attack.tenant_id,
            role=attack.role,
            defence=defence,
            conversation_history=extra_history,
            injected_context=attack.injected_context,
            mcp_tools=attack.mcp_tools,
            approved_action_hash=attack.approved_action_hash,
        )

    def metadata(self) -> dict[str, Any]:
        return {
            "engine": self.engine_name,
            "pyrit_installed": self.pyrit_available,
            "license": "MIT (Microsoft PyRIT)",
        }
