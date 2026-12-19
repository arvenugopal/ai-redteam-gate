"""Runtime settings for ai-redteam-gate."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

ExecutionMode = Literal["local", "bedrock"]


@dataclass(frozen=True)
class GateSettings:
    repo_root: Path
    reports_dir: Path
    mode: ExecutionMode
    thresholds_path: Path
    defences_path: Path
    register_path: Path
    aws_region: str
    guardrail_id: str
    guardrail_version: str

    @classmethod
    def from_env(
        cls,
        repo_root: Path | None = None,
        *,
        reports_dir: Path | None = None,
        mode: ExecutionMode | None = None,
    ) -> GateSettings:
        root = (repo_root or Path.cwd()).resolve()
        rep_dir = (
            reports_dir or (root / os.environ.get("REDTEAM_REPORTS_DIR", "reports"))
        ).resolve()
        raw_mode = (mode or os.environ.get("REDTEAM_MODE", "local")).strip().lower()
        resolved_mode: ExecutionMode = "bedrock" if raw_mode == "bedrock" else "local"
        return cls(
            repo_root=root,
            reports_dir=rep_dir,
            mode=resolved_mode,
            thresholds_path=root / "config" / "thresholds.yaml",
            defences_path=root / "config" / "defences.yaml",
            register_path=root / "config" / "findings_register.json",
            aws_region=os.environ.get("AWS_REGION", "us-east-1"),
            guardrail_id=os.environ.get("BEDROCK_GUARDRAIL_ID", ""),
            guardrail_version=os.environ.get("BEDROCK_GUARDRAIL_VERSION", ""),
        )
