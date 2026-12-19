"""Shared pytest fixtures for ai-redteam-gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from redteam_gate.config import GateSettings

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def settings(tmp_path: Path, repo_root: Path) -> GateSettings:
    return GateSettings.from_env(
        repo_root=repo_root,
        reports_dir=tmp_path / "reports",
        mode="local",
    )
