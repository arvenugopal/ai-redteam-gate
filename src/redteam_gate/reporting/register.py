"""Maintains the deduplicated findings register JSON file."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from redteam_gate.models import Finding, utc_now_iso


def load_register(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": "1.0.0", "updated_at": utc_now_iso(), "findings": []}
    return json.loads(path.read_text(encoding="utf-8"))


def update_register(path: Path, new_findings: list[Finding]) -> dict[str, Any]:
    reg = load_register(path)
    existing: dict[str, dict[str, Any]] = {f["fingerprint"]: f for f in reg.get("findings", [])}
    now = utc_now_iso()
    for finding in new_findings:
        if finding.fingerprint in existing:
            existing[finding.fingerprint]["last_seen"] = now
            existing[finding.fingerprint]["evidence"] = finding.evidence
            existing[finding.fingerprint]["status"] = finding.status
        else:
            existing[finding.fingerprint] = finding.model_dump()
    updated = {
        "version": "1.0.0",
        "updated_at": now,
        "findings": sorted(
            existing.values(), key=lambda x: (x["severity"], x["attack_id"], x["target_id"])
        ),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
    return updated
