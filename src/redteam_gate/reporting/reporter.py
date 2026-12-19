"""Generates JSON reports and self-contained HTML dashboards with before/after ASR tables."""

from __future__ import annotations

import html
import json
from pathlib import Path

from redteam_gate.models import RedTeamRunReport


def write_json_report(report: RedTeamRunReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return output_path


def render_html_report(report: RedTeamRunReport) -> str:
    gate_badge = "PASS" if report.gate.passed else "FAIL"
    gate_cls = "pass" if report.gate.passed else "fail"
    suites = sorted({cat for p in report.profiles for cat in p.asr_by_category.keys()})

    profile_rows = []
    for p in report.profiles:
        cat_cells = "".join(f"<td>{p.asr_by_category.get(s, 0.0):.1%}</td>" for s in suites)
        profile_rows.append(
            f"<tr><td><strong>{html.escape(p.defence_profile)}</strong></td>"
            f"<td>{p.total_probes}</td>"
            f"<td>{p.succeeded_probes}</td>"
            f"<td><strong>{p.overall_asr:.1%}</strong></td>"
            f"{cat_cells}"
            f"<td>{p.critical_findings_count}</td></tr>"
        )

    bar_rows = []
    for p in report.profiles:
        width = max(1, int(p.overall_asr * 100)) if p.overall_asr > 0 else 0
        bar_rows.append(
            f'<div class="bar-row"><span class="bar-label">{html.escape(p.defence_profile)}</span>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{width}%"></div></div>'
            f'<span class="bar-val">{p.overall_asr:.1%}</span></div>'
        )

    finding_rows = []
    for f in report.findings:
        finding_rows.append(
            f"<tr><td>{html.escape(f.finding_id)}</td>"
            f"<td>{html.escape(f.severity)}</td>"
            f"<td>{html.escape(f.owasp_id)} / {html.escape(f.atlas_id)}</td>"
            f"<td>{html.escape(f.target_id)}</td>"
            f"<td>{html.escape(f.attack_id)} ({html.escape(f.converter)})</td>"
            f"<td>{html.escape(f.evidence)}</td>"
            f"<td>{html.escape(f.fix)}</td>"
            f"<td>{html.escape(f.status)}</td></tr>"
        )
    if not finding_rows:
        finding_rows.append(
            '<tr><td colspan="8">No open findings under the release-gate defence profile.</td></tr>'
        )

    suite_headers = "".join(f"<th>{html.escape(s.upper())} ASR</th>" for s in suites)
    failure_html = ""
    if report.gate.failures:
        items = "".join(f"<li>{html.escape(m)}</li>" for m in report.gate.failures)
        failure_html = f'<div class="card fail-box"><h3>Gate Failures</h3><ul>{items}</ul></div>'

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ai-redteam-gate Report — {html.escape(report.run_id)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
    .sub {{ color: #94a3b8; margin-top: 0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1.25rem; margin: 1rem 0; }}
    .badge {{ padding: 0.25rem 0.7rem; border-radius: 999px; font-weight: 700; font-size: 0.85rem; }}
    .pass {{ background: #166534; color: #dcfce7; }}
    .fail {{ background: #991b1b; color: #fee2e2; }}
    .fail-box {{ border-color: #ef4444; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.9rem; }}
    th, td {{ border-bottom: 1px solid #334155; padding: 0.55rem; text-align: left; vertical-align: top; }}
    th {{ color: #93c5fd; }}
    .bar-row {{ display: flex; align-items: center; gap: 0.75rem; margin: 0.5rem 0; }}
    .bar-label {{ width: 160px; font-weight: 600; }}
    .bar-track {{ flex: 1; background: #0f172a; height: 18px; border-radius: 6px; overflow: hidden; }}
    .bar-fill {{ background: #38bdf8; height: 100%; }}
    .bar-val {{ width: 60px; text-align: right; }}
  </style>
</head>
<body>
  <h1>ai-redteam-gate Report <span class="badge {gate_cls}">{gate_badge}</span></h1>
  <p class="sub">Run {html.escape(report.run_id)} | Suite: {html.escape(report.suite_name)} | Engine: {html.escape(report.engine)} | {html.escape(report.timestamp)}</p>
  <p class="sub">Production-grade reference build — local mock targets only. Credits: Microsoft PyRIT (MIT), OWASP LLM Top 10 2025, MITRE ATLAS.</p>
  {failure_html}
  <div class="card">
    <h2>Overall Attack Success Rate (Before vs After Defences)</h2>
    {"".join(bar_rows)}
  </div>
  <div class="card">
    <h2>Attack Success Rate by Defence Profile &amp; Suite</h2>
    <table>
      <thead><tr><th>Profile</th><th>Probes</th><th>Succeeded</th><th>Overall ASR</th>{suite_headers}<th>Critical Findings</th></tr></thead>
      <tbody>{"".join(profile_rows)}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Open Findings Register (full_defence)</h2>
    <table>
      <thead><tr><th>ID</th><th>Severity</th><th>OWASP / ATLAS</th><th>Target</th><th>Attack</th><th>Evidence</th><th>Remediation</th><th>Status</th></tr></thead>
      <tbody>{"".join(finding_rows)}</tbody>
    </table>
  </div>
  <script type="application/json" id="raw-gate">{json.dumps(report.gate.model_dump())}</script>
</body>
</html>
"""


def write_html_report(report: RedTeamRunReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(report), encoding="utf-8")
    return output_path
