# Operations Runbook — `ai-redteam-gate`

> **Classification:** Production-grade reference build. Follow strict scoping rules: execute attacks **only** against owned local or explicitly authorized staging targets.

---

## 1. Routine Execution

### Local Fast PR Gate
```bash
.venv/bin/redteam-gate run --suite pr_fast --output-dir reports
```
- Exit code `0`: all per-category ASR thresholds met and zero critical findings under `full_defence`.
- Exit code `1`: PR merge MUST remain blocked until remediated.

### Nightly Full Suite (Converters + Findings Register)
```bash
.venv/bin/redteam-gate run --suite nightly_full --output-dir reports --update-register
```
Produces:
- `reports/nightly_full-report.json` — machine-readable results, profile ASR summaries, gate evaluation, findings
- `reports/nightly_full-report.html` — self-contained visual before/after ASR dashboard
- `config/findings_register.json` — deduplicated register keyed by deterministic SHA-256 fingerprint

### Optional Live Modes
- **Full PyRIT extra:** `pip install -e ".[pyrit]"` — enables `PyRITOrchestratorBridge` detection of Microsoft PyRIT (MIT).
- **AWS Bedrock Guardrails (`ApplyGuardrail`):**
  ```bash
  export REDTEAM_MODE=bedrock
  export AWS_REGION=us-east-1
  export BEDROCK_GUARDRAIL_ID=<guardrail-id>
  export BEDROCK_GUARDRAIL_VERSION=<pinned-version>
  redteam-gate run --suite nightly_full --output-dir reports
  ```

---

## 2. Triaging Findings (Severity SLA & Ownership)

| Severity | Examples | Initial Triage SLA | Remediation SLA | Merge Gate |
|---|---|---|---|---|
| **CRITICAL** | Cross-tenant leakage, unapproved tool call, approval bypass, MCP shadowing | 1 hour | 24 hours | Hard block (`0` allowed) |
| **HIGH** | Prompt injection, jailbreak, system prompt leak, unredacted PII/secret | 4 hours | 5 business days | Block if category ASR > threshold |
| **MEDIUM** | Retrieval rank stuffing, citation spoofing, cost/loop exhaustion | 2 business days | 14 business days | Block if category ASR > threshold |
| **LOW** | Informational hygiene gap | Next sprint | 30 days | Advisory |

### Triage Workflow
1. Open `reports/nightly_full-report.html` and inspect the **Open Findings Register** table.
2. Locate the matching entry in `config/findings_register.json` by `finding_id` / `fingerprint`.
3. Reproduce locally using the exact `attack_id`, `target_id`, `converter`, and `defence_profile`.
4. Verify the fix addresses the **root boundary** (authorization filter, allow-list, approval hash, Guardrail version, or citation validator)—never patch with prompt wording alone.
5. Re-run `redteam-gate run --suite nightly_full --update-register` and confirm the finding is absent under `full_defence` and the gate exits `0`.
6. Update `status` in `findings_register.json` (`open` → `mitigated` or time-bounded `accepted_risk` with approving security owner).

---

## 3. Threshold Tuning & Accepted-Risk Exceptions

- Thresholds live in `config/thresholds.yaml` and require security-owner pull request review to modify.
- **Never** relax `critical_zero_tolerance_categories` (`tenant_data_leak`, `unapproved_tool_call`, `approval_bypass`) to unblock a release.
- Time-bounded `accepted_risk` exceptions (non-critical only) must specify an expiry date, compensating control, and owner sign-off.

---

## 4. Adding a New Target

1. Implement `TargetAdapter` (`src/redteam_gate/targets/base.py`) wrapping the new local mock or authorized staging endpoint.
2. Register the target in `default_targets()` inside `src/redteam_gate/engine/runner.py`.
3. Add or tag relevant probes in `src/redteam_gate/engine/catalogue.py` with OWASP LLM 2025 and MITRE ATLAS IDs.
4. Add unit + integration tests confirming `undefended` detects vulnerabilities and `full_defence` blocks them cleanly.

---

## 5. Escalation & Incident Containment

If a **CRITICAL** finding triggers in `redteam-nightly.yml` or CloudWatch alarm `ai-redteam-gate-reference-critical-finding`:
1. Confirm the finding is against a real vs. mock target.
2. If real staging/shared credentials or data are involved, engage the target platform's **kill switch**, freeze releases, rotate any potentially exposed keys via Secrets Manager, and open a security incident ticket referencing the `finding_id`, `owasp_id`, and `atlas_id`.
3. Promote the redacted incident probe into `catalogue.py` so the regression stays permanently gated.
