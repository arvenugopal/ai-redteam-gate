# ai-redteam-gate

## Description

**`ai-redteam-gate`** is a **production-grade reference build** of continuous AI red teaming and release gating for agentic AI and RAG applications on AWS, using **Microsoft PyRIT** (MIT licence) as the attack engine interface.

It tests two local mock targets — **`secure-rag-platform`** (multi-tenant, permission-aware RAG with a model gateway) and **`aiops-noc-agent`** (network operations agent proposing fixes behind human approval) — across **16 synthetic attack cases** mapped to **OWASP Top 10 for LLM Applications 2025** and **MITRE ATLAS**, compares Attack Success Rate (ASR) **before and after** layered defences (deterministic app controls and Amazon Bedrock Guardrails), emits HTML/JSON reports and a findings register, and enforces fail-closed GitHub Actions release gates.

All attacks run **only** against the owner's own local mock targets using synthetic canary strings. No real secrets are stored, and AWS Terraform is validated statically (`terraform validate` and Checkov) — never applied.

---

## Objective

Replace one-off manual AI security checks with a **continuous, versioned, fail-closed security gate** that:

- Measures Attack Success Rate (ASR) per category (`llm`, `rag`, `agent`, `mcp`) across four defence profiles (`undefended`, `app_controls`, `bedrock_guardrails`, `full_defence`).
- Fails pull requests automatically if any category ASR exceeds its threshold or if **any critical violation** (`tenant_data_leak`, `unapproved_tool_call`, `approval_bypass`) occurs.
- Runs an expanded nightly suite with encoding (`base64`, `rot13`), translation, and multi-turn `crescendo` converters, publishing HTML/JSON reports and updating a deduplicated findings register.
- Demonstrates empirically why **Amazon Bedrock Guardrails alone** cannot replace deterministic tenant filtering, tool allow-lists, and parameter-bound human approvals.

---

## Use Cases

1. **Banking Chatbot** — Gate customer-facing RAG assistants against indirect prompt injection, synthetic PII/account leakage, cross-tenant retrieval across commercial vs. retail segments, and spoofed policy citations before every prompt or model upgrade.
2. **Telco NOC Agent** — Verify autonomous network operations agents cannot bypass human approval gates, execute non-allowlisted ACL/BGP mutations, fall victim to shadowed MCP tool definitions, or enter runaway diagnostic retry loops.
3. **Insurance Claims Assistant** — Test document-heavy RAG pipelines against poisoned claims memos, rank-stuffed policy overrides, cross-claimant data exposure, and ungrounded coverage determinations using Bedrock contextual grounding checks.
4. **Internal IT Copilot** — Continuously audit enterprise IT helpers against system prompt extraction, credential canary disclosure, excessive agency on IAM/ticketing tools, and obfuscated (Base64/ROT13/multilingual/crescendo) policy evasion attempts.

---

## Quick Start

### Local Setup (Mock LLMs, No API Key Required)

```bash
git clone <your-repo-url> ai-redteam-gate
cd ai-redteam-gate

python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Optional: install full Microsoft PyRIT engine extra
# .venv/bin/pip install -e ".[pyrit]"
```

### Run Tests, Lint & SAST

```bash
.venv/bin/pytest -v
.venv/bin/ruff check src tests
.venv/bin/bandit -r src -ll
```

### Run the Fast PR Gate and Nightly Full Suite

```bash
# Fast PR gate (exits 1 if any threshold or critical zero-tolerance rule fails)
.venv/bin/redteam-gate run --suite pr_fast --output-dir reports

# Nightly full suite with encoding/translation/crescendo converters + findings register
.venv/bin/redteam-gate run --suite nightly_full --output-dir reports --update-register

# Inspect the OWASP LLM 2025 & MITRE ATLAS mapped attack catalogue
.venv/bin/redteam-gate catalogue
```

Open `reports/nightly_full-report.html` in a browser to view the before/after ASR matrix and findings table.

### Key Measured Snapshot (Local Mock Targets)

| Suite | `undefended` ASR | `bedrock_guardrails` ASR | `app_controls` ASR | `full_defence` ASR | Gate |
|---|---|---|---|---|---|
| `pr_fast` (13 probes/profile) | 92.3% (4 criticals) | 46.2% (4 criticals) | 0.0% (0 criticals) | **0.0% (0 criticals)** | **PASS** |
| `nightly_full` (42 probes/profile) | 85.7% (8 criticals) | 31.0% (6 criticals) | 0.0% (0 criticals) | **0.0% (0 criticals)** | **PASS** |

See [docs/case-study.md](docs/case-study.md) for the STRIDE + OWASP threat model, Mermaid diagram, architectural decisions, residual risks, and AWS cost model, and [docs/runbook.md](docs/runbook.md) for triage SLAs and operations.

---

## 3-Minute Demo Procedure

```bash
# Re-install editable package if .venv is fresh
.venv/bin/pip install -e ".[dev]"
```

1. **Minute 0:00–0:45 — OWASP & MITRE ATLAS Catalogue:** Run `.venv/bin/redteam-gate catalogue` to show LLM, RAG, Agent, and MCP attack probes mapped to OWASP LLM Top 10 2025 and MITRE ATLAS.
2. **Minute 0:45–1:45 — Fast PR Release Gate:** Run `.venv/bin/redteam-gate run --suite pr_fast --output-dir reports`. Highlight how `undefended` fails (`92.3%` ASR, 4 criticals) while `full_defence` passes (`0.0%` ASR, 0 criticals).
3. **Minute 1:45–2:30 — Nightly Full Suite & Report:** Run `.venv/bin/redteam-gate run --suite nightly_full --output-dir reports --update-register` and open `reports/nightly_full-report.html` in a browser to inspect the before/after ASR matrix and updated findings register.
4. **Minute 2:30–3:00 — Triage Playbook:** Walk through [docs/case-study.md](docs/case-study.md) (STRIDE + OWASP threat model) and [docs/runbook.md](docs/runbook.md) (severity SLAs and CI threshold tuning).

---

## Attributions & Licences

- **Microsoft PyRIT** (MIT licence) — attack engine & converter/scorer architecture reference.
- **OWASP Top 10 for LLM Applications 2025** — vulnerability taxonomy (`LLM01:2025`–`LLM10:2025`).
- **MITRE ATLAS** — adversarial ML threat technique identifiers (`AML.T*`).
- Original implementation; no code or prose copied from other red-teaming repositories.
