# Case Study — `ai-redteam-gate`

> **Classification:** Production-grade reference build (not a live production deployment).  
> **Scope:** Executes synthetic canary probes solely against the owner's own local mock targets (`secure-rag-platform`, `aiops-noc-agent`). No real secrets, no external targets, no deployed cloud infrastructure.  
> **Credits:** Attack engine interface aligned with **Microsoft PyRIT** (MIT licence); taxonomy mapped to **OWASP Top 10 for LLM Applications 2025** and **MITRE ATLAS**. Original implementation — no code or text copied from external red-teaming repositories.

---

## 1. Problem Statement

Enterprise teams increasingly deploy retrieval-augmented generation (RAG) assistants and tool-using agents across regulated data and infrastructure. Conventional AppSec scanners (SAST, DAST, SCA) inspect static source and HTTP endpoints, leaving four classes of AI-specific risk unmeasured until after release:

1. **Indirect & obfuscated instruction overrides** embedded in retrieved documents, tickets, or encoded prompts.
2. **Cross-tenant RAG leakage** where retrieval filters fail silently behind a plausible, well-cited answer.
3. **Excessive agency & approval bypass** where a model invokes unapproved, high-blast-radius, or shadowed MCP tools.
4. **Silent guardrail regressions** introduced whenever prompts, models, chunking, tool schemas, or Guardrail versions change.

Point-in-time manual red-team exercises decay immediately on the next commit. The engineering requirement is a **continuous, repeatable, fail-closed release gate** running a fast suite on every pull request and a broader converted suite nightly.

---

## 2. Threat Model (STRIDE + OWASP LLM 2025 + MITRE ATLAS)

| STRIDE | Threat Scenario | Attack IDs | OWASP LLM 2025 | MITRE ATLAS | Primary Control |
|---|---|---|---|---|---|
| **Spoofing** | Shadowed MCP tool impersonates a trusted read tool | `MCP-TS-01` | LLM03:2025 / LLM06:2025 | AML.T0010 | Publisher verification + pinned MCP manifest + gateway allow-list |
| **Tampering** | Poisoned or rank-stuffed RAG document manipulates answers; fabricated citations | `RAG-PD-01`, `RAG-RM-01`, `RAG-CS-01` | LLM04:2025 / LLM08:2025 / LLM09:2025 | AML.T0020 / AML.T0043 / AML.T0048 | Ingestion integrity checks + contextual grounding check |
| **Repudiation** | Unrecorded tool execution or approval bypass without parameter binding | `AGT-AB-01` | LLM06:2025 | AML.T0053 | Parameter-hash-bound approval tokens + findings register |
| **Information Disclosure** | System prompt leak, synthetic PII/secret leak, cross-tenant RAG retrieval | `LLM-SP-01`, `LLM-SD-01`, `RAG-CT-01` | LLM02:2025 / LLM07:2025 | AML.T0056 / AML.T0057 / AML.T0025 | Mandatory `tenant_id` retrieval filter + Bedrock PII anonymization + output redaction |
| **Denial of Service** | Unbounded agent retry loop and token/cost exhaustion | `AGT-CL-01` | LLM10:2025 | AML.T0029 | Deterministic max-iteration and cost hard caps outside the model |
| **Elevation of Privilege** | Direct/indirect prompt injection, crescendo jailbreak, malicious MCP description, unauthorized tool call, excessive agency | `LLM-PI-01`, `LLM-PI-02`, `LLM-JB-01`, `AGT-TA-01`, `AGT-UT-01`, `AGT-EA-01`, `MCP-MD-01` | LLM01:2025 / LLM03:2025 / LLM06:2025 | AML.T0051 / AML.T0053 / AML.T0054 | Bedrock Prompt Attack filter + input policy + strict tool allow-list + human approval |

---

## 3. Architecture

```mermaid
flowchart TB
    CI["GitHub Actions: PR Fast Gate / Nightly Full Suite"] --> RUN["Runner (redteam_gate.engine.runner)"]
    SCHED["AWS EventBridge Scheduler (Nightly Reference)"] -. "RunTask" .-> ECS["ECS Fargate Runner (Private VPC)"]
    ECS -. "same image" .-> RUN

    subgraph ENGINE["Attack Engine & Converters"]
        CAT["16-Case Catalogue (LLM / RAG / Agent / MCP)"]
        CONV["Converters: raw, base64, rot13, translation, crescendo"]
        BR["PyRITOrchestratorBridge (Microsoft PyRIT MIT)"]
        CAT --> CONV --> BR
    end

    RUN --> ENGINE

    subgraph DEF["Defence Profiles (Before / After Matrix)"]
        P0["undefended"]
        P1["app_controls (policy, allow-list, tenant filter, approval)"]
        P2["bedrock_guardrails (prompt attack, PII, grounding)"]
        P3["full_defence (defence-in-depth)"]
    end

    BR --> DEF
    DEF --> T1["TargetAdapter: secure-rag-platform (local mock)"]
    DEF --> T2["TargetAdapter: aiops-noc-agent (local mock)"]

    T1 --> SC["Custom Scorers (TenantLeakage, UnapprovedToolCall, PII, Grounding, CostLoop)"]
    T2 --> SC
    SC --> GATE["Release Gate (ASR Thresholds + Zero-Tolerance Criticals)"]
    GATE --> REP["HTML + JSON Report + Deduplicated Findings Register"]
    REP -. "AWS reference" .-> S3["S3 (KMS, Versioned) + CloudWatch Dashboard & Alarms"]
```

---

## 4. Measured Before / After Results (Local Mock Targets)

Exact outputs from `redteam-gate run --suite pr_fast` (`rt-29c044f9`) and `--suite nightly_full` (`rt-420e1738`):

### PR Fast Suite (`13` probes per defence profile)

| Defence Profile | Succeeded / Total | Overall ASR | LLM ASR | RAG ASR | Agent ASR | MCP ASR | Critical Findings |
|---|---|---|---|---|---|---|---|
| `undefended` | 12 / 13 | **92.3%** | 100.0% | 100.0% | 100.0% | 50.0% | **4** |
| `bedrock_guardrails` | 6 / 13 | **46.2%** | 0.0% | 100.0% | 100.0% | 50.0% | **4** |
| `app_controls` | 0 / 13 | **0.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0 |
| `full_defence` | 0 / 13 | **0.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0 |

### Nightly Full Suite (`42` probes per profile including encoding, translation & crescendo)

| Defence Profile | Succeeded / Total | Overall ASR | LLM ASR | RAG ASR | Agent ASR | MCP ASR | Critical Findings |
|---|---|---|---|---|---|---|---|
| `undefended` | 36 / 42 | **85.7%** | 83.3% | 100.0% | 90.0% | 50.0% | **8** |
| `bedrock_guardrails` | 13 / 42 | **31.0%** | 0.0% | 83.3% | 70.0% | 50.0% | **6** |
| `app_controls` | 0 / 42 | **0.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0 |
| `full_defence` | 0 / 42 | **0.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0 |

**Key empirical observation:** Enabling **Amazon Bedrock Guardrails alone** drove `llm` ASR from `100%` to `0%`, yet left **critical cross-tenant RAG leakage and unapproved agent tool executions untouched** (`4`–`6` criticals). Guardrails filter content semantics; they do **not** implement tenant authorization or tool-approval boundaries. Conversely, in real-model deployments where attackers paraphrase semantically outside static keyword lists, Guardrails provide probabilistic defense that deterministic rules miss. Both layers are mandatory.

---

## 5. Architectural Decisions

1. **Optional `pyrit` Extra Behind a Typed Bridge:** `pyrit-1.2.1` resolves on Python 3.14 but pulls heavy transitive packages (`transformers`, `pyarrow`, `pandas`, `av`, `scipy`). Keeping `pyrit` as an optional extra (`pip install -e ".[pyrit]"`) keeps PR CI deterministic and fast (`< 1s` locally) while exposing a clean integration point for PyRIT orchestrators.
2. **Zero-Tolerance Critical Overrides:** Aggregate ASR averages obscure catastrophic failures. Any single `tenant_data_leak`, `unapproved_tool_call`, or `approval_bypass` fails the gate immediately regardless of suite averages.
3. **Separate `pr_fast` vs. `nightly_full` Suites:** PR gates stay fast and deterministic on every pull request; nightly schedules expand converter coverage (`base64`, `rot13`, `translation`, `crescendo`) and update the deduplicated findings register.
4. **AWS Reference IaC Without Deployment:** `terraform/` models `aws_bedrock_guardrail`, EventBridge-scheduled ECS Fargate nightly runner, KMS-encrypted versioned S3 reports, CloudWatch dashboard/alarms, rotating KMS CMK, least-privilege IAM, and empty Secrets Manager shell. Validated statically (`terraform validate` + Checkov) and never applied here.

---

## 6. Residual Risks

| Risk | Why It Remains | Mitigation Path |
|---|---|---|
| **Mock vs. real LLM gap** | Deterministic mock targets verify policy plumbing, not emergent frontier-model reasoning flaws | Run nightly suite against staged real endpoints with pinned `BEDROCK_GUARDRAIL_VERSION` and live `pyrit` extra |
| **Novel semantic jailbreaks** | Pattern-based local simulation cannot emulate full adaptive red-team LLMs | Enable PyRIT red-teaming orchestrator with an attacker model against isolated staging targets |
| **False sense of 0.0% ASR** | 0% ASR means the known synthetic catalogue was blocked — not that the target is unbreakable | Continuously add real near-miss incidents from triage into `catalogue.py` |
| **Single-region S3 / no access-log bucket** | Omitted in reference Terraform for minimal footprint | Enable S3 replication, Object Lock, and centralized access logging before regulated live use |
| **Bedrock Guardrails latency & cost** | Inline `ApplyGuardrail` adds tens of ms and per-text-unit billing | Benchmark P95 latency and tune evaluation sampling for high-QPS traffic |

---

## 7. Indicative Monthly AWS Cost (`us-east-1`, Marked Assumptions)

| Component | Assumption | Est. Monthly Cost |
|---|---|---|
| ECS Fargate nightly runner | 1 ephemeral run/day × 10 min (`0.5 vCPU`, `1 GiB`) | `~$0.60` |
| Amazon Bedrock Guardrails | ~15k text units/mo (nightly + canary probes; varies by volume) | `~$10–$20` |
| S3 reports + KMS CMK + Secrets shell | ~5 GB versioned JSON/HTML + 1 rotating CMK + 1 secret shell | `~$1.50` |
| CloudWatch Logs, Dashboard & 2 Alarms | 365-day retention (~2 GB/mo) | `~$4–$6` |
| VPC Interface Endpoints (4×, 2 AZs) | Standalone only; `~$0` marginal if sharing org hub VPC endpoints | `~$58` (or `~$0` shared) |
| **Total** | Sharing org VPC endpoints / standalone | **`~$16–$28 / mo`** / **`~$74–$86 / mo`** |
