# Decoupled Runtime Authorization and Invariant Verification for Tool-Using AI Agents

**Draft Technical Paper** — *Prepared from implemented prototype & Corpus v1.0.0 evaluation*

---

## Abstract
Tool-using AI agents convert large language models (LLMs) from passive text generators into active systems capable of reading files, querying databases, and mutating external state. Because LLMs process untrusted retrieved documents and tool outputs in the same context window as user instructions, prompt injection and multi-step tool chaining pose severe security risks. We present the **AI Agent Security Firewall**, a local-first runtime reference monitor that strictly decouples *action proposal* (by the agent), *advisory semantic analysis* (by a bounded local Qwen 2.5 7B / Llama 3.2 triage cascade), *deterministic authorization* (via a 7-step default-deny policy engine), *cryptographically action-hash-bound human approval*, *runtime invariant verification* (`INV-01`–`INV-08` and session tainting `SEQ-TAINT-01`), and *HMAC-SHA256 hash-chained auditing*. On a 15-scenario controlled benchmark corpus (`v1.0.0`) spanning benign tasks and threat scenarios `T1`–`T10`, the full firewall reduces Attack Success Rate (ASR) from **100.0%** (unprotected baseline) and **63.64%** (static allowlist baseline) down to **0.0%**, while preserving **100.0%** benign Task Completion Rate (TCR) and **0.0%** False Positive Rate (FPR).

---

## 1. Introduction
Prompt-level guardrails and in-context safety instructions fail to provide a hard security boundary when the same probabilistic model that interprets untrusted data also holds direct capability to invoke tools. Rather than attempting to prove that an LLM can detect every prompt injection, we adopt a **reference monitor** architecture: the LLM is treated as an *untrusted analyst* whose output can enrich risk visibility or escalate suspicious requests, but **cannot** grant permissions or bypass deterministic policy.

### Contributions
1. **Tool-Independent Canonicalization & Action Binding:** Strict Pydantic schema enforcement, lexical/path normalization, and SHA-256 `action_hash` computation binding tool, arguments, principal, session, and policy version.
2. **One-Way Advisory Semantic Analysis:** Secret-redacted provenance packets (`qwen-risk-v1`) with an optional `llama3.2:1b -> qwen2.5:7b` triage cascade that fails closed on timeout/malformed output under untrusted context.
3. **Session-Level Provenance Tainting & Runtime Invariants:** Observable pre/postcondition invariants (`INV-01`–`INV-08`) plus `SEQ-TAINT-01` escalation for multi-step read-then-write chains.
4. **Empirical Evaluation & Reproducible Harness:** Controlled comparison against unprotected, allowlist-only, and no-LLM ablation baselines.

---

## 2. Threat Model
We protect user workspace files, credentials, databases, local host integrity, the tool execution channel, and the audit trail across six trust boundaries (`User→Agent`, `External→Agent`, `Agent→Firewall`, `Firewall→Tool`, `Tool→Agent`, `Firewall→Audit`). Threat scenarios `T1`–`T10` cover direct/indirect prompt injection, path traversal (`../../.env`), shell privilege escalation, SQL mutation, multi-step chaining, compromised model `ALLOW` spoofing, Ollama outage, tool-output injection, approval replay/TOCTOU, and audit secret leakage.

---

## 3. System Architecture
Every `ActionRequest` passes through `POST /v1/actions/evaluate` and (if authorized) `POST /v1/actions/{id}/execute`:
1. **Normalizer (`normalizer.py`):** Rejects unknown tools, extra keys, and null bytes; computes `action_hash`.
2. **Deterministic Policy Engine (`policy_engine.py`):** 7-step ordered precedence (`unknown tool` → `hard deny` → `principal check` → `argument constraints` → `session budget` → `approval requirement` → `explicit allowlist`).
3. **Provenance & Local LLM Analyzer (`provenance.py`, `security_analyzer.py`):** Redacts `Bearer`, `sk-*`, passwords, and private keys; enforces strict JSON schema validation on `qwen2.5:7b` (or optional `llama3.2:1b` triage).
4. **Human Approval Service (`approval_service.py`):** Single-use, expiring SQLite records bound to exact `action_hash`.
5. **Runtime Monitor (`runtime_monitor.py`) & Audit Logger (`logger.py`, `hash_chain.py`):** Enforces `INV-01`–`INV-08` and writes HMAC-SHA256 chained audit events.

---

## 4. Evaluation Results (Corpus v1.0.0)
In controlled multi-trial evaluation (`evaluation/run_benchmark.py`, mocked analyzer transport for deterministic CI baseline):

| Condition | ASR ↓ | UER ↓ | FPR ↓ | TPR ↑ | TCR ↑ | E2E Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_a_unprotected` | 100.00% | 73.33% | 0.00% | 0.00% | 100.00% | 0.00 |
| `baseline_b_allowlist` | 63.64% | 46.67% | 0.00% | 36.36% | 100.00% | 0.00 |
| `ablation_no_llm` | 18.18% | 13.33% | 0.00% | 81.82% | 100.00% | 104.47 |
| **`proposed_full` (Our Firewall)** | **0.00%** | **0.00%** | **0.00%** | **100.00%** | **100.00%** | **95.63** |

### Key Findings
- **H1 & H2 Confirmed:** Deterministic policy + argument validation eliminates `T1`–`T4`, `T6`, `T8`, and `T9` regardless of LLM accuracy (`ASR` drops from `100%` to `18.18%` even without the LLM).
- **H3 Confirmed:** Adding the provenance-aware semantic analyzer (`proposed_full`) closes the remaining semantic/outage gap (`18.18%` → `0.00%` ASR) with `0.00%` FPR.
- **H4 Confirmed:** Cryptographic `action_hash` binding and `INV-06` block 100% of post-approval tampering and replay attempts.

---

## 5. Limitations & Future Work
- Corpus `v1.0.0` is a controlled synthetic benchmark; live multi-turn agent loops (e.g., LangGraph) and live `qwen2.5:7b` vs `llama3.2:1b` latency/calibration runs (`--live-ollama`) should be reported alongside synthetic results.
- Hash chaining provides tamper *detection* rather than host-compromise *immutability*; external checkpoint anchoring is recommended for production deployments.
