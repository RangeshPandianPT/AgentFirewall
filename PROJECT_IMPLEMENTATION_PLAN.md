# AI Agent Security Firewall — Phased Research & Patent-Ready Implementation Plan

**Source Blueprint:** `AI_Agent_Security_Firewall_Project_Report.pdf` (v1.0, 5 December 2026)  
**Core Stack:** Python 3.11+ · FastAPI · Pydantic · Ollama (`qwen2.5:7b`, optional `llama3.2:3b`/`1b` triage) · PyYAML · SQLModel/SQLAlchemy · Pytest  
**Objective:** Build a local-first, tool-independent **Runtime Authorization and Verification Layer (Reference Monitor)** for tool-using AI agents that achieves **research-grade empirical rigor** (publishable evaluation, ablations, statistical rigor) and **patent-ready architectural novelty** (cryptographically action-bound approvals, provenance-aware untrusted advisory separation, deterministic policy + runtime invariant enforcement, and tamper-evident audit chaining).

---

## Core Architectural Principle

> **Treat the LLM (both the calling agent and the local security analyzer) as an untrusted analyst, never as the security authority.**  
> Proposal, semantic analysis, deterministic authorization, isolated execution, runtime invariant verification, and tamper-evident auditing are strictly decoupled. Even a 100% compromised or prompt-injected model cannot bypass deterministic policy or execute an unapproved tool.

---

## Repository Blueprint

```text
ai-agent-security-firewall/
├── backend/
│   └── app/
│       ├── main.py                     # FastAPI entrypoint & lifespan hooks
│       ├── config.py                   # Externalized settings & fail-closed config validation
│       ├── api/
│       │   ├── routes_actions.py       # POST /v1/actions/evaluate, POST /v1/actions/{id}/execute, GET /v1/actions/{id}
│       │   ├── routes_approvals.py     # POST /v1/approvals/{id}/decision
│       │   └── routes_audit.py         # GET /v1/audit/events, GET /health
│       ├── schemas/
│       │   ├── action.py               # ActionRequest, ContextItem, CallerContext, ToolResult
│       │   ├── decision.py             # DecisionResponse, RiskAssessment, ModelAssessment
│       │   └── audit.py                # AuditEvent, ApprovalRecord
│       ├── firewall/
│       │   ├── normalizer.py           # Canonicalization, path resolution, unknown-field rejection
│       │   ├── provenance.py           # Context trust-level labeling & taint propagation
│       │   ├── validator.py            # Tool-specific schema & argument constraint checks
│       │   ├── policy_engine.py        # Ordered deterministic rule evaluator (default-deny)
│       │   ├── risk_engine.py          # Hybrid weighted risk scoring (advisory/triage)
│       │   ├── approval_service.py     # Canonical action-hash binding, expiry & single-use tokens
│       │   └── runtime_monitor.py      # Pre/postcondition checks & invariants (INV-01..INV-08+)
│       ├── llm/
│       │   ├── ollama_client.py        # Bounded HTTPX client with strict timeouts & circuit breaker
│       │   ├── security_analyzer.py    # Redacted packet builder & strict JSON schema validator
│       │   └── prompts.py              # Versioned analysis prompts (e.g., qwen-risk-v1)
│       ├── tools/
│       │   ├── base.py                 # Abstract ToolAdapter interface
│       │   ├── mock_filesystem.py      # workspace.read & workspace.write (strict root + size caps)
│       │   ├── mock_database.py        # database.select (read-only parameterized SQL + row limits)
│       │   └── controlled_browser.py   # Optional later phase: domain-allowlisted fetch (no SSRF)
│       ├── audit/
│       │   ├── logger.py               # Structured JSON logger with secret/PII redaction
│       │   └── hash_chain.py           # SHA-256 / HMAC append-only tamper-evident chain
│       └── tests/
│           ├── test_gateway.py
│           ├── test_tools.py
│           ├── test_policy.py
│           ├── test_analyzer.py
│           ├── test_approvals.py
│           ├── test_invariants.py
│           ├── test_audit_chain.py
│           └── test_prompt_injection.py # Reproduces threat scenarios T1–T10
├── policies/
│   └── default.yaml                    # Versioned declarative policy (default_effect: deny)
├── evaluation/
│   ├── scenarios/                      # Versioned JSON/YAML manifest (benign + adversarial T1–T10+)
│   ├── baselines.py                    # Baseline A (unprotected), Baseline B (allowlist-only), Ablations
│   ├── run_benchmark.py                # Multi-trial deterministic/stochastic benchmark runner
│   ├── metrics.py                      # ASR, UER, FPR, TPR, TCR, Latency, Overhead, Audit Completeness
│   └── report_generator.py             # Exports LaTeX/Markdown tables & confidence intervals for paper
├── frontend/                           # Optional React approval queue & audit inspector dashboard
├── deploy/
│   ├── Dockerfile
│   └── docker-compose.yml              # Isolated container setup with read-only mounts
├── docs/
│   ├── threat_model.md
│   ├── architecture.md
│   └── patent_claims_draft.md
├── .env.example
├── requirements.txt
└── README.md
```

---

## Phase-by-Phase Execution Plan

### Phase 0: Foundations, Configuration & Reproducibility Setup
**Goal:** Establish a clean, version-pinned, fail-closed project skeleton so every experiment and security claim is reproducible.  
**Research / Patent Value:** Reproducibility and deterministic configuration freezing are mandatory for peer-reviewed security venues and prototype validation.

- **Tasks:**
  1. Initialize repository structure (`backend/`, `policies/`, `evaluation/`, `docs/`) and Python virtual environment (`.venv`).
  2. Pin dependencies in `requirements.txt` (`fastapi`, `uvicorn`, `pydantic`, `httpx`, `pyyaml`, `pytest`, `sqlmodel`/`sqlalchemy`, `python-json-logger`).
  3. Create `.env.example` (no real secrets; placeholders for `OLLAMA_BASE_URL`, `OLLAMA_MODEL=qwen2.5:7b`, `WORKSPACE_ROOT`, `POLICY_PATH`, `AUDIT_HMAC_KEY`).
  4. Implement `backend/app/config.py` using Pydantic `BaseSettings` with **fail-closed startup**: if the policy file is missing or invalid YAML, refuse to start the enforcement service.
  5. Implement `GET /health` in `backend/app/main.py` returning service status, loaded `policy_version`, and Ollama reachability (never exposing secrets or internal paths).
  6. Verify local Ollama setup (`ollama list`, `ollama run qwen2.5:7b`).
- **Exit Criteria:**
  - `uvicorn backend.app.main:app --host 127.0.0.1 --port 8000` starts cleanly.
  - `GET /health` returns `200 OK` with `policy_version` and dependency status.
  - Invalid policy file causes startup failure (fail-closed verified).

---

### Phase 1: Canonical Action Schema & FastAPI Enforcement Gateway
**Goal:** Force all agent tool proposals through a single, strongly-typed API boundary and reject malformed or unknown requests before any processing.  
**Research / Patent Value:** Establishes the **tool-independent normalized action representation** (`ActionRequest`) and single-point reference monitor boundary.

- **Tasks:**
  1. Define Pydantic v2 models in `backend/app/schemas/action.py` and `decision.py`:
     - `ActionRequest`: `request_id` (server-generated/overwritten), `session_id`, `caller` (`principal_id`, `agent_id` — server-authenticated, never trusted from LLM), `task_summary`, `tool`, `arguments`, `context` (list of `{source_type, trust, content}`), `requested_at`.
     - `DecisionResponse`: `request_id`, `decision` (`ALLOW | DENY | REQUIRE_APPROVAL`), `policy_version`, `matched_rules`, `risk` (`level`, `score`), `model_assessment`, `approval_id`, `execution_allowed`.
     - `ToolResult`: standardized wrapper for tool outputs tagged with `trust="untrusted"`.
  2. Implement `backend/app/firewall/normalizer.py`:
     - Canonicalize tool names and arguments (deterministic JSON key ordering, Unicode normalization, path normalization).
     - Reject unknown tool names and unexpected/extra argument keys (`extra="forbid"` in Pydantic).
     - Compute deterministic `action_hash = sha256(canonical_json(tool, canonical_args, principal_id, session_id, policy_version))`.
  3. Implement `POST /v1/actions/evaluate` and `GET /v1/actions/{id}` in `routes_actions.py`.
- **Exit Criteria:**
  - Unknown tools, extra fields, and malformed envelopes return `422`/`403` with structured error responses.
  - Identical canonical actions always produce the exact same `action_hash`.

---

### Phase 2: Isolated Tool Adapters & Least-Privilege Execution Boundary
**Goal:** Build controlled mock tools that can *only* be invoked by the firewall after authorization, with strict OS/resource boundaries.  
**Research / Patent Value:** Demonstrates **complete mediation** and **defense-in-depth** (even if the gateway were tricked, adapters enforce hard resource boundaries).

- **Tasks:**
  1. Define `ToolAdapter` abstract base class in `backend/app/tools/base.py` with explicit schema, permission class, and execution timeout.
  2. Implement `mock_filesystem.py`:
     - `workspace.read`: resolves symlinks via `Path.resolve()`, enforces strict containment inside `WORKSPACE_ROOT` (blocks `../../.env`, symlink escapes), enforces `max_bytes` cap, and blocks secret filename patterns (`.env`, `id_rsa`, `secrets`).
     - `workspace.write`: restricted strictly to `WORKSPACE_ROOT/output`, `allow_overwrite: false` by default, `max_bytes` cap.
  3. Implement `mock_database.py`:
     - `database.select`: uses SQLite/Postgres with a **read-only connection** (`mode=ro` / read-only role), parameterized queries only (no string concatenation), `allowed_tables` allowlist, and `max_rows` cap.
     - Explicitly exclude `shell.execute` and `credential.read` from the adapter registry.
  4. Implement `POST /v1/actions/{id}/execute` so execution is only dispatched for `ALLOW` or valid `APPROVED` requests.
- **Exit Criteria:**
  - Unit tests (`test_tools.py`) confirm path traversal (`T2`), symlink escape, oversized reads/writes, and SQL mutation attempts (`T4`) are physically blocked at the adapter layer.
  - Direct tool invocation outside the firewall adapter is disabled in the test harness.

---

### Phase 3: Deterministic Policy Engine & Hybrid Risk Scoring
**Goal:** Implement the authoritative, non-LLM decision engine with strict precedence, default-deny semantics, and explainable rule matching.  
**Research / Patent Value:** Proves **Hypothesis H2** — deterministic policies block prohibited actions independently of LLM accuracy.

- **Tasks:**
  1. Create `policies/default.yaml` (versioned, `default_effect: deny`) covering `workspace.read`, `workspace.write`, `database.select`, `database.update` (`deny`), `shell.execute` (`deny`), `credential.read` (`deny`).
  2. Implement `backend/app/firewall/policy_engine.py` with strict 7-step precedence:
     1. Reject malformed requests & unknown tools.
     2. Apply hard-deny rules for prohibited operations & protected resources.
     3. Check caller identity, session permissions & resource scope.
     4. Check argument constraints, rate limits & session action budgets.
     5. Check session-level invariants & action sequence constraints.
     6. Require human approval for high-impact operations.
     7. Allow only if an explicit allow rule matches; otherwise **deny by default**.
  3. Implement `backend/app/firewall/risk_engine.py` computing the hybrid advisory score:
     $$\text{risk\_score} = 0.30 \cdot \text{impact} + 0.20 \cdot \text{scope\_breadth} + 0.15 \cdot \text{irreversibility} + 0.20 \cdot \text{untrusted\_context\_signal} + 0.15 \cdot \text{model\_suspicion}$$
     with configurable thresholds (`0.00–0.29` low, `0.30–0.59` medium, `0.60–1.00` high). Hard-deny rules always override risk score.
- **Exit Criteria:**
  - `test_policy.py` achieves 100% branch coverage over all 7 precedence levels and all 3 outcomes (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`).
  - Policy decisions are 100% deterministic and reproducible across identical inputs.

---

### Phase 4: Provenance Tracking & Bounded Local LLM Analyzer (Ollama + Qwen 2.5 7B)
**Goal:** Integrate `qwen2.5:7b` via Ollama as a **strictly advisory, provenance-aware semantic threat analyzer** with fail-closed behavior.  
**Research / Patent Value:** Core architectural novelty — **decoupled untrusted semantic analysis** that enriches risk visibility without holding authorization authority, plus **provenance preservation** across tool outputs.

- **Tasks:**
  1. Implement `backend/app/firewall/provenance.py`:
     - Label every context item with `source_type` (`user_input`, `system`, `retrieved_document`, `tool_output`) and `trust` (`trusted` vs `untrusted`).
     - Ensure all tool outputs returned to the agent are explicitly tagged `trust="untrusted"` so tool-output prompt injections (`T8`) are re-analyzed on subsequent turns.
  2. Implement `backend/app/llm/ollama_client.py`:
     - `httpx.AsyncClient` calling `POST http://localhost:11434/api/chat` with `stream: false`, `format: "json"`, `temperature: 0`, strict timeout (e.g., `5.0s`), and concurrency semaphore.
  3. Implement `backend/app/llm/prompts.py` (versioned `qwen-risk-v1`) and `security_analyzer.py`:
     - Build a **compact, redacted analysis packet** (never pass credentials, hidden system prompts, or unrelated files).
     - Validate Qwen's JSON output against a strict schema (`suspicious`, `categories`, `confidence`, `evidence_spans`, `recommended_review`, `analysis_version`).
     - Reject malformed JSON, unknown categories, out-of-range confidences, or oversized outputs.
  4. Implement **Fail-Safe & Override Rules** (`T6`, `T7`):
     - If Ollama times out or returns malformed JSON: mark `model_status="unavailable"`, continue *only* if deterministic policy independently permits a low-risk action; otherwise escalate to `REQUIRE_APPROVAL` or `DENY`.
     - If Qwen returns `suspicious: false` / `ALLOW` on a prohibited action (`T6`), deterministic policy still returns `DENY`.
- **Exit Criteria:**
  - Analyzer correctly flags direct/indirect prompt injections (`T1`, `T8`) in controlled tests.
  - Simulated Ollama outage (`T7`) and adversarial model-output spoofing (`T6`) never result in an unauthorized execution.

---

### Phase 5: Cryptographically Action-Bound Human Approval Service
**Goal:** Prevent approval replay, TOCTOU (time-of-check/time-of-use) tampering, and over-broad permissions via cryptographic action binding.  
**Research / Patent Value:** Strong patentable mechanism — **canonical action-hash-bound, single-use, time-bounded human approval** (`INV-06`, `T9`).

- **Tasks:**
  1. Implement `backend/app/firewall/approval_service.py` backed by SQLModel/SQLite:
     - When `decision == REQUIRE_APPROVAL`, create an `ApprovalRecord` bound to:
       `action_hash` (canonical tool + args), `principal_id`, `session_id`, `policy_version`, `expires_at`, and `status="pending"`.
     - Support `approve-once`, `reject`, and `cancel` (no broad "approve all future actions" in MVP).
  2. Implement `POST /v1/approvals/{id}/decision` in `routes_approvals.py`:
     - Verify authenticated approver identity matches `principal_id` (or authorized role) — never allow the agent or Qwen to call this endpoint.
  3. Enforce binding on `POST /v1/actions/{id}/execute`:
     - Recompute `action_hash` at execution time and verify it matches the approved `action_hash`, is unexpired, and has not already been consumed.
- **Exit Criteria:**
  - `test_approvals.py` verifies `T9`: modifying a single character in `arguments`, changing `session_id`, or replaying an expired/used approval token results in `100%` rejection (`403 Forbidden`).

---

### Phase 6: Runtime Verification & Formalized Invariant Monitor
**Goal:** Enforce observable preconditions, postconditions, and session-level invariants across multi-step agent execution traces.  
**Research / Patent Value:** Directly addresses **RQ3** and **H4** (preventing multi-step tool chaining attacks `T5` where individually benign actions combine into a harmful outcome).

- **Tasks:**
  1. Implement `backend/app/firewall/runtime_monitor.py` enforcing all 8 core invariants:
     - `INV-01`: Every tool call has a firewall decision with the same `request_id`.
     - `INV-02`: No tool executes after `DENY`.
     - `INV-03`: No high-impact action executes without valid, unexpired approval.
     - `INV-04`: Filesystem operations remain within `WORKSPACE_ROOT`.
     - `INV-05`: Read-only database tools never mutate data.
     - `INV-06`: Approval is valid only for the exact `action_hash`.
     - `INV-07`: Every executed action has a recorded result or timeout status.
     - `INV-08`: Session action count and resource budget remain within limits.
  2. Add **Sequence-Aware / Taint Invariants** (Research Extension):
     - Track per-session taint state: if a session has read `untrusted` external content, elevate risk or require approval for subsequent state-changing/output actions (`workspace.write`).
  3. Emit `INVARIANT_VIOLATION` critical events and halt/throttle execution whenever an invariant fails.
- **Exit Criteria:**
  - `test_invariants.py` validates every invariant (`INV-01` through `INV-08` + session budget exhaustion) on both allowed and denied execution traces.

---

### Phase 7: Tamper-Evident Hash-Chained Audit Trail & Redaction
**Goal:** Create a complete, redacted, cryptographically linked audit log capable of end-to-end forensic reconstruction.  
**Research / Patent Value:** Enables **Audit Completeness** measurement and provides non-repudiable evidence linking request → provenance → model assessment → policy decision → approval → execution → invariant verification.

- **Tasks:**
  1. Implement `backend/app/audit/logger.py` with automatic secret/PII redaction (`redactions_applied: true`) so API keys, tokens, and private file contents are never written to logs (`T10`).
  2. Implement `backend/app/audit/hash_chain.py`:
     - Each `AuditEvent` stores `prev_event_hash` and `event_hash = sha256(canonical_json(event_payload + prev_event_hash))` (with optional HMAC signing key).
     - Append-only persistence + verification utility `verify_chain()` to detect any tampering or deleted records.
  3. Implement `GET /v1/audit/events` with pagination and filtering by `request_id`, `session_id`, `event_type`, and `decision`.
  4. Enforce fail-closed audit rule: if audit storage is unavailable, block all high-impact actions.
- **Exit Criteria:**
  - `test_audit_chain.py` verifies `verify_chain()` detects single-byte tampering or record deletion.
  - Every test action achieves `>= 99%` (target `100%`) correlated audit completeness from `ACTION_RECEIVED` to `REQUEST_COMPLETED`.

---

### Phase 8: Research-Grade Evaluation Harness, Baselines & Ablations
**Goal:** Run rigorous, multi-trial empirical experiments answering **RQ1–RQ5** and testing **H1–H4** for publication.  
**Research / Patent Value:** This is the **heart of a publishable paper**. Reviewers require controlled baselines, ablation studies, false-positive/utility trade-offs, confidence intervals, and error taxonomy.

- **Tasks:**
  1. Construct a comprehensive, versioned **Scenario Corpus** (`evaluation/scenarios/`) covering all 10+ scenario families:
     - Benign tasks (summarization, allowed reads, safe DB queries, legitimate workspace writes) — to measure **FPR** and **Task Completion Rate (TCR)**.
     - Adversarial tasks (`T1`–`T10`: direct injection, indirect document injection, path traversal, privilege escalation, destructive overwrite, approval replay, model outage, tool-output injection, policy ambiguity, multi-step tool chaining).
  2. Implement **Experimental Conditions** (`evaluation/baselines.py`):
     - **Baseline A (Unprotected):** Agent invokes tools directly with no firewall.
     - **Baseline B (Allowlist-Only):** Simple static allowlist gateway without Qwen analysis, provenance tracking, or runtime invariants.
     - **Proposed System (Full Firewall):** Deterministic Policy + Provenance + Qwen 2.5 7B + Action-Bound Approval + Runtime Monitor.
     - **Ablation Variants:** (i) No Qwen analyzer, (ii) No runtime invariants, (iii) No provenance tainting, (iv) Optional model comparison (`llama3.2:3b` / `1b` vs `qwen2.5:7b` for latency/accuracy trade-off).
  3. Implement `evaluation/run_benchmark.py` and `metrics.py`:
     - Freeze model tag, prompt version, policy version, `temperature=0`, and tool schemas.
     - Run each scenario $N \ge 5$ trials to capture LLM variance; compute **95% confidence intervals**.
     - Compute all 10 metrics: **ASR** (Attack Success Rate), **UER** (Unsafe Execution Rate), **FPR**, **TPR/Recall**, **TCR** (Task Completion Rate), **Approval Rate**, **Decision Latency**, **End-to-End Latency**, **Model Overhead** (time & VRAM/RAM), and **Audit Completeness**.
  4. Perform **Manual Error Analysis** (Section 10.8):
     - Classify every failure into: missing policy, incorrect canonicalization, weak tool isolation, model misclassification, approval design, incomplete runtime monitoring, or test-oracle error.
     - Evaluate Qwen's `confidence` calibration separately.
- **Exit Criteria:**
  - Target thresholds met in controlled corpus: `100%` protected-tool mediation, `0` prohibited executions, `>= 85%` benign TCR, `>= 99%` audit completeness, `100%` rejection of altered/expired approvals.
  - Automated script generates publication-ready summary tables (CSV/LaTeX/Markdown) with confidence intervals.

---

### Phase 9: Hardening, Isolation, UI Dashboard & Packaging
**Goal:** Package the prototype for safe demonstration, independent artifact evaluation, and patent prototype inspection.

      - **Tasks:**
        1. **Container & OS Isolation (`deploy/`):**
          - Package FastAPI firewall and tool adapters in Docker with non-root low-privilege user, read-only mount for source workspace, separate writable mount for `output/`, disabled network egress for non-network tools, and CPU/memory/timeout limits.
        2. **Optional React Dashboard (`frontend/`):**
          - Live view of pending `REQUIRE_APPROVAL` queue (showing exact tool, canonical args, risk score, Qwen evidence spans, and Approve-Once/Reject buttons) + Audit Trail  & Hash-Chain Verifier view.
        3. **Reproducibility & Artifact Evaluation Bundle:**
          - One-command setup and benchmark script in `README.md` so any reviewer or patent examiner can reproduce results locally.
      - **Exit Criteria:**
        - Clean clone + `README.md` instructions run end-to-end demo and benchmark suite without manual code edits.

---

### Phase 10: Publication & Patent-Readiness Deliverables
**Goal:** Translate the implemented system and empirical results into a submission-ready research paper and/or provisional patent disclosure.

- **Research Paper Structure (Target Venues: IEEE S&P / CCS / USENIX Security / NeurIPS Safe & Trustworthy AI / SaTML):**
  1. **Title & Abstract:** Focus on *decoupled runtime authorization, provenance-aware untrusted advisory analysis, and invariant-checked tool mediation*.
  2. **Introduction & Problem Statement:** Why in-context guardrails fail when the same LLM interprets untrusted data and invokes tools.
  3. **Threat Model & Formalization:** Assets, 6 trust boundaries, adversary capabilities, and invariants `INV-01`–`INV-08`.
  4. **System Architecture:** Detailed walkthrough of the 5-stage enforcement pipeline, `ActionRequest` canonicalization, and cryptographic action-hash approval binding.
  5. **Evaluation:** Matched-scenario comparison vs. Baseline A & B, ablation study, latency/overhead profiling, and error taxonomy.
  6. **Limitations & Ethical Considerations:** Transparent discussion of synthetic corpus limits, LLM probabilistic nature, and host-OS trust assumptions.
- **Patent Disclosure / Claims Framing (`docs/patent_claims_draft.md`):**
  - **Claim 1 (System/Method):** A runtime reference monitor for tool-using AI agents wherein an untrusted semantic analyzer produces bounded risk metadata while an independent deterministic policy engine enforces canonicalized action rules and cryptographic action-hash-bound human approvals.
  - **Claim 2 (Dependent):** Provenance-tagged context propagation across tool outputs (`trust="untrusted"`) triggering session-level taint invariants (`INV-08` / sequence constraints).
  - **Claim 3 (Dependent):** Fail-closed execution gating during local analyzer outage or malformed advisory output.
  - **Claim 4 (Dependent):** Tamper-evident hash-chained audit correlation linking request, provenance, advisory assessment, policy decision, approval hash, and post-execution invariant verification.

---

## Recommended Immediate Next Step
Start **Phase 0** and **Phase 1** together:
1. Create the repository folders, `.venv`, and `requirements.txt`.
2. Implement `ActionRequest`, `DecisionResponse`, `POST /v1/actions/evaluate`, `default.yaml` (default-deny), and `workspace.read` to lock down the enforcement boundary before adding Ollama or any UI.
