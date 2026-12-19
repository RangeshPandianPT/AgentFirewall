# Provisional Patent Disclosure & Claims Draft

**Title:** Runtime Reference Monitor with Untrusted Semantic Triage, Cryptographic Action-Hash Approval Binding, and Session Taint Enforcement for Tool-Using AI Agents  
**Prototype Reference:** `AI Agent Security Firewall` (Phases 0–10)

---

## 1. Technical Problem Solved
Tool-using AI agents mix trusted system/user instructions with untrusted external data (retrieved documents, web pages, tool outputs) in a single LLM context window. Existing guardrails that rely on the same LLM (or a secondary LLM) to *decide* whether a tool call is safe remain vulnerable to prompt injection, approval replay, and time-of-check/time-of-use (TOCTOU) argument tampering.

## 2. Core Inventive Concept
A decoupled **Runtime Reference Monitor** positioned between an AI agent and isolated tool adapters wherein:
1. All semantic LLM analyzers (including tiered triage cascades) are strictly **untrusted advisory signals** that can only *escalate* risk or request human approval, never grant permission or override deterministic denials.
2. Every proposed tool invocation is canonicalized into a deterministic cryptographic digest (`action_hash`), binding tool name, canonical arguments, authenticated principal, session ID, and policy version.
3. High-impact actions require single-use, time-bounded human approvals cryptographically bound to that exact `action_hash` and re-verified immediately prior to isolated adapter dispatch.
4. Session-level provenance tainting (`SEQ-TAINT-01`) tracks whether an agent session has ingested untrusted data and automatically escalates subsequent state-changing tool calls.

---

## 3. Draft Patent Claims

### Claim 1 (Independent System Claim)
A computer-implemented security firewall system for mediating tool invocations by an artificial intelligence (AI) agent, comprising:
- **a canonicalization gateway** configured to receive an untrusted action proposal from the AI agent, validate the proposal against strict tool-specific schemas, normalize arguments, and compute a deterministic cryptographic `action_hash` binding the tool identifier, canonicalized arguments, an authenticated principal identifier, a session identifier, and a policy version;
- **a deterministic policy engine** operating independently of any language model and configured to evaluate the canonicalized action proposal against an ordered, default-deny rule hierarchy to produce an authoritative decision selected from `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`;
- **an untrusted semantic analyzer** comprising at least one local language model receiving a secret-redacted, provenance-labeled packet and constrained to output schema-validated advisory risk metadata, wherein the system enforces a one-way escalation invariant such that the semantic analyzer cannot downgrade a `DENY` or `REQUIRE_APPROVAL` decision;
- **an approval service** configured to persist pending approvals bound to the `action_hash`, principal identifier, session identifier, policy version, and an expiration timestamp, and to atomically consume an approval token upon re-verifying the `action_hash` immediately prior to execution; and
- **isolated tool adapters** coupled to a runtime invariant monitor that enforces pre-execution and post-execution invariants and tags all returned tool outputs as `untrusted`.

### Claim 2 (Dependent — Adaptive Multi-Model Triage Cascade)
The system of Claim 1, wherein the untrusted semantic analyzer comprises a tiered cascade having a low-latency triage language model (`llama3.2:1b`) and a higher-capacity primary analysis language model (`qwen2.5:7b`), wherein requests classified as benign with confidence meeting a threshold by the triage model bypass the primary model, while uncertain or suspicious requests escalate to the primary model, and wherein any model timeout or schema validation failure under untrusted context fails closed to `REQUIRE_APPROVAL`.

### Claim 3 (Dependent — Session-Level Provenance Tainting)
The system of Claim 1, wherein the runtime invariant monitor maintains a per-session taint state (`SEQ-TAINT-01`) that marks a session as tainted upon ingesting untrusted context or executing a read/query tool adapter, and automatically escalates subsequent state-changing tool proposals within the tainted session to `REQUIRE_APPROVAL` regardless of static allowlist rules.

### Claim 4 (Dependent — Tamper-Evident Hash-Chained Audit Trail)
The system of Claim 1, further comprising an append-only audit logger configured to recursively redact secret patterns from event payloads and store correlated lifecycle events (`ACTION_RECEIVED`, `CONTEXT_LABELED`, `MODEL_ANALYSIS`, `POLICY_DECISION`, `APPROVAL_DECISION`, `TOOL_DISPATCH`, `INVARIANT_VIOLATION`, `REQUEST_COMPLETED`) linked via an HMAC-SHA256 hash chain, and to block high-impact tool execution when audit storage is unavailable.

### Claim 5 (Independent Method Claim)
A method for preventing unauthorized tool execution by an AI agent, comprising: intercepting a proposed tool call at a reference monitor gateway; canonicalizing arguments to compute an `action_hash`; evaluating deterministic default-deny policy rules; querying an untrusted local language model with a redacted provenance packet solely for advisory escalation; enforcing single-use `action_hash`-bound human approval for high-impact or session-tainted actions; verifying runtime invariants before and after isolated adapter execution; and recording a hash-chained, redacted audit trail.
