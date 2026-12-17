# AI Agent Security Firewall

A local-first **Runtime Authorization and Verification Layer (Reference Monitor)** for tool-using AI agents.

> **Core Security Principle:** The LLM (both the calling agent and the local `qwen2.5:7b` analyzer) is treated strictly as an **untrusted analyst**, never as the security authority. Proposal, semantic analysis, deterministic authorization, isolated execution, runtime invariant verification, and tamper-evident auditing are strictly decoupled.

---

## Architecture Pipeline

```text
Agent ActionRequest (untrusted)
  └─▶ FastAPI Gateway (/v1/actions/evaluate)
        ├─▶ 1. Normalizer & Canonicalizer (action_hash)
        ├─▶ 2. Deterministic Policy Engine (7-step precedence, default-deny)
        ├─▶ 3. Provenance & Bounded Qwen 2.5 7B Analyzer (advisory, fail-closed)
        ├─▶ 4. Hybrid Risk Engine + Session Taint Monitor (SEQ-TAINT-01)
        ├─▶ 5. Action-Bound Human Approval Queue (/v1/approvals/{id}/decision)
        └─▶ 6. Isolated Tool Adapters (/v1/actions/{id}/execute)
              └─▶ Pre/Post Invariants (INV-01..INV-08) + HMAC Hash-Chained Audit Log
```

---

## Quickstart (Windows PowerShell)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install pinned dependencies
pip install -r requirements.txt

# 3. Copy environment template
Copy-Item .env.example .env

# 4. (Optional) Verify local Ollama + Qwen 2.5 7B
ollama list

# 5. Start the Firewall API Gateway & Control Plane Dashboard
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open the interactive Control Plane Dashboard at **http://127.0.0.1:8000/dashboard** (and OpenAPI docs at **http://127.0.0.1:8000/docs**).

---

## Running Tests & Research Benchmarks

```powershell
# Run the full automated security & unit test suite
.\.venv\Scripts\pytest.exe -v

# Run the multi-trial research evaluation benchmark (Baselines A/B, Ablation, Proposed)
.\.venv\Scripts\python.exe -m evaluation.run_benchmark --trials 5

# Run benchmark with live local Ollama (qwen2.5:7b)
.\.venv\Scripts\python.exe -m evaluation.run_benchmark --trials 5 --live-ollama
```

Generated reports (`benchmark_results.json`, `benchmark_summary.md`, `benchmark_table.tex`) are written to `evaluation/results/`.

---

## Hardened Container Deployment

```powershell
docker compose -f deploy/docker-compose.yml up --build
```

The container runs as a non-root `firewall` user with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, read-only policy/report mounts, and a dedicated writable `workspace/output` volume.
