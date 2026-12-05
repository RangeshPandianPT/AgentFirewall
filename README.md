# AI Agent Security Firewall

A local-first **Runtime Authorization and Verification Layer (Reference Monitor)** for tool-using AI agents.

## Quickstart (Windows PowerShell)

```powershell
# 1. Activate virtual environment
.\.venv\Scripts\Activate.ps1

# 2. Copy environment template
Copy-Item .env.example .env

# 3. Start the Firewall API Gateway (localhost only)
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload

# 4. Run tests
pytest
```

## Implemented Phases
- **Phase 0:** Repository structure, externalized config, fail-closed policy loader, `/health` endpoint.
- **Phase 1:** Canonical `ActionRequest` / `DecisionResponse` / `ToolResult` schemas, argument normalizer, `action_hash`, `POST /v1/actions/evaluate`, and `GET /v1/actions/{id}`.
