from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from backend.app.api.routes_actions import router as actions_router
from backend.app.api.routes_agent import router as agent_router
from backend.app.api.routes_approvals import router as approvals_router
from backend.app.api.routes_audit import router as audit_router
from backend.app.audit.logger import AuditLogger
from backend.app.config import PolicyConfig, Settings, load_and_validate_policy
from backend.app.firewall.approval_service import ApprovalService
from backend.app.firewall.runtime_monitor import RuntimeMonitor
from backend.app.llm.ollama_client import OllamaClient
from backend.app.llm.security_analyzer import SecurityAnalyzer
from backend.app.tools.base import ToolRegistry
from backend.app.tools.controlled_browser import ControlledBrowserAdapter
from backend.app.tools.mock_database import DatabaseSelectAdapter, ensure_mock_database
from backend.app.tools.mock_filesystem import WorkspaceReadAdapter, WorkspaceWriteAdapter


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Fail-closed: refuse to start if policy is missing, invalid, or fails signature check.
        policy: PolicyConfig = load_and_validate_policy(
            settings.policy_path,
            require_signature=settings.require_signed_policy,
            expected_signature=settings.policy_signature,
            hmac_key=settings.audit_hmac_key,
        )

        settings.workspace_root.mkdir(parents=True, exist_ok=True)
        ensure_mock_database(settings.database_path)

        registry = ToolRegistry()
        registry.register(WorkspaceReadAdapter(settings.workspace_root))
        registry.register(WorkspaceWriteAdapter(settings.workspace_root))
        registry.register(DatabaseSelectAdapter(settings.database_path))
        registry.register(ControlledBrowserAdapter())

        ollama_client = OllamaClient(
            base_url=settings.ollama_base_url,
            model=settings.ollama_model,
            timeout_seconds=settings.ollama_timeout_seconds,
            max_concurrency=settings.ollama_max_concurrency,
        )
        triage_client = (
            OllamaClient(
                base_url=settings.ollama_base_url,
                model=settings.ollama_triage_model,
                timeout_seconds=settings.ollama_timeout_seconds,
                max_concurrency=settings.ollama_max_concurrency,
            )
            if settings.enable_triage_cascade
            else None
        )
        security_analyzer = SecurityAnalyzer(
            ollama_client,
            enabled=settings.enable_llm_analyzer,
            triage_client=triage_client,
        )

        approval_service = ApprovalService(
            settings.approval_db_path,
            ttl_seconds=settings.approval_ttl_seconds,
        )
        runtime_monitor = RuntimeMonitor(workspace_root=settings.workspace_root)
        audit_logger = AuditLogger(
            settings.audit_db_path,
            hmac_key=settings.audit_hmac_key,
        )

        app.state.settings = settings
        app.state.policy = policy
        app.state.tool_registry = registry
        app.state.security_analyzer = security_analyzer
        app.state.approval_service = approval_service
        app.state.runtime_monitor = runtime_monitor
        app.state.audit_logger = audit_logger
        app.state.action_store = {}
        app.state.session_counts = {}
        try:
            yield
        finally:
            approval_service.engine.dispose()
            audit_logger.engine.dispose()

    app = FastAPI(
        title="AI Agent Security Firewall",
        version="0.1.0",
        description="Runtime Authorization and Verification Layer for Tool-Using AI Agents",
        lifespan=lifespan,
    )

    app.include_router(actions_router)
    app.include_router(agent_router)
    app.include_router(approvals_router)
    app.include_router(audit_router)

    dashboard_path = Path(__file__).resolve().parents[2] / "frontend" / "index.html"

    @app.get("/dashboard", response_class=HTMLResponse, tags=["dashboard"])
    async def dashboard() -> HTMLResponse:
        if not dashboard_path.exists():
            return HTMLResponse("<h1>Dashboard not found</h1>", status_code=404)
        return HTMLResponse(dashboard_path.read_text(encoding="utf-8"))

    @app.get("/health", tags=["health"])
    async def health_check(request: Request) -> dict[str, Any]:
        app_settings: Settings = request.app.state.settings
        policy: PolicyConfig = request.app.state.policy

        ollama_reachable = False
        try:
            async with httpx.AsyncClient(timeout=1.0) as client:
                resp = await client.get(f"{app_settings.ollama_base_url}/api/tags")
                ollama_reachable = resp.status_code == 200
        except httpx.HTTPError:
            ollama_reachable = False

        return {
            "status": "ok",
            "environment": app_settings.firewall_env,
            "policy_version": policy.version,
            "ollama": {
                "reachable": ollama_reachable,
                "model": app_settings.ollama_model,
            },
        }

    return app


app = create_app()
