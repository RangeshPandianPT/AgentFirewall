from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.main import create_app


def test_dashboard_endpoint_serves_control_plane_html(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            policy_path=Path("policies/default.yaml"),
            workspace_root=tmp_path / "ws",
            database_path=tmp_path / "mock.db",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as client:
        resp = client.get("/dashboard")
        assert resp.status_code == 200
        assert "AI Agent Security Firewall" in resp.text
        assert "Human Approval Queue" in resp.text
        assert "Tamper-Evident Audit Trail" in resp.text


def test_deploy_hardening_artifacts_present() -> None:
    dockerfile = Path("deploy/Dockerfile").read_text(encoding="utf-8")
    compose = Path("deploy/docker-compose.yml").read_text(encoding="utf-8")

    assert "USER firewall" in dockerfile
    assert "cap_drop:" in compose
    assert "no-new-privileges:true" in compose
    assert "read_only: true" in compose
    assert "/app/policies:ro" in compose
