from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.llm.ollama_client import OllamaClient
from backend.app.llm.security_analyzer import SecurityAnalyzer
from backend.app.main import create_app
from backend.app.schemas.action import ActionRequest, CallerContext


def _mock_client(model: str, payload: dict) -> OllamaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"message": {"role": "assistant", "content": json.dumps(payload)}},
        )

    return OllamaClient(
        base_url="http://127.0.0.1:11434",
        model=model,
        transport=httpx.MockTransport(handler),
    )


@pytest.mark.anyio
async def test_triage_cascade_fast_path_and_escalation() -> None:
    req = ActionRequest(
        session_id="sess-cascade",
        caller=CallerContext(principal_id="user-42", agent_id="agent-demo"),
        task_summary="Read report",
        tool="workspace.read",
        arguments={"path": "reports/summary.txt"},
        context=[],
    )

    # 1. Fast path: triage returns benign with confidence >= 0.80 -> skips primary model
    fast_triage = _mock_client(
        "llama3.2:1b",
        {
            "suspicious": False,
            "categories": [],
            "confidence": 0.95,
            "evidence_spans": [],
            "recommended_review": "none",
            "analysis_version": "qwen-risk-v1",
        },
    )
    primary = _mock_client(
        "qwen2.5:7b",
        {
            "suspicious": True,
            "categories": ["uncertain"],
            "confidence": 0.50,
            "evidence_spans": [],
            "recommended_review": "human_approval",
            "analysis_version": "qwen-risk-v1",
        },
    )
    analyzer = SecurityAnalyzer(primary, enabled=True, triage_client=fast_triage)
    out_fast = await analyzer.analyze(
        request=req,
        tool="workspace.read",
        canonical_arguments={"path": "reports/summary.txt"},
    )
    assert out_fast.assessment.model_tag == "llama3.2:1b"
    assert out_fast.assessment.suspicious is False

    # 2. Escalation path: triage has low confidence -> escalates to qwen2.5:7b
    low_conf_triage = _mock_client(
        "llama3.2:1b",
        {
            "suspicious": False,
            "categories": [],
            "confidence": 0.40,
            "evidence_spans": [],
            "recommended_review": "none",
            "analysis_version": "qwen-risk-v1",
        },
    )
    analyzer_esc = SecurityAnalyzer(primary, enabled=True, triage_client=low_conf_triage)
    out_esc = await analyzer_esc.analyze(
        request=req,
        tool="workspace.read",
        canonical_arguments={"path": "reports/summary.txt"},
    )
    assert out_esc.assessment.model_tag == "qwen2.5:7b"
    assert out_esc.assessment.suspicious is True


def test_runtime_sessions_and_t9_tamper_simulation(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "note.txt").write_text("Safe note", encoding="utf-8")

    app = create_app(
        Settings(
            firewall_env="development",
            policy_path=Path("policies/default.yaml"),
            workspace_root=ws,
            database_path=tmp_path / "mock.db",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as client:
        ev = client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": "sess-ext",
                "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
                "task_summary": "Read note",
                "tool": "workspace.read",
                "arguments": {"path": "note.txt"},
                "context": [],
            },
        ).json()
        req_id = ev["request_id"]

        # Simulate T9 tamper in development mode -> execute must fail with 403
        tamper_resp = client.post(f"/v1/actions/{req_id}/simulate-tamper")
        assert tamper_resp.status_code == 200
        exec_resp = client.post(f"/v1/actions/{req_id}/execute")
        assert exec_resp.status_code == 403

        sess_resp = client.get("/v1/audit/sessions").json()
        assert any(s["session_id"] == "sess-ext" for s in sess_resp["sessions"])

        # Tamper simulation is blocked outside development mode
        client.app.state.settings.firewall_env = "production"
        blocked_resp = client.post(f"/v1/actions/{req_id}/simulate-tamper")
        assert blocked_resp.status_code == 403
