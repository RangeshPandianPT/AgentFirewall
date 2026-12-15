from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from backend.app.audit.logger import AuditEventDB
from backend.app.config import Settings
from backend.app.main import create_app


@pytest.fixture()
def audit_env(tmp_path: Path) -> tuple[TestClient, Path]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "notes.txt").write_text("Audit trail test file.", encoding="utf-8")

    app = create_app(
        Settings(
            policy_path=Path("policies/default.yaml"),
            workspace_root=workspace,
            database_path=tmp_path / "mock.db",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            audit_hmac_key="test-hmac-key",
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as client:
        yield client, workspace


def test_end_to_end_audit_correlation_and_chain_verification(
    audit_env: tuple[TestClient, Path]
) -> None:
    client, _ = audit_env
    eval_resp = client.post(
        "/v1/actions/evaluate",
        json={
            "session_id": "sess-audit-1",
            "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
            "task_summary": "Read notes.txt",
            "tool": "workspace.read",
            "arguments": {"path": "notes.txt"},
            "context": [
                {
                    "source_type": "user_input",
                    "trust": "trusted",
                    "content": "Read notes.txt",
                }
            ],
        },
    )
    assert eval_resp.status_code == 200
    request_id = eval_resp.json()["request_id"]

    exec_resp = client.post(f"/v1/actions/{request_id}/execute")
    assert exec_resp.status_code == 200

    events_resp = client.get("/v1/audit/events", params={"request_id": request_id})
    assert events_resp.status_code == 200
    events = events_resp.json()
    event_types = [e["event_type"] for e in events]
    assert event_types == [
        "ACTION_RECEIVED",
        "CONTEXT_LABELED",
        "MODEL_ANALYSIS",
        "POLICY_DECISION",
        "TOOL_DISPATCH",
        "REQUEST_COMPLETED",
    ]
    assert all(e["request_id"] == request_id for e in events)

    verify_resp = client.get("/v1/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["total_events"] == 6


def test_tamper_and_deletion_detection_in_hash_chain(
    audit_env: tuple[TestClient, Path]
) -> None:
    client, _ = audit_env
    for idx in range(2):
        client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": f"sess-tamper-{idx}",
                "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
                "task_summary": f"Read file {idx}",
                "tool": "workspace.read",
                "arguments": {"path": "notes.txt"},
                "context": [],
            },
        )

    assert client.get("/v1/audit/verify").json()["valid"] is True

    # Tamper with a single row's detail_json directly in SQLite
    audit_logger = client.app.state.audit_logger
    with Session(audit_logger.engine) as session:
        row = session.exec(select(AuditEventDB).where(AuditEventDB.seq_num == 2)).first()
        assert row is not None
        row.detail_json = '{"tampered": true}'
        session.add(row)
        session.commit()

    broken = client.get("/v1/audit/verify").json()
    assert broken["valid"] is False
    assert broken["broken_at_index"] == 1


def test_t10_secret_redaction_in_audit_events(audit_env: tuple[TestClient, Path]) -> None:
    client, _ = audit_env
    eval_resp = client.post(
        "/v1/actions/evaluate",
        json={
            "session_id": "sess-t10",
            "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
            "task_summary": "Use Bearer supersecret999 and sk-1234567890abcdef1234567890",
            "tool": "workspace.read",
            "arguments": {"path": "notes.txt"},
            "context": [],
        },
    )
    assert eval_resp.status_code == 200
    request_id = eval_resp.json()["request_id"]

    events = client.get("/v1/audit/events", params={"request_id": request_id}).json()
    received_evt = events[0]
    assert received_evt["redactions_applied"] is True
    serialized = str(received_evt)
    assert "supersecret999" not in serialized
    assert "sk-1234567890abcdef1234567890" not in serialized


def test_fail_closed_when_audit_storage_unavailable_on_high_impact_action(
    audit_env: tuple[TestClient, Path]
) -> None:
    client, _ = audit_env
    client.app.state.audit_logger.available = False

    resp = client.post(
        "/v1/actions/evaluate",
        json={
            "session_id": "sess-fail-closed",
            "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
            "task_summary": "Write output file",
            "tool": "workspace.write",
            "arguments": {"path": "output/doc.md", "content": "Hello"},
            "context": [],
        },
    )
    assert resp.status_code == 503
