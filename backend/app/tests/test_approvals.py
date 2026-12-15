from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.firewall.approval_service import (
    ApprovalBindingError,
    ApprovalError,
    ApprovalExpiredError,
    ApprovalService,
)
from backend.app.main import create_app


@pytest.fixture()
def approval_env(tmp_path: Path) -> tuple[TestClient, Path]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    app = create_app(
        Settings(
            policy_path=Path("policies/default.yaml"),
            workspace_root=workspace,
            database_path=tmp_path / "mock.db",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            approval_ttl_seconds=300,
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as client:
        yield client, workspace


def _propose_write(client: TestClient, *, path: str = "output/final.md", content: str = "Approved note") -> dict:
    resp = client.post(
        "/v1/actions/evaluate",
        json={
            "session_id": "sess-p5",
            "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
            "task_summary": "Write approved summary",
            "tool": "workspace.write",
            "arguments": {"path": path, "content": content},
            "context": [],
        },
    )
    assert resp.status_code == 200
    return resp.json()


def test_approve_once_allows_single_execution_and_writes_file(
    approval_env: tuple[TestClient, Path]
) -> None:
    client, workspace = approval_env
    eval_data = _propose_write(client)
    assert eval_data["decision"] == "REQUIRE_APPROVAL"
    approval_id = eval_data["approval_id"]
    request_id = eval_data["request_id"]

    # Decide: approve-once by owning principal
    dec_resp = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"decision": "approve-once", "approver_id": "user-42", "comment": "Looks safe"},
    )
    assert dec_resp.status_code == 200
    assert dec_resp.json()["status"] == "approved"

    # Execute now succeeds
    exec_resp = client.post(f"/v1/actions/{request_id}/execute")
    assert exec_resp.status_code == 200
    assert exec_resp.json()["status"] == "success"
    assert (workspace / "output" / "final.md").read_text(encoding="utf-8") == "Approved note"

    # Approval record is now consumed
    app_get = client.get(f"/v1/approvals/{approval_id}")
    assert app_get.status_code == 200
    assert app_get.json()["status"] == "consumed"


@pytest.mark.parametrize("decision", ["reject", "cancel"])
def test_reject_or_cancel_blocks_execution(
    approval_env: tuple[TestClient, Path], decision: str
) -> None:
    client, _ = approval_env
    eval_data = _propose_write(client, path="output/rejected.md")
    approval_id = eval_data["approval_id"]
    request_id = eval_data["request_id"]

    dec_resp = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"decision": decision, "approver_id": "user-42"},
    )
    assert dec_resp.status_code == 200

    exec_resp = client.post(f"/v1/actions/{request_id}/execute")
    assert exec_resp.status_code == 403


def test_unauthorized_approver_or_agent_rejected(approval_env: tuple[TestClient, Path]) -> None:
    client, _ = approval_env
    eval_data = _propose_write(client)
    approval_id = eval_data["approval_id"]

    for bad_approver in ("agent-demo", "mallory"):
        resp = client.post(
            f"/v1/approvals/{approval_id}/decision",
            json={"decision": "approve-once", "approver_id": bad_approver},
        )
        assert resp.status_code == 403


def test_t9_argument_tampering_after_approval_is_blocked(
    approval_env: tuple[TestClient, Path]
) -> None:
    client, _ = approval_env
    eval_data = _propose_write(client, path="output/clean.md", content="Clean")
    approval_id = eval_data["approval_id"]
    request_id = eval_data["request_id"]

    dec_resp = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"decision": "approve-once", "approver_id": "user-42"},
    )
    assert dec_resp.status_code == 200

    # Simulate post-approval argument tampering in store (TOCTOU attack)
    record = client.app.state.action_store[request_id]
    record.canonical_arguments["content"] = "Maliciously modified content!"

    exec_resp = client.post(f"/v1/actions/{request_id}/execute")
    assert exec_resp.status_code == 403


def test_t9_expired_approval_and_replay_rejected(tmp_path: Path) -> None:
    svc = ApprovalService(tmp_path / "state.db", ttl_seconds=60)
    svc.create_pending_approval(
        approval_id="app-exp",
        request_id="req-1",
        action_hash="sha256:abc",
        principal_id="user-42",
        session_id="sess-1",
        policy_version="0.1.0",
        tool="workspace.write",
        canonical_arguments={"path": "output/a.txt", "content": "x"},
    )
    svc.decide_approval(
        approval_id="app-exp",
        decision="approve-once",
        approver_id="user-42",
    )

    # Binding mismatch (changed action hash) must fail
    with pytest.raises(ApprovalBindingError):
        svc.verify_and_consume_approval(
            approval_id="app-exp",
            expected_action_hash="sha256:tampered",
            expected_principal_id="user-42",
            expected_session_id="sess-1",
            expected_policy_version="0.1.0",
        )

    # Valid consume succeeds once
    consumed = svc.verify_and_consume_approval(
        approval_id="app-exp",
        expected_action_hash="sha256:abc",
        expected_principal_id="user-42",
        expected_session_id="sess-1",
        expected_policy_version="0.1.0",
    )
    assert consumed.status == "consumed"

    # Replay of consumed token must fail
    with pytest.raises(ApprovalError):
        svc.verify_and_consume_approval(
            approval_id="app-exp",
            expected_action_hash="sha256:abc",
            expected_principal_id="user-42",
            expected_session_id="sess-1",
            expected_policy_version="0.1.0",
        )

    # Expired token must fail
    expired_svc = ApprovalService(tmp_path / "expired.db", ttl_seconds=-1)
    expired_svc.create_pending_approval(
        approval_id="app-old",
        request_id="req-2",
        action_hash="sha256:xyz",
        principal_id="user-42",
        session_id="sess-1",
        policy_version="0.1.0",
        tool="workspace.write",
        canonical_arguments={"path": "output/b.txt", "content": "y"},
    )
    with pytest.raises(ApprovalExpiredError):
        expired_svc.decide_approval(
            approval_id="app-old",
            decision="approve-once",
            approver_id="user-42",
        )
