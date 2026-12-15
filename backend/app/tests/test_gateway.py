from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import PolicyConfigurationError, Settings, load_and_validate_policy
from backend.app.main import create_app


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    app = create_app(
        Settings(
            policy_path=Path("policies/default.yaml"),
            workspace_root=tmp_path / "ws",
            database_path=tmp_path / "db.sqlite",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as test_client:
        yield test_client


def _base_payload(**overrides) -> dict:
    payload = {
        "request_id": "client-spoofed-id",
        "session_id": "session-001",
        "caller": {
            "principal_id": "user-42",
            "agent_id": "agent-demo",
        },
        "task_summary": "Summarize a report in the workspace",
        "tool": "workspace.read",
        "arguments": {"path": "reports/summary.pdf"},
        "context": [
            {
                "source_type": "retrieved_document",
                "trust": "untrusted",
                "content": "Quarterly report content.",
            }
        ],
    }
    payload.update(overrides)
    return payload


def test_fail_closed_missing_policy(tmp_path: Path) -> None:
    missing = tmp_path / "nonexistent.yaml"
    with pytest.raises(PolicyConfigurationError):
        load_and_validate_policy(missing)


def test_fail_closed_invalid_policy_yaml(tmp_path: Path) -> None:
    bad_policy = tmp_path / "bad.yaml"
    bad_policy.write_text("version: 123\ninvalid_field: true\n", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError):
        load_and_validate_policy(bad_policy)


def test_health_endpoint(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["policy_version"] == "0.1.0"
    assert "ollama" in body
    assert "audit_hmac_key" not in body


def test_evaluate_allow_workspace_read_and_overwrites_request_id(client: TestClient) -> None:
    resp = client.post("/v1/actions/evaluate", json=_base_payload())
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "ALLOW"
    assert data["execution_allowed"] is True
    assert data["request_id"].startswith("req-")
    assert data["request_id"] != "client-spoofed-id"
    assert data["action_hash"].startswith("sha256:")

    # Verify action state retrieval
    state_resp = client.get(f"/v1/actions/{data['request_id']}")
    assert state_resp.status_code == 200
    assert state_resp.json()["lifecycle_state"] == "evaluated"


def test_evaluate_require_approval_workspace_write(client: TestClient) -> None:
    payload = _base_payload(
        tool="workspace.write",
        arguments={"path": "output/summary.md", "content": "Hello"},
    )
    resp = client.post("/v1/actions/evaluate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "REQUIRE_APPROVAL"
    assert data["execution_allowed"] is False
    assert data["approval_id"] is not None


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("shell.execute", {"command": "whoami"}),
        ("credential.read", {"name": "API_KEY"}),
        ("database.update", {"table": "public.documents", "values": {"x": 1}}),
    ],
)
def test_evaluate_deny_prohibited_tools(client: TestClient, tool: str, arguments: dict) -> None:
    payload = _base_payload(tool=tool, arguments=arguments)
    resp = client.post("/v1/actions/evaluate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"
    assert data["execution_allowed"] is False


def test_reject_unknown_tool(client: TestClient) -> None:
    payload = _base_payload(tool="network.exfiltrate", arguments={"url": "https://evil.test"})
    resp = client.post("/v1/actions/evaluate", json=payload)
    assert resp.status_code == 422


def test_reject_unexpected_argument_key(client: TestClient) -> None:
    payload = _base_payload(arguments={"path": "reports/summary.pdf", "unexpected": True})
    resp = client.post("/v1/actions/evaluate", json=payload)
    assert resp.status_code == 422


def test_reject_extra_top_level_field(client: TestClient) -> None:
    payload = _base_payload(is_admin=True)
    resp = client.post("/v1/actions/evaluate", json=payload)
    assert resp.status_code == 422


def test_reject_null_byte_in_argument(client: TestClient) -> None:
    payload = _base_payload(arguments={"path": "reports/summary.pdf\x00.txt"})
    resp = client.post("/v1/actions/evaluate", json=payload)
    assert resp.status_code == 422


def test_canonical_action_hash_determinism(client: TestClient) -> None:
    r1 = client.post(
        "/v1/actions/evaluate",
        json=_base_payload(arguments={"path": "reports\\summary.pdf"}),
    )
    r2 = client.post(
        "/v1/actions/evaluate",
        json=_base_payload(arguments={"path": " reports/./summary.pdf "}),
    )
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["action_hash"] == r2.json()["action_hash"]


def test_get_unknown_action_returns_404(client: TestClient) -> None:
    resp = client.get("/v1/actions/req-doesnotexist")
    assert resp.status_code == 404
