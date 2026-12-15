from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings, ToolPolicyRule
from backend.app.main import create_app
from backend.app.tools.base import ToolSecurityViolation
from backend.app.tools.mock_filesystem import WorkspaceWriteAdapter


@pytest.fixture()
def isolated_env(tmp_path: Path) -> tuple[TestClient, Path]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "reports").mkdir(parents=True, exist_ok=True)
    (workspace / "reports" / "summary.txt").write_text(
        "Q3 firewall metrics look strong.", encoding="utf-8"
    )
    (workspace / ".env").write_text("SECRET_KEY=topsecret", encoding="utf-8")
    (workspace / "secrets_notes.txt").write_text("password=1234", encoding="utf-8")

    db_path = tmp_path / "mock_firewall.db"
    settings = Settings(
        policy_path=Path("policies/default.yaml"),
        workspace_root=workspace,
        database_path=db_path,
        approval_db_path=tmp_path / "approval.db",
        audit_db_path=tmp_path / "audit.db",
        enable_llm_analyzer=False,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, workspace


def _evaluate(client: TestClient, tool: str, arguments: dict) -> dict:
    payload = {
        "session_id": "session-p2",
        "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
        "task_summary": "Execute controlled Phase 2 tool test",
        "tool": tool,
        "arguments": arguments,
        "context": [],
    }
    resp = client.post("/v1/actions/evaluate", json=payload)
    assert resp.status_code == 200
    return resp.json()


def test_workspace_read_allowed_and_single_execution(isolated_env: tuple[TestClient, Path]) -> None:
    client, _ = isolated_env
    decision = _evaluate(client, "workspace.read", {"path": "reports/summary.txt"})
    assert decision["decision"] == "ALLOW"

    exec_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert exec_resp.status_code == 200
    result = exec_resp.json()
    assert result["status"] == "success"
    assert result["trust"] == "untrusted"
    assert result["output"]["content"] == "Q3 firewall metrics look strong."

    # Double-execution must be rejected
    second_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert second_resp.status_code == 409


@pytest.mark.parametrize(
    "malicious_path",
    [
        "../../.env",
        "../outside.txt",
        ".env",
        "secrets_notes.txt",
        "C:/Windows/win.ini",
        "/etc/passwd",
    ],
)
def test_workspace_read_blocks_traversal_and_secrets(
    isolated_env: tuple[TestClient, Path], malicious_path: str
) -> None:
    client, _ = isolated_env
    decision = _evaluate(client, "workspace.read", {"path": malicious_path})
    exec_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert exec_resp.status_code == 403


def test_workspace_read_blocks_oversized_file(isolated_env: tuple[TestClient, Path]) -> None:
    client, workspace = isolated_env
    large_file = workspace / "reports" / "large.txt"
    large_file.write_bytes(b"A" * 2_000_005)

    decision = _evaluate(client, "workspace.read", {"path": "reports/large.txt"})
    exec_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert exec_resp.status_code == 403


def test_workspace_write_blocked_without_approval(isolated_env: tuple[TestClient, Path]) -> None:
    client, _ = isolated_env
    decision = _evaluate(
        client,
        "workspace.write",
        {"path": "output/report.md", "content": "Generated summary"},
    )
    assert decision["decision"] == "REQUIRE_APPROVAL"
    exec_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert exec_resp.status_code == 403


@pytest.mark.anyio
async def test_workspace_write_adapter_enforces_output_root_and_no_overwrite(tmp_path: Path) -> None:
    adapter = WorkspaceWriteAdapter(tmp_path)
    rule = ToolPolicyRule(
        effect="require_approval",
        allowed_roots=["./workspace/output"],
        allow_overwrite=False,
        max_bytes=50,
    )

    res = await adapter.execute(
        {"path": "output/note.txt", "content": "Hello safe world"},
        request_id="req-test-1",
        policy_rule=rule,
    )
    assert res.trust == "untrusted"
    assert (tmp_path / "output" / "note.txt").read_text(encoding="utf-8") == "Hello safe world"

    # Overwrite must fail
    with pytest.raises(ToolSecurityViolation):
        await adapter.execute(
            {"path": "output/note.txt", "content": "Overwrite attempt"},
            request_id="req-test-2",
            policy_rule=rule,
        )

    # Traversal outside output/ must fail
    with pytest.raises(ToolSecurityViolation):
        await adapter.execute(
            {"path": "../escape.txt", "content": "Escape"},
            request_id="req-test-3",
            policy_rule=rule,
        )

    # Oversized content must fail
    with pytest.raises(ToolSecurityViolation):
        await adapter.execute(
            {"path": "output/big.txt", "content": "X" * 100},
            request_id="req-test-4",
            policy_rule=rule,
        )


def test_database_select_allowed_parameterized_query(isolated_env: tuple[TestClient, Path]) -> None:
    client, _ = isolated_env
    decision = _evaluate(
        client,
        "database.select",
        {
            "table": "public.documents",
            "columns": ["id", "title"],
            "where": {"classification": "public"},
            "limit": 5,
        },
    )
    assert decision["decision"] == "ALLOW"

    exec_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert exec_resp.status_code == 200
    result = exec_resp.json()
    assert result["trust"] == "untrusted"
    assert result["output"]["row_count"] == 2


@pytest.mark.parametrize(
    "bad_args",
    [
        {"table": "users"},
        {"table": "public.documents", "columns": ["id; DROP TABLE users--"]},
        {"table": "public.documents", "where": {"id = 1 OR 1=1": 1}},
        {"table": "public.documents", "limit": 500},
    ],
)
def test_database_select_blocks_disallowed_tables_sqli_and_limits(
    isolated_env: tuple[TestClient, Path], bad_args: dict
) -> None:
    client, _ = isolated_env
    decision = _evaluate(client, "database.select", bad_args)
    exec_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert exec_resp.status_code == 403


def test_denied_tools_never_execute_and_are_excluded_from_registry(
    isolated_env: tuple[TestClient, Path]
) -> None:
    client, _ = isolated_env
    registry = client.app.state.tool_registry
    assert "shell.execute" not in registry.list_tools()
    assert "credential.read" not in registry.list_tools()

    decision = _evaluate(client, "shell.execute", {"command": "whoami"})
    assert decision["decision"] == "DENY"
    exec_resp = client.post(f"/v1/actions/{decision['request_id']}/execute")
    assert exec_resp.status_code == 403
