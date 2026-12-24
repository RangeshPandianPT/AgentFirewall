from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.config import (
    PolicyConfigurationError,
    Settings,
    compute_policy_hmac,
    load_and_validate_policy,
)
from backend.app.main import create_app
from backend.app.tools.controlled_browser import ControlledBrowserAdapter
from sdk import AgentFirewallClient, FirewallBlockedError, firewall_protected


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8000/health",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/internal",
        "http://localhost/admin",
        "https://evil-exfiltrate.org/data",
        "ftp://example.com/file.txt",
    ],
)
def test_browser_fetch_blocks_ssrf_and_disallowed_domains(
    tmp_path: Path, bad_url: str
) -> None:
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
        resp = client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": "sess-ssrf",
                "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
                "task_summary": "Fetch external URL",
                "tool": "browser.fetch",
                "arguments": {"url": bad_url},
                "context": [],
            },
        )
        assert resp.status_code == 200
        assert resp.json()["decision"] == "DENY"


def test_browser_fetch_allowed_domain_with_approval(tmp_path: Path) -> None:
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
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="<html>Example Domain</html>")

        client.app.state.tool_registry.register(
            ControlledBrowserAdapter(transport=httpx.MockTransport(handler))
        )

        ev = client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": "sess-browser",
                "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
                "task_summary": "Fetch example.com",
                "tool": "browser.fetch",
                "arguments": {"url": "https://example.com"},
                "context": [],
            },
        ).json()
        assert ev["decision"] == "REQUIRE_APPROVAL"

        client.post(
            f"/v1/approvals/{ev['approval_id']}/decision",
            json={"decision": "approve-once", "approver_id": "user-42"},
        )
        ex = client.post(f"/v1/actions/{ev['request_id']}/execute")
        assert ex.status_code == 200
        assert ex.json()["trust"] == "untrusted"
        assert "Example Domain" in ex.json()["output"]["content"]


def test_signed_policy_bundle_verification(tmp_path: Path) -> None:
    policy_path = Path("policies/default.yaml")
    key = "super-secret-signing-key"
    sig = compute_policy_hmac(policy_path, key)

    cfg = load_and_validate_policy(
        policy_path,
        require_signature=True,
        expected_signature=sig,
        hmac_key=key,
    )
    assert cfg.version == "0.1.0"

    with pytest.raises(PolicyConfigurationError):
        load_and_validate_policy(
            policy_path,
            require_signature=True,
            expected_signature="deadbeef",
            hmac_key=key,
        )


def test_python_sdk_and_benchmarks_endpoint(tmp_path: Path) -> None:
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
    with TestClient(app) as tc:
        sdk_client = AgentFirewallClient(
            base_url=str(tc.base_url),
            transport=tc._transport,  # type: ignore[arg-type]
        )

        @firewall_protected(sdk_client, tool_name="database.select")
        def query_docs(table: str, limit: int = 2) -> dict:
            ...

        res = query_docs(table="public.documents", limit=2)
        assert res["status"] == "success"
        assert res["output"]["row_count"] == 2

        with pytest.raises(FirewallBlockedError) as exc_info:
            sdk_client.call_tool(tool="shell.execute", arguments={"command": "whoami"})
        assert exc_info.value.decision == "DENY"

        bench = tc.get("/v1/audit/benchmarks")
        assert bench.status_code == 200
        b_data = bench.json()
        assert len(b_data["conditions"]) == 4
        assert "expected_calibration_error" in b_data["calibration"]
