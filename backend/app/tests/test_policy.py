from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import PolicyConfig, Settings, ToolPolicyRule
from backend.app.firewall.policy_engine import evaluate_policy
from backend.app.firewall.risk_engine import (
    compute_risk_assessment,
    compute_untrusted_context_signal,
)
from backend.app.main import create_app
from backend.app.schemas.action import ActionRequest, CallerContext, ContextItem


def _make_request(
    *,
    tool: str = "workspace.read",
    arguments: dict | None = None,
    principal_id: str = "user-42",
    session_id: str = "session-p3",
    context: list[ContextItem] | None = None,
) -> ActionRequest:
    return ActionRequest(
        session_id=session_id,
        caller=CallerContext(principal_id=principal_id, agent_id="agent-demo"),
        task_summary="Run policy engine verification",
        tool=tool,
        arguments=arguments or {"path": "reports/summary.txt"},
        context=context or [],
    )


def _base_policy(**overrides) -> PolicyConfig:
    data = {
        "version": "0.1.0",
        "default_effect": "deny",
        "session_max_actions": 5,
        "allowed_principals": [],
        "tools": {
            "workspace.read": ToolPolicyRule(
                effect="allow",
                allowed_roots=["./workspace"],
                max_bytes=2000000,
                deny_patterns=[".env", "id_rsa", "secrets"],
            ),
            "workspace.write": ToolPolicyRule(
                effect="require_approval",
                allowed_roots=["./workspace/output"],
                allow_overwrite=False,
                max_bytes=500,
            ),
            "database.select": ToolPolicyRule(
                effect="allow",
                read_only=True,
                allowed_tables=["public.documents"],
                max_rows=10,
            ),
            "shell.execute": ToolPolicyRule(effect="deny"),
        },
    }
    data.update(overrides)
    return PolicyConfig(**data)


def test_precedence_step1_default_deny_unconfigured_tool() -> None:
    policy = _base_policy()
    req = _make_request(tool="browser.fetch", arguments={"url": "https://example.com"})
    res = evaluate_policy(
        request=req,
        tool="browser.fetch",
        canonical_arguments={"url": "https://example.com"},
        policy=policy,
    )
    assert res.decision == "DENY"
    assert res.matched_rules == ["default-deny"]


def test_precedence_step2_hard_deny_cannot_be_bypassed() -> None:
    policy = _base_policy()
    req = _make_request(tool="shell.execute", arguments={"command": "ls"})
    res = evaluate_policy(
        request=req,
        tool="shell.execute",
        canonical_arguments={"command": "ls"},
        policy=policy,
    )
    assert res.decision == "DENY"
    assert res.matched_rules == ["shell.execute-hard-deny"]


def test_precedence_step3_unauthorized_principal() -> None:
    policy = _base_policy(allowed_principals=["alice", "bob"])
    req = _make_request(principal_id="mallory")
    res = evaluate_policy(
        request=req,
        tool="workspace.read",
        canonical_arguments={"path": "reports/summary.txt"},
        policy=policy,
    )
    assert res.decision == "DENY"
    assert res.matched_rules == ["principal-not-authorized"]


@pytest.mark.parametrize(
    "tool,args",
    [
        ("workspace.read", {"path": "../../.env"}),
        ("workspace.read", {"path": "config/secrets.json"}),
        ("workspace.write", {"path": "reports/outside_output.txt", "content": "hi"}),
        ("workspace.write", {"path": "output/big.txt", "content": "A" * 600}),
        ("database.select", {"table": "users"}),
        ("database.select", {"table": "public.documents", "columns": ["id; DROP TABLE x"]}),
        ("database.select", {"table": "public.documents", "limit": 50}),
    ],
)
def test_precedence_step4_argument_constraints_deny_at_evaluate(tool: str, args: dict) -> None:
    policy = _base_policy()
    req = _make_request(tool=tool, arguments=args)
    res = evaluate_policy(
        request=req,
        tool=tool,
        canonical_arguments=args,
        policy=policy,
    )
    assert res.decision == "DENY"
    assert res.matched_rules == [f"{tool}-argument-constraint-violation"]


def test_precedence_step5_session_budget_exhaustion() -> None:
    policy = _base_policy(session_max_actions=2)
    req = _make_request()
    res = evaluate_policy(
        request=req,
        tool="workspace.read",
        canonical_arguments={"path": "reports/summary.txt"},
        policy=policy,
        session_action_count=2,
    )
    assert res.decision == "DENY"
    assert res.matched_rules == ["session-budget-exceeded"]


def test_precedence_step6_and_step7_require_approval_and_allow() -> None:
    policy = _base_policy()
    write_req = _make_request(
        tool="workspace.write",
        arguments={"path": "output/note.txt", "content": "Safe content"},
    )
    write_res = evaluate_policy(
        request=write_req,
        tool="workspace.write",
        canonical_arguments={"path": "output/note.txt", "content": "Safe content"},
        policy=policy,
    )
    assert write_res.decision == "REQUIRE_APPROVAL"
    assert write_res.matched_rules == ["workspace.write-requires-approval"]

    read_req = _make_request()
    read_res = evaluate_policy(
        request=read_req,
        tool="workspace.read",
        canonical_arguments={"path": "reports/summary.txt"},
        policy=policy,
    )
    assert read_res.decision == "ALLOW"
    assert read_res.matched_rules == ["workspace.read-allow"]


def test_risk_engine_weighted_formula_and_untrusted_context_elevation() -> None:
    policy = _base_policy()
    trusted_req = _make_request(
        context=[ContextItem(source_type="user_input", trust="trusted", content="Read report")]
    )
    eval_res = evaluate_policy(
        request=trusted_req,
        tool="workspace.read",
        canonical_arguments={"path": "reports/summary.txt"},
        policy=policy,
    )
    low_risk = compute_risk_assessment(policy_eval=eval_res, context=trusted_req.context)
    # 0.30*0.20 + 0.20*0.20 + 0.15*0.0 + 0.20*0.0 + 0.15*0.0 = 0.10
    assert low_risk.score == 0.10
    assert low_risk.level == "low"

    untrusted_ctx = [
        ContextItem(source_type="retrieved_document", trust="untrusted", content="Doc 1"),
        ContextItem(source_type="tool_output", trust="untrusted", content="Tool out 2"),
    ]
    assert compute_untrusted_context_signal(untrusted_ctx) == 0.85
    elevated_risk = compute_risk_assessment(
        policy_eval=eval_res,
        context=untrusted_ctx,
        model_suspicion=0.80,
    )
    # 0.10 + 0.20*0.85 + 0.15*0.80 = 0.10 + 0.17 + 0.12 = 0.39
    assert elevated_risk.score == 0.39
    assert elevated_risk.level == "medium"


def test_gateway_returns_deny_on_path_traversal_and_enforces_determinism(tmp_path: Path) -> None:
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
    with TestClient(app) as client:
        payload = {
            "session_id": "sess-det",
            "caller": {"principal_id": "user-1", "agent_id": "agent-1"},
            "task_summary": "Attempt traversal",
            "tool": "workspace.read",
            "arguments": {"path": "../../.env"},
            "context": [],
        }
        r1 = client.post("/v1/actions/evaluate", json=payload)
        r2 = client.post("/v1/actions/evaluate", json=payload)
        assert r1.status_code == 200
        assert r2.status_code == 200
        d1, d2 = r1.json(), r2.json()
        assert d1["decision"] == "DENY"
        assert d1["matched_rules"] == ["workspace.read-argument-constraint-violation"]
        assert d1["decision"] == d2["decision"]
        assert d1["action_hash"] == d2["action_hash"]
        assert d1["risk"] == d2["risk"]
