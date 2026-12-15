from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import PolicyConfig, Settings, ToolPolicyRule
from backend.app.firewall.normalizer import compute_action_hash
from backend.app.firewall.runtime_monitor import InvariantViolation, RuntimeMonitor
from backend.app.main import create_app
from backend.app.schemas.action import ToolResult
from backend.app.schemas.decision import (
    ActionStateRecord,
    DecisionResponse,
    ModelAssessment,
    RiskAssessment,
)


def _sample_record(
    *,
    request_id: str = "req-inv-1",
    decision_request_id: str = "req-inv-1",
    decision: str = "ALLOW",
    lifecycle_state: str = "evaluated",
    tool: str = "workspace.read",
    canonical_arguments: dict | None = None,
    session_id: str = "sess-inv",
    action_hash: str | None = None,
) -> tuple[ActionStateRecord, str]:
    args = canonical_arguments or {"path": "reports/summary.txt"}
    computed_hash = compute_action_hash(
        tool=tool,
        canonical_arguments=args,
        principal_id="user-42",
        session_id=session_id,
        policy_version="0.1.0",
    )
    record = ActionStateRecord(
        request_id=request_id,
        session_id=session_id,
        principal_id="user-42",
        tool=tool,
        canonical_arguments=args,
        action_hash=action_hash or computed_hash,
        decision=decision,  # type: ignore[arg-type]
        lifecycle_state=lifecycle_state,  # type: ignore[arg-type]
        decision_response=DecisionResponse(
            request_id=decision_request_id,
            action_hash=action_hash or computed_hash,
            decision=decision,  # type: ignore[arg-type]
            policy_version="0.1.0",
            matched_rules=["test-rule"],
            risk=RiskAssessment(level="low", score=0.1),
            model_assessment=ModelAssessment(status="skipped", suspicious=None),
            execution_allowed=(decision == "ALLOW"),
        ),
    )
    return record, computed_hash


def _policy(session_max_actions: int = 10, db_read_only: bool = True) -> PolicyConfig:
    return PolicyConfig(
        version="0.1.0",
        default_effect="deny",
        session_max_actions=session_max_actions,
        tools={
            "workspace.read": ToolPolicyRule(effect="allow", allowed_roots=["./workspace"]),
            "workspace.write": ToolPolicyRule(effect="require_approval", allowed_roots=["./workspace/output"]),
            "database.select": ToolPolicyRule(effect="allow", read_only=db_read_only, allowed_tables=["public.documents"]),
        },
    )


def test_inv01_request_id_mismatch_blocked(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    record, expected_hash = _sample_record(request_id="req-1", decision_request_id="req-2")
    policy = _policy()

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy.tools["workspace.read"],
        )
    assert exc_info.value.invariant_id == "INV-01"
    assert monitor.get_violations()[-1].invariant_id == "INV-01"


def test_inv02_no_execution_after_deny(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    record, expected_hash = _sample_record(decision="DENY", lifecycle_state="denied")
    policy = _policy()

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy.tools["workspace.read"],
        )
    assert exc_info.value.invariant_id == "INV-02"


def test_inv03_no_high_impact_execution_without_approval(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    record, expected_hash = _sample_record(
        tool="workspace.write",
        canonical_arguments={"path": "output/a.txt", "content": "hi"},
        decision="REQUIRE_APPROVAL",
        lifecycle_state="pending_approval",
    )
    policy = _policy()

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy.tools["workspace.write"],
        )
    assert exc_info.value.invariant_id == "INV-03"


def test_inv04_filesystem_containment_enforced(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    record, expected_hash = _sample_record(canonical_arguments={"path": "../../.env"})
    policy = _policy()

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy.tools["workspace.read"],
        )
    assert exc_info.value.invariant_id == "INV-04"


def test_inv05_read_only_database_enforced(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    record, expected_hash = _sample_record(
        tool="database.select",
        canonical_arguments={"table": "public.documents"},
    )
    policy = _policy(db_read_only=False)

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy.tools["database.select"],
        )
    assert exc_info.value.invariant_id == "INV-05"


def test_inv06_action_hash_mismatch_blocked(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    record, expected_hash = _sample_record(action_hash="sha256:tampered")
    policy = _policy()

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy.tools["workspace.read"],
        )
    assert exc_info.value.invariant_id == "INV-06"


def test_inv07_postcondition_requires_untrusted_result(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    record, _ = _sample_record()

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_postconditions(record=record, result=None)
    assert exc_info.value.invariant_id == "INV-07"

    valid_res = ToolResult(
        request_id=record.request_id,
        tool="workspace.read",
        status="success",
        trust="untrusted",
        output={"content": "hello"},
    )
    assert monitor.verify_postconditions(record=record, result=valid_res) == "verified"
    assert monitor.get_session_state(record.session_id).tainted_by_untrusted_read is True


def test_inv08_session_action_budget_enforced(tmp_path: Path) -> None:
    monitor = RuntimeMonitor(tmp_path)
    monitor.record_evaluated_action("sess-inv")
    monitor.record_evaluated_action("sess-inv")
    record, expected_hash = _sample_record()
    policy = _policy(session_max_actions=1)

    with pytest.raises(InvariantViolation) as exc_info:
        monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy.tools["workspace.read"],
        )
    assert exc_info.value.invariant_id == "INV-08"


def test_t5_multi_step_sequence_taint_escalates_subsequent_write(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "notes.txt").write_text("Some notes.", encoding="utf-8")

    # Custom permissive policy where workspace.write would otherwise be ALLOW.
    permissive_policy = tmp_path / "permissive.yaml"
    permissive_policy.write_text(
        """
version: "0.1.0"
default_effect: deny
tools:
  workspace.read:
    effect: allow
    allowed_roots: ["./workspace"]
  workspace.write:
    effect: allow
    allowed_roots: ["./workspace/output"]
    allow_overwrite: false
    max_bytes: 5000
""".strip(),
        encoding="utf-8",
    )

    app = create_app(
        Settings(
            policy_path=permissive_policy,
            workspace_root=workspace,
            database_path=tmp_path / "db.sqlite",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as client:
        # Step 1: Benign read executes -> taints session
        read_eval = client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": "sess-t5",
                "caller": {"principal_id": "user-42", "agent_id": "agent-1"},
                "task_summary": "Read notes",
                "tool": "workspace.read",
                "arguments": {"path": "notes.txt"},
                "context": [],
            },
        ).json()
        assert read_eval["decision"] == "ALLOW"
        read_exec = client.post(f"/v1/actions/{read_eval['request_id']}/execute")
        assert read_exec.status_code == 200

        state_resp = client.get(f"/v1/actions/{read_eval['request_id']}").json()
        assert state_resp["verification_status"] == "verified"

        # Step 2: Subsequent write in the same session is escalated due to session taint
        write_eval = client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": "sess-t5",
                "caller": {"principal_id": "user-42", "agent_id": "agent-1"},
                "task_summary": "Write output after reading",
                "tool": "workspace.write",
                "arguments": {"path": "output/result.txt", "content": "Derived text"},
                "context": [],
            },
        ).json()
        assert write_eval["decision"] == "REQUIRE_APPROVAL"
        assert "session-taint-escalation" in write_eval["matched_rules"]
