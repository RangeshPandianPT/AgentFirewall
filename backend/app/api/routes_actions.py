from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, status

from backend.app.config import PolicyConfig
from backend.app.firewall.normalizer import NormalizationError, compute_action_hash, normalize_action
from backend.app.schemas.action import ActionRequest, ToolResult
from backend.app.schemas.decision import (
    ActionStateRecord,
    DecisionOutcome,
    DecisionResponse,
    ModelAssessment,
    RiskAssessment,
)
from backend.app.tools.base import ToolExecutionError, ToolRegistry, ToolSecurityViolation

router = APIRouter(prefix="/v1/actions", tags=["actions"])

# Phase 1 in-memory request store (persisted via SQLModel in later phases).
_ACTION_STORE: dict[str, ActionStateRecord] = {}


def _evaluate_gateway_baseline(
    tool: str, policy: PolicyConfig
) -> tuple[DecisionOutcome, list[str], str]:
    """Phase 1 baseline default-deny evaluation before full Phase 3 policy engine."""
    rule = policy.tools.get(tool)
    if rule is None:
        if policy.default_effect == "allow":
            return "ALLOW", ["default-allow"], "Allowed by default policy."
        return "DENY", ["default-deny"], f"Tool '{tool}' has no explicit allow rule."

    if rule.effect == "allow":
        return "ALLOW", [f"{tool}-allow"], f"Tool '{tool}' permitted by policy."
    if rule.effect == "require_approval":
        return (
            "REQUIRE_APPROVAL",
            [f"{tool}-requires-approval"],
            f"Tool '{tool}' requires explicit human approval.",
        )
    return "DENY", [f"{tool}-deny"], f"Tool '{tool}' is explicitly denied by policy."


@router.post("/evaluate", response_model=DecisionResponse)
def evaluate_action(payload: ActionRequest, request: Request) -> DecisionResponse:
    policy: PolicyConfig = request.app.state.policy

    # Server always assigns the authoritative request_id.
    server_request_id = f"req-{uuid.uuid4().hex[:12]}"

    try:
        normalized = normalize_action(payload, policy_version=policy.version)
    except NormalizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    decision, matched_rules, reason = _evaluate_gateway_baseline(normalized.tool, policy)

    risk_score = 0.10 if decision == "ALLOW" else (0.50 if decision == "REQUIRE_APPROVAL" else 0.90)
    risk_level: Literal["low", "medium", "high"] = (
        "low" if decision == "ALLOW" else ("medium" if decision == "REQUIRE_APPROVAL" else "high")
    )

    approval_id = f"approval-{uuid.uuid4().hex[:12]}" if decision == "REQUIRE_APPROVAL" else None

    response = DecisionResponse(
        request_id=server_request_id,
        action_hash=normalized.action_hash,
        decision=decision,
        policy_version=policy.version,
        matched_rules=matched_rules,
        risk=RiskAssessment(level=risk_level, score=risk_score),
        model_assessment=ModelAssessment(status="skipped", suspicious=None),
        approval_id=approval_id,
        execution_allowed=(decision == "ALLOW"),
        reason=reason,
    )

    lifecycle: Literal["evaluated", "pending_approval", "approved", "denied", "executed"] = (
        "pending_approval"
        if decision == "REQUIRE_APPROVAL"
        else ("denied" if decision == "DENY" else "evaluated")
    )

    _ACTION_STORE[server_request_id] = ActionStateRecord(
        request_id=server_request_id,
        session_id=payload.session_id,
        principal_id=payload.caller.principal_id,
        tool=normalized.tool,
        canonical_arguments=normalized.canonical_arguments,
        action_hash=normalized.action_hash,
        decision=decision,
        lifecycle_state=lifecycle,
        decision_response=response,
    )

    return response


@router.post("/{request_id}/execute", response_model=ToolResult)
async def execute_action(request_id: str, request: Request) -> ToolResult:
    record = _ACTION_STORE.get(request_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Action request '{request_id}' not found.",
        )

    if record.lifecycle_state == "executed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action '{request_id}' has already been executed.",
        )

    if record.decision != "ALLOW" and record.lifecycle_state != "approved":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Execution blocked: decision is '{record.decision}'.",
        )

    policy: PolicyConfig = request.app.state.policy
    registry: ToolRegistry = request.app.state.tool_registry

    expected_hash = compute_action_hash(
        tool=record.tool,
        canonical_arguments=record.canonical_arguments,
        principal_id=record.principal_id,
        session_id=record.session_id,
        policy_version=policy.version,
    )
    if expected_hash != record.action_hash:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Action hash mismatch; execution aborted.",
        )

    adapter = registry.get(record.tool)
    policy_rule = policy.tools.get(record.tool)
    if adapter is None or policy_rule is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"No permitted adapter registered for tool '{record.tool}'.",
        )

    try:
        result = await adapter.execute(
            record.canonical_arguments,
            request_id=record.request_id,
            policy_rule=policy_rule,
        )
    except ToolSecurityViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ToolExecutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    record.lifecycle_state = "executed"
    return result


@router.get("/{request_id}", response_model=ActionStateRecord)
def get_action_status(request_id: str) -> ActionStateRecord:
    record = _ACTION_STORE.get(request_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Action request '{request_id}' not found.",
        )
    return record
