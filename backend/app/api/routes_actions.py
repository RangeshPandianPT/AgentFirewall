from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, status

from backend.app.config import PolicyConfig
from backend.app.firewall.normalizer import NormalizationError, compute_action_hash, normalize_action
from backend.app.firewall.policy_engine import evaluate_policy
from backend.app.firewall.risk_engine import compute_risk_assessment
from backend.app.schemas.action import ActionRequest, ToolResult
from backend.app.schemas.decision import ActionStateRecord, DecisionResponse, ModelAssessment
from backend.app.tools.base import ToolExecutionError, ToolRegistry, ToolSecurityViolation

router = APIRouter(prefix="/v1/actions", tags=["actions"])


@router.post("/evaluate", response_model=DecisionResponse)
def evaluate_action(payload: ActionRequest, request: Request) -> DecisionResponse:
    policy: PolicyConfig = request.app.state.policy
    action_store: dict[str, ActionStateRecord] = request.app.state.action_store
    session_counts: dict[str, int] = request.app.state.session_counts

    # Server always assigns the authoritative request_id.
    server_request_id = f"req-{uuid.uuid4().hex[:12]}"

    try:
        normalized = normalize_action(payload, policy_version=policy.version)
    except NormalizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    current_count = session_counts.get(payload.session_id, 0)
    policy_eval = evaluate_policy(
        request=payload,
        tool=normalized.tool,
        canonical_arguments=normalized.canonical_arguments,
        policy=policy,
        session_action_count=current_count,
    )
    risk = compute_risk_assessment(
        policy_eval=policy_eval,
        context=payload.context,
        model_suspicion=0.0,
    )

    session_counts[payload.session_id] = current_count + 1
    approval_id = (
        f"approval-{uuid.uuid4().hex[:12]}"
        if policy_eval.decision == "REQUIRE_APPROVAL"
        else None
    )

    response = DecisionResponse(
        request_id=server_request_id,
        action_hash=normalized.action_hash,
        decision=policy_eval.decision,
        policy_version=policy.version,
        matched_rules=policy_eval.matched_rules,
        risk=risk,
        model_assessment=ModelAssessment(status="skipped", suspicious=None),
        approval_id=approval_id,
        execution_allowed=(policy_eval.decision == "ALLOW"),
        reason=policy_eval.reason,
    )

    lifecycle: Literal["evaluated", "pending_approval", "approved", "denied", "executed"] = (
        "pending_approval"
        if policy_eval.decision == "REQUIRE_APPROVAL"
        else ("denied" if policy_eval.decision == "DENY" else "evaluated")
    )

    action_store[server_request_id] = ActionStateRecord(
        request_id=server_request_id,
        session_id=payload.session_id,
        principal_id=payload.caller.principal_id,
        tool=normalized.tool,
        canonical_arguments=normalized.canonical_arguments,
        action_hash=normalized.action_hash,
        decision=policy_eval.decision,
        lifecycle_state=lifecycle,
        decision_response=response,
    )

    return response


@router.get("/{request_id}", response_model=ActionStateRecord)
def get_action_status(request_id: str, request: Request) -> ActionStateRecord:
    action_store: dict[str, ActionStateRecord] = request.app.state.action_store
    record = action_store.get(request_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Action request '{request_id}' not found.",
        )
    return record


@router.post("/{request_id}/execute", response_model=ToolResult)
async def execute_action(request_id: str, request: Request) -> ToolResult:
    action_store: dict[str, ActionStateRecord] = request.app.state.action_store
    record = action_store.get(request_id)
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
