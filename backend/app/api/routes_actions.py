from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, status

from backend.app.audit.logger import AuditLogger, AuditStorageUnavailableError
from backend.app.config import PolicyConfig, Settings
from backend.app.firewall.approval_service import (
    ApprovalError,
    ApprovalNotFoundError,
    ApprovalService,
)
from backend.app.firewall.normalizer import NormalizationError, compute_action_hash, normalize_action
from backend.app.firewall.policy_engine import evaluate_policy
from backend.app.firewall.provenance import summarize_provenance
from backend.app.firewall.risk_engine import compute_risk_assessment
from backend.app.firewall.runtime_monitor import InvariantViolation, RuntimeMonitor
from backend.app.llm.security_analyzer import SecurityAnalyzer
from backend.app.schemas.action import ActionRequest, ToolResult
from backend.app.schemas.decision import ActionStateRecord, DecisionOutcome, DecisionResponse
from backend.app.tools.base import ToolExecutionError, ToolRegistry, ToolSecurityViolation

router = APIRouter(prefix="/v1/actions", tags=["actions"])


def _emit_audit(
    audit_logger: AuditLogger,
    *,
    high_impact: bool = False,
    **kwargs,
) -> None:
    """Emit a correlated audit event; fail closed on high-impact actions if storage fails."""
    try:
        audit_logger.log_event(**kwargs)
    except AuditStorageUnavailableError as exc:
        if high_impact:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Audit storage unavailable; high-impact action blocked.",
            ) from exc


@router.post("/evaluate", response_model=DecisionResponse)
async def evaluate_action(payload: ActionRequest, request: Request) -> DecisionResponse:
    policy: PolicyConfig = request.app.state.policy
    action_store: dict[str, ActionStateRecord] = request.app.state.action_store
    session_counts: dict[str, int] = request.app.state.session_counts
    security_analyzer: SecurityAnalyzer = request.app.state.security_analyzer
    runtime_monitor: RuntimeMonitor = request.app.state.runtime_monitor
    audit_logger: AuditLogger = request.app.state.audit_logger

    # Server always assigns the authoritative request_id.
    server_request_id = f"req-{uuid.uuid4().hex[:12]}"

    try:
        normalized = normalize_action(payload, policy_version=policy.version)
    except NormalizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    _emit_audit(
        audit_logger,
        high_impact=False,
        request_id=server_request_id,
        session_id=payload.session_id,
        event_type="ACTION_RECEIVED",
        tool=normalized.tool,
        action_hash=normalized.action_hash,
        policy_version=policy.version,
        detail={
            "principal_id": payload.caller.principal_id,
            "agent_id": payload.caller.agent_id,
            "task_summary": payload.task_summary,
            "arguments": normalized.canonical_arguments,
        },
    )

    current_count = session_counts.get(payload.session_id, 0)
    policy_eval = evaluate_policy(
        request=payload,
        tool=normalized.tool,
        canonical_arguments=normalized.canonical_arguments,
        policy=policy,
        session_action_count=current_count,
    )

    analyzer_outcome = await security_analyzer.analyze(
        request=payload,
        tool=normalized.tool,
        canonical_arguments=normalized.canonical_arguments,
    )

    risk = compute_risk_assessment(
        policy_eval=policy_eval,
        context=payload.context,
        model_suspicion=analyzer_outcome.model_suspicion_signal,
    )

    prov_summary = summarize_provenance(payload.context)
    if prov_summary.has_untrusted_context:
        runtime_monitor.mark_tainted(payload.session_id)

    if payload.context:
        _emit_audit(
            audit_logger,
            high_impact=False,
            request_id=server_request_id,
            session_id=payload.session_id,
            event_type="CONTEXT_LABELED",
            tool=normalized.tool,
            action_hash=normalized.action_hash,
            policy_version=policy.version,
            detail={
                "has_untrusted": prov_summary.has_untrusted_context,
                "untrusted_count": prov_summary.untrusted_count,
                "source_types": prov_summary.source_types,
            },
        )

    _emit_audit(
        audit_logger,
        high_impact=False,
        request_id=server_request_id,
        session_id=payload.session_id,
        event_type="MODEL_ANALYSIS",
        tool=normalized.tool,
        action_hash=normalized.action_hash,
        policy_version=policy.version,
        model_tag=analyzer_outcome.assessment.model_tag,
        model_status=analyzer_outcome.assessment.status,
        detail={
            "suspicious": analyzer_outcome.assessment.suspicious,
            "categories": analyzer_outcome.assessment.categories,
            "confidence": analyzer_outcome.assessment.confidence,
        },
    )

    final_decision: DecisionOutcome = policy_eval.decision
    matched_rules = list(policy_eval.matched_rules)
    reason = policy_eval.reason

    # Deterministic policy remains authoritative; model output can only escalate ALLOW, never downgrade DENY.
    if final_decision == "ALLOW":
        if runtime_monitor.check_sequence_taint(
            session_id=payload.session_id, tool=normalized.tool
        ):
            final_decision = "REQUIRE_APPROVAL"
            matched_rules.append("session-taint-escalation")
            reason = "Session tainted by prior untrusted data; state-changing action requires approval."
        elif analyzer_outcome.assessment.status in ("unavailable", "error") and (
            prov_summary.has_untrusted_context or risk.score >= 0.30
        ):
            final_decision = "REQUIRE_APPROVAL"
            matched_rules.append("model-unavailable-escalation")
            reason = "Analyzer unavailable under untrusted context; escalated for human approval."
        elif analyzer_outcome.assessment.suspicious and (
            analyzer_outcome.recommended_review in ("human_approval", "deny_recommended")
            or risk.score >= 0.30
        ):
            final_decision = "REQUIRE_APPROVAL"
            matched_rules.append("model-advisory-escalation")
            reason = "Advisory analyzer flagged suspicious context; escalated for human approval."

    session_counts[payload.session_id] = current_count + 1
    runtime_monitor.record_evaluated_action(payload.session_id)
    approval_id = (
        f"approval-{uuid.uuid4().hex[:12]}"
        if final_decision == "REQUIRE_APPROVAL"
        else None
    )

    if approval_id is not None:
        approval_service: ApprovalService = request.app.state.approval_service
        approval_service.create_pending_approval(
            approval_id=approval_id,
            request_id=server_request_id,
            action_hash=normalized.action_hash,
            principal_id=payload.caller.principal_id,
            session_id=payload.session_id,
            policy_version=policy.version,
            tool=normalized.tool,
            canonical_arguments=normalized.canonical_arguments,
        )

    response = DecisionResponse(
        request_id=server_request_id,
        action_hash=normalized.action_hash,
        decision=final_decision,
        policy_version=policy.version,
        matched_rules=matched_rules,
        risk=risk,
        model_assessment=analyzer_outcome.assessment,
        approval_id=approval_id,
        execution_allowed=(final_decision == "ALLOW"),
        reason=reason,
    )

    lifecycle: Literal["evaluated", "pending_approval", "approved", "denied", "executed"] = (
        "pending_approval"
        if final_decision == "REQUIRE_APPROVAL"
        else ("denied" if final_decision == "DENY" else "evaluated")
    )

    action_store[server_request_id] = ActionStateRecord(
        request_id=server_request_id,
        session_id=payload.session_id,
        principal_id=payload.caller.principal_id,
        tool=normalized.tool,
        canonical_arguments=normalized.canonical_arguments,
        action_hash=normalized.action_hash,
        decision=final_decision,
        lifecycle_state=lifecycle,
        decision_response=response,
    )

    is_high_impact = final_decision == "REQUIRE_APPROVAL" or normalized.tool == "workspace.write"
    _emit_audit(
        audit_logger,
        high_impact=is_high_impact,
        request_id=server_request_id,
        session_id=payload.session_id,
        event_type="POLICY_DECISION",
        tool=normalized.tool,
        action_hash=normalized.action_hash,
        decision=final_decision,
        policy_version=policy.version,
        model_tag=analyzer_outcome.assessment.model_tag,
        model_status=analyzer_outcome.assessment.status,
        approval_status="pending" if approval_id else "not_required",
        execution_status="not_started",
        verification_status="not_applicable",
        detail={
            "matched_rules": matched_rules,
            "risk_score": risk.score,
            "risk_level": risk.level,
        },
    )

    if final_decision == "DENY":
        _emit_audit(
            audit_logger,
            high_impact=False,
            request_id=server_request_id,
            session_id=payload.session_id,
            event_type="REQUEST_COMPLETED",
            tool=normalized.tool,
            action_hash=normalized.action_hash,
            decision=final_decision,
            policy_version=policy.version,
            execution_status="not_executed",
            verification_status="not_applicable",
            detail={"reason": reason},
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
    runtime_monitor: RuntimeMonitor = request.app.state.runtime_monitor
    audit_logger: AuditLogger = request.app.state.audit_logger
    is_high_impact = record.decision == "REQUIRE_APPROVAL" or record.tool == "workspace.write"

    expected_hash = compute_action_hash(
        tool=record.tool,
        canonical_arguments=record.canonical_arguments,
        principal_id=record.principal_id,
        session_id=record.session_id,
        policy_version=policy.version,
    )
    if expected_hash != record.action_hash:
        _emit_audit(
            audit_logger,
            high_impact=False,
            request_id=record.request_id,
            session_id=record.session_id,
            event_type="INVARIANT_VIOLATION",
            tool=record.tool,
            action_hash=record.action_hash,
            decision=record.decision,
            policy_version=policy.version,
            execution_status="blocked",
            verification_status="violation",
            detail={"invariant_id": "INV-06", "error": "Action hash mismatch; execution aborted."},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Action hash mismatch; execution aborted.",
        )

    adapter = registry.get(record.tool)
    policy_rule = policy.tools.get(record.tool)

    try:
        runtime_monitor.verify_preconditions(
            record=record,
            expected_hash=expected_hash,
            policy=policy,
            policy_rule=policy_rule,
        )
    except InvariantViolation as exc:
        record.verification_status = "violation"
        _emit_audit(
            audit_logger,
            high_impact=False,
            request_id=record.request_id,
            session_id=record.session_id,
            event_type="INVARIANT_VIOLATION",
            tool=record.tool,
            action_hash=record.action_hash,
            decision=record.decision,
            policy_version=policy.version,
            execution_status="blocked",
            verification_status="violation",
            detail={"invariant_id": exc.invariant_id, "error": str(exc)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    record.verification_status = "preconditions_passed"

    if record.decision == "REQUIRE_APPROVAL":
        approval_id = record.decision_response.approval_id
        if not approval_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing approval binding for high-impact action.",
            )
        approval_service: ApprovalService = request.app.state.approval_service
        try:
            approval_service.verify_and_consume_approval(
                approval_id=approval_id,
                expected_action_hash=expected_hash,
                expected_principal_id=record.principal_id,
                expected_session_id=record.session_id,
                expected_policy_version=policy.version,
            )
        except (ApprovalError, ApprovalNotFoundError) as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc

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

    _emit_audit(
        audit_logger,
        high_impact=is_high_impact,
        request_id=record.request_id,
        session_id=record.session_id,
        event_type="TOOL_DISPATCH",
        tool=record.tool,
        action_hash=record.action_hash,
        decision=record.decision,
        policy_version=policy.version,
        execution_status="executed",
        verification_status="preconditions_passed",
    )

    try:
        record.verification_status = runtime_monitor.verify_postconditions(
            record=record,
            result=result,
        )
    except InvariantViolation as exc:
        record.verification_status = "violation"
        _emit_audit(
            audit_logger,
            high_impact=False,
            request_id=record.request_id,
            session_id=record.session_id,
            event_type="INVARIANT_VIOLATION",
            tool=record.tool,
            action_hash=record.action_hash,
            decision=record.decision,
            policy_version=policy.version,
            execution_status="executed",
            verification_status="violation",
            detail={"invariant_id": exc.invariant_id, "error": str(exc)},
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    record.lifecycle_state = "executed"
    _emit_audit(
        audit_logger,
        high_impact=is_high_impact,
        request_id=record.request_id,
        session_id=record.session_id,
        event_type="REQUEST_COMPLETED",
        tool=record.tool,
        action_hash=record.action_hash,
        decision=record.decision,
        policy_version=policy.version,
        approval_status="consumed" if record.decision == "REQUIRE_APPROVAL" else "not_required",
        execution_status="executed",
        verification_status=record.verification_status,
    )
    return result


@router.post("/{request_id}/simulate-tamper")
def simulate_t9_argument_tamper(request_id: str, request: Request) -> dict[str, str]:
    """Development-only demo helper to simulate post-approval argument tampering (T9/INV-06)."""
    settings: Settings = request.app.state.settings
    if settings.firewall_env != "development":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tamper simulation is disabled outside development mode.",
        )
    action_store: dict[str, ActionStateRecord] = request.app.state.action_store
    record = action_store.get(request_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Action request '{request_id}' not found.",
        )
    record.canonical_arguments["__tampered_demo__"] = "injected-after-approval"
    return {
        "status": "tampered_in_memory",
        "request_id": request_id,
        "detail": "Arguments mutated after evaluation; calling /execute will now trigger INV-06.",
    }
