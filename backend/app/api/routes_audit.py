from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query, Request

from backend.app.audit.logger import AuditLogger
from backend.app.firewall.runtime_monitor import RuntimeMonitor
from backend.app.schemas.audit import AuditChainVerificationResponse, AuditEvent

router = APIRouter(prefix="/v1/audit", tags=["audit"])


@router.get("/events", response_model=list[AuditEvent])
def list_audit_events(
    request: Request,
    request_id: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> list[AuditEvent]:
    audit_logger: AuditLogger = request.app.state.audit_logger
    return audit_logger.query_events(
        request_id=request_id,
        session_id=session_id,
        event_type=event_type,
        decision=decision,
        limit=limit,
        offset=offset,
    )


@router.get("/verify", response_model=AuditChainVerificationResponse)
def verify_audit_integrity(request: Request) -> AuditChainVerificationResponse:
    audit_logger: AuditLogger = request.app.state.audit_logger
    return audit_logger.verify_integrity()


@router.get("/checkpoint")
def get_signed_checkpoint(request: Request) -> dict[str, Any]:
    """Export a signed Merkle-root checkpoint for external audit anchoring."""
    audit_logger: AuditLogger = request.app.state.audit_logger
    return audit_logger.export_signed_checkpoint()


@router.get("/sessions", tags=["runtime"])
def list_runtime_sessions(request: Request) -> dict[str, Any]:
    runtime_monitor: RuntimeMonitor = request.app.state.runtime_monitor
    return {
        "sessions": runtime_monitor.list_sessions(),
        "violations": [v.model_dump(mode="json") for v in runtime_monitor.get_violations()],
    }
