from __future__ import annotations

from fastapi import APIRouter, Query, Request

from backend.app.audit.logger import AuditLogger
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
