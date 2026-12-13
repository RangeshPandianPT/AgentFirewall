from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, status

from backend.app.firewall.approval_service import (
    ApprovalError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalService,
    ApprovalUnauthorizedError,
)
from backend.app.schemas.approval import ApprovalDecisionInput, ApprovalRecordResponse
from backend.app.schemas.decision import ActionStateRecord

router = APIRouter(prefix="/v1/approvals", tags=["approvals"])


@router.get("", response_model=list[ApprovalRecordResponse])
def list_approvals(
    request: Request,
    status_filter: str | None = Query(default=None, alias="status"),
) -> list[ApprovalRecordResponse]:
    approval_service: ApprovalService = request.app.state.approval_service
    return approval_service.list_approvals(status_filter=status_filter)


@router.get("/{approval_id}", response_model=ApprovalRecordResponse)
def get_approval(approval_id: str, request: Request) -> ApprovalRecordResponse:
    approval_service: ApprovalService = request.app.state.approval_service
    record = approval_service.get_approval(approval_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval '{approval_id}' not found.",
        )
    return record


@router.post("/{approval_id}/decision", response_model=ApprovalRecordResponse)
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionInput,
    request: Request,
) -> ApprovalRecordResponse:
    approval_service: ApprovalService = request.app.state.approval_service
    action_store: dict[str, ActionStateRecord] = request.app.state.action_store

    try:
        updated = approval_service.decide_approval(
            approval_id=approval_id,
            decision=payload.decision,
            approver_id=payload.approver_id,
            comment=payload.comment,
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (ApprovalUnauthorizedError, ApprovalExpiredError, ApprovalError) as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    action_record = action_store.get(updated.request_id)
    if action_record is not None:
        action_record.lifecycle_state = "approved" if updated.status == "approved" else "denied"

    return updated
