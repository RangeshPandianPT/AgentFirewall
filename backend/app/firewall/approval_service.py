from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlmodel import Field, Session, SQLModel, create_engine, select

from backend.app.schemas.approval import ApprovalAction, ApprovalRecordResponse, ApprovalStatus


class ApprovalError(PermissionError):
    """Base error for approval verification or state failures."""


class ApprovalNotFoundError(LookupError):
    """Raised when an approval ID does not exist."""


class ApprovalExpiredError(ApprovalError):
    """Raised when an approval has passed its expiry timestamp."""


class ApprovalUnauthorizedError(ApprovalError):
    """Raised when an unauthorized principal or agent attempts to decide an approval."""


class ApprovalBindingError(ApprovalError):
    """Raised when execution context does not match the bound action hash or metadata."""


class ApprovalRecordDB(SQLModel, table=True):
    __tablename__ = "approval_records"

    approval_id: str = Field(primary_key=True)
    request_id: str = Field(index=True)
    action_hash: str = Field(index=True)
    principal_id: str
    session_id: str
    policy_version: str
    tool: str
    canonical_arguments_json: str
    status: str = Field(default="pending")
    approver_id: str | None = None
    comment: str | None = None
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    consumed_at: datetime | None = None


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _to_response(row: ApprovalRecordDB) -> ApprovalRecordResponse:
    return ApprovalRecordResponse(
        approval_id=row.approval_id,
        request_id=row.request_id,
        action_hash=row.action_hash,
        principal_id=row.principal_id,
        session_id=row.session_id,
        policy_version=row.policy_version,
        tool=row.tool,
        canonical_arguments=json.loads(row.canonical_arguments_json),
        status=row.status,  # type: ignore[arg-type]
        approver_id=row.approver_id,
        comment=row.comment,
        created_at=_ensure_utc(row.created_at),
        expires_at=_ensure_utc(row.expires_at),
        decided_at=_ensure_utc(row.decided_at) if row.decided_at else None,
        consumed_at=_ensure_utc(row.consumed_at) if row.consumed_at else None,
    )


class ApprovalService:
    """Cryptographically action-bound, single-use, time-bounded human approval store."""

    def __init__(self, db_path: Path, *, ttl_seconds: int = 300) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(
            f"sqlite:///{db_path.resolve()}",
            connect_args={"check_same_thread": False},
        )
        SQLModel.metadata.create_all(self.engine)
        self.ttl_seconds = ttl_seconds

    def create_pending_approval(
        self,
        *,
        approval_id: str,
        request_id: str,
        action_hash: str,
        principal_id: str,
        session_id: str,
        policy_version: str,
        tool: str,
        canonical_arguments: dict[str, Any],
    ) -> ApprovalRecordResponse:
        now = datetime.now(timezone.utc)
        row = ApprovalRecordDB(
            approval_id=approval_id,
            request_id=request_id,
            action_hash=action_hash,
            principal_id=principal_id,
            session_id=session_id,
            policy_version=policy_version,
            tool=tool,
            canonical_arguments_json=json.dumps(
                canonical_arguments, sort_keys=True, ensure_ascii=False
            ),
            status="pending",
            created_at=now,
            expires_at=now + timedelta(seconds=self.ttl_seconds),
        )
        with Session(self.engine) as session:
            session.add(row)
            session.commit()
            session.refresh(row)
            return _to_response(row)

    def decide_approval(
        self,
        *,
        approval_id: str,
        decision: ApprovalAction,
        approver_id: str,
        comment: str | None = None,
    ) -> ApprovalRecordResponse:
        now = datetime.now(timezone.utc)
        with Session(self.engine) as session:
            row = session.get(ApprovalRecordDB, approval_id)
            if row is None:
                raise ApprovalNotFoundError(f"Approval '{approval_id}' not found.")

            # Only the owning human principal may approve/reject/cancel.
            if approver_id != row.principal_id:
                raise ApprovalUnauthorizedError(
                    f"Approver '{approver_id}' is not authorized for principal '{row.principal_id}'."
                )

            if _ensure_utc(row.expires_at) < now:
                row.status = "expired"
                session.add(row)
                session.commit()
                raise ApprovalExpiredError(f"Approval '{approval_id}' has expired.")

            if row.status != "pending":
                raise ApprovalError(
                    f"Approval '{approval_id}' cannot be decided in state '{row.status}'."
                )

            status_map: dict[ApprovalAction, ApprovalStatus] = {
                "approve-once": "approved",
                "reject": "rejected",
                "cancel": "cancelled",
            }
            row.status = status_map[decision]
            row.approver_id = approver_id
            row.comment = comment
            row.decided_at = now
            session.add(row)
            session.commit()
            session.refresh(row)
            return _to_response(row)

    def verify_and_consume_approval(
        self,
        *,
        approval_id: str,
        expected_action_hash: str,
        expected_principal_id: str,
        expected_session_id: str,
        expected_policy_version: str,
    ) -> ApprovalRecordResponse:
        """Verify cryptographic binding and consume the single-use approval token."""
        now = datetime.now(timezone.utc)
        with Session(self.engine) as session:
            row = session.get(ApprovalRecordDB, approval_id)
            if row is None:
                raise ApprovalNotFoundError(f"Approval '{approval_id}' not found.")

            if _ensure_utc(row.expires_at) < now:
                row.status = "expired"
                session.add(row)
                session.commit()
                raise ApprovalExpiredError(f"Approval '{approval_id}' has expired.")

            if row.status != "approved":
                raise ApprovalError(
                    f"Approval '{approval_id}' is not in 'approved' state (current: '{row.status}')."
                )

            if (
                row.action_hash != expected_action_hash
                or row.principal_id != expected_principal_id
                or row.session_id != expected_session_id
                or row.policy_version != expected_policy_version
            ):
                raise ApprovalBindingError(
                    "Approval binding mismatch: action hash, principal, session, or policy changed."
                )

            row.status = "consumed"
            row.consumed_at = now
            session.add(row)
            session.commit()
            session.refresh(row)
            return _to_response(row)

    def get_approval(self, approval_id: str) -> ApprovalRecordResponse | None:
        with Session(self.engine) as session:
            row = session.get(ApprovalRecordDB, approval_id)
            return _to_response(row) if row is not None else None

    def list_approvals(self, status_filter: str | None = None) -> list[ApprovalRecordResponse]:
        with Session(self.engine) as session:
            stmt = select(ApprovalRecordDB)
            if status_filter:
                stmt = stmt.where(ApprovalRecordDB.status == status_filter)
            rows = session.exec(stmt.order_by(ApprovalRecordDB.created_at.desc())).all()
            return [_to_response(r) for r in rows]
