from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlmodel import Field, Session, SQLModel, create_engine, select

from backend.app.audit.hash_chain import (
    GENESIS_HASH,
    build_signed_checkpoint,
    compute_event_hash,
    verify_audit_chain,
)
from backend.app.firewall.provenance import redact_sensitive_text
from backend.app.schemas.audit import (
    AuditChainVerificationResponse,
    AuditEvent,
    AuditEventType,
)


class AuditStorageUnavailableError(RuntimeError):
    """Raised when the append-only audit store cannot persist an event."""


class AuditEventDB(SQLModel, table=True):
    __tablename__ = "audit_events"

    seq_num: int | None = Field(default=None, primary_key=True)
    event_id: str = Field(index=True, unique=True)
    timestamp: datetime
    request_id: str = Field(index=True)
    session_id: str = Field(index=True)
    event_type: str = Field(index=True)
    tool: str
    action_hash: str
    decision: str | None = None
    policy_version: str
    model_tag: str | None = None
    model_status: str | None = None
    approval_status: str | None = None
    execution_status: str | None = None
    verification_status: str | None = None
    redactions_applied: bool = False
    detail_json: str = "{}"
    prev_event_hash: str
    event_hash: str


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _redact_value(value: Any) -> tuple[Any, bool]:
    """Recursively redact sensitive tokens from strings, lists, and dicts."""
    if isinstance(value, str):
        scrubbed = redact_sensitive_text(value)
        return scrubbed, (scrubbed != value)
    if isinstance(value, list):
        changed = False
        out = []
        for item in value:
            scrubbed_item, item_changed = _redact_value(item)
            out.append(scrubbed_item)
            changed = changed or item_changed
        return out, changed
    if isinstance(value, dict):
        changed = False
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            scrubbed_v, v_changed = _redact_value(v)
            out_dict[str(k)] = scrubbed_v
            changed = changed or v_changed
        return out_dict, changed
    return value, False


def _row_to_event(row: AuditEventDB) -> AuditEvent:
    assert row.seq_num is not None
    return AuditEvent(
        seq_num=row.seq_num,
        event_id=row.event_id,
        timestamp=_ensure_utc(row.timestamp),
        request_id=row.request_id,
        session_id=row.session_id,
        event_type=row.event_type,  # type: ignore[arg-type]
        tool=row.tool,
        action_hash=row.action_hash,
        decision=row.decision,
        policy_version=row.policy_version,
        model_tag=row.model_tag,
        model_status=row.model_status,
        approval_status=row.approval_status,
        execution_status=row.execution_status,
        verification_status=row.verification_status,
        redactions_applied=row.redactions_applied,
        detail=json.loads(row.detail_json),
        prev_event_hash=row.prev_event_hash,
        event_hash=row.event_hash,
    )


class AuditLogger:
    """Append-only, redacted, hash-chained audit logger backed by SQLite."""

    def __init__(self, db_path: Path, *, hmac_key: str | None = None) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(
            f"sqlite:///{db_path.resolve()}",
            connect_args={"check_same_thread": False},
        )
        SQLModel.metadata.create_all(self.engine)
        self.hmac_key = hmac_key
        self.available = True

    def log_event(
        self,
        *,
        request_id: str,
        session_id: str,
        event_type: AuditEventType,
        tool: str,
        action_hash: str,
        policy_version: str,
        decision: str | None = None,
        model_tag: str | None = None,
        model_status: str | None = None,
        approval_status: str | None = None,
        execution_status: str | None = None,
        verification_status: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> AuditEvent:
        if not self.available:
            raise AuditStorageUnavailableError("Audit storage is marked unavailable.")

        redacted_detail, redactions_applied = _redact_value(detail or {})
        now = datetime.now(timezone.utc)
        event_id = f"evt-{uuid.uuid4().hex[:12]}"

        try:
            with Session(self.engine) as session:
                last_row = session.exec(
                    select(AuditEventDB).order_by(AuditEventDB.seq_num.desc()).limit(1)
                ).first()

                next_seq = (last_row.seq_num + 1) if (last_row and last_row.seq_num is not None) else 1
                prev_hash = last_row.event_hash if last_row else GENESIS_HASH

                hashable_payload = {
                    "seq_num": next_seq,
                    "event_id": event_id,
                    "timestamp": now.isoformat(),
                    "request_id": request_id,
                    "session_id": session_id,
                    "event_type": event_type,
                    "tool": tool,
                    "action_hash": action_hash,
                    "decision": decision,
                    "policy_version": policy_version,
                    "model_tag": model_tag,
                    "model_status": model_status,
                    "approval_status": approval_status,
                    "execution_status": execution_status,
                    "verification_status": verification_status,
                    "redactions_applied": redactions_applied,
                    "detail": redacted_detail,
                }
                event_hash = compute_event_hash(
                    payload=hashable_payload,
                    prev_event_hash=prev_hash,
                    hmac_key=self.hmac_key,
                )

                row = AuditEventDB(
                    seq_num=next_seq,
                    event_id=event_id,
                    timestamp=now,
                    request_id=request_id,
                    session_id=session_id,
                    event_type=event_type,
                    tool=tool,
                    action_hash=action_hash,
                    decision=decision,
                    policy_version=policy_version,
                    model_tag=model_tag,
                    model_status=model_status,
                    approval_status=approval_status,
                    execution_status=execution_status,
                    verification_status=verification_status,
                    redactions_applied=redactions_applied,
                    detail_json=json.dumps(redacted_detail, sort_keys=True, ensure_ascii=False),
                    prev_event_hash=prev_hash,
                    event_hash=event_hash,
                )
                session.add(row)
                session.commit()
                session.refresh(row)
                return _row_to_event(row)
        except Exception as exc:
            if isinstance(exc, AuditStorageUnavailableError):
                raise
            raise AuditStorageUnavailableError(f"Failed to write audit event: {exc}") from exc

    def query_events(
        self,
        *,
        request_id: str | None = None,
        session_id: str | None = None,
        event_type: str | None = None,
        decision: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditEvent]:
        with Session(self.engine) as session:
            stmt = select(AuditEventDB)
            if request_id:
                stmt = stmt.where(AuditEventDB.request_id == request_id)
            if session_id:
                stmt = stmt.where(AuditEventDB.session_id == session_id)
            if event_type:
                stmt = stmt.where(AuditEventDB.event_type == event_type)
            if decision:
                stmt = stmt.where(AuditEventDB.decision == decision)

            rows = session.exec(
                stmt.order_by(AuditEventDB.seq_num.asc()).offset(offset).limit(limit)
            ).all()
            return [_row_to_event(r) for r in rows]

    def verify_integrity(self) -> AuditChainVerificationResponse:
        with Session(self.engine) as session:
            rows = session.exec(
                select(AuditEventDB).order_by(AuditEventDB.seq_num.asc())
            ).all()
            events = [_row_to_event(r) for r in rows]
            return verify_audit_chain(events, hmac_key=self.hmac_key)

    def export_signed_checkpoint(self) -> dict[str, Any]:
        with Session(self.engine) as session:
            rows = session.exec(
                select(AuditEventDB).order_by(AuditEventDB.seq_num.asc())
            ).all()
            events = [_row_to_event(r) for r in rows]
            return build_signed_checkpoint(events, hmac_key=self.hmac_key)
