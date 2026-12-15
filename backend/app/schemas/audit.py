from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AuditEventType = Literal[
    "ACTION_RECEIVED",
    "CONTEXT_LABELED",
    "MODEL_ANALYSIS",
    "POLICY_DECISION",
    "APPROVAL_DECISION",
    "TOOL_DISPATCH",
    "INVARIANT_VIOLATION",
    "REQUEST_COMPLETED",
]


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq_num: int
    event_id: str
    timestamp: datetime
    request_id: str
    session_id: str
    event_type: AuditEventType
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
    detail: dict[str, Any] = Field(default_factory=dict)
    prev_event_hash: str
    event_hash: str


class AuditChainVerificationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    total_events: int
    broken_at_index: int | None = None
    broken_event_id: str | None = None
    reason: str | None = None
