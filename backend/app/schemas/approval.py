from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ApprovalAction = Literal["approve-once", "reject", "cancel"]
ApprovalStatus = Literal["pending", "approved", "rejected", "cancelled", "expired", "consumed"]


class ApprovalDecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: ApprovalAction
    approver_id: str = Field(min_length=1, max_length=128)
    comment: str | None = Field(default=None, max_length=500)


class ApprovalRecordResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_id: str
    request_id: str
    action_hash: str
    principal_id: str
    session_id: str
    policy_version: str
    tool: str
    canonical_arguments: dict[str, Any]
    status: ApprovalStatus
    approver_id: str | None = None
    comment: str | None = None
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    consumed_at: datetime | None = None
