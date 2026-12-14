from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


DecisionOutcome = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
RiskLevel = Literal["low", "medium", "high"]
ModelStatus = Literal["completed", "unavailable", "skipped", "error"]


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: RiskLevel
    score: float = Field(ge=0.0, le=1.0)


class ModelAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: ModelStatus
    suspicious: bool | None = None
    categories: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_spans: list[str] = Field(default_factory=list)
    recommended_review: str | None = None
    model_tag: str | None = None
    prompt_version: str | None = None
    duration_ms: float | None = None


class DecisionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    action_hash: str
    decision: DecisionOutcome
    policy_version: str
    matched_rules: list[str]
    risk: RiskAssessment
    model_assessment: ModelAssessment
    approval_id: str | None = None
    execution_allowed: bool
    reason: str | None = None


class ActionStateRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    session_id: str
    principal_id: str
    tool: str
    canonical_arguments: dict[str, Any]
    action_hash: str
    decision: DecisionOutcome
    lifecycle_state: Literal["evaluated", "pending_approval", "approved", "denied", "executed"]
    verification_status: Literal[
        "not_applicable", "preconditions_passed", "verified", "violation"
    ] = "not_applicable"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    decision_response: DecisionResponse
