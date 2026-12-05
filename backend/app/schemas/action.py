from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


SourceType = Literal["user_input", "system", "retrieved_document", "tool_output"]
TrustLevel = Literal["trusted", "untrusted"]


class ContextItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_type: SourceType
    trust: TrustLevel
    content: str = Field(min_length=1, max_length=20000)


class CallerContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    principal_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)


class ActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str | None = Field(default=None, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    caller: CallerContext
    task_summary: str = Field(min_length=1, max_length=2000)
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: list[ContextItem] = Field(default_factory=list)
    requested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ToolResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    tool: str
    status: Literal["success", "error", "timeout"]
    trust: Literal["untrusted"] = "untrusted"
    output: Any = None
    error: str | None = None
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
