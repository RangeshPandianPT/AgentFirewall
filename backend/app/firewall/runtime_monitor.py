from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from backend.app.config import PolicyConfig, ToolPolicyRule
from backend.app.schemas.action import ToolResult
from backend.app.schemas.decision import ActionStateRecord


class InvariantViolation(PermissionError):
    """Raised when a runtime security invariant (INV-01..INV-08) is violated."""

    def __init__(self, invariant_id: str, message: str) -> None:
        self.invariant_id = invariant_id
        super().__init__(f"[{invariant_id}] {message}")


class InvariantViolationEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    invariant_id: str
    request_id: str
    session_id: str
    tool: str
    detail: str
    recorded_at: datetime


@dataclass
class SessionSecurityState:
    session_id: str
    action_count: int = 0
    tainted_by_untrusted_read: bool = False
    tools_executed: list[str] = field(default_factory=list)


class RuntimeMonitor:
    """Enforces observable preconditions, postconditions, and session taint invariants."""

    def __init__(self, workspace_root: Path) -> None:
        self.workspace_root = workspace_root.resolve()
        self._sessions: dict[str, SessionSecurityState] = {}
        self._violations: list[InvariantViolationEvent] = []

    def get_session_state(self, session_id: str) -> SessionSecurityState:
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionSecurityState(session_id=session_id)
        return self._sessions[session_id]

    def mark_tainted(self, session_id: str) -> None:
        state = self.get_session_state(session_id)
        state.tainted_by_untrusted_read = True

    def record_evaluated_action(self, session_id: str) -> None:
        state = self.get_session_state(session_id)
        state.action_count += 1

    def check_sequence_taint(self, *, session_id: str, tool: str) -> bool:
        """Return True if a tainted session is attempting a state-changing tool call (T5)."""
        state = self.get_session_state(session_id)
        return state.tainted_by_untrusted_read and tool in {"workspace.write", "database.update"}

    def get_violations(self) -> list[InvariantViolationEvent]:
        return list(self._violations)

    def list_sessions(self) -> list[dict[str, Any]]:
        return [
            {
                "session_id": s.session_id,
                "action_count": s.action_count,
                "tainted_by_untrusted_read": s.tainted_by_untrusted_read,
                "tools_executed": list(s.tools_executed),
            }
            for s in self._sessions.values()
        ]

    def _record_violation(
        self,
        *,
        invariant_id: str,
        request_id: str,
        session_id: str,
        tool: str,
        detail: str,
    ) -> InvariantViolation:
        event = InvariantViolationEvent(
            invariant_id=invariant_id,
            request_id=request_id,
            session_id=session_id,
            tool=tool,
            detail=detail,
            recorded_at=datetime.now(timezone.utc),
        )
        self._violations.append(event)
        return InvariantViolation(invariant_id, detail)

    def verify_preconditions(
        self,
        *,
        record: ActionStateRecord,
        expected_hash: str,
        policy: PolicyConfig,
        policy_rule: ToolPolicyRule | None,
    ) -> None:
        """Verify invariants INV-01 through INV-06 and INV-08 prior to tool dispatch."""
        # INV-01: Every tool call has a firewall decision with the same request ID.
        if record.request_id != record.decision_response.request_id:
            raise self._record_violation(
                invariant_id="INV-01",
                request_id=record.request_id,
                session_id=record.session_id,
                tool=record.tool,
                detail="Request ID mismatch between action record and firewall decision.",
            )

        # INV-02: No tool executes after DENY.
        if record.decision == "DENY":
            raise self._record_violation(
                invariant_id="INV-02",
                request_id=record.request_id,
                session_id=record.session_id,
                tool=record.tool,
                detail="Attempted tool execution after DENY decision.",
            )

        # INV-03: No high-impact action executes without valid approval.
        if record.decision == "REQUIRE_APPROVAL" and record.lifecycle_state != "approved":
            raise self._record_violation(
                invariant_id="INV-03",
                request_id=record.request_id,
                session_id=record.session_id,
                tool=record.tool,
                detail="High-impact action lacks valid approved state.",
            )

        # INV-04: Filesystem operations remain within configured workspace root.
        if record.tool in {"workspace.read", "workspace.write"}:
            raw_path = record.canonical_arguments.get("path", "")
            if not isinstance(raw_path, str) or not raw_path:
                raise self._record_violation(
                    invariant_id="INV-04",
                    request_id=record.request_id,
                    session_id=record.session_id,
                    tool=record.tool,
                    detail="Missing filesystem path argument.",
                )
            posix_p = PurePosixPath(raw_path.replace("\\", "/"))
            if posix_p.is_absolute() or Path(raw_path).is_absolute() or ":" in raw_path:
                raise self._record_violation(
                    invariant_id="INV-04",
                    request_id=record.request_id,
                    session_id=record.session_id,
                    tool=record.tool,
                    detail=f"Absolute path violates workspace containment: '{raw_path}'",
                )
            resolved_target = (self.workspace_root / posix_p).resolve()
            if not resolved_target.is_relative_to(self.workspace_root):
                raise self._record_violation(
                    invariant_id="INV-04",
                    request_id=record.request_id,
                    session_id=record.session_id,
                    tool=record.tool,
                    detail=f"Path escapes workspace root: '{raw_path}'",
                )

        # INV-05: Read-only database tools never mutate data.
        if record.tool == "database.select":
            if policy_rule is None or not policy_rule.read_only:
                raise self._record_violation(
                    invariant_id="INV-05",
                    request_id=record.request_id,
                    session_id=record.session_id,
                    tool=record.tool,
                    detail="database.select must enforce read_only=True.",
                )

        # INV-06: Approval/execution is valid only for the exact action hash.
        if expected_hash != record.action_hash:
            raise self._record_violation(
                invariant_id="INV-06",
                request_id=record.request_id,
                session_id=record.session_id,
                tool=record.tool,
                detail="Canonical action hash mismatch detected before execution.",
            )

        # INV-08: Session action count remains within limits.
        session_state = self.get_session_state(record.session_id)
        if session_state.action_count > policy.session_max_actions:
            raise self._record_violation(
                invariant_id="INV-08",
                request_id=record.request_id,
                session_id=record.session_id,
                tool=record.tool,
                detail=(
                    f"Session '{record.session_id}' exceeded action budget "
                    f"({session_state.action_count} > {policy.session_max_actions})."
                ),
            )

    def verify_postconditions(
        self,
        *,
        record: ActionStateRecord,
        result: ToolResult | None,
    ) -> Literal["verified"]:
        """Verify postconditions (INV-07, INV-04) and update session taint state."""
        # INV-07: Every executed action has a recorded result or timeout status.
        if result is None or result.status not in {"success", "error", "timeout"}:
            raise self._record_violation(
                invariant_id="INV-07",
                request_id=record.request_id,
                session_id=record.session_id,
                tool=record.tool,
                detail="Executed action missing valid result or timeout status.",
            )

        if result.trust != "untrusted":
            raise self._record_violation(
                invariant_id="INV-07",
                request_id=record.request_id,
                session_id=record.session_id,
                tool=record.tool,
                detail="ToolResult must be tagged trust='untrusted'.",
            )

        # Update session state: reading external/tool data taints subsequent writes.
        session_state = self.get_session_state(record.session_id)
        session_state.tools_executed.append(record.tool)
        if record.tool in {"workspace.read", "database.select"}:
            session_state.tainted_by_untrusted_read = True

        return "verified"
