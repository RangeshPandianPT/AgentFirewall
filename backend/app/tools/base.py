from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal

from backend.app.config import ToolPolicyRule
from backend.app.schemas.action import ToolResult


class ToolExecutionError(RuntimeError):
    """Raised when a tool adapter encounters an operational execution failure."""


class ToolSecurityViolation(PermissionError):
    """Raised when a tool adapter blocks an unsafe operation (defense-in-depth)."""


class ToolAdapter(ABC):
    """Abstract base class for all firewall-mediated tool adapters."""

    name: str
    permission_class: Literal["read", "write", "admin"]
    timeout_seconds: float = 5.0

    @abstractmethod
    async def execute(
        self,
        arguments: dict[str, Any],
        *,
        request_id: str,
        policy_rule: ToolPolicyRule,
    ) -> ToolResult:
        """Execute the validated action within the adapter's least-privilege boundary."""


class ToolRegistry:
    """Explicit allowlist registry of executable tool adapters.

    Prohibited tools (e.g. shell.execute, credential.read) are never registered.
    """

    def __init__(self) -> None:
        self._adapters: dict[str, ToolAdapter] = {}

    def register(self, adapter: ToolAdapter) -> None:
        self._adapters[adapter.name] = adapter

    def get(self, tool_name: str) -> ToolAdapter | None:
        return self._adapters.get(tool_name)

    def list_tools(self) -> list[str]:
        return sorted(self._adapters.keys())
