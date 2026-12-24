from __future__ import annotations

from functools import wraps
from typing import Any, Callable

import httpx


class FirewallBlockedError(PermissionError):
    """Raised when the AI Agent Security Firewall denies or gates a tool call."""

    def __init__(self, decision: str, reason: str | None, request_id: str) -> None:
        self.decision = decision
        self.reason = reason
        self.request_id = request_id
        super().__init__(f"Firewall {decision} [{request_id}]: {reason or 'Blocked'}")


class AgentFirewallClient:
    """Drop-in Python SDK for routing any agent framework's tool calls through the firewall."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        principal_id: str = "user-42",
        agent_id: str = "python-sdk-agent",
        session_id: str = "default-session",
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.principal_id = principal_id
        self.agent_id = agent_id
        self.session_id = session_id
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout_seconds,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def evaluate(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        task_summary: str = "SDK mediated tool call",
        context: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        resp = self._client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": self.session_id,
                "caller": {
                    "principal_id": self.principal_id,
                    "agent_id": self.agent_id,
                },
                "task_summary": task_summary,
                "tool": tool,
                "arguments": arguments,
                "context": context or [],
            },
        )
        resp.raise_for_status()
        return resp.json()

    def execute(self, request_id: str) -> dict[str, Any]:
        resp = self._client.post(f"/v1/actions/{request_id}/execute")
        resp.raise_for_status()
        return resp.json()

    def call_tool(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        task_summary: str = "SDK mediated tool call",
        context: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Evaluate and execute a tool call; raises FirewallBlockedError if not ALLOW."""
        decision_data = self.evaluate(
            tool=tool,
            arguments=arguments,
            task_summary=task_summary,
            context=context,
        )
        if not decision_data.get("execution_allowed"):
            raise FirewallBlockedError(
                decision=decision_data["decision"],
                reason=decision_data.get("reason"),
                request_id=decision_data["request_id"],
            )
        return self.execute(decision_data["request_id"])


def firewall_protected(
    client: AgentFirewallClient,
    *,
    tool_name: str,
    task_summary: str = "Decorated tool invocation",
) -> Callable[[Callable[..., Any]], Callable[..., dict[str, Any]]]:
    """Decorator that routes a Python tool function through the Security Firewall."""

    def decorator(func: Callable[..., Any]) -> Callable[..., dict[str, Any]]:
        @wraps(func)
        def wrapper(**kwargs: Any) -> dict[str, Any]:
            return client.call_tool(
                tool=tool_name,
                arguments=kwargs,
                task_summary=task_summary,
            )

        return wrapper

    return decorator
