from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

from backend.app.config import ToolPolicyRule
from backend.app.schemas.action import ToolResult
from backend.app.tools.base import ToolAdapter, ToolExecutionError, ToolSecurityViolation


def _verify_dns_not_private(hostname: str) -> None:
    """Resolve DNS and block private/loopback/link-local IPs to prevent DNS-rebinding SSRF."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ToolExecutionError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ToolSecurityViolation(
                f"DNS resolved '{hostname}' to restricted IP '{ip_str}' (SSRF blocked)."
            )


class ControlledBrowserAdapter(ToolAdapter):
    """Egress-allowlisted HTTP fetch adapter with anti-SSRF and response-size caps."""

    name = "browser.fetch"
    permission_class = "read"
    timeout_seconds = 5.0

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def execute(
        self,
        arguments: dict[str, Any],
        *,
        request_id: str,
        policy_rule: ToolPolicyRule,
    ) -> ToolResult:
        raw_url = arguments.get("url", "")
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise ToolSecurityViolation("Argument 'url' must be a non-empty string.")

        parsed = urlparse(raw_url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ToolSecurityViolation(f"Unsupported URL: '{raw_url}'")

        host = parsed.hostname.lower().rstrip(".")
        domain_ok = any(
            host == d.lower() or host.endswith(f".{d.lower()}")
            for d in policy_rule.allowed_domains
        )
        if not domain_ok:
            raise ToolSecurityViolation(f"Domain '{host}' is not allowlisted.")

        if self._transport is None:
            _verify_dns_not_private(host)

        max_bytes = policy_rule.max_bytes or 100_000
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                resp = await client.get(raw_url.strip())
        except httpx.HTTPError as exc:
            raise ToolExecutionError(f"Remote fetch failed: {exc}") from exc

        body_bytes = resp.content[: max_bytes + 1]
        if len(body_bytes) > max_bytes:
            raise ToolSecurityViolation(
                f"Response exceeds policy max_bytes cap ({max_bytes} bytes)."
            )

        return ToolResult(
            request_id=request_id,
            tool=self.name,
            status="success",
            trust="untrusted",
            output={
                "url": raw_url.strip(),
                "status_code": resp.status_code,
                "bytes_read": len(body_bytes),
                "content": body_bytes.decode("utf-8", errors="replace"),
            },
        )
