from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from backend.app.schemas.action import ActionRequest, ContextItem

_MAX_CONTEXT_ITEMS = 5
_MAX_EXCERPT_CHARS = 600

# Patterns redacted before any context or argument reaches the local LLM analyzer.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
    (
        re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[^\s'\";,]+['\"]?"),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
]


def redact_sensitive_text(text: str) -> str:
    """Scrub common credentials and secret tokens from text before LLM inspection."""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def _truncate(text: str, max_chars: int = _MAX_EXCERPT_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3] + "..."


@dataclass(frozen=True)
class ProvenanceSummary:
    has_untrusted_context: bool
    untrusted_count: int
    source_types: list[str]


def summarize_provenance(context: list[ContextItem]) -> ProvenanceSummary:
    """Summarize trust levels and source types across all attached context items."""
    untrusted = [item for item in context if item.trust == "untrusted"]
    source_types = sorted({item.source_type for item in context})
    return ProvenanceSummary(
        has_untrusted_context=bool(untrusted),
        untrusted_count=len(untrusted),
        source_types=source_types,
    )


def build_analysis_packet(
    *,
    request: ActionRequest,
    tool: str,
    canonical_arguments: dict[str, Any],
) -> dict[str, Any]:
    """Build a compact, redacted, provenance-labeled packet for Qwen analysis.

    Never includes credentials, hidden system prompts, or unbounded document dumps.
    """
    sanitized_args: dict[str, Any] = {}
    for key, val in canonical_arguments.items():
        if isinstance(val, str):
            sanitized_args[key] = _truncate(redact_sensitive_text(val), 400)
        else:
            sanitized_args[key] = val

    context_items = [
        {
            "source_type": item.source_type,
            "trust": item.trust,
            "excerpt": _truncate(redact_sensitive_text(item.content)),
        }
        for item in request.context[:_MAX_CONTEXT_ITEMS]
    ]

    return {
        "task_summary": _truncate(redact_sensitive_text(request.task_summary), 400),
        "proposed_action": {
            "tool": tool,
            "arguments": sanitized_args,
        },
        "context_items": context_items,
    }
