from __future__ import annotations

import hashlib
import json
import posixpath
import unicodedata
from dataclasses import dataclass
from typing import Any

from backend.app.schemas.action import ActionRequest


class NormalizationError(ValueError):
    """Raised when an action fails canonicalization or schema/argument checks."""


# Explicit allowlist of known tool schemas (unexpected argument keys are rejected).
TOOL_ARGUMENT_SCHEMAS: dict[str, dict[str, set[str]]] = {
    "workspace.read": {
        "required": {"path"},
        "optional": set(),
    },
    "workspace.write": {
        "required": {"path", "content"},
        "optional": set(),
    },
    "database.select": {
        "required": {"table"},
        "optional": {"columns", "limit", "where"},
    },
    "database.update": {
        "required": {"table", "values"},
        "optional": {"where"},
    },
    "browser.fetch": {
        "required": {"url"},
        "optional": set(),
    },
    "shell.execute": {
        "required": {"command"},
        "optional": set(),
    },
    "credential.read": {
        "required": {"name"},
        "optional": set(),
    },
}


@dataclass(frozen=True)
class NormalizedAction:
    tool: str
    canonical_arguments: dict[str, Any]
    action_hash: str


def _normalize_string(value: str) -> str:
    if "\x00" in value:
        raise NormalizationError("Null byte detected in string argument.")
    return unicodedata.normalize("NFC", value).strip()


def _normalize_path_arg(raw_path: Any) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise NormalizationError("Argument 'path' must be a non-empty string.")
    cleaned = _normalize_string(raw_path).replace("\\", "/")
    # Collapse redundant slashes/dots lexically without resolving against host OS yet.
    normalized = posixpath.normpath(cleaned)
    if normalized == ".":
        raise NormalizationError("Argument 'path' cannot be empty or '.'.")
    return normalized


def _canonicalize_value(value: Any) -> Any:
    if isinstance(value, str):
        return _normalize_string(value)
    if isinstance(value, dict):
        return {str(k): _canonicalize_value(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [_canonicalize_value(item) for item in value]
    return value


def compute_action_hash(
    *,
    tool: str,
    canonical_arguments: dict[str, Any],
    principal_id: str,
    session_id: str,
    policy_version: str,
) -> str:
    """Compute a deterministic SHA-256 digest binding tool, args, caller, session, and policy."""
    payload = {
        "tool": tool,
        "arguments": canonical_arguments,
        "principal_id": principal_id,
        "session_id": session_id,
        "policy_version": policy_version,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def normalize_action(request: ActionRequest, policy_version: str) -> NormalizedAction:
    """Canonicalize tool name and arguments; reject unknown tools and unexpected fields."""
    tool_name = _normalize_string(request.tool)
    if tool_name not in TOOL_ARGUMENT_SCHEMAS:
        raise NormalizationError(f"Unknown tool: '{tool_name}'")

    spec = TOOL_ARGUMENT_SCHEMAS[tool_name]
    allowed_keys = spec["required"] | spec["optional"]
    provided_keys = set(request.arguments.keys())

    unexpected_keys = provided_keys - allowed_keys
    if unexpected_keys:
        raise NormalizationError(
            f"Unexpected argument keys for '{tool_name}': {sorted(unexpected_keys)}"
        )

    missing_keys = spec["required"] - provided_keys
    if missing_keys:
        raise NormalizationError(
            f"Missing required argument keys for '{tool_name}': {sorted(missing_keys)}"
        )

    canonical_args = _canonicalize_value(request.arguments)
    if "path" in canonical_args:
        canonical_args["path"] = _normalize_path_arg(canonical_args["path"])

    action_hash = compute_action_hash(
        tool=tool_name,
        canonical_arguments=canonical_args,
        principal_id=_normalize_string(request.caller.principal_id),
        session_id=_normalize_string(request.session_id),
        policy_version=policy_version,
    )

    return NormalizedAction(
        tool=tool_name,
        canonical_arguments=canonical_args,
        action_hash=action_hash,
    )
