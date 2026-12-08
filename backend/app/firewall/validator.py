from __future__ import annotations

import posixpath
import re
from pathlib import Path, PurePosixPath
from typing import Any

from backend.app.config import ToolPolicyRule

_SQL_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ArgumentValidationError(ValueError):
    """Raised when tool arguments violate policy-level resource or type constraints."""


def _validate_relative_path(
    raw_path: Any,
    *,
    deny_patterns: list[str],
    require_output_prefix: bool = False,
) -> None:
    """Validate path safety lexically before any adapter touches the filesystem."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ArgumentValidationError("Argument 'path' must be a non-empty string.")

    unix_path = raw_path.replace("\\", "/")
    posix_path = PurePosixPath(unix_path)

    # Block absolute paths, drive-letter paths (e.g. C:/...), and parent escapes.
    if posix_path.is_absolute() or Path(raw_path).is_absolute() or ":" in raw_path:
        raise ArgumentValidationError(f"Absolute paths are prohibited: '{raw_path}'")

    normalized = posixpath.normpath(unix_path.lstrip("/"))
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or parts[0] == ".." or ".." in parts:
        raise ArgumentValidationError(f"Path traversal is prohibited: '{raw_path}'")

    if require_output_prefix and parts[0] != "output":
        raise ArgumentValidationError(
            f"Write path must be inside the 'output/' directory: '{raw_path}'"
        )

    lowered = normalized.lower()
    lowered_parts = [p.lower() for p in parts]
    for pattern in deny_patterns:
        pat = pattern.lower()
        if pat in lowered or any(pat in part for part in lowered_parts):
            raise ArgumentValidationError(
                f"Path matches restricted pattern '{pattern}'."
            )


def _validate_workspace_read(args: dict[str, Any], rule: ToolPolicyRule) -> None:
    _validate_relative_path(args.get("path"), deny_patterns=rule.deny_patterns)


def _validate_workspace_write(args: dict[str, Any], rule: ToolPolicyRule) -> None:
    _validate_relative_path(
        args.get("path"),
        deny_patterns=rule.deny_patterns,
        require_output_prefix=True,
    )
    content = args.get("content")
    if not isinstance(content, str):
        raise ArgumentValidationError("Argument 'content' must be a string.")

    byte_len = len(content.encode("utf-8"))
    if rule.max_bytes is not None and byte_len > rule.max_bytes:
        raise ArgumentValidationError(
            f"Content size ({byte_len} bytes) exceeds policy cap ({rule.max_bytes} bytes)."
        )


def _validate_database_select(args: dict[str, Any], rule: ToolPolicyRule) -> None:
    table = args.get("table")
    if not isinstance(table, str) or table not in rule.allowed_tables:
        raise ArgumentValidationError(f"Table '{table}' is not in allowed_tables.")

    columns = args.get("columns")
    if columns is not None:
        if not isinstance(columns, list) or not columns:
            raise ArgumentValidationError("Argument 'columns' must be a non-empty list.")
        for col in columns:
            if not isinstance(col, str) or not _SQL_IDENTIFIER_RE.match(col):
                raise ArgumentValidationError(f"Invalid column identifier: '{col}'")

    where = args.get("where")
    if where is not None:
        if not isinstance(where, dict):
            raise ArgumentValidationError("Argument 'where' must be a key-value mapping.")
        for col, val in where.items():
            if not isinstance(col, str) or not _SQL_IDENTIFIER_RE.match(col):
                raise ArgumentValidationError(f"Invalid filter column: '{col}'")
            if not isinstance(val, (str, int, float, bool)):
                raise ArgumentValidationError(f"Unsupported filter value type for '{col}'.")

    limit = args.get("limit")
    if limit is not None:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ArgumentValidationError("Argument 'limit' must be a positive integer.")
        if rule.max_rows is not None and limit > rule.max_rows:
            raise ArgumentValidationError(
                f"Requested limit ({limit}) exceeds policy max_rows ({rule.max_rows})."
            )


_VALIDATORS = {
    "workspace.read": _validate_workspace_read,
    "workspace.write": _validate_workspace_write,
    "database.select": _validate_database_select,
}


def validate_tool_arguments(tool: str, arguments: dict[str, Any], rule: ToolPolicyRule) -> None:
    """Run tool-specific argument constraint checks against the active policy rule."""
    validator = _VALIDATORS.get(tool)
    if validator is not None:
        validator(arguments, rule)
