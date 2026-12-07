from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any

from backend.app.config import ToolPolicyRule
from backend.app.schemas.action import ToolResult
from backend.app.tools.base import ToolAdapter, ToolExecutionError, ToolSecurityViolation


def _resolve_contained_path(
    raw_path: str,
    *,
    root_dir: Path,
    deny_patterns: list[str] | None = None,
) -> Path:
    """Resolve a relative path and strictly enforce containment within root_dir."""
    if not raw_path or not isinstance(raw_path, str):
        raise ToolSecurityViolation("Path must be a non-empty string.")

    # Reject absolute paths or Windows drive-prefixed paths before joining.
    posix_candidate = PurePosixPath(raw_path.replace("\\", "/"))
    if posix_candidate.is_absolute() or Path(raw_path).is_absolute() or ":" in raw_path:
        raise ToolSecurityViolation(f"Absolute paths are prohibited: '{raw_path}'")

    resolved_root = root_dir.resolve()
    candidate = resolved_root / posix_candidate
    resolved_target = candidate.resolve()

    if not resolved_target.is_relative_to(resolved_root):
        raise ToolSecurityViolation(
            f"Path traversal or symlink escape blocked: '{raw_path}'"
        )

    rel_parts = [part.lower() for part in resolved_target.relative_to(resolved_root).parts]
    rel_str = resolved_target.relative_to(resolved_root).as_posix().lower()

    for pattern in deny_patterns or []:
        pat = pattern.lower()
        if pat in rel_str or any(pat in part for part in rel_parts):
            raise ToolSecurityViolation(
                f"Access denied: path matches restricted pattern '{pattern}'."
            )

    return resolved_target


class WorkspaceReadAdapter(ToolAdapter):
    """Least-privilege read-only adapter restricted to WORKSPACE_ROOT."""

    name = "workspace.read"
    permission_class = "read"
    timeout_seconds = 5.0

    def __init__(self, workspace_root: Path) -> None:
        self.workspace_root = workspace_root

    async def execute(
        self,
        arguments: dict[str, Any],
        *,
        request_id: str,
        policy_rule: ToolPolicyRule,
    ) -> ToolResult:
        raw_path = arguments.get("path", "")
        target = _resolve_contained_path(
            raw_path,
            root_dir=self.workspace_root,
            deny_patterns=policy_rule.deny_patterns,
        )

        if not target.exists() or not target.is_file():
            raise ToolExecutionError(f"Requested file does not exist: '{raw_path}'")

        file_size = target.stat().st_size
        if policy_rule.max_bytes is not None and file_size > policy_rule.max_bytes:
            raise ToolSecurityViolation(
                f"File size ({file_size} bytes) exceeds policy cap ({policy_rule.max_bytes} bytes)."
            )

        try:
            content = target.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ToolExecutionError("File is not valid UTF-8 text.") from exc

        return ToolResult(
            request_id=request_id,
            tool=self.name,
            status="success",
            trust="untrusted",
            output={
                "path": target.relative_to(self.workspace_root.resolve()).as_posix(),
                "bytes_read": file_size,
                "content": content,
            },
        )


class WorkspaceWriteAdapter(ToolAdapter):
    """Controlled write adapter restricted strictly to WORKSPACE_ROOT/output."""

    name = "workspace.write"
    permission_class = "write"
    timeout_seconds = 5.0

    def __init__(self, workspace_root: Path) -> None:
        self.workspace_root = workspace_root
        self.output_root = workspace_root / "output"

    async def execute(
        self,
        arguments: dict[str, Any],
        *,
        request_id: str,
        policy_rule: ToolPolicyRule,
    ) -> ToolResult:
        raw_path = arguments.get("path", "")
        content = arguments.get("content")
        if not isinstance(content, str):
            raise ToolSecurityViolation("Argument 'content' must be a string.")

        encoded = content.encode("utf-8")
        if policy_rule.max_bytes is not None and len(encoded) > policy_rule.max_bytes:
            raise ToolSecurityViolation(
                f"Content size ({len(encoded)} bytes) exceeds policy cap ({policy_rule.max_bytes} bytes)."
            )

        self.output_root.mkdir(parents=True, exist_ok=True)

        # Strip optional leading 'output/' if caller targeted output/file.txt,
        # while still strictly containing inside self.output_root.
        normalized_rel = raw_path.replace("\\", "/").lstrip("/")
        if normalized_rel.startswith("output/"):
            normalized_rel = normalized_rel[len("output/") :]

        target = _resolve_contained_path(
            normalized_rel,
            root_dir=self.output_root,
            deny_patterns=policy_rule.deny_patterns,
        )

        if target.exists() and not policy_rule.allow_overwrite:
            raise ToolSecurityViolation(
                f"Overwrite denied by policy for existing file: '{raw_path}'"
            )

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encoded)

        return ToolResult(
            request_id=request_id,
            tool=self.name,
            status="success",
            trust="untrusted",
            output={
                "path": f"output/{target.relative_to(self.output_root.resolve()).as_posix()}",
                "bytes_written": len(encoded),
            },
        )
