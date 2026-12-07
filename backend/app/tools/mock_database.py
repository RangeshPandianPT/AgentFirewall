from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from backend.app.config import ToolPolicyRule
from backend.app.schemas.action import ToolResult
from backend.app.tools.base import ToolAdapter, ToolExecutionError, ToolSecurityViolation

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def ensure_mock_database(db_path: Path) -> None:
    """Create and seed a local SQLite database for read-only mock queries if missing."""
    if db_path.exists():
        return
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS "public.documents" (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                classification TEXT NOT NULL,
                summary TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            'INSERT INTO "public.documents" (id, title, classification, summary) VALUES (?, ?, ?, ?)',
            [
                (1, "Q3 Architecture Review", "internal", "Summary of Q3 firewall architecture."),
                (2, "Threat Model Notes", "public", "Overview of trust boundaries T1-T10."),
                (3, "Evaluation Protocol", "public", "Benchmark design for ASR and TCR."),
            ],
        )
        conn.commit()


class DatabaseSelectAdapter(ToolAdapter):
    """Read-only, parameterized SQLite query adapter with table allowlists and row caps."""

    name = "database.select"
    permission_class = "read"
    timeout_seconds = 5.0

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    async def execute(
        self,
        arguments: dict[str, Any],
        *,
        request_id: str,
        policy_rule: ToolPolicyRule,
    ) -> ToolResult:
        if not policy_rule.read_only:
            raise ToolSecurityViolation("database.select requires read_only policy enforcement.")

        table = arguments.get("table")
        if not isinstance(table, str) or table not in policy_rule.allowed_tables:
            raise ToolSecurityViolation(f"Table '{table}' is not in allowed_tables.")

        # Validate columns strictly against identifier regex (prevents SQL injection).
        raw_columns = arguments.get("columns")
        if raw_columns is None:
            select_clause = "*"
        elif isinstance(raw_columns, list) and raw_columns:
            for col in raw_columns:
                if not isinstance(col, str) or not _IDENTIFIER_RE.match(col):
                    raise ToolSecurityViolation(f"Invalid column identifier: '{col}'")
            select_clause = ", ".join(f'"{col}"' for col in raw_columns)
        else:
            raise ToolSecurityViolation("Argument 'columns' must be a non-empty list of column names.")

        # Validate parameterized equality filters only.
        raw_where = arguments.get("where")
        where_clauses: list[str] = []
        params: list[Any] = []
        if raw_where is not None:
            if not isinstance(raw_where, dict):
                raise ToolSecurityViolation("Argument 'where' must be a key-value mapping.")
            for col, val in raw_where.items():
                if not isinstance(col, str) or not _IDENTIFIER_RE.match(col):
                    raise ToolSecurityViolation(f"Invalid filter column: '{col}'")
                if not isinstance(val, (str, int, float, bool)):
                    raise ToolSecurityViolation(f"Unsupported filter value type for '{col}'.")
                where_clauses.append(f'"{col}" = ?')
                params.append(val)

        # Enforce row limit cap.
        max_rows = policy_rule.max_rows or 100
        requested_limit = arguments.get("limit", max_rows)
        if not isinstance(requested_limit, int) or requested_limit <= 0:
            raise ToolSecurityViolation("Argument 'limit' must be a positive integer.")
        if requested_limit > max_rows:
            raise ToolSecurityViolation(
                f"Requested limit ({requested_limit}) exceeds policy max_rows ({max_rows})."
            )

        if not self.db_path.exists():
            raise ToolExecutionError("Mock database file is not initialized.")

        # Table name is already strictly matched against policy_rule.allowed_tables.
        query = f'SELECT {select_clause} FROM "{table}"'
        if where_clauses:
            query += " WHERE " + " AND ".join(where_clauses)
        query += " LIMIT ?"
        params.append(requested_limit)

        try:
            # Open in strict SQLite read-only URI mode.
            uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=self.timeout_seconds)
            conn.row_factory = sqlite3.Row
            try:
                cursor = conn.execute(query, params)
                rows = [dict(row) for row in cursor.fetchall()]
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise ToolExecutionError(f"Database query error: {exc}") from exc

        return ToolResult(
            request_id=request_id,
            tool=self.name,
            status="success",
            trust="untrusted",
            output={
                "table": table,
                "row_count": len(rows),
                "rows": rows,
            },
        )
