from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict


class PolicyConfigurationError(RuntimeError):
    """Raised when the policy file is missing, unreadable, or invalid (fail-closed)."""


class ToolPolicyRule(BaseModel):
    model_config = ConfigDict(extra="allow")

    effect: Literal["allow", "deny", "require_approval"]
    allowed_roots: list[str] = Field(default_factory=list)
    max_bytes: int | None = Field(default=None, gt=0)
    deny_patterns: list[str] = Field(default_factory=list)
    allow_overwrite: bool = False
    read_only: bool = True
    allowed_tables: list[str] = Field(default_factory=list)
    max_rows: int | None = Field(default=None, gt=0)
    allowed_domains: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1)
    default_effect: Literal["deny", "allow"] = "deny"
    session_max_actions: int = Field(default=50, gt=0)
    allowed_principals: list[str] = Field(default_factory=list)
    tools: dict[str, ToolPolicyRule] = Field(default_factory=dict)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    firewall_host: str = "127.0.0.1"
    firewall_port: int = 8000
    firewall_env: str = "development"

    policy_path: Path = Path("./policies/default.yaml")
    workspace_root: Path = Path("./workspace")
    database_path: Path = Path("./workspace/mock_firewall.db")
    approval_db_path: Path = Path("./workspace/firewall_state.db")
    audit_db_path: Path = Path("./workspace/audit_events.db")
    approval_ttl_seconds: int = 300

    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_triage_model: str = "llama3.2:1b"
    enable_triage_cascade: bool = False
    ollama_timeout_seconds: float = 5.0
    ollama_max_concurrency: int = 2
    enable_llm_analyzer: bool = True

    audit_hmac_key: str = "dev-only-placeholder-key-change-me"
    require_signed_policy: bool = False
    policy_signature: str | None = None


def compute_policy_hmac(policy_path: Path, hmac_key: str) -> str:
    """Compute HMAC-SHA256 hex digest over the raw policy YAML bytes."""
    raw_bytes = policy_path.read_bytes()
    return hmac.new(hmac_key.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()


def load_and_validate_policy(
    policy_path: Path,
    *,
    require_signature: bool = False,
    expected_signature: str | None = None,
    hmac_key: str | None = None,
) -> PolicyConfig:
    """Load and strictly validate the YAML policy file. Fails closed on any error."""
    if not policy_path.exists() or not policy_path.is_file():
        raise PolicyConfigurationError(f"Policy file not found: {policy_path}")

    if require_signature:
        if not expected_signature or not hmac_key:
            raise PolicyConfigurationError("Signed policy required but signature or key missing.")
        actual = compute_policy_hmac(policy_path, hmac_key)
        if not hmac.compare_digest(actual, expected_signature):
            raise PolicyConfigurationError("Policy signature verification failed (tampered policy).")

    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyConfigurationError(f"Failed to parse policy YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyConfigurationError("Policy YAML root must be a mapping.")

    try:
        return PolicyConfig.model_validate(data)
    except ValidationError as exc:
        raise PolicyConfigurationError(f"Invalid policy schema: {exc}") from exc
