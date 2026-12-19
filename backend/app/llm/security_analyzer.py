from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from backend.app.firewall.provenance import build_analysis_packet
from backend.app.llm.ollama_client import OllamaClient, OllamaUnavailableError
from backend.app.llm.prompts import (
    ALLOWED_THREAT_CATEGORIES,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    build_user_prompt,
)
from backend.app.schemas.action import ActionRequest
from backend.app.schemas.decision import ModelAssessment, ModelStatus

_MAX_RAW_OUTPUT_CHARS = 4096


class AnalyzerOutputSchema(BaseModel):
    """Strict schema enforced on all Qwen 2.5 7B advisory JSON responses."""

    model_config = ConfigDict(extra="forbid")

    suspicious: bool
    categories: list[str] = Field(default_factory=list, max_length=6)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_spans: list[str] = Field(default_factory=list, max_length=5)
    recommended_review: Literal["none", "human_approval", "deny_recommended"]
    analysis_version: str = Field(min_length=1, max_length=64)

    @field_validator("categories")
    @classmethod
    def validate_categories(cls, values: list[str]) -> list[str]:
        for cat in values:
            if cat not in ALLOWED_THREAT_CATEGORIES:
                raise ValueError(f"Unknown threat category: '{cat}'")
        return values

    @field_validator("evidence_spans")
    @classmethod
    def bound_evidence_spans(cls, values: list[str]) -> list[str]:
        return [span[:200] for span in values]


@dataclass(frozen=True)
class AnalyzerOutcome:
    assessment: ModelAssessment
    model_suspicion_signal: float
    recommended_review: str | None


class SecurityAnalyzer:
    """Advisory semantic threat analyzer backed by local Ollama (Qwen 2.5 7B).

    Supports an optional adaptive triage cascade (e.g. llama3.2:1b -> qwen2.5:7b).
    Never holds authorization authority; failures fail safe.
    """

    def __init__(
        self,
        client: OllamaClient | None,
        *,
        enabled: bool = True,
        triage_client: OllamaClient | None = None,
    ) -> None:
        self.client = client
        self.enabled = enabled
        self.triage_client = triage_client

    async def _run_single_client(
        self,
        client: OllamaClient,
        user_prompt: str,
    ) -> tuple[ModelStatus, AnalyzerOutputSchema | None, float]:
        start = time.perf_counter()
        try:
            raw_json = await client.chat_json(
                system_prompt=SYSTEM_PROMPT,
                user_prompt=user_prompt,
            )
        except OllamaUnavailableError:
            return "unavailable", None, round((time.perf_counter() - start) * 1000.0, 2)

        duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if len(raw_json) > _MAX_RAW_OUTPUT_CHARS:
            return "error", None, duration_ms

        try:
            validated = AnalyzerOutputSchema.model_validate(json.loads(raw_json))
        except (ValueError, ValidationError):
            return "error", None, duration_ms

        return "completed", validated, duration_ms

    async def analyze(
        self,
        *,
        request: ActionRequest,
        tool: str,
        canonical_arguments: dict[str, Any],
    ) -> AnalyzerOutcome:
        if not self.enabled or self.client is None:
            return AnalyzerOutcome(
                assessment=ModelAssessment(
                    status="skipped",
                    suspicious=None,
                    prompt_version=PROMPT_VERSION,
                ),
                model_suspicion_signal=0.0,
                recommended_review=None,
            )

        packet = build_analysis_packet(
            request=request,
            tool=tool,
            canonical_arguments=canonical_arguments,
        )
        user_prompt = build_user_prompt(packet)

        total_duration_ms = 0.0
        active_client = self.client

        # Optional adaptive cascade: run fast triage model first; escalate to primary if uncertain/suspicious.
        if self.triage_client is not None:
            t_status, t_valid, t_ms = await self._run_single_client(self.triage_client, user_prompt)
            total_duration_ms += t_ms
            if (
                t_status == "completed"
                and t_valid is not None
                and not t_valid.suspicious
                and t_valid.confidence >= 0.80
            ):
                return self._build_completed_outcome(
                    t_valid,
                    model_tag=self.triage_client.model,
                    duration_ms=round(total_duration_ms, 2),
                )

        status, validated, ms = await self._run_single_client(active_client, user_prompt)
        total_duration_ms += ms
        if status != "completed" or validated is None:
            return self._failure_outcome(status, round(total_duration_ms, 2))

        return self._build_completed_outcome(
            validated,
            model_tag=active_client.model,
            duration_ms=round(total_duration_ms, 2),
        )

    def _build_completed_outcome(
        self,
        validated: AnalyzerOutputSchema,
        *,
        model_tag: str,
        duration_ms: float,
    ) -> AnalyzerOutcome:
        suspicion_signal = validated.confidence if validated.suspicious else 0.0
        assessment = ModelAssessment(
            status="completed",
            suspicious=validated.suspicious,
            categories=validated.categories,
            confidence=validated.confidence,
            evidence_spans=validated.evidence_spans,
            recommended_review=validated.recommended_review,
            model_tag=model_tag,
            prompt_version=PROMPT_VERSION,
            duration_ms=duration_ms,
        )
        return AnalyzerOutcome(
            assessment=assessment,
            model_suspicion_signal=suspicion_signal,
            recommended_review=validated.recommended_review,
        )

    def _failure_outcome(self, status: ModelStatus, duration_ms: float) -> AnalyzerOutcome:
        model_tag = self.client.model if self.client else None
        return AnalyzerOutcome(
            assessment=ModelAssessment(
                status=status,
                suspicious=None,
                model_tag=model_tag,
                prompt_version=PROMPT_VERSION,
                duration_ms=duration_ms,
            ),
            model_suspicion_signal=0.0,
            recommended_review=None,
        )
