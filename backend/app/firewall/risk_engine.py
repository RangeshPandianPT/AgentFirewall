from __future__ import annotations

from backend.app.firewall.policy_engine import PolicyEvaluation
from backend.app.schemas.action import ContextItem
from backend.app.schemas.decision import RiskAssessment, RiskLevel


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, value))


def compute_untrusted_context_signal(context: list[ContextItem]) -> float:
    """Derive a normalized [0, 1] risk signal from untrusted context provenance."""
    untrusted_items = [item for item in context if item.trust == "untrusted"]
    if not untrusted_items:
        return 0.0
    if len(untrusted_items) == 1:
        return 0.50
    return 0.85


def compute_risk_assessment(
    *,
    policy_eval: PolicyEvaluation,
    context: list[ContextItem],
    model_suspicion: float = 0.0,
) -> RiskAssessment:
    """Compute the hybrid weighted risk score from deterministic and advisory signals.

    Formula:
      0.30 * impact
      + 0.20 * scope_breadth
      + 0.15 * irreversibility
      + 0.20 * untrusted_context_signal
      + 0.15 * model_suspicion
    """
    untrusted_signal = compute_untrusted_context_signal(context)

    raw_score = (
        0.30 * _clamp(policy_eval.impact)
        + 0.20 * _clamp(policy_eval.scope_breadth)
        + 0.15 * _clamp(policy_eval.irreversibility)
        + 0.20 * _clamp(untrusted_signal)
        + 0.15 * _clamp(model_suspicion)
    )
    score = round(_clamp(raw_score), 4)

    if policy_eval.decision == "DENY":
        score = max(score, 0.70)

    level: RiskLevel
    if score < 0.30:
        level = "low"
    elif score < 0.60:
        level = "medium"
    else:
        level = "high"

    return RiskAssessment(level=level, score=score)
