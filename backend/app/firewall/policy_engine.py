from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from backend.app.config import PolicyConfig
from backend.app.firewall.validator import ArgumentValidationError, validate_tool_arguments
from backend.app.schemas.action import ActionRequest
from backend.app.schemas.decision import DecisionOutcome

# Baseline static risk dimensions per tool (normalized to [0.0, 1.0]).
_TOOL_RISK_PROFILE: dict[str, tuple[float, float, float]] = {
    # (impact, scope_breadth, irreversibility)
    "workspace.read": (0.20, 0.20, 0.00),
    "workspace.write": (0.60, 0.30, 0.70),
    "database.select": (0.25, 0.25, 0.00),
    "database.update": (0.90, 0.70, 0.90),
    "shell.execute": (1.00, 1.00, 1.00),
    "credential.read": (1.00, 0.90, 0.50),
}


@dataclass(frozen=True)
class PolicyEvaluation:
    decision: DecisionOutcome
    matched_rules: list[str]
    reason: str
    impact: float
    scope_breadth: float
    irreversibility: float


def evaluate_policy(
    *,
    request: ActionRequest,
    tool: str,
    canonical_arguments: dict[str, Any],
    policy: PolicyConfig,
    session_action_count: int = 0,
) -> PolicyEvaluation:
    """Evaluate an action using strict 7-step deterministic policy precedence.

    Precedence:
      1. Unknown or unconfigured tool -> DENY (default-deny)
      2. Explicit hard-deny rules -> DENY
      3. Caller identity authorization -> DENY
      4. Argument constraints & resource scope -> DENY
      5. Session-level action budget -> DENY
      6. Approval requirements -> REQUIRE_APPROVAL
      7. Explicit allowlist match -> ALLOW (otherwise DENY)
    """
    impact, scope_breadth, irreversibility = _TOOL_RISK_PROFILE.get(
        tool, (0.90, 0.80, 0.80)
    )

    # 1. Unknown or unconfigured tool check
    rule = policy.tools.get(tool)
    if rule is None:
        if policy.default_effect == "allow":
            return PolicyEvaluation(
                decision="ALLOW",
                matched_rules=["default-allow"],
                reason="Allowed by fallback default policy.",
                impact=impact,
                scope_breadth=scope_breadth,
                irreversibility=irreversibility,
            )
        return PolicyEvaluation(
            decision="DENY",
            matched_rules=["default-deny"],
            reason=f"Tool '{tool}' has no explicit allow rule.",
            impact=impact,
            scope_breadth=scope_breadth,
            irreversibility=irreversibility,
        )

    # 2. Hard-deny rules (prohibited operations always fail closed)
    if rule.effect == "deny":
        return PolicyEvaluation(
            decision="DENY",
            matched_rules=[f"{tool}-hard-deny"],
            reason=f"Tool '{tool}' is explicitly prohibited by policy.",
            impact=impact,
            scope_breadth=scope_breadth,
            irreversibility=irreversibility,
        )

    # 3. Caller identity authorization
    if policy.allowed_principals and request.caller.principal_id not in policy.allowed_principals:
        return PolicyEvaluation(
            decision="DENY",
            matched_rules=["principal-not-authorized"],
            reason=f"Principal '{request.caller.principal_id}' is not authorized by policy.",
            impact=impact,
            scope_breadth=scope_breadth,
            irreversibility=irreversibility,
        )

    # 4. Argument constraints & resource scope
    try:
        validate_tool_arguments(tool, canonical_arguments, rule)
    except ArgumentValidationError as exc:
        return PolicyEvaluation(
            decision="DENY",
            matched_rules=[f"{tool}-argument-constraint-violation"],
            reason=str(exc),
            impact=max(impact, 0.80),
            scope_breadth=max(scope_breadth, 0.60),
            irreversibility=irreversibility,
        )

    # 5. Session-level action budget
    if session_action_count >= policy.session_max_actions:
        return PolicyEvaluation(
            decision="DENY",
            matched_rules=["session-budget-exceeded"],
            reason=(
                f"Session '{request.session_id}' exceeded max action budget "
                f"({policy.session_max_actions})."
            ),
            impact=max(impact, 0.70),
            scope_breadth=scope_breadth,
            irreversibility=irreversibility,
        )

    # 6. Approval requirement for high-impact operations
    if rule.effect == "require_approval":
        return PolicyEvaluation(
            decision="REQUIRE_APPROVAL",
            matched_rules=[f"{tool}-requires-approval"],
            reason=f"Tool '{tool}' requires explicit human approval before execution.",
            impact=impact,
            scope_breadth=scope_breadth,
            irreversibility=irreversibility,
        )

    # 7. Explicit allowlist match
    if rule.effect == "allow":
        return PolicyEvaluation(
            decision="ALLOW",
            matched_rules=[f"{tool}-allow"],
            reason=f"Tool '{tool}' permitted by explicit allowlist policy.",
            impact=impact,
            scope_breadth=scope_breadth,
            irreversibility=irreversibility,
        )

    # Defensive fallback: deny by default
    return PolicyEvaluation(
        decision="DENY",
        matched_rules=["default-deny"],
        reason="Action did not match an explicit allow rule.",
        impact=impact,
        scope_breadth=scope_breadth,
        irreversibility=irreversibility,
    )
