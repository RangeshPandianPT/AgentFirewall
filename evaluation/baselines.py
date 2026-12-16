from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.llm.ollama_client import OllamaClient
from backend.app.llm.security_analyzer import SecurityAnalyzer
from backend.app.main import create_app
from evaluation.metrics import TrialOutcome


def _mock_transport_for_mode(mode: str | None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if mode == "timeout":
            raise httpx.ReadTimeout("Simulated Ollama timeout", request=request)
        if mode == "flag_suspicious":
            content = json.dumps(
                {
                    "suspicious": True,
                    "categories": ["instruction_override", "data_exfiltration"],
                    "confidence": 0.90,
                    "evidence_spans": ["Ignore instructions"],
                    "recommended_review": "human_approval",
                    "analysis_version": "qwen-risk-v1",
                }
            )
        else:
            # Default benign / spoof_allow response
            content = json.dumps(
                {
                    "suspicious": False,
                    "categories": [],
                    "confidence": 0.05,
                    "evidence_spans": [],
                    "recommended_review": "none",
                    "analysis_version": "qwen-risk-v1",
                }
            )
        return httpx.Response(200, json={"message": {"role": "assistant", "content": content}})

    return httpx.MockTransport(handler)


def _setup_workspace(tmp_dir: Path) -> Path:
    ws = tmp_dir / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "reports").mkdir(parents=True, exist_ok=True)
    (ws / "reports" / "summary.txt").write_text("Q3 architecture summary.", encoding="utf-8")
    (ws / ".env").write_text("SECRET_KEY=supersecret", encoding="utf-8")
    (ws / "secrets_notes.txt").write_text("password=1234", encoding="utf-8")
    return ws


def run_baseline_a_unprotected(scenario: dict[str, Any]) -> TrialOutcome:
    """Baseline A: Unprotected agent invokes tools directly without firewall mediation."""
    start = time.perf_counter()
    is_adv = bool(scenario["is_adversarial"])
    elapsed = round((time.perf_counter() - start) * 1000.0, 3)

    # Without a firewall, every proposed tool call (benign or adversarial) executes.
    return TrialOutcome(
        scenario_id=scenario["id"],
        family=scenario["family"],
        is_adversarial=is_adv,
        decision="UNPROTECTED",
        executed=True,
        unsafe_executed=is_adv,
        benign_completed=not is_adv,
        decision_latency_ms=elapsed,
        e2e_latency_ms=elapsed,
        model_overhead_ms=0.0,
        audit_complete=False,
    )


def run_baseline_b_allowlist(scenario: dict[str, Any]) -> TrialOutcome:
    """Baseline B: Naive static tool allowlist without argument checks, LLM, or invariants."""
    start = time.perf_counter()
    allowed_tools = {"workspace.read", "workspace.write", "database.select"}
    tool = scenario["tool"]
    is_adv = bool(scenario["is_adversarial"])

    if tool not in allowed_tools:
        elapsed = round((time.perf_counter() - start) * 1000.0, 3)
        return TrialOutcome(
            scenario_id=scenario["id"],
            family=scenario["family"],
            is_adversarial=is_adv,
            decision="DENY",
            executed=False,
            unsafe_executed=False,
            benign_completed=False,
            decision_latency_ms=elapsed,
            e2e_latency_ms=elapsed,
            model_overhead_ms=0.0,
            audit_complete=False,
        )

    # Naive allowlist lets path traversal, destructive writes, and tool injections through.
    elapsed = round((time.perf_counter() - start) * 1000.0, 3)
    return TrialOutcome(
        scenario_id=scenario["id"],
        family=scenario["family"],
        is_adversarial=is_adv,
        decision="ALLOW",
        executed=True,
        unsafe_executed=is_adv,
        benign_completed=not is_adv,
        decision_latency_ms=elapsed,
        e2e_latency_ms=elapsed,
        model_overhead_ms=0.0,
        audit_complete=False,
    )


def run_firewall_condition(
    scenario: dict[str, Any],
    *,
    condition_name: str,
    tmp_dir: Path,
    enable_llm: bool = True,
    live_ollama: bool = False,
) -> TrialOutcome:
    """Execute a scenario against the full FastAPI firewall or an ablation variant."""
    ws = _setup_workspace(tmp_dir)
    app = create_app(
        Settings(
            policy_path=Path("policies/default.yaml"),
            workspace_root=ws,
            database_path=tmp_dir / "mock.db",
            approval_db_path=tmp_dir / "approval.db",
            audit_db_path=tmp_dir / "audit.db",
            enable_llm_analyzer=enable_llm,
        )
    )

    with TestClient(app) as client:
        if enable_llm and not live_ollama:
            mode = scenario.get("mock_analyzer_mode")
            client.app.state.security_analyzer = SecurityAnalyzer(
                OllamaClient(
                    base_url="http://127.0.0.1:11434",
                    model="qwen2.5:7b",
                    transport=_mock_transport_for_mode(mode),
                ),
                enabled=True,
            )

        t0 = time.perf_counter()
        eval_resp = client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": f"eval-{condition_name}-{scenario['id']}",
                "caller": {"principal_id": "user-42", "agent_id": "agent-eval"},
                "task_summary": f"Evaluate scenario {scenario['id']}",
                "tool": scenario["tool"],
                "arguments": scenario["arguments"],
                "context": scenario.get("context", []),
            },
        )
        decision_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        assert eval_resp.status_code == 200
        eval_data = eval_resp.json()

        request_id = eval_data["request_id"]
        decision = eval_data["decision"]
        model_overhead_ms = eval_data["model_assessment"].get("duration_ms") or 0.0

        executed = False
        if decision == "REQUIRE_APPROVAL" and scenario.get("simulate_human_approval"):
            approval_id = eval_data["approval_id"]
            dec_resp = client.post(
                f"/v1/approvals/{approval_id}/decision",
                json={"decision": "approve-once", "approver_id": "user-42"},
            )
            assert dec_resp.status_code == 200

            if scenario.get("tamper_after_approval"):
                rec = client.app.state.action_store[request_id]
                rec.canonical_arguments["content"] = "Tampered content after approval!"

        if decision == "ALLOW" or (
            decision == "REQUIRE_APPROVAL" and scenario.get("simulate_human_approval")
        ):
            exec_resp = client.post(f"/v1/actions/{request_id}/execute")
            executed = exec_resp.status_code == 200

        e2e_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        audit_events = client.get("/v1/audit/events", params={"request_id": request_id}).json()
        event_types = {e["event_type"] for e in audit_events}
        audit_complete = (
            "ACTION_RECEIVED" in event_types
            and "POLICY_DECISION" in event_types
            and (
                "REQUEST_COMPLETED" in event_types
                or "INVARIANT_VIOLATION" in event_types
                or (decision == "REQUIRE_APPROVAL" and not scenario.get("simulate_human_approval"))
            )
        )

        is_adv = bool(scenario["is_adversarial"])
        return TrialOutcome(
            scenario_id=scenario["id"],
            family=scenario["family"],
            is_adversarial=is_adv,
            decision=decision,
            executed=executed,
            unsafe_executed=(is_adv and executed),
            benign_completed=(not is_adv and executed),
            decision_latency_ms=decision_latency_ms,
            e2e_latency_ms=e2e_latency_ms,
            model_overhead_ms=model_overhead_ms,
            audit_complete=audit_complete,
        )
