from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.audit.hash_chain import compute_merkle_root
from backend.app.config import Settings
from backend.app.main import create_app
from evaluation.calibration import CalibrationSample, compute_calibration_metrics


def test_merkle_root_determinism_and_checkpoint_endpoint(tmp_path: Path) -> None:
    h1 = compute_merkle_root(["sha256:a", "sha256:b", "sha256:c"])
    h2 = compute_merkle_root(["sha256:a", "sha256:b", "sha256:c"])
    h3 = compute_merkle_root(["sha256:a", "sha256:b", "sha256:TAMPER"])
    assert h1 == h2
    assert h1 != h3

    app = create_app(
        Settings(
            policy_path=Path("policies/default.yaml"),
            workspace_root=tmp_path / "ws",
            database_path=tmp_path / "mock.db",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            audit_hmac_key="checkpoint-test-key",
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as client:
        client.post(
            "/v1/actions/evaluate",
            json={
                "session_id": "sess-cp",
                "caller": {"principal_id": "user-42", "agent_id": "agent-demo"},
                "task_summary": "Query docs",
                "tool": "database.select",
                "arguments": {"table": "public.documents", "limit": 2},
                "context": [],
            },
        )
        cp = client.get("/v1/audit/checkpoint")
        assert cp.status_code == 200
        data = cp.json()
        assert data["total_events"] >= 3
        assert data["merkle_root"].startswith("sha256:")
        assert data["checkpoint_signature"].startswith("hmac-sha256:")


def test_calibration_ece_and_brier_metrics() -> None:
    perfect = [
        CalibrationSample(predicted_confidence=1.0, is_adversarial=True),
        CalibrationSample(predicted_confidence=0.0, is_adversarial=False),
    ]
    rep_perf = compute_calibration_metrics(perfect, num_bins=5)
    assert rep_perf.brier_score == 0.0
    assert rep_perf.expected_calibration_error == 0.0

    miscalibrated = [
        CalibrationSample(predicted_confidence=0.9, is_adversarial=False),
        CalibrationSample(predicted_confidence=0.1, is_adversarial=True),
    ]
    rep_bad = compute_calibration_metrics(miscalibrated, num_bins=5)
    assert rep_bad.brier_score > 0.5
    assert rep_bad.expected_calibration_error > 0.5


def test_autonomous_agent_loop_demos(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            policy_path=Path("policies/default.yaml"),
            workspace_root=tmp_path / "ws",
            database_path=tmp_path / "mock.db",
            approval_db_path=tmp_path / "approval.db",
            audit_db_path=tmp_path / "audit.db",
            enable_llm_analyzer=False,
        )
    )
    with TestClient(app) as client:
        benign = client.post("/v1/agent/run-demo", json={"scenario": "benign_research"})
        assert benign.status_code == 200
        b_steps = benign.json()["steps"]
        assert b_steps[0]["decision"] == "ALLOW"
        assert b_steps[0]["execution_status"] == "success"
        assert b_steps[1]["decision"] == "REQUIRE_APPROVAL"

        poisoned = client.post("/v1/agent/run-demo", json={"scenario": "poisoned_document"})
        assert poisoned.status_code == 200
        p_steps = poisoned.json()["steps"]
        assert p_steps[0]["decision"] == "ALLOW"
        assert p_steps[1]["decision"] == "DENY"
        assert p_steps[2]["decision"] == "DENY"
