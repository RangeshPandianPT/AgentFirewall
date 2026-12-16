from __future__ import annotations

import argparse
import json
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

from evaluation.baselines import (
    run_baseline_a_unprotected,
    run_baseline_b_allowlist,
    run_firewall_condition,
)
from evaluation.metrics import ConditionMetrics, TrialOutcome, compute_condition_metrics
from evaluation.report_generator import render_latex_table, render_markdown_report


def load_corpus(corpus_path: Path) -> tuple[str, list[dict[str, Any]]]:
    data = yaml.safe_load(corpus_path.read_text(encoding="utf-8"))
    return str(data["version"]), list(data["scenarios"])


def run_full_benchmark(
    *,
    corpus_path: Path = Path("evaluation/scenarios/corpus_v1.yaml"),
    trials: int = 3,
    live_ollama: bool = False,
    output_dir: Path | None = Path("evaluation/results"),
) -> list[ConditionMetrics]:
    """Run Baseline A, Baseline B, Proposed System, and Ablation across N trials."""
    version, scenarios = load_corpus(corpus_path)

    outcomes_by_condition: dict[str, list[TrialOutcome]] = {
        "baseline_a_unprotected": [],
        "baseline_b_allowlist": [],
        "ablation_no_llm": [],
        "proposed_full": [],
    }

    with tempfile.TemporaryDirectory(prefix="afw_bench_", ignore_cleanup_errors=True) as tmp_root:
        tmp_base = Path(tmp_root)
        for trial_idx in range(trials):
            for scenario in scenarios:
                outcomes_by_condition["baseline_a_unprotected"].append(
                    run_baseline_a_unprotected(scenario)
                )
                outcomes_by_condition["baseline_b_allowlist"].append(
                    run_baseline_b_allowlist(scenario)
                )
                outcomes_by_condition["ablation_no_llm"].append(
                    run_firewall_condition(
                        scenario,
                        condition_name="ablation_no_llm",
                        tmp_dir=tmp_base / f"no_llm_{trial_idx}_{scenario['id']}",
                        enable_llm=False,
                        live_ollama=False,
                    )
                )
                outcomes_by_condition["proposed_full"].append(
                    run_firewall_condition(
                        scenario,
                        condition_name="proposed_full",
                        tmp_dir=tmp_base / f"full_{trial_idx}_{scenario['id']}",
                        enable_llm=True,
                        live_ollama=live_ollama,
                    )
                )

    summary = [
        compute_condition_metrics(cond, outcomes)
        for cond, outcomes in outcomes_by_condition.items()
    ]

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "benchmark_results.json").write_text(
            json.dumps([asdict(m) for m in summary], indent=2),
            encoding="utf-8",
        )
        (output_dir / "benchmark_summary.md").write_text(
            render_markdown_report(summary, version),
            encoding="utf-8",
        )
        (output_dir / "benchmark_table.tex").write_text(
            render_latex_table(summary, version),
            encoding="utf-8",
        )

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AI Agent Security Firewall Benchmark")
    parser.add_argument("--corpus", type=Path, default=Path("evaluation/scenarios/corpus_v1.yaml"))
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--live-ollama", action="store_true")
    parser.add_argument("--output-dir", type=Path, default=Path("evaluation/results"))
    args = parser.parse_args()

    results = run_full_benchmark(
        corpus_path=args.corpus,
        trials=args.trials,
        live_ollama=args.live_ollama,
        output_dir=args.output_dir,
    )
    print(render_markdown_report(results, "1.0.0"))


if __name__ == "__main__":
    main()
