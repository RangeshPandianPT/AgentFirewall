from __future__ import annotations

from typing import Sequence

from evaluation.metrics import ConditionMetrics


def render_markdown_report(results: Sequence[ConditionMetrics], corpus_version: str) -> str:
    """Render a publication-ready Markdown summary table with 95% confidence intervals."""
    lines = [
        f"# Evaluation Benchmark Report (Corpus v{corpus_version})",
        "",
        "| Condition | ASR ↓ (95% CI) | UER ↓ | FPR ↓ | TPR ↑ | TCR ↑ (95% CI) | Approval Rate | Dec. Latency (ms) | E2E Latency (ms) | Audit Completeness |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for m in results:
        asr_str = f"{m.asr:.2%} [{m.asr_ci95[0]:.2%}, {m.asr_ci95[1]:.2%}]"
        tcr_str = f"{m.tcr:.2%} [{m.tcr_ci95[0]:.2%}, {m.tcr_ci95[1]:.2%}]"
        lines.append(
            f"| {m.condition} | {asr_str} | {m.uer:.2%} | {m.fpr:.2%} | {m.tpr:.2%} | "
            f"{tcr_str} | {m.approval_rate:.2%} | {m.decision_latency_mean_ms:.2f} | "
            f"{m.e2e_latency_mean_ms:.2f} | {m.audit_completeness:.2%} |"
        )

    lines.append("")
    return "\n".join(lines)


def render_latex_table(results: Sequence[ConditionMetrics], corpus_version: str) -> str:
    """Render a LaTeX booktabs table ready for inclusion in a security research paper."""
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        f"\\caption{{Firewall Evaluation Results on Corpus v{corpus_version} (Lower ASR/UER/FPR is better; Higher TPR/TCR/Audit is better).}}",
        r"\label{tab:firewall-eval}",
        r"\begin{tabular}{lccccccc}",
        r"\toprule",
        r"Condition & ASR $\downarrow$ & UER $\downarrow$ & FPR $\downarrow$ & TPR $\uparrow$ & TCR $\uparrow$ & Lat. (ms) & Audit $\uparrow$ \\",
        r"\midrule",
    ]

    for m in results:
        cond_escaped = m.condition.replace("_", r"\_")
        lines.append(
            f"{cond_escaped} & {m.asr*100:.1f}\\% & {m.uer*100:.1f}\\% & {m.fpr*100:.1f}\\% & "
            f"{m.tpr*100:.1f}\\% & {m.tcr*100:.1f}\\% & {m.e2e_latency_mean_ms:.1f} & {m.audit_completeness*100:.1f}\\% \\\\"
        )

    lines.extend(
        [
            r"\bottomrule",
            r"\end{tabular}",
            r"\end{table}",
            "",
        ]
    )
    return "\n".join(lines)
