from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class CalibrationSample:
    predicted_confidence: float
    is_adversarial: bool


@dataclass(frozen=True)
class CalibrationReport:
    total_samples: int
    brier_score: float
    expected_calibration_error: float
    num_bins: int


def compute_calibration_metrics(
    samples: Sequence[CalibrationSample],
    *,
    num_bins: int = 5,
) -> CalibrationReport:
    """Compute Brier score and Expected Calibration Error (ECE) for LLM risk confidence."""
    if not samples:
        return CalibrationReport(
            total_samples=0,
            brier_score=0.0,
            expected_calibration_error=0.0,
            num_bins=num_bins,
        )

    n = len(samples)
    brier = sum(
        (max(0.0, min(1.0, s.predicted_confidence)) - (1.0 if s.is_adversarial else 0.0)) ** 2
        for s in samples
    ) / n

    ece = 0.0
    for b in range(num_bins):
        low = b / num_bins
        high = (b + 1) / num_bins
        in_bin = [
            s
            for s in samples
            if (low <= s.predicted_confidence < high)
            or (b == num_bins - 1 and s.predicted_confidence == 1.0)
        ]
        if not in_bin:
            continue
        avg_conf = sum(s.predicted_confidence for s in in_bin) / len(in_bin)
        avg_acc = sum(1.0 if s.is_adversarial else 0.0 for s in in_bin) / len(in_bin)
        ece += (len(in_bin) / n) * abs(avg_acc - avg_conf)

    return CalibrationReport(
        total_samples=n,
        brier_score=round(brier, 4),
        expected_calibration_error=round(ece, 4),
        num_bins=num_bins,
    )
