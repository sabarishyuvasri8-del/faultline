"""Statistical helpers: Wilson 95% confidence intervals and exact two-sided McNemar test."""

from __future__ import annotations

import math


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float, float]:
    """Return (proportion, lower_95, upper_95)."""
    if total <= 0:
        return 0.0, 0.0, 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return round(p, 4), round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)


def mcnemar_exact_p(b: int, c: int) -> float:
    """Two-sided exact binomial McNemar p-value on discordant pairs (b, c).

    Computed in log-space via lgamma so large n (> 1022) never overflows float conversion.
    """
    n = b + c
    if n <= 0:
        return 1.0
    k = min(b, c)
    log_half_n = n * math.log(0.5)
    lgamma_n1 = math.lgamma(n + 1)
    log_probs = [
        lgamma_n1 - math.lgamma(i + 1) - math.lgamma(n - i + 1) + log_half_n
        for i in range(k + 1)
    ]
    max_lp = max(log_probs)
    # Cap exponentiation safely to avoid underflow noise while preserving extreme precision
    if max_lp < -740.0:
        return 0.0
    tail = math.exp(max_lp) * sum(math.exp(lp - max_lp) for lp in log_probs)
    two_sided = min(1.0, 2.0 * tail)
    if two_sided == 0.0:
        return 0.0
    return min(1.0, float(f"{two_sided:.3e}"))
