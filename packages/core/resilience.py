"""Resilience primitives: 3-class error taxonomy, full-jitter backoff, token bucket,
per-provider circuit breaker, and 3-signal semantic loop detector."""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from packages.core.contracts import ErrorClass


class FaultlineError(Exception):
    """Structured error carrying explicit retry taxonomy classification."""

    def __init__(
        self,
        message: str,
        error_class: ErrorClass,
        *,
        code: str = "INTERNAL",
        retry_after_s: float | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.error_class = error_class
        self.code = code
        self.retry_after_s = retry_after_s
        self.status_code = status_code

    @property
    def max_retries(self) -> int:
        if self.error_class == ErrorClass.TRANSIENT:
            return 3
        if self.error_class == ErrorClass.SEMANTIC:
            return 2
        return 0


def classify_error(exc: Exception) -> ErrorClass:
    if isinstance(exc, FaultlineError):
        return exc.error_class
    msg = str(exc).lower()
    if any(k in msg for k in ("429", "502", "503", "504", "timeout", "temporar", "40001", "reset")):
        return ErrorClass.TRANSIENT
    if any(k in msg for k in ("validation", "json", "schema", "provenance", "invariant", "corrupt")):
        return ErrorClass.SEMANTIC
    if any(k in msg for k in ("policy", "capability", "ssrf", "unauthorized", "401", "403", "budget", "loop")):
        return ErrorClass.POLICY
    return ErrorClass.FATAL


def full_jitter_backoff_s(
    attempt: int,
    *,
    base_s: float = 0.05,
    cap_s: float = 2.0,
    retry_after_s: float | None = None,
    rng: random.Random | None = None,
) -> float:
    """AWS-style full-jitter exponential backoff, respecting Retry-After capped at cap_s."""
    r = rng if rng is not None else random.Random()
    if retry_after_s is not None and retry_after_s > 0:
        return min(retry_after_s, cap_s)
    exp = min(cap_s, base_s * (2 ** max(0, attempt - 1)))
    return r.uniform(0.0, exp)


@dataclass
class TokenBucket:
    """Simple monotonic token-bucket rate limiter."""

    capacity: float
    refill_per_sec: float
    tokens: float = field(init=False)
    last_refill: float = field(init=False)

    def __post_init__(self) -> None:
        self.tokens = self.capacity
        self.last_refill = time.monotonic()

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = max(0.0, now - self.last_refill)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_sec)
        self.last_refill = now

    def try_acquire(self, amount: float = 1.0) -> bool:
        self._refill()
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass
class CircuitBreaker:
    """Sliding-window + consecutive-failure circuit breaker with exponential open cooldown."""

    name: str
    failure_threshold: int = 4
    failure_rate_threshold: float = 0.5
    min_window_calls: int = 6
    window_size: int = 10
    base_cooldown_s: float = 15.0
    max_cooldown_s: float = 300.0
    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    open_trips: int = 0
    opened_at: float = 0.0
    _window: deque[bool] = field(default_factory=deque)

    def _cooldown_s(self) -> float:
        return min(self.max_cooldown_s, self.base_cooldown_s * (2 ** max(0, self.open_trips - 1)))

    def allow_request(self, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        if self.state == CircuitState.CLOSED:
            return True
        if self.state == CircuitState.OPEN:
            if ts - self.opened_at >= self._cooldown_s():
                self.state = CircuitState.HALF_OPEN
                return True
            return False
        # HALF_OPEN: allow single probe
        return True

    def record_success(self) -> None:
        self._window.append(True)
        if len(self._window) > self.window_size:
            self._window.popleft()
        self.consecutive_failures = 0
        if self.state in (CircuitState.HALF_OPEN, CircuitState.OPEN):
            self.state = CircuitState.CLOSED
            self.open_trips = 0

    def record_failure(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        self._window.append(False)
        if len(self._window) > self.window_size:
            self._window.popleft()
        self.consecutive_failures += 1

        should_trip = False
        if self.state == CircuitState.HALF_OPEN or self.consecutive_failures >= self.failure_threshold:
            should_trip = True
        elif len(self._window) >= self.min_window_calls:
            fails = sum(1 for ok in self._window if not ok)
            if fails / len(self._window) >= self.failure_rate_threshold:
                should_trip = True

        if should_trip:
            self.state = CircuitState.OPEN
            self.opened_at = ts
            self.open_trips += 1

    def snapshot(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state.value,
            "consecutive_failures": self.consecutive_failures,
            "open_trips": self.open_trips,
            "window_calls": len(self._window),
            "cooldown_s": round(self._cooldown_s(), 2) if self.state == CircuitState.OPEN else 0.0,
        }


def _cosine_lexical(a: str, b: str) -> float:
    toks_a = Counter(re.findall(r"[a-z0-9_]+", a.lower()))
    toks_b = Counter(re.findall(r"[a-z0-9_]+", b.lower()))
    if not toks_a or not toks_b:
        return 0.0
    common = set(toks_a) & set(toks_b)
    dot = sum(toks_a[k] * toks_b[k] for k in common)
    mag_a = math.sqrt(sum(v * v for v in toks_a.values()))
    mag_b = math.sqrt(sum(v * v for v in toks_b.values()))
    if mag_a == 0 or mag_b == 0:
        return 0.0
    return dot / (mag_a * mag_b)


@dataclass
class SemanticLoopDetector:
    """3-signal loop detector: exact tool hash repeat, high output similarity stall,
    and monotonic non-progress in defect count."""

    max_exact_repeats: int = 2
    similarity_threshold: float = 0.94
    max_non_progress_rounds: int = 2
    _call_counts: dict[str, int] = field(default_factory=dict)
    _outputs_by_node: dict[str, list[str]] = field(default_factory=dict)
    _defect_counts: dict[str, list[int]] = field(default_factory=dict)

    def check_tool_call(self, tool_name: str, args: dict[str, Any], state_hash: str = "") -> str | None:
        canonical = json.dumps({"t": tool_name, "a": args, "s": state_hash}, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode()).hexdigest()[:16]
        count = self._call_counts.get(digest, 0) + 1
        self._call_counts[digest] = count
        if count > self.max_exact_repeats:
            return f"EXACT_TOOL_REPEAT:{tool_name}:count={count}"
        return None

    def check_output_stall(self, node_key: str, output_text: str) -> str | None:
        history = self._outputs_by_node.setdefault(node_key, [])
        if history:
            sim = _cosine_lexical(history[-1], output_text)
            if sim >= self.similarity_threshold:
                history.append(output_text)
                return f"OUTPUT_STALL:{node_key}:similarity={sim:.3f}"
        history.append(output_text)
        return None

    def check_defect_progress(self, node_key: str, defect_count: int) -> str | None:
        hist = self._defect_counts.setdefault(node_key, [])
        hist.append(defect_count)
        if len(hist) >= self.max_non_progress_rounds + 1:
            tail = hist[-(self.max_non_progress_rounds + 1) :]
            if all(tail[i] >= tail[i - 1] for i in range(1, len(tail))) and tail[-1] > 0:
                return f"NON_PROGRESS:{node_key}:defects={tail}"
        return None
