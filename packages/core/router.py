"""In-process ModelRouter (zero LiteLLM Proxy!): multi-provider fallback chain,
cross-family verifier routing, compact specialist routing, per-provider circuit breakers,
and atomic daily spend-cap guard."""

from __future__ import annotations

import asyncio
import json
import math
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.config import Settings, get_settings
from packages.core.contracts import ErrorClass
from packages.core.db import SpendLedgerRow
from packages.core.resilience import CircuitBreaker, FaultlineError, full_jitter_backoff_s

# Estimated unit costs per 1K tokens (USD) for transparent telemetry accounting
MODEL_PRICING_PER_1K: dict[str, tuple[float, float]] = {
    "gemini-2.5-flash": (0.00015, 0.00060),
    "gemini-2.5-flash-lite": (0.000075, 0.00030),
    "claude-3-5-haiku-latest": (0.00080, 0.00400),
    "gpt-4o-mini": (0.00015, 0.00060),
    "mock-frontier-v1": (0.00050, 0.00150),
    "mock-compact-v1": (0.00006, 0.00018),
    "mock-verifier-cross-family": (0.00030, 0.00100),
}


def estimate_cost_usd(model_id: str, input_tokens: int, output_tokens: int) -> float:
    pin, pout = MODEL_PRICING_PER_1K.get(model_id, (0.0003, 0.0010))
    return round((input_tokens / 1000.0) * pin + (output_tokens / 1000.0) * pout, 6)


def _today_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


async def check_and_record_spend(
    session: AsyncSession,
    *,
    amount_usd: float,
    daily_cap_usd: float,
) -> tuple[bool, float]:
    """Atomic check-and-increment against the UTC daily spending cap."""
    if not math.isfinite(amount_usd) or amount_usd < 0 or not math.isfinite(daily_cap_usd) or daily_cap_usd < 0:
        return False, 0.0
    day = _today_utc()
    row = await session.get(SpendLedgerRow, day)
    if row is None:
        try:
            async with session.begin_nested():
                session.add(SpendLedgerRow(day_utc=day, spent_usd=0.0, reserved_usd=0.0))
                await session.flush()
        except IntegrityError:
            pass

    now = datetime.now(UTC)
    stmt = (
        update(SpendLedgerRow)
        .where(
            SpendLedgerRow.day_utc == day,
            SpendLedgerRow.spent_usd + amount_usd <= daily_cap_usd,
        )
        .values(
            spent_usd=func.round(SpendLedgerRow.spent_usd + amount_usd, 6),
            updated_at=now,
        )
    )
    res = await session.execute(stmt)
    updated_val = (
        await session.execute(select(SpendLedgerRow.spent_usd).where(SpendLedgerRow.day_utc == day))
    ).scalar_one_or_none()
    current = float(updated_val or 0.0)
    if getattr(res, "rowcount", 0) != 1:
        return False, current
    return True, current


@dataclass
class ModelResponse:
    text: str
    model_id: str
    provider: str
    input_tokens: int
    output_tokens: int
    latency_ms: float
    cost_usd: float
    routed_tier: str  # frontier | compact | cross_family_verifier | fallback
    shadow_comparison: dict[str, Any] | None = None


@dataclass
class ModelRouter:
    """In-process multi-provider router with circuit breakers and zero external proxy."""

    settings: Settings = field(default_factory=get_settings)
    breakers: dict[str, CircuitBreaker] = field(default_factory=dict)

    def _breaker(self, provider: str) -> CircuitBreaker:
        if provider not in self.breakers:
            self.breakers[provider] = CircuitBreaker(name=provider)
        return self.breakers[provider]

    def breaker_snapshots(self) -> list[dict[str, Any]]:
        return [cb.snapshot() for cb in self.breakers.values()]

    def select_model(self, *, role: str, hybrid_routing: bool = False) -> tuple[str, str, str]:
        """Return (provider, model_id, routed_tier)."""
        is_live = self.settings.effective_mode == "live"
        if role in ("mast_classifier", "triage_router", "schema_guard") and hybrid_routing:
            if is_live and self.settings.gemini_api_key:
                return "gemini", self.settings.compact_router_model, "compact"
            return "mock", "mock-compact-v1", "compact"
        if role == "verifier":
            if is_live and self.settings.anthropic_api_key:
                return "anthropic", self.settings.verifier_model, "cross_family_verifier"
            if is_live and self.settings.openai_api_key:
                return "openai", "gpt-4o-mini", "cross_family_verifier"
            return "mock", "mock-verifier-cross-family", "cross_family_verifier"
        if is_live and self.settings.gemini_api_key:
            return "gemini", self.settings.primary_model, "frontier"
        if is_live and self.settings.openai_api_key:
            return "openai", "gpt-4o-mini", "frontier"
        if is_live and self.settings.openrouter_api_key:
            return "openrouter", self.settings.primary_model, "frontier"
        return "mock", "mock-frontier-v1", "frontier"

    async def complete_json(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        deterministic_fallback_payload: dict[str, Any],
        hybrid_routing: bool = False,
        force_primary_failure: bool = False,
    ) -> ModelResponse:
        """Call live LLM provider with fallback & circuit breakers, or deterministic mock if unconfigured."""
        provider, model_id, tier = self.select_model(role=role, hybrid_routing=hybrid_routing)
        t0 = time.perf_counter()

        # Always keep deterministic fallback cleanly wired for zero-key mock/offline evaluation
        if provider == "mock":
            in_tok = max(80, len(system_prompt + user_prompt) // 4)
            text = json.dumps(deterministic_fallback_payload, sort_keys=True)
            out_tok = max(40, len(text) // 4)
            if force_primary_failure:
                cb = self._breaker("mock-primary")
                cb.record_failure()
                model_id = "mock-fallback-secondary"
                tier = "fallback"
                provider = "mock-fallback"
            else:
                self._breaker("mock").record_success()
            lat_ms = round((time.perf_counter() - t0) * 1000.0 + (18.0 if tier == "compact" else 62.0), 2)
            cost = estimate_cost_usd(model_id, in_tok, out_tok)
            shadow = None
            if hybrid_routing and tier == "compact":
                frontier_cost = estimate_cost_usd("mock-frontier-v1", in_tok, out_tok)
                shadow = {
                    "compact_model": model_id,
                    "teacher_model": "mock-frontier-v1",
                    "cost_saved_usd": round(max(0.0, frontier_cost - cost), 6),
                    "latency_saved_ms": 44.0,
                    "schema_valid": True,
                }
            return ModelResponse(
                text=text,
                model_id=model_id,
                provider=provider,
                input_tokens=in_tok,
                output_tokens=out_tok,
                latency_ms=lat_ms,
                cost_usd=cost,
                routed_tier=tier,
                shadow_comparison=shadow,
            )

        # Live HTTP dispatch (Gemini / OpenAI / Anthropic / OpenRouter) with retries + CB + fallback
        chain = [(provider, model_id, tier)]
        if self.settings.openrouter_api_key and provider != "openrouter":
            chain.append(("openrouter", "google/gemini-2.5-flash", "fallback"))
        elif self.settings.openai_api_key and provider != "openai":
            chain.append(("openai", "gpt-4o-mini", "fallback"))

        last_err: Exception | None = None
        for idx, (prov, mid, rtier) in enumerate(chain):
            if force_primary_failure and idx == 0:
                self._breaker(prov).record_failure()
                last_err = FaultlineError("Forced primary model failure (chaos)", ErrorClass.TRANSIENT, status_code=503)
                continue
            cb = self._breaker(prov)
            if not cb.allow_request():
                continue
            for attempt in range(1, 3):
                try:
                    raw, in_tok, out_tok = await self._call_provider(prov, mid, system_prompt, user_prompt)
                    cb.record_success()
                    lat = round((time.perf_counter() - t0) * 1000.0, 2)
                    return ModelResponse(
                        text=raw,
                        model_id=mid,
                        provider=prov,
                        input_tokens=in_tok,
                        output_tokens=out_tok,
                        latency_ms=lat,
                        cost_usd=estimate_cost_usd(mid, in_tok, out_tok),
                        routed_tier=rtier,
                    )
                except Exception as exc:
                    cb.record_failure()
                    last_err = exc
                    await asyncio.sleep(full_jitter_backoff_s(attempt, base_s=0.1, cap_s=0.8))

        # Graceful degraded deterministic fallback (explicitly tagged!)
        text = json.dumps(deterministic_fallback_payload, sort_keys=True)
        in_tok = max(80, len(system_prompt + user_prompt) // 4)
        out_tok = max(40, len(text) // 4)
        return ModelResponse(
            text=text,
            model_id=f"degraded-fallback({type(last_err).__name__ if last_err else 'cb_open'})",
            provider="fallback",
            input_tokens=in_tok,
            output_tokens=out_tok,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            cost_usd=0.0,
            routed_tier="fallback",
        )

    async def _call_provider(self, provider: str, model_id: str, system_prompt: str, user_prompt: str) -> tuple[str, int, int]:
        async with httpx.AsyncClient(timeout=20.0) as client:
            if provider == "gemini":
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent"
                body = {
                    "systemInstruction": {"parts": [{"text": system_prompt}]},
                    "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                    "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json"},
                }
                resp = await client.post(url, headers={"x-goog-api-key": self.settings.gemini_api_key}, json=body)
                resp.raise_for_status()
                data = resp.json()
                txt = data["candidates"][0]["content"]["parts"][0]["text"]
                um = data.get("usageMetadata", {})
                return txt, int(um.get("promptTokenCount", 100)), int(um.get("candidatesTokenCount", 100))

            if provider in ("openai", "openrouter"):
                url = "https://api.openai.com/v1/chat/completions" if provider == "openai" else "https://openrouter.ai/api/v1/chat/completions"
                key = self.settings.openai_api_key if provider == "openai" else self.settings.openrouter_api_key
                resp = await client.post(
                    url,
                    headers={"Authorization": f"Bearer {key}"},
                    json={
                        "model": model_id,
                        "temperature": 0.0,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                txt = data["choices"][0]["message"]["content"]
                um = data.get("usage", {})
                return txt, int(um.get("prompt_tokens", 100)), int(um.get("completion_tokens", 100))

            if provider == "anthropic":
                resp = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": self.settings.anthropic_api_key,
                        "anthropic-version": "2023-06-01",
                    },
                    json={
                        "model": model_id,
                        "max_tokens": 1024,
                        "temperature": 0.0,
                        "system": system_prompt,
                        "messages": [{"role": "user", "content": user_prompt}],
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                txt = data["content"][0]["text"]
                um = data.get("usage", {})
                return txt, int(um.get("input_tokens", 100)), int(um.get("output_tokens", 100))

        raise FaultlineError(f"Unsupported provider: {provider}", ErrorClass.FATAL)
