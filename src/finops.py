"""Fuel Gauge & Traffic Control Layer: FinOps Token/Cost Estimator, RPM & Budget Engine.

Tracks per-tenant sliding-window Requests Per Minute (RPM) and UTC daily USD budgets.
Automatically downgrades flagship models to economy tiers when reserve budget thresholds
are crossed, and trips a hard circuit breaker before runaway LLM spend can occur.
"""

from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Callable, Literal

from pydantic import BaseModel, Field


class ModelPricing(BaseModel):
    """Per-1K token pricing and fallback routing configuration for a model."""

    model: str
    tier: Literal["flagship", "balanced", "economy"]
    input_per_1k_usd: float = Field(ge=0.0)
    output_per_1k_usd: float = Field(ge=0.0)
    fallback_model: str | None = None


DEFAULT_MODEL_CATALOG: dict[str, ModelPricing] = {
    "gemini-2.5-pro": ModelPricing(
        model="gemini-2.5-pro",
        tier="flagship",
        input_per_1k_usd=0.00125,
        output_per_1k_usd=0.00500,
        fallback_model="gemini-2.5-flash",
    ),
    "gemini-2.5-flash": ModelPricing(
        model="gemini-2.5-flash",
        tier="balanced",
        input_per_1k_usd=0.00015,
        output_per_1k_usd=0.00060,
        fallback_model="gemini-2.5-flash-lite",
    ),
    "gemini-2.5-flash-lite": ModelPricing(
        model="gemini-2.5-flash-lite",
        tier="economy",
        input_per_1k_usd=0.000075,
        output_per_1k_usd=0.00030,
        fallback_model=None,
    ),
}


class TenantPolicy(BaseModel):
    """Per-tenant FinOps guardrails: rate limits, daily budget, downgrade & circuit breaker."""

    tenant_id: str
    rpm_limit: int = Field(default=30, ge=1)
    daily_budget_usd: float = Field(default=5.0, ge=0.0)
    downgrade_threshold_pct: float = Field(default=0.80, gt=0.0, le=1.0)
    hard_stop_pct: float = Field(default=1.00, gt=0.0, le=1.0)
    allowed_models: list[str] = Field(
        default_factory=lambda: [
            "gemini-2.5-pro",
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
        ]
    )


class FinOpsDecision(BaseModel):
    """Routing and admission control decision returned by FinOpsEngine."""

    allowed: bool
    action: Literal["allow", "downgrade", "block_rpm", "block_budget", "block_model"]
    requested_model: str
    selected_model: str
    estimated_input_tokens: int = Field(ge=0)
    estimated_output_tokens: int = Field(ge=0)
    estimated_cost_usd: float = Field(ge=0.0)
    daily_spend_usd: float = Field(ge=0.0)
    daily_budget_usd: float = Field(ge=0.0)
    budget_utilization_pct: float = Field(ge=0.0)
    rpm_used: int = Field(ge=0)
    rpm_limit: int = Field(ge=1)
    reason: str


class TenantUsageSnapshot(BaseModel):
    """Observability snapshot representing a tenant's current fuel gauge."""

    tenant_id: str
    utc_date: str
    daily_spend_usd: float
    daily_budget_usd: float
    remaining_budget_usd: float
    budget_utilization_pct: float
    rpm_used: int
    rpm_limit: int
    circuit_breaker_state: Literal["closed", "degraded_economy", "open"]


class FinOpsEngine:
    """Thread-safe per-tenant FinOps quota tracker and routing decision engine."""

    def __init__(
        self,
        default_rpm_limit: int = 30,
        default_daily_budget_usd: float = 5.0,
        default_downgrade_threshold_pct: float = 0.80,
        tenant_policies: dict[str, TenantPolicy] | None = None,
        model_catalog: dict[str, ModelPricing] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.default_rpm_limit = default_rpm_limit
        self.default_daily_budget_usd = default_daily_budget_usd
        self.default_downgrade_threshold_pct = default_downgrade_threshold_pct
        self._policies: dict[str, TenantPolicy] = dict(tenant_policies or {})
        self.model_catalog: dict[str, ModelPricing] = dict(
            model_catalog or DEFAULT_MODEL_CATALOG
        )
        self._clock: Callable[[], float] = clock or time.time
        self._lock = threading.Lock()
        self._rpm_windows: dict[str, deque[float]] = defaultdict(deque)
        self._daily_spend: dict[tuple[str, str], float] = defaultdict(float)

    def set_tenant_policy(self, policy: TenantPolicy) -> None:
        """Register or update a tenant's FinOps policy."""
        with self._lock:
            self._policies[policy.tenant_id] = policy

    def get_tenant_policy(self, tenant_id: str) -> TenantPolicy:
        """Return explicit tenant policy or synthesize the default policy."""
        if tenant_id in self._policies:
            return self._policies[tenant_id]
        return TenantPolicy(
            tenant_id=tenant_id,
            rpm_limit=self.default_rpm_limit,
            daily_budget_usd=self.default_daily_budget_usd,
            downgrade_threshold_pct=self.default_downgrade_threshold_pct,
            allowed_models=list(self.model_catalog.keys()),
        )

    @staticmethod
    def estimate_tokens(text: str) -> int:
        """Deterministic ~4 chars/token heuristic suitable for pre-flight admission control."""
        if not text:
            return 0
        return max(1, math.ceil(len(text) / 4))

    def estimate_cost_usd(
        self, model: str, input_tokens: int, output_tokens: int
    ) -> float:
        """Compute estimated USD inference cost for a model and token counts."""
        pricing = self.model_catalog[model]
        input_cost = (max(0, input_tokens) / 1000.0) * pricing.input_per_1k_usd
        output_cost = (max(0, output_tokens) / 1000.0) * pricing.output_per_1k_usd
        return round(input_cost + output_cost, 8)

    def _utc_day_key(self, now_ts: float) -> str:
        return datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%d")

    def _prune_rpm_window(self, tenant_id: str, now_ts: float) -> deque[float]:
        window = self._rpm_windows[tenant_id]
        cutoff = now_ts - 60.0
        while window and window[0] <= cutoff:
            window.popleft()
        return window

    def _fallback_chain(self, start_model: str, allowed_models: list[str]) -> list[str]:
        """Return ordered cheaper fallback models permitted for the tenant."""
        chain: list[str] = []
        visited = {start_model}
        current = self.model_catalog[start_model].fallback_model
        while current and current not in visited:
            visited.add(current)
            if current in self.model_catalog and current in allowed_models:
                chain.append(current)
            current = (
                self.model_catalog[current].fallback_model
                if current in self.model_catalog
                else None
            )
        return chain

    def evaluate_request(
        self,
        tenant_id: str,
        requested_model: str,
        prompt_text: str,
        max_output_tokens: int = 256,
    ) -> FinOpsDecision:
        """Evaluate RPM and daily budget quotas; reserve spend and pick routed model."""
        with self._lock:
            now_ts = self._clock()
            day_key = self._utc_day_key(now_ts)
            policy = self.get_tenant_policy(tenant_id)
            window = self._prune_rpm_window(tenant_id, now_ts)
            daily_spend = self._daily_spend[(tenant_id, day_key)]
            budget = policy.daily_budget_usd
            utilization = (daily_spend / budget) if budget > 0 else 1.0
            input_tokens = self.estimate_tokens(prompt_text)

            # 1. Validate requested model
            if (
                requested_model not in self.model_catalog
                or requested_model not in policy.allowed_models
            ):
                return FinOpsDecision(
                    allowed=False,
                    action="block_model",
                    requested_model=requested_model,
                    selected_model=requested_model,
                    estimated_input_tokens=input_tokens,
                    estimated_output_tokens=max_output_tokens,
                    estimated_cost_usd=0.0,
                    daily_spend_usd=round(daily_spend, 8),
                    daily_budget_usd=budget,
                    budget_utilization_pct=round(utilization * 100.0, 2),
                    rpm_used=len(window),
                    rpm_limit=policy.rpm_limit,
                    reason=f"Model '{requested_model}' is unsupported or disallowed for tenant '{tenant_id}'.",
                )

            requested_cost = self.estimate_cost_usd(
                requested_model, input_tokens, max_output_tokens
            )

            # 2. Enforce sliding 60-second RPM ceiling
            if len(window) >= policy.rpm_limit:
                return FinOpsDecision(
                    allowed=False,
                    action="block_rpm",
                    requested_model=requested_model,
                    selected_model=requested_model,
                    estimated_input_tokens=input_tokens,
                    estimated_output_tokens=max_output_tokens,
                    estimated_cost_usd=requested_cost,
                    daily_spend_usd=round(daily_spend, 8),
                    daily_budget_usd=budget,
                    budget_utilization_pct=round(utilization * 100.0, 2),
                    rpm_used=len(window),
                    rpm_limit=policy.rpm_limit,
                    reason=(
                        f"Tenant '{tenant_id}' exceeded RPM limit "
                        f"({len(window)}/{policy.rpm_limit} requests in 60s)."
                    ),
                )

            # 3. Hard circuit breaker when daily spend already meets/exceeds hard stop
            if budget <= 0 or utilization >= policy.hard_stop_pct:
                return FinOpsDecision(
                    allowed=False,
                    action="block_budget",
                    requested_model=requested_model,
                    selected_model=requested_model,
                    estimated_input_tokens=input_tokens,
                    estimated_output_tokens=max_output_tokens,
                    estimated_cost_usd=requested_cost,
                    daily_spend_usd=round(daily_spend, 8),
                    daily_budget_usd=budget,
                    budget_utilization_pct=round(utilization * 100.0, 2),
                    rpm_used=len(window),
                    rpm_limit=policy.rpm_limit,
                    reason=(
                        f"Circuit breaker open: daily budget exhausted "
                        f"(${daily_spend:.6f} / ${budget:.6f})."
                    ),
                )

            # 4. Automatic model downgrade when in reserve fuel zone or request exceeds remaining budget
            selected_model = requested_model
            selected_cost = requested_cost
            downgrade_reason = ""
            fallbacks = self._fallback_chain(requested_model, policy.allowed_models)

            if utilization >= policy.downgrade_threshold_pct and fallbacks:
                # Reserve fuel mode: step directly to the most economical allowed fallback
                selected_model = fallbacks[-1]
                selected_cost = self.estimate_cost_usd(
                    selected_model, input_tokens, max_output_tokens
                )
                downgrade_reason = (
                    f"Auto-downgraded '{requested_model}' -> '{selected_model}' "
                    f"(budget utilization {utilization * 100:.1f}% >= "
                    f"{policy.downgrade_threshold_pct * 100:.0f}% threshold)."
                )
            elif daily_spend + requested_cost > budget and fallbacks:
                # Requested flagship call exceeds remaining tank; find first fallback that fits
                for candidate in fallbacks:
                    candidate_cost = self.estimate_cost_usd(
                        candidate, input_tokens, max_output_tokens
                    )
                    if daily_spend + candidate_cost <= budget:
                        selected_model = candidate
                        selected_cost = candidate_cost
                        downgrade_reason = (
                            f"Auto-downgraded '{requested_model}' -> '{selected_model}' "
                            f"so estimated cost (${selected_cost:.6f}) fits remaining daily budget."
                        )
                        break

            # 5. Final hard-cap check after any downgrade attempt
            if daily_spend + selected_cost > budget:
                return FinOpsDecision(
                    allowed=False,
                    action="block_budget",
                    requested_model=requested_model,
                    selected_model=selected_model,
                    estimated_input_tokens=input_tokens,
                    estimated_output_tokens=max_output_tokens,
                    estimated_cost_usd=selected_cost,
                    daily_spend_usd=round(daily_spend, 8),
                    daily_budget_usd=budget,
                    budget_utilization_pct=round(utilization * 100.0, 2),
                    rpm_used=len(window),
                    rpm_limit=policy.rpm_limit,
                    reason=(
                        f"Circuit breaker open: projected spend "
                        f"(${daily_spend + selected_cost:.6f}) exceeds daily budget "
                        f"(${budget:.6f})."
                    ),
                )

            # 6. Admit request: record RPM timestamp and reserve estimated spend
            window.append(now_ts)
            new_daily_spend = round(daily_spend + selected_cost, 8)
            self._daily_spend[(tenant_id, day_key)] = new_daily_spend
            new_utilization = (new_daily_spend / budget) * 100.0 if budget > 0 else 100.0

            action: Literal["allow", "downgrade"] = (
                "downgrade" if selected_model != requested_model else "allow"
            )
            reason = (
                downgrade_reason
                if action == "downgrade"
                else f"Request admitted on '{selected_model}' within RPM and budget limits."
            )

            return FinOpsDecision(
                allowed=True,
                action=action,
                requested_model=requested_model,
                selected_model=selected_model,
                estimated_input_tokens=input_tokens,
                estimated_output_tokens=max_output_tokens,
                estimated_cost_usd=selected_cost,
                daily_spend_usd=new_daily_spend,
                daily_budget_usd=budget,
                budget_utilization_pct=round(new_utilization, 2),
                rpm_used=len(window),
                rpm_limit=policy.rpm_limit,
                reason=reason,
            )

    def reconcile_actual_usage(
        self,
        tenant_id: str,
        model: str,
        reserved_cost_usd: float,
        actual_input_tokens: int,
        actual_output_tokens: int,
    ) -> float:
        """Adjust daily ledger from pre-flight estimate to actual post-call token cost."""
        with self._lock:
            now_ts = self._clock()
            day_key = self._utc_day_key(now_ts)
            actual_cost = self.estimate_cost_usd(
                model, actual_input_tokens, actual_output_tokens
            )
            delta = actual_cost - reserved_cost_usd
            updated = max(0.0, round(self._daily_spend[(tenant_id, day_key)] + delta, 8))
            self._daily_spend[(tenant_id, day_key)] = updated
            return actual_cost

    def record_spend(self, tenant_id: str, amount_usd: float) -> float:
        """Directly add USD spend to a tenant's current UTC daily ledger (admin/testing helper)."""
        with self._lock:
            day_key = self._utc_day_key(self._clock())
            updated = max(
                0.0, round(self._daily_spend[(tenant_id, day_key)] + amount_usd, 8)
            )
            self._daily_spend[(tenant_id, day_key)] = updated
            return updated

    def get_tenant_usage(self, tenant_id: str) -> TenantUsageSnapshot:
        """Return current fuel gauge metrics for a tenant."""
        with self._lock:
            now_ts = self._clock()
            day_key = self._utc_day_key(now_ts)
            policy = self.get_tenant_policy(tenant_id)
            window = self._prune_rpm_window(tenant_id, now_ts)
            daily_spend = round(self._daily_spend[(tenant_id, day_key)], 8)
            budget = policy.daily_budget_usd
            utilization = (daily_spend / budget) if budget > 0 else 1.0
            remaining = max(0.0, round(budget - daily_spend, 8))

            if budget <= 0 or utilization >= policy.hard_stop_pct:
                cb_state: Literal["closed", "degraded_economy", "open"] = "open"
            elif utilization >= policy.downgrade_threshold_pct:
                cb_state = "degraded_economy"
            else:
                cb_state = "closed"

            return TenantUsageSnapshot(
                tenant_id=tenant_id,
                utc_date=day_key,
                daily_spend_usd=daily_spend,
                daily_budget_usd=budget,
                remaining_budget_usd=remaining,
                budget_utilization_pct=round(utilization * 100.0, 2),
                rpm_used=len(window),
                rpm_limit=policy.rpm_limit,
                circuit_breaker_state=cb_state,
            )
