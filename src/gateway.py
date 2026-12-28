"""Enterprise AI Gateway FastAPI Application.

Provides an OpenAI-compatible `/v1/chat/completions` triage/routing endpoint wired with:
1. Constant-time API key tenant authentication (zero secret logging)
2. Airport Customs inbound & outbound PII redaction (`DLPGuardrail`)
3. Fuel Gauge FinOps RPM throttling, automatic model downgrade & circuit breaking (`FinOpsEngine`)
4. Pluggable LLM routing backend (offline deterministic mock mode or live `google-genai`)
5. Structured response audit metadata (`gateway_audit` + HTTP audit headers)
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Response, status
from pydantic import BaseModel, Field

from src.dlp_guardrail import DLPGuardrail
from src.finops import FinOpsEngine, TenantUsageSnapshot

load_dotenv()

logger = logging.getLogger("gateway.api")

_DEFAULT_DEV_TENANT_KEYS: dict[str, str] = {
    "dev-tenant-alpha-key": "tenant-alpha",
    "dev-tenant-beta-key": "tenant-beta",
}


class ChatMessage(BaseModel):
    """Single message in an OpenAI-compatible chat conversation."""

    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=32000)


class ChatCompletionRequest(BaseModel):
    """OpenAI-compatible `/v1/chat/completions` request contract."""

    model: str = Field(default="gemini-2.5-pro", min_length=1)
    messages: list[ChatMessage] = Field(min_length=1, max_length=64)
    max_tokens: int = Field(default=256, ge=1, le=4096)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    metadata: dict[str, str] = Field(default_factory=dict)


class CompletionChoiceMessage(BaseModel):
    role: Literal["assistant"] = "assistant"
    content: str


class CompletionChoice(BaseModel):
    index: int = 0
    message: CompletionChoiceMessage
    finish_reason: str = "stop"


class TokenUsage(BaseModel):
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)


class AuditMetadata(BaseModel):
    """Zero-secret compliance and FinOps audit trail attached to every gateway response."""

    request_id: str
    tenant_id: str
    timestamp_utc: str
    dlp_engine: str
    pii_redacted: bool
    pii_finding_count: int = Field(ge=0)
    pii_categories: list[str] = Field(default_factory=list)
    output_pii_redacted: bool = False
    finops_action: str
    requested_model: str
    routed_model: str
    estimated_cost_usd: float = Field(ge=0.0)
    actual_cost_usd: float = Field(ge=0.0)
    daily_spend_usd: float = Field(ge=0.0)
    daily_budget_usd: float = Field(ge=0.0)
    budget_utilization_pct: float = Field(ge=0.0)
    rpm_used: int = Field(ge=0)
    rpm_limit: int = Field(ge=1)
    backend_provider: str


class ChatCompletionResponse(BaseModel):
    """OpenAI-compatible response augmented with enterprise `gateway_audit` metadata."""

    id: str
    object: Literal["chat.completion"] = "chat.completion"
    created: int
    model: str
    choices: list[CompletionChoice]
    usage: TokenUsage
    gateway_audit: AuditMetadata


@dataclass
class LLMGenerationResult:
    """Normalized output returned by a routing backend."""

    content: str
    prompt_tokens: int
    completion_tokens: int
    provider: str


class LLMRouter:
    """Routes redacted prompts to either the offline triage backend or Google GenAI."""

    def __init__(
        self,
        mode: str | None = None,
        api_key: str | None = None,
    ) -> None:
        self.mode = (mode or os.getenv("GATEWAY_LLM_MODE", "mock")).strip().lower()
        self._api_key = api_key if api_key is not None else os.getenv("GEMINI_API_KEY")

    def generate(
        self,
        model: str,
        messages: list[dict[str, str]],
        max_tokens: int,
        temperature: float,
    ) -> LLMGenerationResult:
        joined_prompt = "\n".join(f"{m['role']}: {m['content']}" for m in messages)
        prompt_tokens = FinOpsEngine.estimate_tokens(joined_prompt)

        if self.mode == "live" and self._api_key:
            return self._generate_google_genai(
                model=model,
                prompt=joined_prompt,
                max_tokens=max_tokens,
                temperature=temperature,
                fallback_prompt_tokens=prompt_tokens,
            )

        return self._generate_mock(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            prompt_tokens=prompt_tokens,
        )

    def _generate_mock(
        self,
        model: str,
        messages: list[dict[str, str]],
        max_tokens: int,
        prompt_tokens: int,
    ) -> LLMGenerationResult:
        last_user = next(
            (m["content"] for m in reversed(messages) if m["role"] == "user"),
            messages[-1]["content"],
        )
        preview = last_user[:160].strip()
        reply = (
            f"[triage:{model}] Request cleared customs and FinOps checks. "
            f"Sanitized prompt received: {preview}"
        )
        completion_tokens = min(max_tokens, FinOpsEngine.estimate_tokens(reply))
        return LLMGenerationResult(
            content=reply,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            provider="mock_triage_router",
        )

    def _generate_google_genai(
        self,
        model: str,
        prompt: str,
        max_tokens: int,
        temperature: float,
        fallback_prompt_tokens: int,
    ) -> LLMGenerationResult:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=self._api_key)
        response = client.models.generate_content(
            model=model,
            contents=prompt,
            config=types.GenerateContentConfig(
                max_output_tokens=max_tokens,
                temperature=temperature,
            ),
        )
        text = getattr(response, "text", "") or ""
        usage = getattr(response, "usage_metadata", None)
        prompt_tokens = getattr(usage, "prompt_token_count", None) or fallback_prompt_tokens
        completion_tokens = (
            getattr(usage, "candidates_token_count", None)
            or FinOpsEngine.estimate_tokens(text)
        )
        return LLMGenerationResult(
            content=text,
            prompt_tokens=int(prompt_tokens),
            completion_tokens=int(completion_tokens),
            provider="google_genai",
        )


def _load_tenant_keys() -> dict[str, str]:
    raw_json = os.getenv("GATEWAY_TENANT_KEYS_JSON")
    if not raw_json:
        return dict(_DEFAULT_DEV_TENANT_KEYS)
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict):
        raise ValueError("GATEWAY_TENANT_KEYS_JSON must be a JSON object mapping api_key -> tenant_id.")
    return {str(k): str(v) for k, v in parsed.items()}


def create_app(
    dlp_guardrail: DLPGuardrail | None = None,
    finops_engine: FinOpsEngine | None = None,
    llm_router: LLMRouter | None = None,
    tenant_keys: dict[str, str] | None = None,
) -> FastAPI:
    """Create a configured FastAPI Enterprise AI Gateway instance."""
    gateway = FastAPI(
        title="Enterprise AI Gateway (DLP + FinOps)",
        version="1.0.0",
        description=(
            "OpenAI-compatible AI Gateway enforcing Airport Customs PII redaction "
            "and Fuel Gauge FinOps rate limits, model downgrades, and budget circuit breaking."
        ),
    )

    dlp = dlp_guardrail or DLPGuardrail()
    finops = finops_engine or FinOpsEngine(
        default_rpm_limit=int(os.getenv("DEFAULT_RPM_LIMIT", "30")),
        default_daily_budget_usd=float(os.getenv("DEFAULT_DAILY_BUDGET_USD", "5.0")),
    )
    router = llm_router or LLMRouter()
    key_map = dict(tenant_keys) if tenant_keys is not None else _load_tenant_keys()

    # Expose components on app.state for observability and testing
    gateway.state.dlp = dlp
    gateway.state.finops = finops
    gateway.state.router = router
    gateway.state.tenant_keys = key_map

    def authenticate_tenant(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> str:
        candidate_key = x_api_key
        if not candidate_key and authorization:
            parts = authorization.strip().split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                candidate_key = parts[1].strip()

        if not candidate_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "missing_api_key",
                    "message": "Provide a valid tenant key via X-API-Key or Authorization: Bearer.",
                },
            )

        for configured_key, tenant_id in key_map.items():
            if hmac.compare_digest(candidate_key, configured_key):
                return tenant_id

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "invalid_api_key",
                "message": "API key is not authorized for this gateway.",
            },
        )

    @gateway.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "enterprise-ai-gateway-dlp-finops",
            "dlp_cloud_enabled": dlp.cloud_dlp.enabled,
            "llm_mode": router.mode,
        }

    @gateway.get(
        "/v1/finops/usage/{tenant_id}",
        response_model=TenantUsageSnapshot,
        tags=["finops"],
    )
    def get_finops_usage(
        tenant_id: str,
        authenticated_tenant: str = Depends(authenticate_tenant),
    ) -> TenantUsageSnapshot:
        if authenticated_tenant != tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "tenant_scope_mismatch",
                    "message": "Tenants may only inspect their own FinOps usage.",
                },
            )
        return finops.get_tenant_usage(tenant_id)

    @gateway.post(
        "/v1/chat/completions",
        response_model=ChatCompletionResponse,
        tags=["gateway"],
    )
    def chat_completions(
        payload: ChatCompletionRequest,
        response: Response,
        tenant_id: str = Depends(authenticate_tenant),
    ) -> ChatCompletionResponse:
        request_id = f"chatcmpl-{uuid.uuid4().hex[:16]}"
        timestamp_utc = datetime.now(timezone.utc).isoformat()

        # Step 1: Airport Customs (Inbound PII redaction)
        raw_messages = [m.model_dump() for m in payload.messages]
        redacted_messages, redaction_results = dlp.redact_messages(raw_messages)

        total_findings = sum(r.finding_count for r in redaction_results)
        all_categories = sorted(
            {cat for r in redaction_results for cat in r.categories}
        )
        any_redacted = any(r.redacted for r in redaction_results)
        dlp_engine = (
            redaction_results[0].engine if redaction_results else "deterministic_regex"
        )

        # Step 2: Fuel Gauge & Traffic Control (FinOps quota check + model selection)
        sanitized_prompt = "\n".join(m["content"] for m in redacted_messages)
        decision = finops.evaluate_request(
            tenant_id=tenant_id,
            requested_model=payload.model,
            prompt_text=sanitized_prompt,
            max_output_tokens=payload.max_tokens,
        )

        if not decision.allowed:
            error_payload = {
                "request_id": request_id,
                "tenant_id": tenant_id,
                "finops_action": decision.action,
                "reason": decision.reason,
                "daily_spend_usd": decision.daily_spend_usd,
                "daily_budget_usd": decision.daily_budget_usd,
                "budget_utilization_pct": decision.budget_utilization_pct,
                "rpm_used": decision.rpm_used,
                "rpm_limit": decision.rpm_limit,
                "pii_redacted": any_redacted,
            }
            if decision.action == "block_rpm":
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=error_payload,
                    headers={"Retry-After": "60", "X-Request-ID": request_id},
                )
            if decision.action == "block_budget":
                raise HTTPException(
                    status_code=status.HTTP_402_PAYMENT_REQUIRED,
                    detail=error_payload,
                    headers={
                        "X-FinOps-Circuit-Breaker": "open",
                        "X-Request-ID": request_id,
                    },
                )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=error_payload,
                headers={"X-Request-ID": request_id},
            )

        # Step 3: Route sanitized prompt to selected model tier
        generation = router.generate(
            model=decision.selected_model,
            messages=redacted_messages,
            max_tokens=payload.max_tokens,
            temperature=payload.temperature,
        )

        # Step 4: Defense-in-depth outbound DLP scan on assistant response
        outbound_scan = dlp.inspect_and_redact(generation.content)

        # Step 5: Reconcile actual post-call token cost against pre-flight estimate
        actual_cost_usd = finops.reconcile_actual_usage(
            tenant_id=tenant_id,
            model=decision.selected_model,
            reserved_cost_usd=decision.estimated_cost_usd,
            actual_input_tokens=generation.prompt_tokens,
            actual_output_tokens=generation.completion_tokens,
        )
        usage_snapshot = finops.get_tenant_usage(tenant_id)

        audit = AuditMetadata(
            request_id=request_id,
            tenant_id=tenant_id,
            timestamp_utc=timestamp_utc,
            dlp_engine=dlp_engine,
            pii_redacted=any_redacted,
            pii_finding_count=total_findings,
            pii_categories=all_categories,
            output_pii_redacted=outbound_scan.redacted,
            finops_action=decision.action,
            requested_model=decision.requested_model,
            routed_model=decision.selected_model,
            estimated_cost_usd=decision.estimated_cost_usd,
            actual_cost_usd=actual_cost_usd,
            daily_spend_usd=usage_snapshot.daily_spend_usd,
            daily_budget_usd=usage_snapshot.daily_budget_usd,
            budget_utilization_pct=usage_snapshot.budget_utilization_pct,
            rpm_used=usage_snapshot.rpm_used,
            rpm_limit=usage_snapshot.rpm_limit,
            backend_provider=generation.provider,
        )

        # Emit sanitized audit event (zero raw secrets or raw prompts)
        logger.info("gateway_audit=%s", audit.model_dump_json())

        response.headers["X-Request-ID"] = request_id
        response.headers["X-FinOps-Action"] = decision.action
        response.headers["X-Routed-Model"] = decision.selected_model
        response.headers["X-DLP-Redacted"] = str(any_redacted).lower()

        return ChatCompletionResponse(
            id=request_id,
            created=int(time.time()),
            model=decision.selected_model,
            choices=[
                CompletionChoice(
                    index=0,
                    message=CompletionChoiceMessage(content=outbound_scan.redacted_text),
                    finish_reason="stop",
                )
            ],
            usage=TokenUsage(
                prompt_tokens=generation.prompt_tokens,
                completion_tokens=generation.completion_tokens,
                total_tokens=generation.prompt_tokens + generation.completion_tokens,
            ),
            gateway_audit=audit,
        )

    return gateway


app = create_app()
