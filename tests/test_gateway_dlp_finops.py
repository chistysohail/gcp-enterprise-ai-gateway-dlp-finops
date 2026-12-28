"""Offline unit & integration test suite for Enterprise AI Gateway (DLP + FinOps)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.dlp_guardrail import CloudDLPClientWrapper, DLPGuardrail, DLPServiceError
from src.finops import FinOpsEngine, TenantPolicy
from src.gateway import LLMGenerationResult, LLMRouter, create_app


class FakeClock:
    """Deterministic injectable clock for testing RPM windows and UTC day rollovers."""

    def __init__(self, initial_ts: float = 1_767_225_600.0) -> None:  # 2026-01-01T00:00:00Z
        self.now = initial_ts

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------------------
# 1. DLP Guardrail (Airport Customs) Tests
# ---------------------------------------------------------------------------


def test_dlp_redacts_all_supported_pii_and_secret_patterns() -> None:
    guardrail = DLPGuardrail(cloud_dlp=CloudDLPClientWrapper(enabled=False))
    raw_prompt = (
        "Contact jane.doe@hospital.org or (415) 555-0199 regarding SSN 123-45-6789 "
        "and patient MRN-88421901 from host 10.24.88.14 (ipv6 2001:db8::1). "
        "Debug key sk-test1234567890abcdef and api_key=superSecretToken999."
    )

    result = guardrail.inspect_and_redact(raw_prompt)

    assert result.redacted is True
    assert result.engine == "deterministic_regex"
    assert set(result.categories) == {
        "API_KEY",
        "EMAIL",
        "IP_ADDRESS",
        "MRN",
        "PHONE",
        "SSN",
    }
    assert "[REDACTED_EMAIL]" in result.redacted_text
    assert "[REDACTED_PHONE]" in result.redacted_text
    assert "[REDACTED_SSN]" in result.redacted_text
    assert "[REDACTED_MRN]" in result.redacted_text
    assert "[REDACTED_IP_ADDRESS]" in result.redacted_text
    assert "[REDACTED_API_KEY]" in result.redacted_text

    # Zero-leak assertion on redacted text AND serialized audit findings
    serialized_result = result.model_dump_json()
    for secret in [
        "jane.doe@hospital.org",
        "415",
        "555-0199",
        "123-45-6789",
        "MRN-88421901",
        "10.24.88.14",
        "2001:db8::1",
        "sk-test1234567890abcdef",
        "superSecretToken999",
    ]:
        assert secret not in result.redacted_text
        assert secret not in serialized_result


def test_dlp_preserves_clean_text_without_false_positives() -> None:
    guardrail = DLPGuardrail(cloud_dlp=CloudDLPClientWrapper(enabled=False))
    clean = "Summarize latency metrics at 12:34:56 UTC for 42 microservices on Cloud Run."

    result = guardrail.inspect_and_redact(clean)

    assert result.redacted is False
    assert result.finding_count == 0
    assert result.categories == []
    assert result.redacted_text == clean


def test_dlp_cloud_wrapper_invoked_when_enabled_and_layered_with_regex() -> None:
    class FakeCloudDLPClient:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def deidentify_content(self, request: dict[str, Any]) -> Any:
            self.calls.append(request)
            text = request["item"]["value"].replace("Alice Smith", "[PERSON_NAME]")
            return SimpleNamespace(
                item=SimpleNamespace(value=text),
                overview=SimpleNamespace(
                    transformation_summaries=[
                        SimpleNamespace(
                            info_type=SimpleNamespace(name="PERSON_NAME"),
                            results=[SimpleNamespace(count=1)],
                        )
                    ]
                ),
            )

    fake_client = FakeCloudDLPClient()
    wrapper = CloudDLPClientWrapper(
        project_id="project-05778878-b8ca-4804-b1f",
        enabled=True,
        dlp_client=fake_client,
    )
    guardrail = DLPGuardrail(cloud_dlp=wrapper)

    result = guardrail.inspect_and_redact("Patient Alice Smith has MRN-12345678.")

    assert len(fake_client.calls) == 1
    assert fake_client.calls[0]["parent"] == "projects/project-05778878-b8ca-4804-b1f"
    assert result.engine == "cloud_dlp+deterministic_regex"
    assert "Alice Smith" not in result.redacted_text
    assert "MRN-12345678" not in result.redacted_text
    assert set(result.categories) == {"PERSON_NAME", "MRN"}


def test_dlp_cloud_wrapper_fallback_and_fail_closed_modes() -> None:
    class BrokenDLPClient:
        def deidentify_content(self, request: dict[str, Any]) -> Any:
            raise TimeoutError("simulated Cloud DLP timeout")

    # Default fail-open-to-regex fallback
    fallback_guardrail = DLPGuardrail(
        cloud_dlp=CloudDLPClientWrapper(
            enabled=True,
            dlp_client=BrokenDLPClient(),
            fail_closed=False,
        )
    )
    res = fallback_guardrail.inspect_and_redact("Email bob@example.com")
    assert res.engine == "deterministic_regex_fallback"
    assert "bob@example.com" not in res.redacted_text
    assert "[REDACTED_EMAIL]" in res.redacted_text

    # Strict fail-closed mode for regulated workloads
    strict_guardrail = DLPGuardrail(
        cloud_dlp=CloudDLPClientWrapper(
            enabled=True,
            dlp_client=BrokenDLPClient(),
            fail_closed=True,
        )
    )
    with pytest.raises(DLPServiceError):
        strict_guardrail.inspect_and_redact("Email bob@example.com")


# ---------------------------------------------------------------------------
# 2. FinOps Engine (Fuel Gauge & Circuit Breaker) Tests
# ---------------------------------------------------------------------------


def test_finops_rpm_sliding_window_blocks_and_recovers() -> None:
    clock = FakeClock()
    engine = FinOpsEngine(
        tenant_policies={
            "tenant-a": TenantPolicy(
                tenant_id="tenant-a",
                rpm_limit=2,
                daily_budget_usd=10.0,
            )
        },
        clock=clock,
    )

    d1 = engine.evaluate_request("tenant-a", "gemini-2.5-pro", "hello world", 64)
    d2 = engine.evaluate_request("tenant-a", "gemini-2.5-pro", "second request", 64)
    d3 = engine.evaluate_request("tenant-a", "gemini-2.5-pro", "third request", 64)

    assert d1.allowed is True and d1.action == "allow"
    assert d2.allowed is True and d2.action == "allow"
    assert d3.allowed is False and d3.action == "block_rpm"
    assert d3.rpm_used == 2

    # Advance clock past the 60-second sliding window
    clock.advance(61.0)
    d4 = engine.evaluate_request("tenant-a", "gemini-2.5-pro", "recovered", 64)
    assert d4.allowed is True
    assert d4.rpm_used == 1


def test_finops_auto_downgrade_at_reserve_threshold_and_circuit_breaker_at_cap() -> None:
    clock = FakeClock()
    engine = FinOpsEngine(
        tenant_policies={
            "tenant-b": TenantPolicy(
                tenant_id="tenant-b",
                rpm_limit=100,
                daily_budget_usd=1.00,
                downgrade_threshold_pct=0.80,
                hard_stop_pct=1.00,
            )
        },
        clock=clock,
    )

    # Pre-seed spend to 85% of daily budget -> reserve fuel zone
    engine.record_spend("tenant-b", 0.85)
    downgraded = engine.evaluate_request("tenant-b", "gemini-2.5-pro", "triage alert", 256)
    assert downgraded.allowed is True
    assert downgraded.action == "downgrade"
    assert downgraded.requested_model == "gemini-2.5-pro"
    assert downgraded.selected_model == "gemini-2.5-flash-lite"
    assert downgraded.estimated_cost_usd < engine.estimate_cost_usd(
        "gemini-2.5-pro", downgraded.estimated_input_tokens, 256
    )

    # Exhaust remaining budget to 100% -> circuit breaker trips
    engine.record_spend("tenant-b", 0.20)
    blocked = engine.evaluate_request("tenant-b", "gemini-2.5-pro", "another request", 256)
    assert blocked.allowed is False
    assert blocked.action == "block_budget"

    # Next UTC day resets budget ledger automatically
    clock.advance(86_400.0)
    next_day = engine.evaluate_request("tenant-b", "gemini-2.5-pro", "fresh day", 256)
    assert next_day.allowed is True
    assert next_day.action == "allow"
    assert next_day.selected_model == "gemini-2.5-pro"


def test_finops_downgrades_when_single_flagship_call_exceeds_remaining_budget() -> None:
    engine = FinOpsEngine(
        tenant_policies={
            "tenant-tight": TenantPolicy(
                tenant_id="tenant-tight",
                rpm_limit=10,
                daily_budget_usd=0.002,  # Pro with 1000 out tokens costs $0.005, Flash-Lite costs $0.0003
                downgrade_threshold_pct=0.80,
            )
        }
    )

    decision = engine.evaluate_request(
        "tenant-tight",
        "gemini-2.5-pro",
        "short prompt",
        max_output_tokens=1000,
    )
    assert decision.allowed is True
    assert decision.action == "downgrade"
    assert decision.selected_model in {"gemini-2.5-flash", "gemini-2.5-flash-lite"}
    assert decision.estimated_cost_usd <= 0.002


def test_finops_blocks_disallowed_model_and_reconciles_actual_cost() -> None:
    engine = FinOpsEngine(
        tenant_policies={
            "tenant-econ": TenantPolicy(
                tenant_id="tenant-econ",
                rpm_limit=10,
                daily_budget_usd=1.0,
                allowed_models=["gemini-2.5-flash-lite"],
            )
        }
    )

    blocked = engine.evaluate_request("tenant-econ", "gemini-2.5-pro", "hi", 64)
    assert blocked.allowed is False
    assert blocked.action == "block_model"

    admitted = engine.evaluate_request("tenant-econ", "gemini-2.5-flash-lite", "hi", 1000)
    assert admitted.allowed is True
    actual = engine.reconcile_actual_usage(
        tenant_id="tenant-econ",
        model="gemini-2.5-flash-lite",
        reserved_cost_usd=admitted.estimated_cost_usd,
        actual_input_tokens=10,
        actual_output_tokens=20,
    )
    usage = engine.get_tenant_usage("tenant-econ")
    assert usage.daily_spend_usd == pytest.approx(actual, abs=1e-8)


# ---------------------------------------------------------------------------
# 3. FastAPI Gateway End-to-End Integration & Schema Validation Tests
# ---------------------------------------------------------------------------


def _build_test_client(
    policies: dict[str, TenantPolicy] | None = None,
    clock: FakeClock | None = None,
    router: LLMRouter | None = None,
) -> tuple[TestClient, FinOpsEngine]:
    finops = FinOpsEngine(
        default_rpm_limit=10,
        default_daily_budget_usd=5.0,
        tenant_policies=policies,
        clock=clock,
    )
    dlp = DLPGuardrail(cloud_dlp=CloudDLPClientWrapper(enabled=False))
    gateway_app = create_app(
        dlp_guardrail=dlp,
        finops_engine=finops,
        llm_router=router or LLMRouter(mode="mock"),
        tenant_keys={
            "key-alpha": "tenant-alpha",
            "key-beta": "tenant-beta",
        },
    )
    return TestClient(gateway_app), finops


def test_gateway_healthz_and_auth_enforcement() -> None:
    client, _ = _build_test_client()

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Missing API key -> 401
    unauth = client.post(
        "/v1/chat/completions",
        json={"model": "gemini-2.5-pro", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert unauth.status_code == 401

    # Wrong API key -> 401
    wrong = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "invalid-key"},
        json={"model": "gemini-2.5-pro", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert wrong.status_code == 401

    # Bearer token works and cross-tenant usage endpoint returns 403
    ok = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer key-alpha"},
        json={"model": "gemini-2.5-pro", "messages": [{"role": "user", "content": "status check"}]},
    )
    assert ok.status_code == 200
    assert ok.json()["gateway_audit"]["tenant_id"] == "tenant-alpha"

    forbidden = client.get("/v1/finops/usage/tenant-beta", headers={"X-API-Key": "key-alpha"})
    assert forbidden.status_code == 403


def test_gateway_redacts_inbound_and_outbound_pii_and_returns_audit_metadata() -> None:
    captured_messages: list[list[dict[str, str]]] = []

    class LeakyMockRouter(LLMRouter):
        def generate(
            self,
            model: str,
            messages: list[dict[str, str]],
            max_tokens: int,
            temperature: float,
        ) -> LLMGenerationResult:
            captured_messages.append(messages)
            # Simulate an upstream model echoing a raw phone number back
            return LLMGenerationResult(
                content="Triage complete. Callback number 212-555-0144 noted.",
                prompt_tokens=20,
                completion_tokens=12,
                provider="leaky_mock",
            )

    client, _ = _build_test_client(router=LeakyMockRouter(mode="mock"))
    resp = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={
            "model": "gemini-2.5-pro",
            "messages": [
                {
                    "role": "user",
                    "content": "Review patient MRN-77123456 email dr@clinic.org SSN 987-65-4321",
                }
            ],
            "max_tokens": 128,
        },
    )

    assert resp.status_code == 200
    body = resp.json()

    # Upstream LLM never received raw PII
    assert len(captured_messages) == 1
    sent_content = captured_messages[0][0]["content"]
    assert "MRN-77123456" not in sent_content
    assert "dr@clinic.org" not in sent_content
    assert "987-65-4321" not in sent_content

    # Outbound defense-in-depth scrubbed the echoed phone number
    assistant_reply = body["choices"][0]["message"]["content"]
    assert "212-555-0144" not in assistant_reply
    assert "[REDACTED_PHONE]" in assistant_reply

    audit = body["gateway_audit"]
    assert audit["pii_redacted"] is True
    assert audit["output_pii_redacted"] is True
    assert set(audit["pii_categories"]) == {"EMAIL", "MRN", "SSN"}
    assert audit["finops_action"] == "allow"
    assert audit["routed_model"] == "gemini-2.5-pro"
    assert resp.headers["X-DLP-Redacted"] == "true"
    assert resp.headers["X-FinOps-Action"] == "allow"
    assert resp.headers["X-Routed-Model"] == "gemini-2.5-pro"
    assert resp.headers["X-Request-ID"] == body["id"]


def test_gateway_finops_rpm_block_downgrade_and_circuit_breaker_http_codes() -> None:
    clock = FakeClock()
    client, finops = _build_test_client(
        policies={
            "tenant-alpha": TenantPolicy(
                tenant_id="tenant-alpha",
                rpm_limit=2,
                daily_budget_usd=1.00,
                downgrade_threshold_pct=0.80,
                hard_stop_pct=1.00,
            )
        },
        clock=clock,
    )

    # 1) Normal call -> 200 allow
    r1 = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={"model": "gemini-2.5-pro", "messages": [{"role": "user", "content": "req 1"}]},
    )
    assert r1.status_code == 200
    assert r1.json()["gateway_audit"]["finops_action"] == "allow"

    # 2) Move spend into 85% reserve zone -> 200 downgrade to economy model
    finops.record_spend("tenant-alpha", 0.85)
    usage_degraded = client.get("/v1/finops/usage/tenant-alpha", headers={"X-API-Key": "key-alpha"})
    assert usage_degraded.status_code == 200
    assert usage_degraded.json()["circuit_breaker_state"] == "degraded_economy"

    r2 = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={"model": "gemini-2.5-pro", "messages": [{"role": "user", "content": "req 2"}]},
    )
    assert r2.status_code == 200
    assert r2.json()["model"] == "gemini-2.5-flash-lite"
    assert r2.json()["gateway_audit"]["finops_action"] == "downgrade"
    assert r2.headers["X-FinOps-Action"] == "downgrade"

    # 3) 3rd call inside 60s window -> 429 RPM block
    r3 = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={"model": "gemini-2.5-pro", "messages": [{"role": "user", "content": "req 3"}]},
    )
    assert r3.status_code == 429
    assert r3.json()["detail"]["finops_action"] == "block_rpm"
    assert r3.headers["Retry-After"] == "60"

    # 4) Advance RPM window, exhaust budget -> 402 Circuit Breaker open
    clock.advance(65.0)
    finops.record_spend("tenant-alpha", 0.25)
    usage_open = client.get("/v1/finops/usage/tenant-alpha", headers={"X-API-Key": "key-alpha"})
    assert usage_open.json()["circuit_breaker_state"] == "open"

    r4 = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={"model": "gemini-2.5-pro", "messages": [{"role": "user", "content": "req 4"}]},
    )
    assert r4.status_code == 402
    assert r4.json()["detail"]["finops_action"] == "block_budget"
    assert r4.headers["X-FinOps-Circuit-Breaker"] == "open"


def test_gateway_schema_validation_and_unknown_model_rejection() -> None:
    client, _ = _build_test_client()

    # Empty messages list -> 422
    bad_empty = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={"model": "gemini-2.5-pro", "messages": []},
    )
    assert bad_empty.status_code == 422

    # Invalid role -> 422
    bad_role = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={
            "model": "gemini-2.5-pro",
            "messages": [{"role": "hacker", "content": "hello"}],
        },
    )
    assert bad_role.status_code == 422

    # Out-of-range max_tokens -> 422
    bad_tokens = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={
            "model": "gemini-2.5-pro",
            "messages": [{"role": "user", "content": "hello"}],
            "max_tokens": 99999,
        },
    )
    assert bad_tokens.status_code == 422

    # Unsupported model name -> 400
    unknown_model = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "key-alpha"},
        json={
            "model": "nonexistent-ultra-model",
            "messages": [{"role": "user", "content": "hello"}],
        },
    )
    assert unknown_model.status_code == 400
    assert unknown_model.json()["detail"]["finops_action"] == "block_model"

    # OpenAPI schema exports all required routes cleanly
    schema = client.app.openapi()  # type: ignore[union-attr]
    assert "/v1/chat/completions" in schema["paths"]
    assert "/v1/finops/usage/{tenant_id}" in schema["paths"]
    assert "/healthz" in schema["paths"]
