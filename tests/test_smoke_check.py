"""Offline deterministic tests for scripts/smoke_check.py and zero-secret guarantees."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from scripts import smoke_check
from src.dlp_guardrail import CloudDLPClientWrapper
from src.gateway import LLMGenerationResult, LLMRouter


def test_smoke_check_default_offline_passes_and_emits_no_secrets(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = smoke_check.main(["--json"], env={})
    captured = capsys.readouterr()

    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["passed"] == 1
    assert payload["skipped"] == 0
    assert payload["failed"] == 0
    assert payload["checks"][0]["name"] == "offline_gateway_smoke"

    # Zero-secret / zero-raw-PII assertion on stdout and stderr
    combined_output = captured.out + captured.err
    for raw_marker in [
        *smoke_check._SYNTHETIC_OFFLINE_MARKERS,
        "smoke-local-only-key",
    ]:
        assert raw_marker not in combined_output


def test_smoke_check_opt_in_live_modes_skip_gracefully_when_env_absent(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = smoke_check.main(
        ["--live-dlp", "--live-gemini", "--json"],
        env={
            "GCP_DLP_ENABLED": "false",
            "GEMINI_API_KEY": "your-gemini-api-key-here",
        },
    )
    captured = capsys.readouterr()

    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["passed"] == 1
    assert payload["skipped"] == 2
    assert payload["failed"] == 0

    statuses = {c["name"]: c["status"] for c in payload["checks"]}
    assert statuses == {
        "offline_gateway_smoke": "passed",
        "live_cloud_dlp": "skipped",
        "live_gemini": "skipped",
    }
    assert "your-gemini-api-key-here" not in captured.out


def test_smoke_check_live_dlp_with_injected_client_and_error_handling(
    capsys: pytest.CaptureFixture[str],
) -> None:
    class FakeCloudDLPClient:
        def deidentify_content(self, request: dict[str, Any]) -> Any:
            redacted = (
                request["item"]["value"]
                .replace("smoke.user@example.com", "[EMAIL_ADDRESS]")
                .replace("415-555-0199", "[PHONE_NUMBER]")
            )
            return SimpleNamespace(
                item=SimpleNamespace(value=redacted),
                overview=SimpleNamespace(
                    transformation_summaries=[
                        SimpleNamespace(
                            info_type=SimpleNamespace(name="EMAIL_ADDRESS"),
                            results=[SimpleNamespace(count=1)],
                        ),
                        SimpleNamespace(
                            info_type=SimpleNamespace(name="PHONE_NUMBER"),
                            results=[SimpleNamespace(count=1)],
                        ),
                    ]
                ),
            )

    wrapper = CloudDLPClientWrapper(
        project_id="project-05778878-b8ca-4804-b1f",
        enabled=True,
        dlp_client=FakeCloudDLPClient(),
        fail_closed=True,
    )
    rc = smoke_check.main(
        ["--live-dlp", "--json"],
        env={
            "GCP_PROJECT_ID": "project-05778878-b8ca-4804-b1f",
            "GCP_DLP_ENABLED": "true",
        },
        dlp_wrapper=wrapper,
    )
    captured = capsys.readouterr()

    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["passed"] == 2
    assert payload["failed"] == 0
    dlp_check = next(c for c in payload["checks"] if c["name"] == "live_cloud_dlp")
    assert dlp_check["status"] == "passed"
    assert set(dlp_check["metadata"]["categories"]) == {"EMAIL_ADDRESS", "PHONE_NUMBER"}
    for marker in smoke_check._SYNTHETIC_LIVE_DLP_MARKERS:
        assert marker not in captured.out

    # Failure path reports IAM guidance and non-zero exit code without leaking secrets
    class FailingDLPClient:
        def deidentify_content(self, request: dict[str, Any]) -> Any:
            raise PermissionError("secret-token-should-never-be-printed")

    fail_wrapper = CloudDLPClientWrapper(
        project_id="project-05778878-b8ca-4804-b1f",
        enabled=True,
        dlp_client=FailingDLPClient(),
        fail_closed=True,
    )
    fail_rc = smoke_check.main(
        ["--live-dlp"],
        env={
            "GCP_PROJECT_ID": "project-05778878-b8ca-4804-b1f",
            "GCP_DLP_ENABLED": "true",
        },
        dlp_wrapper=fail_wrapper,
    )
    fail_out = capsys.readouterr().out
    assert fail_rc == 1
    assert "roles/dlp.user" in fail_out
    assert "secret-token-should-never-be-printed" not in fail_out


def test_smoke_check_live_gemini_never_prints_api_key_on_success_or_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_secret = "AIzaSySyntheticDoNotPrintSecretKey123456789"

    class FakeGeminiRouter(LLMRouter):
        def __init__(self) -> None:
            super().__init__(mode="live", api_key=fake_secret)
            self.called_models: list[str] = []

        def generate(
            self,
            model: str,
            messages: list[dict[str, str]],
            max_tokens: int,
            temperature: float,
        ) -> LLMGenerationResult:
            self.called_models.append(model)
            return LLMGenerationResult(
                content="OK",
                prompt_tokens=6,
                completion_tokens=1,
                provider="google_genai",
            )

    router = FakeGeminiRouter()
    rc = smoke_check.main(
        ["--live-gemini", "--json"],
        env={"GEMINI_API_KEY": fake_secret},
        gemini_router=router,
    )
    out = capsys.readouterr().out

    assert rc == 0
    assert router.called_models == ["gemini-2.5-flash-lite"]
    assert fake_secret not in out

    # Error path also never prints API key even if exception text contains it
    class FailingGeminiRouter(LLMRouter):
        def generate(
            self,
            model: str,
            messages: list[dict[str, str]],
            max_tokens: int,
            temperature: float,
        ) -> LLMGenerationResult:
            raise RuntimeError(f"upstream rejected key {fake_secret}")

    fail_rc = smoke_check.main(
        ["--live-gemini"],
        env={"GEMINI_API_KEY": fake_secret},
        gemini_router=FailingGeminiRouter(mode="live", api_key=fake_secret),
    )
    fail_out = capsys.readouterr().out
    assert fail_rc == 1
    assert fake_secret not in fail_out
    assert "RuntimeError" in fail_out
