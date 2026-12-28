#!/usr/bin/env python3
"""Safe zero-secret verification script for Enterprise AI Gateway (DLP + FinOps).

Default mode is 100% offline and deterministic (zero GCP/network calls, $0.00 cost):
  python scripts/smoke_check.py

Opt-in live checks (gracefully skipped when required env vars are absent):
  GCP_PROJECT_ID=project-05778878-b8ca-4804-b1f GCP_DLP_ENABLED=true \\
    python scripts/smoke_check.py --live-dlp

  GEMINI_API_KEY=... python scripts/smoke_check.py --live-gemini

Security guarantees:
- NEVER prints secret values, API keys, credential files, or raw PII payloads.
- NEVER provisions billable or always-on GCP resources.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

# Ensure repo root is importable when executed as `python scripts/smoke_check.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from src.dlp_guardrail import (  # noqa: E402
    CloudDLPClientWrapper,
    DLPGuardrail,
    DLPServiceError,
)
from src.finops import FinOpsEngine, TenantPolicy  # noqa: E402
from src.gateway import LLMRouter, create_app  # noqa: E402

CheckStatus = Literal["passed", "skipped", "failed"]

# Strictly synthetic RFC-2606 / example test data; never printed to stdout/stderr.
_SYNTHETIC_OFFLINE_PROMPT = (
    "Triage patient MRN-88421901, contact smoke.patient@example.com or "
    "(415) 555-0199, SSN 123-45-6789, host 10.24.88.14, "
    "token sk-syntheticSmokeCheck000001."
)
_SYNTHETIC_OFFLINE_MARKERS: tuple[str, ...] = (
    "MRN-88421901",
    "smoke.patient@example.com",
    "555-0199",
    "123-45-6789",
    "10.24.88.14",
    "sk-syntheticSmokeCheck000001",
)
_SYNTHETIC_LIVE_DLP_PROMPT = (
    "Synthetic smoke check contact smoke.user@example.com phone 415-555-0199."
)
_SYNTHETIC_LIVE_DLP_MARKERS: tuple[str, ...] = (
    "smoke.user@example.com",
    "415-555-0199",
)
_PLACEHOLDER_SECRETS: frozenset[str] = frozenset(
    {
        "your-gemini-api-key-here",
        "changeme",
        "replace-me",
        "placeholder",
    }
)


@dataclass(frozen=True)
class CheckResult:
    """Sanitized outcome of a single smoke verification check."""

    name: str
    status: CheckStatus
    detail: str
    metadata: dict[str, Any] = field(default_factory=dict)


def _truthy_env(name: str, env: Mapping[str, str]) -> bool:
    return env.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _is_placeholder_secret(value: str) -> bool:
    normalized = value.strip().lower()
    return (not normalized) or (normalized in _PLACEHOLDER_SECRETS)


def run_offline_gateway_smoke() -> CheckResult:
    """Run deterministic 100% offline FastAPI gateway, DLP, and FinOps smoke checks."""
    finops = FinOpsEngine(
        tenant_policies={
            "smoke-tenant": TenantPolicy(
                tenant_id="smoke-tenant",
                rpm_limit=10,
                daily_budget_usd=1.00,
                downgrade_threshold_pct=0.80,
                hard_stop_pct=1.00,
            )
        }
    )
    dlp = DLPGuardrail(cloud_dlp=CloudDLPClientWrapper(enabled=False))
    app = create_app(
        dlp_guardrail=dlp,
        finops_engine=finops,
        llm_router=LLMRouter(mode="mock"),
        tenant_keys={"smoke-local-only-key": "smoke-tenant"},
    )
    client = TestClient(app)

    # 1. Health endpoint
    health = client.get("/healthz")
    if health.status_code != 200 or health.json().get("status") != "ok":
        return CheckResult(
            name="offline_gateway_smoke",
            status="failed",
            detail=f"/healthz returned unexpected status {health.status_code}.",
        )

    # 2. Unauthenticated rejection
    unauth = client.post(
        "/v1/chat/completions",
        json={
            "model": "gemini-2.5-pro",
            "messages": [{"role": "user", "content": "ping"}],
        },
    )
    if unauth.status_code != 401:
        return CheckResult(
            name="offline_gateway_smoke",
            status="failed",
            detail=f"Expected 401 for missing auth header, got {unauth.status_code}.",
        )

    # 3. Authenticated PII redaction + zero-leak check
    resp = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "smoke-local-only-key"},
        json={
            "model": "gemini-2.5-pro",
            "messages": [{"role": "user", "content": _SYNTHETIC_OFFLINE_PROMPT}],
            "max_tokens": 128,
        },
    )
    if resp.status_code != 200:
        return CheckResult(
            name="offline_gateway_smoke",
            status="failed",
            detail=f"Expected 200 on redacted completion, got {resp.status_code}.",
        )

    body = resp.json()
    serialized_body = json.dumps(body)
    for marker in _SYNTHETIC_OFFLINE_MARKERS:
        if marker in serialized_body:
            return CheckResult(
                name="offline_gateway_smoke",
                status="failed",
                detail="Zero-leak assertion failed: synthetic sensitive entity appeared in response.",
            )

    audit = body["gateway_audit"]
    expected_categories = {"API_KEY", "EMAIL", "IP_ADDRESS", "MRN", "PHONE", "SSN"}
    if not audit["pii_redacted"] or set(audit["pii_categories"]) != expected_categories:
        return CheckResult(
            name="offline_gateway_smoke",
            status="failed",
            detail="DLP guardrail did not report all expected synthetic PII categories.",
            metadata={"observed_categories": audit["pii_categories"]},
        )

    # 4. FinOps reserve-fuel auto-downgrade check (>= 80% budget)
    finops.record_spend("smoke-tenant", 0.85)
    downgrade_resp = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "smoke-local-only-key"},
        json={
            "model": "gemini-2.5-pro",
            "messages": [{"role": "user", "content": "summarize service health"}],
            "max_tokens": 64,
        },
    )
    if (
        downgrade_resp.status_code != 200
        or downgrade_resp.json()["gateway_audit"]["finops_action"] != "downgrade"
        or downgrade_resp.json()["model"] != "gemini-2.5-flash-lite"
    ):
        return CheckResult(
            name="offline_gateway_smoke",
            status="failed",
            detail="FinOps reserve-fuel auto-downgrade check did not route to gemini-2.5-flash-lite.",
        )

    # 5. FinOps hard-cap circuit breaker check (>= 100% budget)
    finops.record_spend("smoke-tenant", 0.25)
    blocked_resp = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": "smoke-local-only-key"},
        json={
            "model": "gemini-2.5-pro",
            "messages": [{"role": "user", "content": "should be blocked"}],
            "max_tokens": 64,
        },
    )
    if (
        blocked_resp.status_code != 402
        or blocked_resp.json()["detail"]["finops_action"] != "block_budget"
    ):
        return CheckResult(
            name="offline_gateway_smoke",
            status="failed",
            detail=f"Expected 402 circuit breaker block, got {blocked_resp.status_code}.",
        )

    return CheckResult(
        name="offline_gateway_smoke",
        status="passed",
        detail=(
            "Offline FastAPI gateway, 6-category DLP zero-leak redaction, auth 401, "
            "FinOps downgrade, and 402 circuit breaker all passed."
        ),
        metadata={
            "pii_categories_verified": sorted(expected_categories),
            "downgraded_model": "gemini-2.5-flash-lite",
            "circuit_breaker_http_status": 402,
        },
    )


def run_live_dlp_check(
    env: Mapping[str, str] | None = None,
    dlp_wrapper: CloudDLPClientWrapper | None = None,
) -> CheckResult:
    """Opt-in live Google Cloud DLP deidentify_content check.

    Skips gracefully when GCP_PROJECT_ID or GCP_DLP_ENABLED=true is absent, or when
    the optional google-cloud-dlp client library is not installed.
    Never prints credentials or raw PII.
    """
    active_env = os.environ if env is None else env
    project_id = active_env.get("GCP_PROJECT_ID", "").strip()
    dlp_enabled = _truthy_env("GCP_DLP_ENABLED", active_env)

    if not project_id or not dlp_enabled:
        return CheckResult(
            name="live_cloud_dlp",
            status="skipped",
            detail=(
                "Skipped: set GCP_PROJECT_ID and GCP_DLP_ENABLED=true (with ADC credentials) "
                "to run the opt-in live Cloud DLP check."
            ),
            metadata={
                "gcp_project_id_set": bool(project_id),
                "gcp_dlp_enabled": dlp_enabled,
            },
        )

    if dlp_wrapper is None and importlib.util.find_spec("google.cloud.dlp_v2") is None:
        return CheckResult(
            name="live_cloud_dlp",
            status="skipped",
            detail=(
                "Skipped: optional package 'google-cloud-dlp' is not installed "
                "(install with: pip install google-cloud-dlp)."
            ),
            metadata={
                "gcp_project_id": project_id,
                "google_cloud_dlp_installed": False,
            },
        )

    wrapper = dlp_wrapper or CloudDLPClientWrapper(
        project_id=project_id,
        enabled=True,
        fail_closed=True,
    )

    try:
        redacted_text, findings = wrapper.deidentify(_SYNTHETIC_LIVE_DLP_PROMPT)
    except (DLPServiceError, Exception) as exc:
        cause_name = type(exc.__cause__).__name__ if exc.__cause__ else type(exc).__name__
        return CheckResult(
            name="live_cloud_dlp",
            status="failed",
            detail=(
                f"Live Cloud DLP call failed ({type(exc).__name__}: {cause_name}). "
                "Verify ADC auth (gcloud auth application-default login) and IAM role "
                "roles/dlp.user (or dlp.content.deidentify) on the target project."
            ),
            metadata={
                "gcp_project_id": project_id,
                "error_type": cause_name,
            },
        )

    for marker in _SYNTHETIC_LIVE_DLP_MARKERS:
        if marker in redacted_text:
            return CheckResult(
                name="live_cloud_dlp",
                status="failed",
                detail="Cloud DLP response did not redact all synthetic PII markers.",
                metadata={
                    "gcp_project_id": project_id,
                    "finding_count": len(findings),
                },
            )

    categories = sorted({f.category for f in findings})
    return CheckResult(
        name="live_cloud_dlp",
        status="passed",
        detail="Live Google Cloud DLP deidentify_content redacted synthetic PII cleanly.",
        metadata={
            "gcp_project_id": project_id,
            "finding_count": len(findings),
            "categories": categories,
        },
    )


def run_live_gemini_check(
    env: Mapping[str, str] | None = None,
    router: LLMRouter | None = None,
    model: str = "gemini-2.5-flash-lite",
) -> CheckResult:
    """Opt-in live Google Gemini check using the lowest-cost economy tier by default.

    Skips gracefully when GEMINI_API_KEY is absent or still a placeholder.
    Never prints GEMINI_API_KEY or raw exception messages.
    """
    active_env = os.environ if env is None else env
    api_key = active_env.get("GEMINI_API_KEY", "").strip()

    if _is_placeholder_secret(api_key):
        return CheckResult(
            name="live_gemini",
            status="skipped",
            detail="Skipped: set GEMINI_API_KEY to run the opt-in live Gemini check.",
            metadata={"gemini_api_key_set": False},
        )

    active_router = router or LLMRouter(mode="live", api_key=api_key)
    try:
        result = active_router.generate(
            model=model,
            messages=[{"role": "user", "content": "Reply with the single word OK."}],
            max_tokens=32,
            temperature=0.0,
        )
    except Exception as exc:
        # Log only exception class name so SDK error strings can never leak credentials.
        return CheckResult(
            name="live_gemini",
            status="failed",
            detail=(
                f"Live Gemini request failed ({type(exc).__name__}). "
                "Verify GEMINI_API_KEY validity and Secret Manager / network configuration."
            ),
            metadata={"model": model, "error_type": type(exc).__name__},
        )

    if result.provider != "google_genai" or not result.content.strip():
        return CheckResult(
            name="live_gemini",
            status="failed",
            detail="Live Gemini check did not return a non-empty google_genai response.",
            metadata={"model": model, "provider": result.provider},
        )

    return CheckResult(
        name="live_gemini",
        status="passed",
        detail="Live Gemini inference succeeded via economy tier without printing secrets.",
        metadata={
            "model": model,
            "provider": result.provider,
            "prompt_tokens": result.prompt_tokens,
            "completion_tokens": result.completion_tokens,
        },
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Safe zero-secret verification script for Enterprise AI Gateway (DLP + FinOps). "
            "Runs 100% offline by default; --live-dlp and --live-gemini are strictly opt-in."
        )
    )
    parser.add_argument(
        "--live-dlp",
        action="store_true",
        help=(
            "Opt-in live Google Cloud DLP deidentify_content check "
            "(skips gracefully when GCP_PROJECT_ID or GCP_DLP_ENABLED=true is absent)."
        ),
    )
    parser.add_argument(
        "--live-gemini",
        action="store_true",
        help=(
            "Opt-in live Google Gemini check using economy model "
            "(skips gracefully when GEMINI_API_KEY is absent)."
        ),
    )
    parser.add_argument(
        "--gemini-model",
        default="gemini-2.5-flash-lite",
        help="Model used when --live-gemini is enabled (default: gemini-2.5-flash-lite).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit sanitized machine-readable JSON output.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    dlp_wrapper: CloudDLPClientWrapper | None = None,
    gemini_router: LLMRouter | None = None,
) -> int:
    args = build_parser().parse_args(argv)
    results: list[CheckResult] = [run_offline_gateway_smoke()]

    if args.live_dlp:
        results.append(run_live_dlp_check(env=env, dlp_wrapper=dlp_wrapper))
    if args.live_gemini:
        results.append(
            run_live_gemini_check(
                env=env,
                router=gemini_router,
                model=args.gemini_model,
            )
        )

    summary = {
        "passed": sum(1 for r in results if r.status == "passed"),
        "skipped": sum(1 for r in results if r.status == "skipped"),
        "failed": sum(1 for r in results if r.status == "failed"),
        "checks": [asdict(r) for r in results],
    }

    if args.json_output:
        print(json.dumps(summary, indent=2))
    else:
        for res in results:
            tag = res.status.upper()
            print(f"[{tag}] {res.name}: {res.detail}")
        print(
            f"Summary: {summary['passed']} passed, "
            f"{summary['skipped']} skipped, {summary['failed']} failed."
        )

    return 1 if summary["failed"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
