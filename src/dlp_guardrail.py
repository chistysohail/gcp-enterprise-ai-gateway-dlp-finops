"""Airport Customs Layer: Deterministic PII Redactor + Optional Google Cloud DLP Wrapper.

Guarantees sensitive PII/PHI and credentials (emails, phone numbers, SSNs, MRNs,
IP addresses, and API keys/tokens) are stripped before any prompt leaves the gateway.
Raw secret values are NEVER stored in findings or audit metadata.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Pattern, Sequence

from pydantic import BaseModel, Field

logger = logging.getLogger("gateway.dlp")


class DLPServiceError(RuntimeError):
    """Raised when Cloud DLP is enabled with fail_closed=True and the upstream call fails."""


class PIIFinding(BaseModel):
    """Sanitized audit record for a detected sensitive entity (never stores raw value)."""

    category: str
    placeholder: str
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    detector: str = "deterministic_regex"


class RedactionResult(BaseModel):
    """Result of inspecting and redacting a single text payload."""

    redacted_text: str
    redacted: bool
    finding_count: int = Field(ge=0)
    categories: list[str] = Field(default_factory=list)
    findings: list[PIIFinding] = Field(default_factory=list)
    engine: str = "deterministic_regex"


@dataclass(frozen=True)
class _RegexRule:
    category: str
    placeholder: str
    pattern: Pattern[str]


# Ordered from highest specificity (secrets/tokens) to general structured identifiers.
_DEFAULT_REGEX_RULES: tuple[_RegexRule, ...] = (
    # API keys & bearer tokens (OpenAI, Google, GitHub, AWS, generic key=value / Bearer)
    _RegexRule(
        category="API_KEY",
        placeholder="[REDACTED_API_KEY]",
        pattern=re.compile(
            r"(?:"
            r"\bsk-[A-Za-z0-9_-]{16,}\b"
            r"|\bAIza[0-9A-Za-z_-]{35}\b"
            r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
            r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
            r"|\bAKIA[0-9A-Z]{16}\b"
            r"|\bBearer\s+[A-Za-z0-9._\-]{16,}\b"
            r"|\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{12,}['\"]?"
            r")",
            re.IGNORECASE,
        ),
    ),
    # Email addresses
    _RegexRule(
        category="EMAIL",
        placeholder="[REDACTED_EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    # US Social Security Numbers (XXX-XX-XXXX or labeled 9-digit SSN)
    _RegexRule(
        category="SSN",
        placeholder="[REDACTED_SSN]",
        pattern=re.compile(r"(?:\b\d{3}-\d{2}-\d{4}\b|\bSSN[\s:#-]*\d{9}\b)", re.IGNORECASE),
    ),
    # Medical Record Numbers (e.g., MRN-88421901, MRN: A1234567)
    _RegexRule(
        category="MRN",
        placeholder="[REDACTED_MRN]",
        pattern=re.compile(r"\bMRN[\s:#-]*[A-Z0-9]{6,12}\b", re.IGNORECASE),
    ),
    # North American / E.164-style 10-digit phone numbers
    _RegexRule(
        category="PHONE",
        placeholder="[REDACTED_PHONE]",
        pattern=re.compile(
            r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
        ),
    ),
    # IPv4 and IPv6 addresses
    _RegexRule(
        category="IP_ADDRESS",
        placeholder="[REDACTED_IP_ADDRESS]",
        pattern=re.compile(
            r"(?:"
            r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)"
            r"|(?<![A-Fa-f0-9:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![A-Fa-f0-9:])"
            r"|(?<![A-Fa-f0-9:])(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}:?){1,6}(?![A-Fa-f0-9:])"
            r")"
        ),
    ),
)

_DEFAULT_CLOUD_DLP_INFO_TYPES: tuple[str, ...] = (
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "US_SOCIAL_SECURITY_NUMBER",
    "IP_ADDRESS",
    "MEDICAL_RECORD_NUMBER",
    "GCP_API_KEY",
)


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class CloudDLPClientWrapper:
    """Optional Google Cloud Sensitive Data Protection (Cloud DLP) wrapper.

    Only invokes Cloud DLP when `enabled=True` (typically driven by GCP_DLP_ENABLED=true).
    Supports dependency injection of a mock client for offline unit tests.
    """

    def __init__(
        self,
        project_id: str | None = None,
        enabled: bool | None = None,
        info_types: Sequence[str] = _DEFAULT_CLOUD_DLP_INFO_TYPES,
        dlp_client: Any | None = None,
        fail_closed: bool = False,
    ) -> None:
        self.project_id = project_id or os.getenv(
            "GCP_PROJECT_ID", "project-05778878-b8ca-4804-b1f"
        )
        self.enabled = _env_flag("GCP_DLP_ENABLED", False) if enabled is None else enabled
        self.info_types = tuple(info_types)
        self._dlp_client = dlp_client
        self.fail_closed = fail_closed

    def _get_client(self) -> Any:
        if self._dlp_client is None:
            try:
                from google.cloud import dlp_v2  # type: ignore[import-not-found]
            except ImportError as exc:
                raise DLPServiceError(
                    "google-cloud-dlp is not installed; install it or set GCP_DLP_ENABLED=false."
                ) from exc
            self._dlp_client = dlp_v2.DlpServiceClient()
        return self._dlp_client

    def deidentify(self, text: str) -> tuple[str, list[PIIFinding]]:
        """Call Cloud DLP deidentify_content and return (redacted_text, sanitized_findings)."""
        if not self.enabled or not text:
            return text, []

        client = self._get_client()
        parent = f"projects/{self.project_id}"
        inspect_config = {
            "info_types": [{"name": info_type} for info_type in self.info_types],
        }
        deidentify_config = {
            "info_type_transformations": {
                "transformations": [
                    {
                        "primitive_transformation": {
                            "replace_with_info_type_config": {}
                        }
                    }
                ]
            }
        }
        try:
            response = client.deidentify_content(
                request={
                    "parent": parent,
                    "inspect_config": inspect_config,
                    "deidentify_config": deidentify_config,
                    "item": {"value": text},
                }
            )
        except Exception as exc:
            raise DLPServiceError(f"Cloud DLP deidentify_content failed: {type(exc).__name__}") from exc

        redacted_text = getattr(getattr(response, "item", None), "value", text)
        findings: list[PIIFinding] = []
        overview = getattr(response, "overview", None)
        summaries = getattr(overview, "transformation_summaries", None) or []
        for summary in summaries:
            info_type_obj = getattr(summary, "info_type", None)
            category = getattr(info_type_obj, "name", "CLOUD_DLP_ENTITY")
            results = getattr(summary, "results", None) or []
            count = sum(getattr(res, "count", 0) for res in results) or 1
            for _ in range(count):
                findings.append(
                    PIIFinding(
                        category=category,
                        placeholder=f"[{category}]",
                        start=0,
                        end=0,
                        detector="cloud_dlp",
                    )
                )

        return redacted_text, findings


class DLPGuardrail:
    """Layered PII redaction guardrail combining deterministic regex and optional Cloud DLP."""

    def __init__(
        self,
        cloud_dlp: CloudDLPClientWrapper | None = None,
        rules: Sequence[_RegexRule] = _DEFAULT_REGEX_RULES,
    ) -> None:
        self.cloud_dlp = cloud_dlp or CloudDLPClientWrapper()
        self.rules = tuple(rules)

    def _run_deterministic_regex(self, text: str) -> tuple[str, list[PIIFinding]]:
        current = text
        findings: list[PIIFinding] = []

        for rule in self.rules:
            matches = list(rule.pattern.finditer(current))
            if not matches:
                continue
            for match in matches:
                findings.append(
                    PIIFinding(
                        category=rule.category,
                        placeholder=rule.placeholder,
                        start=match.start(),
                        end=match.end(),
                        detector="deterministic_regex",
                    )
                )
            current = rule.pattern.sub(rule.placeholder, current)

        return current, findings

    def inspect_and_redact(self, text: str) -> RedactionResult:
        """Inspect and redact a string without ever exposing raw secrets in audit records."""
        if not text:
            return RedactionResult(
                redacted_text=text,
                redacted=False,
                finding_count=0,
                categories=[],
                findings=[],
                engine="deterministic_regex",
            )

        all_findings: list[PIIFinding] = []
        working_text = text
        engine = "deterministic_regex"

        if self.cloud_dlp.enabled:
            try:
                working_text, dlp_findings = self.cloud_dlp.deidentify(working_text)
                all_findings.extend(dlp_findings)
                engine = "cloud_dlp+deterministic_regex"
            except DLPServiceError as exc:
                if self.cloud_dlp.fail_closed:
                    raise
                logger.warning(
                    "Cloud DLP unavailable (%s); falling back to deterministic regex guardrail.",
                    exc,
                )
                engine = "deterministic_regex_fallback"

        working_text, regex_findings = self._run_deterministic_regex(working_text)
        all_findings.extend(regex_findings)

        categories = sorted({f.category for f in all_findings})
        return RedactionResult(
            redacted_text=working_text,
            redacted=bool(all_findings) or (working_text != text),
            finding_count=len(all_findings),
            categories=categories,
            findings=all_findings,
            engine=engine,
        )

    def redact_messages(
        self, messages: Sequence[dict[str, str]]
    ) -> tuple[list[dict[str, str]], list[RedactionResult]]:
        """Redact a list of chat messages and return (redacted_messages, per_message_results)."""
        redacted_messages: list[dict[str, str]] = []
        results: list[RedactionResult] = []

        for msg in messages:
            content = msg.get("content", "")
            result = self.inspect_and_redact(content)
            results.append(result)
            redacted_messages.append(
                {
                    **msg,
                    "content": result.redacted_text,
                }
            )

        return redacted_messages, results
