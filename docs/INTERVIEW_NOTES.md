# Interview Notes: Enterprise AI Gateway, PII Guardrails & FinOps

## 1. Architecture Trade-Offs

### Deterministic Regex vs. Google Cloud DLP
- **Deterministic Regex (Always-On Layer)**: Sub-millisecond latency (`< 1 ms`), zero per-MB inspection charges, completely deterministic for structured patterns (SSNs, emails, API key prefixes, custom hospital MRNs), and works offline in unit tests and air-gapped environments.
- **Google Cloud DLP (`GCP_DLP_ENABLED=true`)**: Uses context-aware ML/dictionary detectors for ambiguous PII (person names, street addresses, free-text medical entities) that regex cannot reliably match without high false positives.
- **Trade-Off Chosen**: Defense-in-depth layering. Deterministic regex always runs so custom enterprise tokens (`MRN-...`, `sk-...`, `github_pat_...`) are guaranteed redacted even when Cloud DLP is disabled or times out; Cloud DLP adds semantic PII coverage when enabled for regulated workloads.

### In-Memory FinOps State vs. Distributed Store (Redis / Firestore)
- **Current Implementation**: Thread-safe in-memory sliding-window RPM deque + UTC daily USD ledger per tenant. Zero external dependencies, sub-millisecond overhead, and deterministic clock injection for testing.
- **Production Scale-Out Trade-Off**: Because Cloud Run can scale horizontally (up to `max_instance_count = 2` in this blueprint, or more in large enterprises), per-instance memory drifts across replicas. In multi-replica production, replace the state backend interface with atomic Redis/Memorystore Lua scripts (`INCRBYFLOAT` + `ZREMRANGEBYSCORE`) or Cloud Spanner/Firestore transactions while preserving the exact same `FinOpsEngine` evaluation contract.

### OpenAI-Compatible `/v1/chat/completions` Contract
- Exposing an OpenAI-compatible payload shape decouples internal engineering teams from upstream vendor SDKs. Switching a tenant from `gemini-2.5-pro` to `gemini-2.5-flash-lite` (or to another Vertex AI model) happens transparently inside the gateway without requiring client code changes.

### Sync Redaction vs. Async Audit Shipping
- **Synchronous**: Authentication, PII redaction, and FinOps quota checks MUST block on the request path before any token leaves the VPC boundary.
- **Asynchronous (Production Extension)**: Structured JSON audit records (`gateway_audit`) are emitted to stdout for Cloud Logging ingestion and routed via a Log Sink to BigQuery for FinOps chargeback dashboards—keeping BigQuery latency off the critical request path.

---

## 2. Security Design (IAM, Secret Manager & Zero-Secret Logging)

### Least-Privilege IAM
- Cloud Run executes under a dedicated service account (`ai-gateway-dlp-finops-sa@project-05778878-b8ca-4804-b1f.iam.gserviceaccount.com`) rather than the default Compute Engine service account.
- Granted only three narrow roles:
  1. `roles/secretmanager.secretAccessor` (`secretmanager.versions.access`) scoped directly to the two gateway secrets (`ai-gateway-dlp-finops-gemini-api-key` and `ai-gateway-dlp-finops-tenant-keys`) via `google_secret_manager_secret_iam_member`—not project-wide.
  2. `roles/dlp.user` (or an even stricter custom role containing only `dlp.content.deidentify` and `dlp.content.inspect`) so the gateway can call stateless `deidentify_content` without `roles/dlp.admin` template/trigger permissions.
  3. `roles/logging.logWriter` (`logging.logEntries.create`) for structured zero-secret `gateway_audit` emission.
- **ADC & Keyless Auth**: On Cloud Run, Cloud DLP authenticates automatically through the attached runtime SA via the metadata server. Locally, operators verify live DLP via `gcloud auth application-default login` (or `--impersonate-service-account`) and `scripts/smoke_check.py --live-dlp` without downloading long-lived service account JSON keys.

### Secret Manager Integration
- Upstream `GEMINI_API_KEY` and `GATEWAY_TENANT_KEYS_JSON` are injected into Cloud Run as Secret Manager environment references (`value_source.secret_key_ref`), never baked into container images, Terraform `.tf` files, or Git history.
- Terraform creates only the secret *containers*; secret payload versions are populated out-of-band by CI/CD or security operators.

### Zero-Secret Audit Posture
- `PIIFinding` records only category (`API_KEY`, `SSN`, `EMAIL`, etc.), byte offsets, placeholder, and detector source—never the raw matched text.
- Authentication validates `X-API-Key` using constant-time comparison (`hmac.compare_digest`) and never echoes the API key in error responses or audit logs.

---

## 3. Failure Handling & Resilience

| Failure Scenario | Gateway Behavior | Rationale |
|---|---|---|
| Cloud DLP API timeout or 5xx | Defaults to `deterministic_regex_fallback` (configurable to `fail_closed=True` for HIPAA/PCI tenants) | Prevents total outage for low-sensitivity tenants while offering strict fail-closed compliance for regulated workloads |
| Tenant exceeds RPM limit | Immediately returns HTTP `429 Too Many Requests` without calling upstream LLM | Stops runaway loops/retry storms before incurring inference spend |
| Tenant reaches >= 80% daily budget | Automatically downgrades `gemini-2.5-pro` -> `gemini-2.5-flash-lite` (`finops_action="downgrade"`) | Preserves availability at ~16x lower token cost instead of hard-failing mid-day |
| Tenant reaches 100% daily budget | Trips circuit breaker and returns HTTP `402 Payment Required` | Hard cost ceiling guarantees no surprise cloud bills |
| Upstream LLM returns raw PII in completion | Output DLP pass redacts assistant response before returning to caller | Defense-in-depth against model memorization or prompt-injection exfiltration |
| Malformed request payload / unsupported model | FastAPI/Pydantic returns HTTP `422` (schema) or `400` (disallowed model) | Rejects invalid traffic before touching DLP or FinOps quota counters |
