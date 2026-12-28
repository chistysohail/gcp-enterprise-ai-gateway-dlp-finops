# Enterprise AI Gateway, PII Guardrails & FinOps on GCP

An enterprise-grade FastAPI AI Gateway providing OpenAI-compatible `/v1/chat/completions` triage and routing, deterministic + Google Cloud DLP PII redaction, and per-tenant FinOps cost controls (RPM throttling, token/USD estimation, automatic model downgrade, and hard-cap budget circuit breaking).

---

## The Mental Model: Airport Customs + Fuel Gauge

Think of an enterprise LLM gateway like an international airport checkpoint paired with an aircraft fuel management system:

1. **Airport Customs (`src/dlp_guardrail.py`)**:
   - Every prompt is a passenger bag inspected *before* boarding an outbound flight to an external model provider.
   - A deterministic regex customs scanner strips sensitive PII/PHI and credentials—**emails, phone numbers, SSNs, Medical Record Numbers (MRNs), IPv4/IPv6 addresses, and API keys/tokens**—replacing them with typed placeholders (`[REDACTED_EMAIL]`, `[REDACTED_SSN]`, `[REDACTED_API_KEY]`, etc.).
   - An audit manifest records *what categories* were found and redacted, **never** logging raw secret values.
   - When `GCP_DLP_ENABLED=true`, requests can also invoke Google Cloud Sensitive Data Protection (Cloud DLP) via `CloudDLPClientWrapper` with safe fallback to the deterministic engine.

2. **Fuel Gauge & Traffic Control (`src/finops.py`)**:
   - Every tenant/department flies with a dedicated **daily fuel tank** (`daily_budget_usd`) and **air-traffic rate limit** (`rpm_limit`).
   - Before takeoff, the FinOps engine estimates prompt + completion tokens and projected USD cost for the requested model tier.
   - **Green zone (`< 80%` daily budget)**: Routes directly to the requested flagship model (`gemini-2.5-pro`).
   - **Reserve fuel zone (`>= 80%` daily budget or flagship request exceeds remaining budget)**: Automatically downgrades the flight to an economy model (`gemini-2.5-flash` or `gemini-2.5-flash-lite`) so service continues gracefully at ~16x lower token cost.
   - **Empty tank / runway congestion (`>= 100%` budget or RPM limit exceeded)**: Trips the **circuit breaker**, blocking the call (`402 Payment Required` for budget exhaustion, `429 Too Many Requests` for RPM) before runaway LLM bills occur.

---

## Architecture

```mermaid
flowchart LR
    Client["Client App / Internal Service"] -->|"POST /v1/chat/completions + X-API-Key"| Auth["Tenant Auth Layer"]
    Auth -->|"401 Unauthorized"| RejectAuth["Reject Unauthenticated"]
    Auth -->|"Verified tenant_id"| DLP["Airport Customs: DLP Guardrail"]
    DLP -->|"Optional when GCP_DLP_ENABLED=true"| CloudDLP["Google Cloud DLP API"]
    DLP -->|"Redacted Prompt + Audit Manifest"| FinOps["Fuel Gauge: FinOps Engine"]
    FinOps -->|"RPM > limit"| BlockRPM["429 Too Many Requests"]
    FinOps -->|"Budget >= 100%"| BlockBudget["402 Circuit Breaker Open"]
    FinOps -->|"Budget >= 80%: Downgrade"| Economy["Economy Tier: gemini-2.5-flash-lite"]
    FinOps -->|"Budget < 80%: Allow"| Flagship["Flagship Tier: gemini-2.5-pro"]
    Economy --> OutputDLP["Output DLP Scan & Cost Reconciliation"]
    Flagship --> OutputDLP
    OutputDLP -->|"OpenAI-style Response + gateway_audit"| Client
```

---

## DLP & FinOps Design

### 1. Layered PII Guardrails (`src/dlp_guardrail.py`)
| Category | Placeholder | Detection Scope |
|---|---|---|
| `API_KEY` | `[REDACTED_API_KEY]` | OpenAI `sk-...`, Google `AIza...`, GitHub `ghp_/github_pat_...`, AWS `AKIA...`, generic `api_key=...` |
| `EMAIL` | `[REDACTED_EMAIL]` | Standard email addresses |
| `SSN` | `[REDACTED_SSN]` | `XXX-XX-XXXX` and labeled 9-digit SSNs |
| `MRN` | `[REDACTED_MRN]` | Medical Record Numbers (`MRN-12345678`, `MRN: A9928371`) |
| `PHONE` | `[REDACTED_PHONE]` | North American & E.164-style 10-digit phone numbers |
| `IP_ADDRESS` | `[REDACTED_IP_ADDRESS]` | Valid IPv4 and IPv6 addresses |

- **Zero-Secret Audit Policy**: `PIIFinding` stores category, character spans, placeholder, and detector name—never raw matched secrets.
- **Defense-in-Depth**: Both inbound user/system messages and outbound assistant responses pass through redaction.

### 2. FinOps Quota, Routing & Circuit Breaker (`src/finops.py`)
| Model | Tier | Input (USD / 1K tokens) | Output (USD / 1K tokens) | Fallback Target |
|---|---|---|---|---|
| `gemini-2.5-pro` | Flagship | `$0.00125` | `$0.00500` | `gemini-2.5-flash` |
| `gemini-2.5-flash` | Balanced | `$0.00015` | `$0.00060` | `gemini-2.5-flash-lite` |
| `gemini-2.5-flash-lite` | Economy | `$0.000075` | `$0.00030` | *(none)* |

- **Sliding 60-Second RPM Window**: Enforces burst limits per tenant with an injectable clock for deterministic testing.
- **UTC Daily Spend Ledger**: Automatically rolls over at UTC midnight and reconciles estimated vs. actual post-call token costs.
- **Audit Response Metadata**: Every successful response returns a `gateway_audit` JSON object and `X-Request-ID`, `X-FinOps-Action`, `X-Routed-Model`, and `X-DLP-Redacted` headers.

---

## Project Structure

```text
gcp-enterprise-ai-gateway-dlp-finops/
├── .github/workflows/ci.yml      # Offline pytest, syntax, OpenAPI schema & Terraform validation
├── docs/
│   ├── INTERVIEW_NOTES.md        # Architecture trade-offs, IAM/Secret Manager & failure handling
│   └── evidence/                 # Captured pytest, schema & terraform validate logs
├── src/
│   ├── __init__.py
│   ├── dlp_guardrail.py          # Deterministic PII redactor + optional Cloud DLP wrapper
│   ├── finops.py                 # Token/cost estimator, RPM & daily budget circuit breaker
│   └── gateway.py                # FastAPI /v1/chat/completions gateway + audit headers
├── terraform/
│   ├── main.tf                   # Cost-safe Cloud Run v2 + Secret Manager + IAM blueprint
│   ├── variables.tf              # Project variables (max_instance_count <= 2 guardrail)
│   └── outputs.tf                # Service URI, runtime SA & secret IDs
├── tests/
│   └── test_gateway_dlp_finops.py # Comprehensive offline pytest suite
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Quickstart (Local & 100% Offline)

```bash
# 1. Activate virtual environment and install dependencies
source ~/venv/bin/activate
pip install -r requirements.txt

# 2. Run the full offline test suite
pytest -v

# 3. Start the FastAPI gateway locally in offline mock LLM mode
GATEWAY_LLM_MODE=mock uvicorn src.gateway:app --host 127.0.0.1 --port 8000
```

### Example Gateway Request

```bash
curl -s -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-tenant-alpha-key" \
  -d '{
    "model": "gemini-2.5-pro",
    "messages": [
      {"role": "user", "content": "Triage patient MRN-88421901, email alice@example.com, SSN 123-45-6789."}
    ],
    "max_tokens": 128
  }' | python -m json.tool
```

### Check Tenant Fuel Gauge

```bash
curl -s http://127.0.0.1:8000/v1/finops/usage/tenant-alpha \
  -H "X-API-Key: dev-tenant-alpha-key" | python -m json.tool
```

---

## Infrastructure Blueprint & Cost Safety (`terraform/`)

The Terraform blueprint targets GCP project `project-05778878-b8ca-4804-b1f` using strictly cost-capped serverless primitives:

- **Cloud Run v2** with `min_instance_count = 0` (scale-to-zero) and enforced `max_instance_count = 2` (hard Terraform variable validation `<= 2`).
- **Least-Privilege IAM**: Dedicated `ai-gateway-sa` runtime service account granted only `secretmanager.secretAccessor`, `dlp.user`, and `logging.logWriter`.
- **Secret Manager**: Empty secret containers (`gemini-api-key`, `gateway-tenant-keys`) without hardcoded secret values.
- **Zero High-Cost Resources**: No GKE clusters, no GPUs, no NAT Gateways, and no Cloud SQL instances.

### Validation & Cleanup Commands (Blueprint Only)

```bash
# Validate HCL formatting and configuration offline (no GCP mutations)
cd terraform
terraform fmt -check
terraform init -backend=false
terraform validate

# If ever deployed to GCP, always destroy billable resources immediately after testing:
terraform destroy -auto-approve
```

---

## Documentation & Verification Evidence

- Architecture & security deep-dive: [docs/INTERVIEW_NOTES.md](docs/INTERVIEW_NOTES.md)
- Test, schema & Terraform validation logs: [docs/evidence/](docs/evidence/)
