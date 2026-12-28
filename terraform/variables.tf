variable "project_id" {
  description = "GCP project ID for the Enterprise AI Gateway deployment."
  type        = string
  default     = "project-05778878-b8ca-4804-b1f"
}

variable "region" {
  description = "GCP region for Cloud Run and Secret Manager resources."
  type        = string
  default     = "us-central1"
}

variable "service_name" {
  description = "Name of the Cloud Run v2 service."
  type        = string
  default     = "enterprise-ai-gateway-dlp-finops"
}

variable "container_image" {
  description = "Container image URI for the FastAPI gateway (Artifact Registry)."
  type        = string
  default     = "us-central1-docker.pkg.dev/project-05778878-b8ca-4804-b1f/ai-gateway/gateway:latest"
}

variable "max_instance_count" {
  description = "Maximum Cloud Run instances (hard-capped at 2 for portfolio cost safety)."
  type        = number
  default     = 2

  validation {
    condition     = var.max_instance_count >= 1 && var.max_instance_count <= 2
    error_message = "max_instance_count must be between 1 and 2 to enforce cost-safety guardrails."
  }
}

variable "dlp_enabled" {
  description = "Enable Google Cloud DLP secondary inspection in addition to deterministic regex."
  type        = bool
  default     = false
}

variable "default_daily_budget_usd" {
  description = "Default per-tenant daily FinOps budget in USD."
  type        = number
  default     = 5.0
}

variable "default_rpm_limit" {
  description = "Default per-tenant requests-per-minute quota."
  type        = number
  default     = 30
}
