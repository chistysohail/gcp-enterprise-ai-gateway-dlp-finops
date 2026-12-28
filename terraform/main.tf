terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

# Enable only required serverless, security, and observability APIs (no GKE, no Compute GPU, no Cloud SQL).
locals {
  required_apis = toset([
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "dlp.googleapis.com",
    "logging.googleapis.com",
    "artifactregistry.googleapis.com",
  ])
}

resource "google_project_service" "required" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# Dedicated least-privilege runtime service account for Cloud Run.
resource "google_service_account" "gateway_sa" {
  project      = var.project_id
  account_id   = "ai-gateway-dlp-finops-sa"
  display_name = "Enterprise AI Gateway (DLP + FinOps) Runtime SA"
}

resource "google_project_iam_member" "gateway_dlp_user" {
  project = var.project_id
  role    = "roles/dlp.user"
  member  = "serviceAccount:${google_service_account.gateway_sa.email}"
}

resource "google_project_iam_member" "gateway_log_writer" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.gateway_sa.email}"
}

# Secret Manager containers (secret payload versions are managed out-of-band, never in Terraform state).
resource "google_secret_manager_secret" "gemini_api_key" {
  project   = var.project_id
  secret_id = "${var.service_name}-gemini-api-key"

  replication {
    auto {}
  }

  depends_on = [google_project_service.required]
}

resource "google_secret_manager_secret" "tenant_keys" {
  project   = var.project_id
  secret_id = "${var.service_name}-tenant-keys"

  replication {
    auto {}
  }

  depends_on = [google_project_service.required]
}

# Scoped secret accessor IAM bindings on individual secrets (least privilege).
resource "google_secret_manager_secret_iam_member" "gemini_key_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.gemini_api_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.gateway_sa.email}"
}

resource "google_secret_manager_secret_iam_member" "tenant_keys_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.tenant_keys.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.gateway_sa.email}"
}

# Serverless Cloud Run v2 blueprint: scale-to-zero, max_instance_count <= 2, no GPUs/NAT/GKE.
resource "google_cloud_run_v2_service" "ai_gateway" {
  project  = var.project_id
  name     = var.service_name
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.gateway_sa.email

    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instance_count
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      resources {
        cpu_idle = true
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }

      env {
        name  = "GCP_DLP_ENABLED"
        value = tostring(var.dlp_enabled)
      }

      env {
        name  = "DEFAULT_DAILY_BUDGET_USD"
        value = tostring(var.default_daily_budget_usd)
      }

      env {
        name  = "DEFAULT_RPM_LIMIT"
        value = tostring(var.default_rpm_limit)
      }

      env {
        name = "GEMINI_API_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.gemini_api_key.secret_id
            version = "latest"
          }
        }
      }

      env {
        name = "GATEWAY_TENANT_KEYS_JSON"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.tenant_keys.secret_id
            version = "latest"
          }
        }
      }

      startup_probe {
        http_get {
          path = "/healthz"
        }
      }

      liveness_probe {
        http_get {
          path = "/healthz"
        }
      }
    }
  }

  depends_on = [
    google_project_service.required,
    google_secret_manager_secret_iam_member.gemini_key_accessor,
    google_secret_manager_secret_iam_member.tenant_keys_accessor,
  ]
}
