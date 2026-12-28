output "cloud_run_service_name" {
  description = "Deployed Cloud Run v2 service name."
  value       = google_cloud_run_v2_service.ai_gateway.name
}

output "cloud_run_uri" {
  description = "HTTPS endpoint URI of the Enterprise AI Gateway."
  value       = google_cloud_run_v2_service.ai_gateway.uri
}

output "service_account_email" {
  description = "Least-privilege runtime service account email."
  value       = google_service_account.gateway_sa.email
}

output "gemini_secret_id" {
  description = "Secret Manager resource ID for the upstream Gemini API key."
  value       = google_secret_manager_secret.gemini_api_key.id
}

output "tenant_keys_secret_id" {
  description = "Secret Manager resource ID for tenant API key mappings."
  value       = google_secret_manager_secret.tenant_keys.id
}
