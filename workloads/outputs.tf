# Report the configured certificate source and the HTTPS dashboard endpoint.
output "active_mode" {
  description = "Certificate source currently configured for the workload."
  value       = var.use_vault ? "vault-pki" : "static-certificate"
}

output "ui_https_url" {
  description = "HTTPS URL of the UI; the lab certificate is self-signed, so browsers warn."
  value       = "https://${data.terraform_remote_state.infra.outputs.ui_public_ip}"
}
