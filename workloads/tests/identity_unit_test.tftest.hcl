# Mock Kubernetes and provide representative infrastructure outputs for isolated planning tests.
mock_provider "kubernetes" {}

override_data {
  target = data.terraform_remote_state.infra
  values = {
    outputs = {
      acr_login_server           = "example.azurecr.io"
      acr_name                   = "example"
      aks_api_server             = "https://127.0.0.1"
      aks_cluster_ca_certificate = "Y2E="
      tenant_id                  = "example"
      vault_address              = "https://127.0.0.1:8200"
      vault_ca_certificate_pem   = "example"
      ui_public_ip               = "192.0.2.1"
      client_ipv4_cidr           = "192.0.2.2/32"
      resource_group_name        = "example"
    }
  }
}

# In static mode, verify distinct leaf identities, DNS SANs, key usages, and Secret mounts.
run "static_identities_are_separate" {
  command = plan

  variables {
    use_vault = false
  }

  assert {
    condition     = toset(keys(tls_private_key.static_identity)) == toset(["frontend", "backend"])
    error_message = "Static mode must create a distinct private key for each workload."
  }

  assert {
    condition = (
      tls_cert_request.static_identity["frontend"].dns_names == tolist([local.service_dns.frontend]) &&
      tls_cert_request.static_identity["backend"].dns_names == tolist([local.service_dns.backend]) &&
      tls_locally_signed_cert.static_identity["frontend"].allowed_uses == tolist(["client_auth"]) &&
      tls_locally_signed_cert.static_identity["backend"].allowed_uses == tolist(["server_auth"])
    )
    error_message = "Each static certificate must have its own DNS SAN and TLS purpose."
  }

  assert {
    condition = (
      one([for volume in kubernetes_deployment_v1.frontend.spec[0].template[0].spec[0].volume :
      volume.secret[0].secret_name if volume.name == "certs"]) == "static-mtls-identity-frontend" &&
      one([for volume in kubernetes_deployment_v1.backend.spec[0].template[0].spec[0].volume :
      volume.secret[0].secret_name if volume.name == "certs"]) == "static-mtls-identity-backend"
    )
    error_message = "Each workload must mount its own static identity Secret."
  }
}

# Generated Python bytecode is local test output, not an application image input.
run "generated_bytecode_is_excluded_from_image_hash" {
  command = plan

  assert {
    condition = length([
      for file in local.image_source_files : file
      if contains(split(file, "/"), "__pycache__") || endswith(file, ".pyc") || endswith(file, ".pyo")
    ]) == 0
    error_message = "Generated Python bytecode must not trigger an application image rebuild."
  }
}

# In Vault mode, ensure Terraform does not also create static keys or Secrets.
run "vault_mode_has_no_static_identities" {
  command = plan

  variables {
    use_vault = true
  }

  assert {
    condition     = length(kubernetes_secret_v1.static_identity) == 0 && length(tls_private_key.static_identity) == 0
    error_message = "Vault mode must not deploy the static identities."
  }
}

run "vault_ui_proxy_is_private_and_restricted" {
  command = plan

  assert {
    condition = (
      kubernetes_deployment_v1.vault_proxy.spec[0].template[0].spec[0].automount_service_account_token == false &&
      kubernetes_service_account_v1.vault_ui.automount_service_account_token == false &&
      toset(kubernetes_network_policy_v1.vault_proxy.spec[0].policy_types) == toset(["Ingress", "Egress"]) &&
      length(kubernetes_network_policy_v1.vault_proxy.spec[0].ingress) == 0 &&
      one(kubernetes_network_policy_v1.vault_proxy.spec[0].egress[0].to).ip_block[0].cidr == "127.0.0.1/32" &&
      one(kubernetes_network_policy_v1.vault_proxy.spec[0].egress[0].ports).port == "8200"
    )
    error_message = "The proxy must deny pod ingress, restrict egress to Vault, and not mount a token."
  }
}

# Exercise the TLS provider to confirm static mode issues two different certificates.
run "static_certificates_are_issued" {
  command = apply

  variables {
    use_vault = false
  }

  plan_options {
    target = [tls_locally_signed_cert.static_identity]
  }

  assert {
    condition = (
      tls_locally_signed_cert.static_identity["frontend"].cert_pem != "" &&
      tls_locally_signed_cert.static_identity["backend"].cert_pem != "" &&
      tls_locally_signed_cert.static_identity["frontend"].cert_pem != tls_locally_signed_cert.static_identity["backend"].cert_pem
    )
    error_message = "The TLS provider must issue separate frontend and backend certificates."
  }
}
