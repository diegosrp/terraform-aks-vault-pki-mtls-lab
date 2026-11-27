# Replace Azure providers with local mocks so these planning checks never create cloud resources.
mock_provider "azapi" {}
mock_provider "azuread" {}
mock_provider "azurerm" {}
mock_provider "http" {}
mock_provider "random" {}
mock_provider "tls" {}

override_data {
  target = data.azurerm_client_config.current
  values = {
    tenant_id = "00000000-0000-0000-0000-000000000001"
  }
}

# Confirm the detected runner IP is normalized to /32 for AKS and exposed as an output.
run "uses_detected_ipv4_for_aks_and_output" {
  command = plan

  override_data {
    target = data.http.current_public_ip
    values = {
      status_code   = 200
      response_body = " 192.0.2.10\n"
    }
  }

  plan_options {
    target = [azurerm_kubernetes_cluster.main]
  }

  assert {
    condition = (
      output.client_ipv4_cidr == "192.0.2.10/32" &&
      azurerm_kubernetes_cluster.main.api_server_access_profile[0].authorized_ip_ranges == toset(["192.0.2.10/32"])
    )
    error_message = "The detected IPv4 address must restrict the AKS API and be passed to the workload."
  }
}

# Reject a successful HTTP response whose body is not an IPv4 address.
run "rejects_invalid_ipv4_response" {
  command = plan

  override_data {
    target = data.http.current_public_ip
    values = {
      status_code   = 200
      response_body = "not-an-ip"
    }
  }

  plan_options {
    target = [data.http.current_public_ip]
  }

  expect_failures = [data.http.current_public_ip]
}

# Reject a public-IP lookup that returns an HTTP error status.
run "rejects_http_error" {
  command = plan

  override_data {
    target = data.http.current_public_ip
    values = {
      status_code   = 503
      response_body = "192.0.2.10"
    }
  }

  plan_options {
    target = [data.http.current_public_ip]
  }

  expect_failures = [data.http.current_public_ip]
}

# Ensure the Vault VM uses the generated ED25519 public key for SSH authentication.
run "vm_uses_generated_ssh_key" {
  command = plan

  override_resource {
    target          = tls_private_key.vault_ssh
    override_during = plan
    values = {
      public_key_openssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    }
  }

  plan_options {
    target = [azurerm_linux_virtual_machine.vault]
  }

  assert {
    condition = (
      tls_private_key.vault_ssh.algorithm == "ED25519" &&
      one(azurerm_linux_virtual_machine.vault.admin_ssh_key).public_key == tls_private_key.vault_ssh.public_key_openssh
    )
    error_message = "The VM must use the automatically generated ED25519 public key."
  }
}
