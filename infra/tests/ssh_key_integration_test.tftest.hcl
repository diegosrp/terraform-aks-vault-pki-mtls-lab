# Mock Azure resources while exercising the real TLS provider's SSH key generation.
mock_provider "azapi" {}
mock_provider "azuread" {}
mock_provider "azurerm" {}
mock_provider "http" {}
mock_provider "random" {}

# Verify the generated key is a valid OpenSSH ED25519 public key.
run "generates_openssh_key" {
  command = apply

  plan_options {
    target = [tls_private_key.vault_ssh]
  }

  assert {
    condition     = startswith(tls_private_key.vault_ssh.public_key_openssh, "ssh-ed25519 ")
    error_message = "The generated key must have an ED25519 OpenSSH public key."
  }
}
