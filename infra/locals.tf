# Centralize common tags and derived network/Vault values used by infrastructure resources.
locals {
  common_tags = merge(var.tags, {
    Environment = "demo"
    ManagedBy   = "Terraform"
    Project     = "vault-aks-mtls"
  })

  client_ipv4_cidr = "${trimspace(data.http.current_public_ip.response_body)}/32"
  vault_address    = "https://${azurerm_network_interface.vault.private_ip_address}:8200"
}
