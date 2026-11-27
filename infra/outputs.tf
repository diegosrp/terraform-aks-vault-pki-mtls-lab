# Publish the cluster, registry, network, and Vault connection values consumed by workloads.
output "acr_login_server" {
  description = "Container Registry login server used by the Terraform-managed ACR Tasks image build."
  value       = azurerm_container_registry.main.login_server
}

output "acr_name" {
  description = "Container Registry name used by the Terraform-managed ACR Tasks image build."
  value       = azurerm_container_registry.main.name
}

output "aks_name" {
  description = "AKS cluster name."
  value       = azurerm_kubernetes_cluster.main.name
}

output "aks_admin_group_name" {
  description = "Microsoft Entra security group administering the AKS demo."
  value       = azuread_group.aks_admins.display_name
}

output "aks_api_server" {
  description = "AKS API server address for the Kubernetes provider."
  value       = azurerm_kubernetes_cluster.main.kube_config[0].host
  sensitive   = true
}

output "aks_cluster_ca_certificate" {
  description = "Base64-encoded public AKS API server CA certificate."
  value       = azurerm_kubernetes_cluster.main.kube_config[0].cluster_ca_certificate
  sensitive   = true
}

output "client_ipv4_cidr" {
  description = "Automatically detected IPv4 /32 authorized for the AKS API and public UI."
  value       = local.client_ipv4_cidr
}

output "key_vault_name" {
  description = "Name of the private Key Vault used for Vault auto-unseal."
  value       = azurerm_key_vault.main.name
}

output "resource_group_name" {
  description = "Resource group containing this isolated demo."
  value       = azurerm_resource_group.main.name
}

output "tenant_id" {
  description = "Microsoft Entra tenant used by the AKS kubelogin exec plugin."
  value       = data.azurerm_client_config.current.tenant_id
}

output "ui_public_ip" {
  description = "Reserved public IP for the HTTPS UI. Kubernetes Service applies the source /32 restriction."
  value       = azurerm_public_ip.ui.ip_address
}

output "vault_address" {
  description = "Private HTTPS address for the Vault API; reachable only from the demo VNet."
  value       = local.vault_address
}

output "vault_ca_certificate_pem" {
  description = "Public CA certificate to configure trust from the Kubernetes workload Terraform project."
  value       = tls_self_signed_cert.vault_ca.cert_pem
}
