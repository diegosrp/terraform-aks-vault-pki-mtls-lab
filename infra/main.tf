# Detect the operator's public IPv4 and generate unique suffixes for globally named Azure resources.
data "http" "current_public_ip" {
  url = "https://api.ipify.org"

  lifecycle {
    postcondition {
      condition     = self.status_code == 200 && can(cidrnetmask("${trimspace(self.response_body)}/32"))
      error_message = "Could not determine a valid public IPv4 address from api.ipify.org."
    }
  }
}

# Use random suffixes to avoid name collisions for the registry and Key Vault.
resource "random_string" "acr" {
  length  = 8
  lower   = true
  upper   = false
  numeric = true
  special = false
}

resource "random_string" "key_vault" {
  length  = 8
  lower   = true
  upper   = false
  numeric = true
  special = false
}

# Keep lab administrators in a dedicated group rather than granting individual AKS roles.
resource "azuread_group" "aks_admins" {
  display_name            = "vault-aks-mtls-admins"
  description             = "Administrators for the Vault PKI/mTLS AKS demo."
  owners                  = [data.azuread_client_config.current.object_id]
  members                 = [data.azuread_client_config.current.object_id]
  security_enabled        = true
  mail_enabled            = false
  prevent_duplicate_names = true
}

# Create a dedicated resource group and VNet so the lab has an isolated lifecycle and address space.
resource "azurerm_resource_group" "main" {
  name     = "rg-${var.name_prefix}-aue"
  location = var.location
  tags     = local.common_tags
}

resource "azurerm_virtual_network" "main" {
  name                = "vnet-${var.name_prefix}-aue"
  address_space       = ["10.20.0.0/16"]
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Divide the VNet into separate subnets for AKS nodes, Vault, and private endpoints.
resource "azurerm_subnet" "aks" {
  name                 = "snet-aks-vault-mtls"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.20.1.0/24"]
}

resource "azurerm_subnet" "vault" {
  name                 = "snet-vault-aks-mtls"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.20.2.0/24"]
}

resource "azurerm_subnet" "private_endpoints" {
  name                 = "snet-private-endpoints-vault-aks"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.20.3.0/24"]

  private_endpoint_network_policies = "Disabled"
}

# Vault has no public IP; its API is reachable from the AKS node subnet.
resource "azurerm_network_security_group" "vault" {
  name                = "nsg-${var.name_prefix}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags

  security_rule {
    name                       = "AllowVaultFromAksNodes"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "8200"
    source_address_prefix      = "10.20.1.0/24"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "DenyOtherInbound"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowAzureManagementHttps"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "*"
    destination_address_prefix = "AzureCloud"
  }

  security_rule {
    name                       = "AllowWebUpdates"
    priority                   = 120
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["80", "443"]
    source_address_prefix      = "*"
    destination_address_prefix = "Internet"
  }

  security_rule {
    name                       = "DenyOtherInternetEgress"
    priority                   = 130
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "Internet"
  }
}

# Attach the Vault-only network rules to its subnet.
resource "azurerm_subnet_network_security_group_association" "vault" {
  subnet_id                 = azurerm_subnet.vault.id
  network_security_group_id = azurerm_network_security_group.vault.id
}

# Give the private Vault VM stable outbound access for package installation and OIDC discovery.
resource "azurerm_public_ip" "vault_nat" {
  name                = "pip-vault-aks-nat"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.common_tags
}

# Provide restricted outbound connectivity for Vault through a NAT gateway.
resource "azurerm_nat_gateway" "vault" {
  name                    = "nat-${var.name_prefix}"
  location                = azurerm_resource_group.main.location
  resource_group_name     = azurerm_resource_group.main.name
  sku_name                = "Standard"
  idle_timeout_in_minutes = 10
  tags                    = local.common_tags
}

# Associate the gateway's static public IP with its outbound path.
resource "azurerm_nat_gateway_public_ip_association" "vault" {
  nat_gateway_id       = azurerm_nat_gateway.vault.id
  public_ip_address_id = azurerm_public_ip.vault_nat.id
}

# Route traffic from the Vault subnet through the NAT gateway.
resource "azurerm_subnet_nat_gateway_association" "vault" {
  subnet_id      = azurerm_subnet.vault.id
  nat_gateway_id = azurerm_nat_gateway.vault.id
}

# Give Vault a managed identity that can use only its Key Vault seal key.
resource "azurerm_user_assigned_identity" "vault_seal" {
  name                = "id-vault-aks-seal"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Store the Vault auto-unseal key in a private, RBAC-controlled Key Vault.
resource "azurerm_key_vault" "main" {
  name                       = "kvmtls${random_string.key_vault.result}"
  location                   = azurerm_resource_group.main.location
  resource_group_name        = azurerm_resource_group.main.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  rbac_authorization_enabled = true
  # Azure requires soft delete; minimize retention and allow purge for this disposable lab.
  purge_protection_enabled      = false
  soft_delete_retention_days    = 7
  public_network_access_enabled = false
  tags                          = local.common_tags

  network_acls {
    bypass         = "AzureServices"
    default_action = "Deny"
  }
}

# Resolve the Key Vault endpoint to its private address inside the lab VNet.
resource "azurerm_private_dns_zone" "key_vault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "key_vault" {
  name                 = "vnetlink-vault-aks-kv"
  private_dns_zone_id  = azurerm_private_dns_zone.key_vault.id
  virtual_network_id   = azurerm_virtual_network.main.id
  registration_enabled = false
  tags                 = local.common_tags
}

resource "azurerm_private_endpoint" "key_vault" {
  name                          = "pep-vault-aks-keyvault"
  location                      = azurerm_resource_group.main.location
  resource_group_name           = azurerm_resource_group.main.name
  subnet_id                     = azurerm_subnet.private_endpoints.id
  custom_network_interface_name = "nic-pep-vault-aks-keyvault"
  tags                          = local.common_tags

  private_service_connection {
    name                           = "key-vault-private-link"
    private_connection_resource_id = azurerm_key_vault.main.id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "key-vault-dns"
    private_dns_zone_ids = [azurerm_private_dns_zone.key_vault.id]
  }
}

# Create the auto-unseal key through ARM so Terraform does not need private data-plane access.
resource "azapi_resource" "vault_seal_key" {
  type      = "Microsoft.KeyVault/vaults/keys@2024-11-01"
  name      = "vault-seal"
  parent_id = azurerm_key_vault.main.id

  body = {
    properties = {
      kty     = "RSA"
      keySize = 2048
      keyOps  = ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
    }
  }

  lifecycle {
    # This ARM key API does not support DELETE; see the README teardown procedure.
    prevent_destroy = true
  }
}

# Limit the Vault VM identity's cryptographic access to the seal key.
resource "azurerm_role_assignment" "vault_key_crypto" {
  scope                            = azapi_resource.vault_seal_key.id
  role_definition_name             = "Key Vault Crypto User"
  principal_id                     = azurerm_user_assigned_identity.vault_seal.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

# Give AKS a managed identity for network operations and its load-balancer public IP.
resource "azurerm_user_assigned_identity" "aks" {
  name                = "id-aks-vault-mtls"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

resource "azurerm_role_assignment" "aks_network" {
  scope                            = azurerm_subnet.aks.id
  role_definition_name             = "Network Contributor"
  principal_id                     = azurerm_user_assigned_identity.aks.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

# Create the image registry without admin credentials or anonymous image pulls.
resource "azurerm_container_registry" "main" {
  name                          = "crvaultaksm${random_string.acr.result}"
  location                      = azurerm_resource_group.main.location
  resource_group_name           = azurerm_resource_group.main.name
  sku                           = "Basic"
  admin_enabled                 = false
  anonymous_pull_enabled        = false
  public_network_access_enabled = true
  tags                          = local.common_tags
}

# Reserve the public address used by the HTTPS dashboard.
resource "azurerm_public_ip" "ui" {
  name                = "pip-vault-aks-ui"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.common_tags
}

# Permit the AKS identity to attach the dashboard IP to its load balancer.
resource "azurerm_role_assignment" "aks_ui_ip" {
  scope                            = azurerm_public_ip.ui.id
  role_definition_name             = "Network Contributor"
  principal_id                     = azurerm_user_assigned_identity.aks.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

# Vault validates projected service-account JWTs against the AKS OIDC issuer.
resource "azurerm_kubernetes_cluster" "main" {
  name                              = "aks-vault-mtls-demo"
  location                          = azurerm_resource_group.main.location
  resource_group_name               = azurerm_resource_group.main.name
  dns_prefix                        = "${var.name_prefix}-${random_string.acr.result}"
  sku_tier                          = "Free"
  private_cluster_enabled           = false
  local_account_disabled            = true
  role_based_access_control_enabled = true
  oidc_issuer_enabled               = true
  workload_identity_enabled         = false
  azure_policy_enabled              = false
  http_application_routing_enabled  = false
  tags                              = local.common_tags

  default_node_pool {
    name                         = "system"
    node_count                   = 1
    vm_size                      = "Standard_D2as_v5"
    os_disk_type                 = "Managed"
    vnet_subnet_id               = azurerm_subnet.aks.id
    temporary_name_for_rotation  = "systemtmp"
    only_critical_addons_enabled = false

    upgrade_settings {
      drain_timeout_in_minutes      = 0
      max_surge                     = "10%"
      node_soak_duration_in_minutes = 0
    }
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.aks.id]
  }

  azure_active_directory_role_based_access_control {
    tenant_id          = data.azurerm_client_config.current.tenant_id
    azure_rbac_enabled = true
  }

  api_server_access_profile {
    authorized_ip_ranges = [local.client_ipv4_cidr]
  }

  network_profile {
    network_plugin      = "azure"
    network_plugin_mode = "overlay"
    network_data_plane  = "cilium"
    network_policy      = "cilium"
    pod_cidr            = "10.244.0.0/16"
    service_cidr        = "10.0.0.0/16"
    dns_service_ip      = "10.0.0.10"
    outbound_type       = "loadBalancer"
    load_balancer_sku   = "standard"
  }

  node_provisioning_profile {
    mode = "Manual"
  }

  depends_on = [
    azurerm_role_assignment.aks_network,
    azurerm_role_assignment.aks_ui_ip
  ]
}

# Let the operator group retrieve AKS credentials before granting Kubernetes RBAC administration.
resource "azurerm_role_assignment" "aks_cluster_user" {
  scope                = azurerm_kubernetes_cluster.main.id
  role_definition_name = "Azure Kubernetes Service Cluster User Role"
  principal_id         = azuread_group.aks_admins.object_id
  principal_type       = "Group"
}

# Allow the dedicated Entra group to administer Kubernetes resources through Azure RBAC.
resource "azurerm_role_assignment" "aks_rbac_cluster_admin" {
  scope                = azurerm_kubernetes_cluster.main.id
  role_definition_name = "Azure Kubernetes Service RBAC Cluster Admin"
  principal_id         = azuread_group.aks_admins.object_id
  principal_type       = "Group"
}

# Let the AKS kubelet identity pull the image from the private-authenticated registry.
resource "azurerm_role_assignment" "acr_pull" {
  scope                            = azurerm_container_registry.main.id
  role_definition_name             = "AcrPull"
  principal_id                     = azurerm_kubernetes_cluster.main.kubelet_identity[0].object_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

# Connect the private Vault VM to its dedicated subnet without assigning a public IP.
resource "azurerm_network_interface" "vault" {
  name                = "nic-vault-aks-mtls"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.vault.id
    private_ip_address_allocation = "Dynamic"
  }
}

# This CA secures the Vault API connection; Vault PKI uses a separate workload CA.
resource "tls_private_key" "vault_ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "vault_ca" {
  private_key_pem = tls_private_key.vault_ca.private_key_pem

  subject {
    common_name  = "vault.${var.name_prefix}.internal CA"
    organization = "Vault PKI mTLS Demo"
  }

  validity_period_hours = 87600
  is_ca_certificate     = true
  allowed_uses          = ["cert_signing", "crl_signing"]
}

# Create the server key and certificate used to protect Vault API traffic inside the VNet.
resource "tls_private_key" "vault_server" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "vault_server" {
  private_key_pem = tls_private_key.vault_server.private_key_pem

  subject {
    common_name  = "vault.${var.name_prefix}.internal"
    organization = "Vault PKI mTLS Demo"
  }

  dns_names    = ["vault.${var.name_prefix}.internal", "localhost"]
  ip_addresses = [azurerm_network_interface.vault.private_ip_address]
}

resource "tls_locally_signed_cert" "vault_server" {
  cert_request_pem      = tls_cert_request.vault_server.cert_request_pem
  ca_private_key_pem    = tls_private_key.vault_ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.vault_ca.cert_pem
  validity_period_hours = 8760
  early_renewal_hours   = 720
  is_ca_certificate     = false
  allowed_uses          = ["server_auth"]
}

# Generate an SSH key for Azure VM management operations without opening inbound SSH.
resource "tls_private_key" "vault_ssh" {
  algorithm = "ED25519"
}

# Run Vault on a private Ubuntu VM with managed identity, generated SSH access, and persistent OS storage.
resource "azurerm_linux_virtual_machine" "vault" {
  name                            = "vm-vault-aks-mtls"
  computer_name                   = "vault"
  location                        = azurerm_resource_group.main.location
  resource_group_name             = azurerm_resource_group.main.name
  size                            = "Standard_B2als_v2"
  admin_username                  = "vaultadmin"
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.vault.id]
  custom_data = base64encode(templatefile("${path.module}/templates/vault-cloud-init.sh.tftpl", {
    vault_address      = local.vault_address
    tenant_id          = data.azurerm_client_config.current.tenant_id
    key_vault_name     = azurerm_key_vault.main.name
    key_name           = azapi_resource.vault_seal_key.name
    identity_client_id = azurerm_user_assigned_identity.vault_seal.client_id
  }))
  patch_mode                 = "AutomaticByPlatform"
  patch_assessment_mode      = "AutomaticByPlatform"
  secure_boot_enabled        = true
  vtpm_enabled               = true
  allow_extension_operations = true
  tags                       = local.common_tags

  boot_diagnostics {}

  admin_ssh_key {
    username   = "vaultadmin"
    public_key = tls_private_key.vault_ssh.public_key_openssh
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.vault_seal.id]
  }

  os_disk {
    name                 = "osdisk-vault-aks-mtls"
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  depends_on = [azurerm_role_assignment.vault_key_crypto]
}

# Bootstrap waits for AKS so the JWT auth configuration can use its OIDC issuer.
resource "azurerm_virtual_machine_extension" "vault_setup" {
  name                       = "vault-bootstrap"
  virtual_machine_id         = azurerm_linux_virtual_machine.vault.id
  publisher                  = "Microsoft.Azure.Extensions"
  type                       = "CustomScript"
  type_handler_version       = "2.1"
  auto_upgrade_minor_version = true

  protected_settings = sensitive(jsonencode({
    script = base64encode(templatefile("${path.module}/templates/vault-bootstrap.sh.tftpl", {
      vault_address = local.vault_address
      oidc_issuer   = azurerm_kubernetes_cluster.main.oidc_issuer_url
      tls_cert      = tls_locally_signed_cert.vault_server.cert_pem
      tls_key       = tls_private_key.vault_server.private_key_pem
      tls_ca        = tls_self_signed_cert.vault_ca.cert_pem
    }))
  }))

  depends_on = [
    azurerm_kubernetes_cluster.main,
    azurerm_role_assignment.vault_key_crypto
  ]
}
