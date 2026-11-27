# Configure Azure Resource Manager with the current Azure CLI credentials.
provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy = true
    }
  }
}

# Configure Microsoft Entra access and read the authenticated caller's identity values.
provider "azuread" {}

# Read Azure and Entra identity metadata for resource configuration and role assignments.
data "azurerm_client_config" "current" {}

data "azuread_client_config" "current" {}
