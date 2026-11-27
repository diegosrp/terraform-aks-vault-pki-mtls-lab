# Read the infrastructure module's local state so workload resources use the actual deployed endpoints.
data "terraform_remote_state" "infra" {
  backend = "local"

  config = {
    path = abspath("${path.module}/../infra/terraform.tfstate")
  }
}

# Authenticate Kubernetes API requests through the operator's Azure CLI session.
provider "kubernetes" {
  host                   = data.terraform_remote_state.infra.outputs.aks_api_server
  cluster_ca_certificate = base64decode(data.terraform_remote_state.infra.outputs.aks_cluster_ca_certificate)

  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "kubelogin"
    args = [
      "get-token",
      "--login", "azurecli",
      "--server-id", "6dae42f8-4368-4678-94ff-3960e28e3630",
      "--tenant-id", data.terraform_remote_state.infra.outputs.tenant_id,
    ]
  }
}
