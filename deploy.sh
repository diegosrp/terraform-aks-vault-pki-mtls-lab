#!/usr/bin/env bash
set -euo pipefail

# Deploy the infrastructure first, then the selected Kubernetes workload mode.
# shellcheck source=scripts/terraform-common.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/scripts/terraform-common.sh"

# Default to short-lived Vault-issued certificates unless the operator chooses static mode.
use_vault=true
parse_mode "$@"
select_subscription

# Provision the Azure resources that host AKS, Vault, Key Vault, and the registry.
printf '\n[1/2] Deploying Azure infrastructure\n'
init_module infra
tf infra apply

# Build/push the image and deploy the frontend and backend into AKS.
printf '\n[2/2] Deploying AKS workloads (use_vault=%s)\n' "$use_vault"
init_module workloads
tf workloads apply -var="use_vault=$use_vault"

# Print the browser-facing endpoint after both apply stages complete successfully.
ui_url="$(tf workloads output -raw ui_https_url)"
printf '\nDashboard: %s\n' "$ui_url"
printf 'Vault UI:   python3 scripts/vault_ui.py\n'
