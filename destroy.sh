#!/usr/bin/env bash
set -euo pipefail

# Tear down Kubernetes resources before their AKS and Azure dependencies.
# shellcheck source=scripts/terraform-common.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/scripts/terraform-common.sh"

# Read the mode from state when possible; partial deployments may need it supplied explicitly.
use_vault=
parse_mode "$@"
select_subscription

# Initialize both modules and inspect their local state before asking to destroy anything.
init_module infra
init_module workloads
infra_state="$(list_state infra)"
workload_state="$(list_state workloads)"

# Avoid Terraform destroy when neither module tracks a deployment.
if [[ -z "$infra_state" && -z "$workload_state" ]]; then
  printf 'No lab resources found in local Terraform state.\n'
  exit 0
fi
if [[ -n "$workload_state" && -z "$infra_state" ]]; then
  printf 'Infrastructure state is missing or empty. Restore it before destroying workloads.\n' >&2
  exit 1
fi

# Infer the workload mode from its output unless state was incomplete.
if [[ -n "$workload_state" && -z "$use_vault" ]]; then
  if ! active_mode="$(tf workloads output -raw active_mode)"; then
    printf 'Could not read the applied mode. Rerun with --use-vault true or false.\n' >&2
    exit 1
  fi
  case "$active_mode" in
    vault-pki) use_vault=true ;;
    static-certificate) use_vault=false ;;
    *)
      printf 'Unrecognized applied mode: %s. Pass --use-vault true or false explicitly.\n' "$active_mode" >&2
      exit 1
      ;;
  esac
fi

# Require an explicit confirmation because this deletes Azure resources and may purge Key Vault.
printf '\nThis removes the lab tracked by the local state. The Azure Key Vault may be permanently purged.\n'
printf 'Type "destroy" to continue: '
if ! IFS= read -r confirmation || [[ "$confirmation" != destroy ]]; then
  printf '\nTeardown cancelled before any state or Azure changes.\n' >&2
  exit 1
fi

# Remove workloads first so Kubernetes objects can still reach the live cluster.
if [[ -n "$workload_state" ]]; then
  printf '\n[1/2] Destroying AKS workloads (use_vault=%s)\n' "$use_vault"
  tf workloads destroy -var="use_vault=$use_vault"
fi

# Detach the undeletable ARM key from state; deleting its parent Key Vault removes the key.
printf '\n[2/2] Destroying Azure infrastructure\n'
if grep -Fxq 'azapi_resource.vault_seal_key' <<< "$infra_state"; then
  printf 'Removing the auto-unseal key from state before Key Vault deletion.\n'
  tf infra state rm azapi_resource.vault_seal_key
fi
tf infra destroy
