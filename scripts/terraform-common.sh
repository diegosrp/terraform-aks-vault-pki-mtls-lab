# shellcheck shell=bash

# Terraform state and saved plans contain private keys; create them as owner-only files.
umask 077

# Resolve the repository root so these helpers work from any caller directory.
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

# Parse the shared certificate-mode option and support a help-only path.
parse_mode() {
  local script="${0##*/}"
  if (( $# == 1 )) && [[ "$1" == "-h" || "$1" == "--help" ]]; then
    printf 'Usage: %s [--use-vault true|false]\n' "$script"
    exit 0
  elif (( $# == 2 )) && [[ "$1" == "--use-vault" && ( "$2" == "true" || "$2" == "false" ) ]]; then
    # The caller reads this mode after the sourced helper returns.
    # shellcheck disable=SC2034
    use_vault=$2
  elif (( $# != 0 )); then
    printf 'Usage: %s [--use-vault true|false]\n' "$script" >&2
    exit 2
  fi
}

# Verify required CLIs, select the active Azure CLI subscription, and export it for providers.
select_subscription() {
  local tool subscription_id
  for tool in az terraform kubelogin; do
    if ! command -v "$tool" >/dev/null; then
      printf 'Missing required command on PATH: %s\n' "$tool" >&2
      exit 1
    fi
  done

  if ! subscription_id="$(az account show --query id --output tsv)" || [[ -z "$subscription_id" ]]; then
    printf 'No active Azure subscription. Run az login and az account set --subscription <subscription-id>.\n' >&2
    exit 1
  fi
  export ARM_SUBSCRIPTION_ID="$subscription_id"
  printf 'Azure subscription: %s\n' "$ARM_SUBSCRIPTION_ID"
}

# Run Terraform against one module while keeping callers at the repository root.
tf() {
  local module="$1"
  shift
  terraform -chdir="$repo_dir/$module" "$@"
}

# Initialize a module and reject non-default workspaces because state sharing is local.
init_module() {
  local module="$1" workspace
  tf "$module" init -input=false
  workspace="$(tf "$module" workspace show)"
  if [[ "$workspace" != default ]]; then
    printf '%s uses workspace "%s"; this lab requires the default workspace.\n' "$module" "$workspace" >&2
    exit 1
  fi
}

# List tracked objects only when state exists; let Terraform report malformed state errors.
list_state() {
  # A fresh checkout has no local state; any error reading an existing state must stop the script.
  if [[ -e "$repo_dir/$1/terraform.tfstate" ]]; then
    tf "$1" state list
  fi
}
