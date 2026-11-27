# AKS PKI / mTLS demo

This lab demonstrates how to authenticate and authorize service-to-service traffic with mutual TLS (mTLS) on Azure Kubernetes Service (AKS). The same frontend and backend run in both modes. The `use_vault` flag changes how the workloads obtain their certificates, not how they verify each other's identities.

[Deploy the lab](#deploy-the-lab), [verify the demo](#verify-the-demo), or [tear it down](#tear-down-the-lab). The [Terraform reference](#terraform-reference) lists inputs and outputs.

## What the demo compares

| | Vault PKI (`use_vault=true`, default) | Static certificates (`use_vault=false`) |
|---|---|---|
| Certificate source | Vault issues a separate one-hour certificate for each workload. | Terraform issues a separate one-year certificate for each workload. |
| Delivery | Vault Agent authenticates using the pod's projected ServiceAccount JWT and writes the certificate and key to a memory-backed volume. | Each pod mounts its own Kubernetes Secret containing its certificate, key, and CA certificate. |
| Rotation | Vault Agent requests replacements, and the app reloads the certificate files when opening new connections, retaining its last valid TLS context during an incomplete update. | No automatic rotation. Kubernetes stores and mounts the credentials; it does not issue them. |

In both modes, the frontend verifies the backend's certificate and hostname. The backend first checks that the client certificate is trusted, then authorizes the frontend by its exact DNS subject alternative name (SAN). If TLS succeeds but the SAN is wrong or missing, the backend returns HTTP `403` on `/check`.

The demo is about workload certificate delivery and rotation, not database passwords or the browser-facing certificate. HashiCorp Vault issues the workload certificates; Azure Key Vault is used only for Vault auto-unseal. The Vault VM remains provisioned in both modes.

## How the Vault flow works

1. AKS projects a short-lived ServiceAccount JWT with the `vault` audience into each Vault Agent sidecar. Vault checks the AKS OIDC issuer, audience, and exact ServiceAccount subject before returning a scoped Vault token.
2. The frontend and backend policies permit issuance only from their respective PKI roles. Each role restricts the allowed DNS name and TLS purpose; Vault issues a separate certificate and private key with a maximum one-hour lifetime.
3. Each agent writes its certificate, key, and issuing CA to a shared memory-backed volume. The application reads that volume but does not need the agent's Vault token.
4. The frontend verifies the backend's certificate and hostname. The backend verifies the client certificate and then authorizes the frontend's exact DNS SAN. A trusted certificate with the wrong SAN is still rejected.
5. The agents request replacement certificates; the application reloads them for new connections. If a certificate and key are temporarily inconsistent, the application logs the error and retains its last valid TLS context until a later reload succeeds. Existing connections are not retroactively replaced.

The separate probe server uses `/healthz` for liveness and `/readyz` for listener readiness. A ready listener does not prove that the end-to-end mTLS request succeeds; check the dashboard for the actual handshake.

### Why these choices?

| Choice | Benefit | Lab trade-off or alternative |
|---|---|---|
| Vault PKI and one-hour leaf certificates | Automates issuance and limits the usable lifetime of a compromised leaf key. | Vault and agents add operational dependencies; static Secrets are simpler but need a separate rotation process. |
| Separate roles, policies, and ServiceAccounts | Each workload can request only its own client or server identity. | Requires maintaining role and policy mappings as workloads change. |
| AKS OIDC JWT authentication | Uses a projected pod identity rather than distributing a long-lived Vault token. | Vault must trust the cluster issuer; the token's audience and subject must match its role. |
| Private Vault VM and Key Vault endpoint | Avoids a public Vault API and stores the auto-unseal key separately from the VM. | Private networking and Azure permissions add complexity; this single VM is not highly available. |
| Agent sidecars and memory-backed volumes | Keeps Vault authentication out of the application and avoids writing the rendered key to a persistent pod volume. | The application still needs to reload files; the key remains accessible to processes permitted to read the mount. |
| Read-only UI token through a local tunnel | Lets an authorized operator inspect PKI without exposing Vault publicly or sharing a root token. | Requires AKS permissions, local tooling, and manual trust of the lab CA. |

## What it provisions

- Australia East resource group and a dedicated `10.20.0.0/16` VNet with separate AKS, Vault, and private-endpoint subnets.
- One-node Free-tier AKS cluster on `Standard_D2as_v5`, Azure CNI Overlay with Cilium, Entra ID RBAC, local accounts disabled, and the API authorized only for the automatically detected client IPv4 `/32`.
- Basic ACR, with registry admin and anonymous pulls disabled; AKS receives `AcrPull`. The workload Terraform project builds and pushes the application image using an Azure-hosted ACR Task.
- A private Ubuntu 24.04 Vault VM on `Standard_B2als_v2`, without a public IP. It uses a user-assigned identity to auto-unseal with an RSA key in a private Key Vault reached through Private Link.
- Vault bootstrap configures JWT authentication against the AKS OIDC issuer, binding each role to the corresponding ServiceAccount and the `vault` audience. The PKI roles allow only the workload's DNS name and TLS purpose (client or server).
- A private TCP proxy for the Vault UI, accessed with `kubectl port-forward`. A separate ServiceAccount can authenticate to a short-lived, read-only PKI viewer role; it cannot issue or revoke certificates.
- Terraform-managed Kubernetes namespace, service accounts, deployments, services, certificate mounts, and Cilium network policies. Workload inputs and Kubernetes API connection details come directly from the infrastructure Terraform state; Kubernetes authentication uses `kubelogin` with the Azure CLI login.
- An HTTPS LoadBalancer UI with a self-signed certificate and a source-range rule for the same client `/32`. The UI shows the active mode, mTLS handshake, authorized client identity, negotiated TLS version, and client certificate details; it does not return private keys.

The Vault VM NIC (`nic-vault-aks-mtls`), its OS disk (`osdisk-vault-aks-mtls`), and the Key Vault private endpoint NIC (`nic-pep-vault-aks-keyvault`) have explicit names. AKS chooses the names of its managed node NICs and disks. If you have an older deployment, assigning the new names replaces the Vault VM and the private endpoint. Vault stores its data on the VM's OS disk, so review the plan before applying this change to a running lab.

The locally bundled [Vault](https://simpleicons.org/?q=vault) and [Kubernetes](https://simpleicons.org/?q=kubernetes) dashboard icons are from [Simple Icons](https://github.com/simple-icons/simple-icons), distributed under [CC0 1.0](https://github.com/simple-icons/simple-icons/blob/develop/LICENSE.md); trademarks belong to their respective owners.

The Vault VM accepts TCP 8200 only from the AKS node subnet. Its subnet uses NAT for stable outbound addressing and blocks other Internet egress. Vault audit events are written locally to `/var/log/vault/audit.log`; there is no paid centralized logging or metrics workspace.

## Lab limitations and cost

This is **not production-ready**:

- One AKS node and one Vault VM mean no HA, maintenance tolerance, or production SLA. AKS Free tier has no control-plane uptime SLA.
- The UI certificate is self-signed and causes a browser warning. The Vault API also uses a self-signed private CA.
- The Vault API and UI use separate one-year TLS certificates managed by Terraform, not by Vault Agent. Run Terraform plan/apply before expiry to replace them.
- Vault UI access requires Kubernetes permission to port-forward to the proxy and create a token for the `vault-ui` ServiceAccount. The token grants read-only access to the PKI; protect terminal output and browser sessions.
- Static mode uses separate one-year frontend and backend leaf certificates signed by a ten-year self-signed CA and does not rotate them automatically. It exists only to illustrate the risk of long-lived credentials.
- There is no Vault storage backup, HA, retained operator/root token, or centralized audit retention. Bootstrap recovery material is not exported or logged.
- Key Vault purge protection is disabled for this disposable lab. Terraform attempts to permanently purge the vault on destroy, so recovery is not available after a successful purge.
- Workloads and node upgrades, registry access, and Azure service quotas need operator attention.

An estimate for this demo is **US$180–200/month** at 730 hours/month. It includes roughly US$79/month for the AKS node, US$35/month for the Vault VM, and US$5/month for Basic ACR; NAT, public IPs, Key Vault, Private Link, managed disks, egress, tax, and regional pricing make the total provisional. Check current prices before deploying.

## Prerequisites

- Bash, Terraform 1.5+, Azure CLI, and `kubelogin` on `PATH`. Terraform pins AzureRM **5.14.0** and AzAPI **2.13.0**. Docker is not required.
- A signed-in Azure user with permissions to create the resources, write role assignments (`Microsoft.Authorization/roleAssignments/write`), and create and manage a Microsoft Entra security group. Terraform makes the user an owner and member of that group and grants the group the **Azure Kubernetes Service Cluster User Role** and **Azure Kubernetes Service RBAC Cluster Admin** roles on the lab cluster.
- Permissions to create the seal key through ARM (`Microsoft.KeyVault/vaults/keys/write`) and run `az acr build` (for example, via **Container Registry Tasks Contributor** on the registry). Terraform does not grant these caller permissions.
- Internet access to `https://api.ipify.org` from the Terraform runner, and a public IPv4 address that remains stable during deployment. Terraform detects it and authorizes only that `/32` for the AKS API and public UI.

No `terraform.tfvars`, manual IP input, or SSH key is required. Terraform generates the Vault VM's ED25519 key pair and does not open inbound SSH. Use Azure VM Run Command or an existing private management path if you need to access the VM. The Terraform runner creates the seal key through ARM and does not need access to the private Key Vault endpoint; Vault uses that endpoint at runtime.

Both Terraform directories use local state in the default Terraform workspace. State contains private keys, including generated SSH and TLS keys; static mode also stores the mTLS leaf keys in state and Kubernetes Secrets. The workloads read infrastructure outputs using [`terraform_remote_state`](https://developer.hashicorp.com/terraform/language/state/remote-state-data), which requires access to the underlying state file. Use `umask 077` before running Terraform directly (the deploy scripts set it), keep the local disk encrypted and access-controlled, do not commit or share state or saved plans, and do not enable Terraform debug logging. No private keys are exposed as outputs.

The IP lookup uses the Terraform runner's outbound IPv4 address, not necessarily the browser's or AKS API client's address when VPNs, proxies, or remote runners are involved. Use the same public IPv4 for all three. If it changes, rerun `./deploy.sh` to update both restrictions; if static mode is active, use `./deploy.sh --use-vault false` to retain it. The lookup sends the runner's public IP to ipify and fails the plan if the response is invalid. If upgrading an earlier copy, remove the obsolete `client_ipv4_cidr` and `ssh_public_key` entries from the ignored `infra/terraform.tfvars` file to avoid Terraform warnings; they are no longer used.

Existing Vault deployments require special care when changing the PKI role restrictions: once bootstrap is complete, the VM extension only refreshes TLS material and restarts Vault; it does not reconfigure roles. The lab revokes its bootstrap root token and does not retain recovery material. Review the infrastructure plan and arrange an authorized Vault reconfiguration or a fresh lab deployment before applying these workload changes; do not assume an extension update has tightened an existing Vault. Already issued certificates remain valid until expiry or revocation.

**Upgrading an existing lab:** enabling the Vault UI changes VM `custom_data`, so Terraform plans to replace the Vault VM and its OS disk. The disk contains the Vault database: replacement destroys its existing CA and certificates. Review the plan and recreate this disposable lab only if losing that data is acceptable. An extension update alone cannot add the viewer role to an already-bootstrapped Vault.

## Deploy the lab

From the repository root, sign in, select the intended subscription, and run [the deploy script](./deploy.sh):

```bash
az login --tenant "<tenant-id>"
az account set --subscription "<subscription-id>"
./deploy.sh
```

For a fresh checkout, clone the repository first and change into its root directory. Confirm the selected subscription with `az account show` before running the script. It prompts separately for each Terraform plan; approve only after reviewing the resources and costs.

The default is Vault PKI. To deploy or switch to static certificates in Kubernetes Secrets instead, run `./deploy.sh --use-vault false`. To switch back, run `./deploy.sh --use-vault true` or `./deploy.sh`. Both modes leave the Vault VM and other Azure infrastructure provisioned.

The script uses the active Azure CLI subscription, sets restrictive permissions for local state, and orchestrates the Terraform deployment. Review each plan and confirm it when prompted. It builds and pushes the image via ACR Tasks, deploys it to AKS using `kubelogin`, and prints the dashboard URL after success. Open it from the authorized IP; the self-signed UI certificate causes an expected browser warning in this lab.

If deployment fails, the script stops without rolling back resources already created. If AKS authorization has not propagated yet, wait for the Entra group membership and role assignments to take effect, then rerun the script with the desired mode.

## Verify the demo

Open the dashboard from the authorized IP and look for **mTLS handshake succeeded**, the **Authorized client (DNS SAN)**, and the negotiated TLS version. These values come from the backend after it accepts the frontend's actual client certificate. The mode badge shows the configured certificate source. Neither the connection status nor the certificate details refer to the browser-facing HTTPS connection.

- **Vault mode:** look for the dark Vault theme and a live countdown to the frontend's client certificate expiry. The dashboard checks the connection every 15 seconds, so the countdown and serial update after Vault Agent replaces the certificate without a page reload. One hour is this lab's policy, not an mTLS requirement: a shorter lifetime reduces how long a stolen key and certificate can be used but requires more frequent issuance.
- **Static mode:** look for the blue Kubernetes theme and an expiry roughly one year from issuance. Refreshing the page does not rotate this certificate.

## Explore the Vault UI

After a fresh deployment, sign in with Azure CLI and run from the repository root:

```bash
python3 scripts/vault_ui.py
```

The script uses a temporary kubeconfig, starts a loopback-only port-forward to the internal proxy, authenticates to Vault with a short-lived Kubernetes ServiceAccount JWT, and opens `https://localhost:8200/ui/`. Select **Token** and paste the read-only Vault token printed in the terminal. The token expires after five minutes; restart the script to obtain another. Keep the terminal private, do not share the token, and press Ctrl+C to stop the tunnel. This viewer can list and read PKI certificates and roles but cannot issue or revoke certificates. The proxy also exists in static mode, but those static certificates were not issued by Vault.

After signing in:

1. Open **Secrets** and select the `pki` secrets engine.
2. Open its certificates or issued certificates view and select a serial number to inspect the certificate. UI labels can differ between Vault versions. Compare its serial and expiry with the dashboard; the dashboard shows the frontend certificate from its latest successful handshake, while Vault can list other issued certificates.
3. Open the roles view to inspect `frontend` and `backend` and their allowed names and TLS purposes. The viewer is intentionally read-only: issuing, revoking, or modifying PKI configuration requires a different, explicitly authorized Vault identity.

Vault's certificate listing contains public certificate data, not the private keys delivered to the agents. Certificates created by Terraform in static mode are not issued by Vault and do not appear in its PKI inventory.

The script verifies the Vault API using the CA from infrastructure state; the browser needs to trust that CA separately. To export the **public** lab CA for manual import:

```bash
terraform -chdir=infra output -raw vault_ca_certificate_pem > vault-ui-ca.pem
```

Import it into the browser or operating system trust store only if you accept trusting certificates issued by this lab CA. Do not ignore TLS warnings or install the CA automatically; remove the trust entry and exported file when the lab is destroyed. The browser-facing application dashboard uses a different certificate and is not affected.

Access requires `kubectl`, `kubelogin`, Python 3, an authenticated Azure CLI session, the original infrastructure state, and Kubernetes authorization for the proxy's `pods/portforward` and the `vault-ui` ServiceAccount's `serviceaccounts/token`. Anyone with those permissions can obtain this read-only Vault identity. The AKS API must be reachable from the authorized IP. The proxy has no public Service; its network policy denies pod ingress and allows egress only to the Vault IP and port.

## Tear down the lab

Sign in to the same Azure subscription used for deployment and run [the destroy script](./destroy.sh):

```bash
./destroy.sh
```

The script reads the mode from workload state. If a partial apply did not write that output, pass `--use-vault true` or `--use-vault false` explicitly. Review the printed subscription, type `destroy`, then review the Terraform destroy plans when prompted. The script destroys workloads before the AKS cluster and stops if workload teardown fails.

After workload teardown, the script removes the seal key from state before destroying the infrastructure. If you interrupt the infrastructure stage after this step, rerun `./destroy.sh` to finish teardown before attempting another deployment.

The seal key uses an ARM API that does not support direct deletion. Removing it from state only stops Terraform tracking it; deleting the Key Vault removes it. Azure requires soft delete, so new lab vaults use seven-day retention with purge protection disabled. The AzureRM provider attempts to purge the vault during destroy and needs purge permission. A successful purge permanently deletes the vault and its contents. If purge fails, the vault remains soft-deleted until purged or retention expires.

## Local checks

On a fresh checkout, run `terraform -chdir=infra init -backend=false` and `terraform -chdir=workloads init -backend=false` first to install the providers for local checks.

```sh
terraform -chdir=infra fmt -recursive -check
terraform -chdir=infra validate
terraform -chdir=workloads fmt -recursive -check
terraform -chdir=workloads validate
python3 -m unittest discover -s tests
terraform -chdir=infra test
terraform -chdir=workloads test -filter=tests/identity_unit_test.tftest.hcl
```

The mTLS integration tests require OpenSSL. The Vault PKI role tests use a temporary local Vault dev server and require the `vault` and `openssl` executables; they are skipped if either is unavailable. Bootstrap cleanup tests additionally require `jq`; the real-Vault cleanup test also requires `curl`. Tests with missing prerequisites are reported as skipped. The workload Terraform tests require Terraform 1.7 or later; the infrastructure tests require Terraform 1.11 or later for plan-time mocking.

## Terraform reference

Both root modules have defaults for all inputs. The tables below show declared version constraints; each module's `.terraform.lock.hcl` records the selected provider versions.

Most infrastructure outputs are inputs to `workloads/` through the local state. `aks_name`, `aks_admin_group_name`, and `key_vault_name` are informational and useful for inspection. The deployment script reads `ui_https_url`; `active_mode` reports the configured mode, not the result of the mTLS check.

### Module and resource guide

| Component | What Terraform manages and why |
|---|---|
| [`infra/`](./infra/) | Azure resource group, VNet and subnets, network rules and Vault NAT; AKS, Entra administrator group and RBAC; ACR; private Vault VM and its managed identity; private Key Vault, DNS and seal key. This isolates the lab and gives Vault private access to auto-unseal. |
| [`infra/templates/`](./infra/templates/) | Cloud-init installs Vault and configures its listener, Raft storage and Azure seal; the VM extension bootstraps JWT auth, PKI roles and the viewer policy. A completed bootstrap is not reapplied on later extension runs. |
| [`workloads/`](./workloads/) | Reads infrastructure state; builds the image with ACR Tasks; creates Kubernetes identities, deployments, services, policies, and the selected certificate delivery mode. It also creates the separate dashboard HTTPS identity and private Vault UI proxy. |
| [`workloads/templates/vault-agent.hcl.tftpl`](./workloads/templates/vault-agent.hcl.tftpl) | Configures each sidecar's JWT login and per-role certificate rendering, without giving the application the Vault token. |
| [`app/`](./app/) and [`scripts/`](./scripts/) | Contain the dashboard, backend, TCP proxy and local helpers; [`deploy.sh`](./deploy.sh) and [`destroy.sh`](./destroy.sh) orchestrate the Terraform roots. |

The principal resource groups in `infra/main.tf` are:

| Terraform resources | Purpose |
|---|---|
| `random_string.acr`, `random_string.key_vault` | Avoid collisions in globally named services. |
| `azuread_group.aks_admins`, `azurerm_role_assignment.aks_cluster_user`, `aks_rbac_cluster_admin` | Give the lab operator group access to AKS through Azure RBAC. |
| `azurerm_resource_group.main`, `azurerm_virtual_network.main`, `azurerm_subnet.*` | Isolate the lifecycle and network ranges for AKS, Vault, and private endpoints. |
| `azurerm_network_security_group.vault`, its subnet association, `azurerm_public_ip.vault_nat`, `azurerm_nat_gateway.*` and its associations | Restrict Vault subnet traffic and provide controlled outbound connectivity. |
| `azurerm_user_assigned_identity.vault_seal`, `azurerm_key_vault.main`, private DNS/link/endpoint, `azapi_resource.vault_seal_key`, `azurerm_role_assignment.vault_key_crypto` | Allow the private Vault VM to use the Key Vault seal key without a stored Azure credential. |
| `azurerm_user_assigned_identity.aks`, `azurerm_role_assignment.aks_network`, `aks_ui_ip`, `acr_pull` | Authorize AKS to manage networking and the dashboard IP, and its kubelet to pull from ACR. |
| `azurerm_container_registry.main`, `azurerm_public_ip.ui`, `azurerm_kubernetes_cluster.main` | Host the application image, reserve the dashboard address, and run the workloads. The cluster exposes an OIDC issuer for Vault JWT validation; Azure workload identity is not enabled. |
| `azurerm_network_interface.vault`, `tls_*` Vault API/SSH resources, `azurerm_linux_virtual_machine.vault`, `azurerm_virtual_machine_extension.vault_setup` | Connect and secure the private VM, provision its API certificate and management key, and bootstrap Vault after AKS is available. |

The principal resource groups in `workloads/main.tf` are:

| Terraform resources | Purpose |
|---|---|
| `terraform_data.app_image` | Runs an ACR Task and tags the image using the application source hash. Changing application comments also changes the hash and rebuilds the image on the next apply. |
| `tls_*` static and UI resources | Generate separate static client/server identities when selected, plus a separate browser-facing dashboard certificate in either mode. |
| `kubernetes_namespace_v1.demo`, `kubernetes_service_account_v1.*` | Isolate the lab and provide distinct frontend, backend, and Vault UI identities. |
| `kubernetes_config_map_v1.agent`, `kubernetes_secret_v1.vault_ca` | Supply Vault Agent configuration and Vault API trust in Vault mode. |
| `kubernetes_secret_v1.static_identity`, `ui_tls` | Mount each static workload identity only in static mode and the separate dashboard certificate in both modes. |
| `kubernetes_deployment_v1.frontend`, `backend`, corresponding services and network policies | Run the application, expose the dashboard and internal backend, and restrict traffic to the intended peers and dependencies. |
| `kubernetes_deployment_v1.vault_proxy`, `kubernetes_network_policy_v1.vault_proxy` | Provide a private TLS-preserving tunnel target without a public Service, with egress restricted to Vault. |

Use the scripts rather than applying the roots separately: they select the subscription, protect local files, initialize each module, and preserve the required deployment or teardown order. For example, to override the default region while keeping the scripted flow:

```bash
TF_VAR_location="<azure-region>" ./deploy.sh
```

Changing the region or names on an existing deployment can cause resource replacement; review the plan and potential data loss. `name_prefix` accepts 3–18 lowercase letters, digits, or interior hyphens. `tags` adds tags to supported resources. For non-default values used at deployment, supply the same values when running the destroy script so Terraform evaluates the same configuration. The mode is selected through `--use-vault`; the script passes it to the workload module.

### Infrastructure (`infra/`)

<!-- BEGIN_TF_DOCS:infra -->
#### Requirements

| Name | Version |
| ---- | ------- |
| terraform | >= 1.5.0 |
| azapi | = 2.13.0 |
| azuread | = 3.10.0 |
| azurerm | = 5.14.0 |
| http | ~> 3.4 |
| random | ~> 3.6 |
| tls | ~> 4.1 |

#### Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| location | Azure region for the lab resources. | `string` | `"australiaeast"` | no |
| name\_prefix | Short lowercase prefix for resource names. | `string` | `"vault-aks-mtls"` | no |
| tags | Additional tags applied to taggable resources. | `map(string)` | `{}` | no |

#### Outputs

| Name | Description |
| ---- | ----------- |
| acr\_login\_server | Container Registry login server used by the Terraform-managed ACR Tasks image build. |
| acr\_name | Container Registry name used by the Terraform-managed ACR Tasks image build. |
| aks\_admin\_group\_name | Microsoft Entra security group administering the AKS demo. |
| aks\_api\_server | AKS API server address for the Kubernetes provider. |
| aks\_cluster\_ca\_certificate | Base64-encoded public AKS API server CA certificate. |
| aks\_name | AKS cluster name. |
| client\_ipv4\_cidr | Automatically detected IPv4 /32 authorized for the AKS API and public UI. |
| key\_vault\_name | Name of the private Key Vault used for Vault auto-unseal. |
| resource\_group\_name | Resource group containing this isolated demo. |
| tenant\_id | Microsoft Entra tenant used by the AKS kubelogin exec plugin. |
| ui\_public\_ip | Reserved public IP for the HTTPS UI. Kubernetes Service applies the source /32 restriction. |
| vault\_address | Private HTTPS address for the Vault API; reachable only from the demo VNet. |
| vault\_ca\_certificate\_pem | Public CA certificate to configure trust from the Kubernetes workload Terraform project. |
<!-- END_TF_DOCS:infra -->

### Workloads (`workloads/`)

<!-- BEGIN_TF_DOCS:workloads -->
#### Requirements

| Name | Version |
| ---- | ------- |
| terraform | >= 1.5.0 |
| kubernetes | ~> 2.37 |
| tls | ~> 4.1 |

#### Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| use\_vault | Use Vault PKI short-lived workload certificates when true; use the local static-certificate demo when false. | `bool` | `true` | no |

#### Outputs

| Name | Description |
| ---- | ----------- |
| active\_mode | Certificate source currently configured for the workload. |
| ui\_https\_url | HTTPS URL of the UI; the lab certificate is self-signed, so browsers warn. |
<!-- END_TF_DOCS:workloads -->

### Regenerate the reference

After changing Terraform inputs, outputs, or version constraints, run [terraform-docs](https://terraform-docs.io/) from the repository root. This updates only the marked blocks and does not read Terraform state or deploy resources:

```bash
for module in infra workloads; do
  terraform-docs markdown table \
    --show requirements,inputs,outputs --indent 4 --anchor=false \
    --output-file ../README.md --output-mode inject \
    --output-template "$(printf '<!-- BEGIN_TF_DOCS:%s -->\n{{ .Content }}\n<!-- END_TF_DOCS:%s -->' "$module" "$module")" \
    "$module"
done
```
