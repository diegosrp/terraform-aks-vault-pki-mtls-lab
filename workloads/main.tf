# Share infrastructure outputs, workload identities, and image settings across resources.
locals {
  namespace      = "vault-mtls-demo"
  app_context    = abspath("${path.module}/..")
  infrastructure = data.terraform_remote_state.infra.outputs
  # Rebuild the image when the application, assets, or build context configuration changes.
  image_source_files = sort(concat(
    [
      for file in fileset(local.app_context, "app/**") : file
      if !contains(split(file, "/"), "__pycache__") && !endswith(file, ".pyc") && !endswith(file, ".pyo")
    ],
    [".dockerignore", "Dockerfile"],
  ))
  image_source_hash = sha256(join("", [
    for file in local.image_source_files : "${file}:${filesha256("${local.app_context}/${file}")}"
  ]))
  image_tag = substr(local.image_source_hash, 0, 16)
  image_ref = "${local.infrastructure.acr_login_server}/vault-mtls-demo:${local.image_tag}"
  labels = {
    "app.kubernetes.io/part-of"    = "vault-pki-mtls-demo"
    "app.kubernetes.io/managed-by" = "terraform"
  }
  # These names are used for certificate issuance and backend client authorization.
  service_dns = {
    frontend = "frontend.${local.namespace}.svc.cluster.local"
    backend  = "backend.${local.namespace}.svc.cluster.local"
  }
  static_identity_uses = {
    frontend = ["client_auth"]
    backend  = ["server_auth"]
  }

  # Each Vault Agent requests a certificate for its own workload identity.
  agent_config = {
    frontend = templatefile("${path.module}/templates/vault-agent.hcl.tftpl", {
      vault_address = local.infrastructure.vault_address
      role          = "frontend"
      common_name   = local.service_dns.frontend
    })
    backend = templatefile("${path.module}/templates/vault-agent.hcl.tftpl", {
      vault_address = local.infrastructure.vault_address
      role          = "backend"
      common_name   = local.service_dns.backend
    })
  }
}

# Build and push the application image with an Azure Container Registry Task.
resource "terraform_data" "app_image" {
  input            = local.image_ref
  triggers_replace = [local.image_source_hash, local.infrastructure.acr_name]

  provisioner "local-exec" {
    command     = "az acr build --registry ${local.infrastructure.acr_name} --image vault-mtls-demo:${local.image_tag} --file Dockerfile ."
    working_dir = local.app_context
  }
}

# Static mode uses distinct long-lived leaf identities for the two workloads.
# Its CA and private keys are stored in Terraform state and are not rotated automatically.
resource "tls_private_key" "static" {
  count       = var.use_vault ? 0 : 1
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "static" {
  count           = var.use_vault ? 0 : 1
  private_key_pem = tls_private_key.static[0].private_key_pem

  subject {
    common_name  = "Static Certificate Lab Root"
    organization = "Static Certificate Lab"
  }

  validity_period_hours = 87600
  is_ca_certificate     = true
  allowed_uses          = ["cert_signing", "crl_signing"]
}

# Issue separate client and server certificates from the static lab CA.
resource "tls_private_key" "static_identity" {
  for_each    = var.use_vault ? {} : local.static_identity_uses
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "static_identity" {
  for_each        = var.use_vault ? {} : local.static_identity_uses
  private_key_pem = tls_private_key.static_identity[each.key].private_key_pem

  subject {
    common_name  = local.service_dns[each.key]
    organization = "Static Certificate Lab"
  }

  dns_names = [local.service_dns[each.key]]
}

resource "tls_locally_signed_cert" "static_identity" {
  for_each              = var.use_vault ? {} : local.static_identity_uses
  cert_request_pem      = tls_cert_request.static_identity[each.key].cert_request_pem
  ca_private_key_pem    = tls_private_key.static[0].private_key_pem
  ca_cert_pem           = tls_self_signed_cert.static[0].cert_pem
  validity_period_hours = 8760
  early_renewal_hours   = 720
  allowed_uses          = each.value
}

# The browser-facing UI certificate is separate from the workload mTLS identities.
resource "tls_private_key" "ui" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "ui" {
  private_key_pem = tls_private_key.ui.private_key_pem

  subject {
    common_name  = "vault-aks-mtls-demo"
    organization = "Vault PKI mTLS Demo"
  }

  validity_period_hours = 8760
  early_renewal_hours   = 720
  is_ca_certificate     = false
  allowed_uses          = ["server_auth"]
  ip_addresses          = [local.infrastructure.ui_public_ip]
}

# Isolate the demo resources in their own Kubernetes namespace.
resource "kubernetes_namespace_v1" "demo" {
  metadata {
    name   = local.namespace
    labels = local.labels
  }
}

# Give each workload a separate identity without automatically mounting API tokens.
resource "kubernetes_service_account_v1" "frontend" {
  metadata {
    name      = "frontend"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account_v1" "backend" {
  metadata {
    name      = "backend"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account_v1" "vault_ui" {
  metadata {
    name      = "vault-ui"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  automount_service_account_token = false
}

# This internal TCP proxy is reached through kubectl port-forward, not a Service.
resource "kubernetes_deployment_v1" "vault_proxy" {
  metadata {
    name      = "vault-proxy"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = merge(local.labels, { "app.kubernetes.io/name" = "vault-proxy" })
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        "app.kubernetes.io/name" = "vault-proxy"
      }
    }

    template {
      metadata {
        labels = merge(local.labels, { "app.kubernetes.io/name" = "vault-proxy" })
      }

      spec {
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name    = "proxy"
          image   = terraform_data.app_image.output
          command = ["python", "-u", "/app/vault_proxy.py"]

          env {
            name  = "VAULT_ADDRESS"
            value = local.infrastructure.vault_address
          }

          port {
            container_port = 8200
            protocol       = "TCP"
          }

          readiness_probe {
            tcp_socket {
              port = "8200"
            }
          }

          resources {
            requests = { cpu = "10m", memory = "32Mi" }
            limits   = { cpu = "100m", memory = "128Mi" }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
        }
      }
    }
  }
}

# Deny pod ingress and allow the tunnel proxy to connect only to the private Vault API.
resource "kubernetes_network_policy_v1" "vault_proxy" {
  metadata {
    name      = "vault-proxy"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name" = "vault-proxy"
      }
    }
    policy_types = ["Ingress", "Egress"]

    egress {
      to {
        ip_block {
          cidr = "${trimprefix(trimsuffix(local.infrastructure.vault_address, ":8200"), "https://")}/32"
        }
      }
      ports {
        port     = "8200"
        protocol = "TCP"
      }
    }
  }
}

# Vault mode provides each sidecar with its own role and certificate request.
resource "kubernetes_config_map_v1" "agent" {
  for_each = var.use_vault ? local.agent_config : {}

  metadata {
    name      = "vault-agent-${each.key}"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  data = {
    "agent.hcl" = each.value
  }
}

# Let Vault Agents verify the private CA used by the Vault API.
resource "kubernetes_secret_v1" "vault_ca" {
  count = var.use_vault ? 1 : 0

  metadata {
    name      = "vault-ca"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  type = "Opaque"
  data = {
    "ca.pem" = local.infrastructure.vault_ca_certificate_pem
  }
}

# In static mode, store each workload's long-lived certificate and key in a Secret.
resource "kubernetes_secret_v1" "static_identity" {
  for_each = var.use_vault ? {} : local.static_identity_uses

  metadata {
    name      = "static-mtls-identity-${each.key}"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  type = "Opaque"
  data = {
    "tls.crt" = tls_locally_signed_cert.static_identity[each.key].cert_pem
    "tls.key" = tls_private_key.static_identity[each.key].private_key_pem
    "ca.crt"  = tls_self_signed_cert.static[0].cert_pem
  }
}

# Store the separate browser-facing HTTPS certificate and key.
resource "kubernetes_secret_v1" "ui_tls" {
  metadata {
    name      = "ui-tls"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  type = "Opaque"
  data = {
    "tls.crt" = tls_self_signed_cert.ui.cert_pem
    "tls.key" = tls_private_key.ui.private_key_pem
  }
}

# Expose the backend mTLS endpoint only inside the cluster.
resource "kubernetes_service_v1" "backend" {
  metadata {
    name      = "backend"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels
  }

  spec {
    type = "ClusterIP"

    selector = {
      "app.kubernetes.io/name" = "backend"
    }

    port {
      name        = "https"
      port        = 8443
      target_port = 8443
      protocol    = "TCP"
    }
  }
}

# Run the backend and require the frontend's DNS SAN after the mTLS handshake.
resource "kubernetes_deployment_v1" "backend" {
  metadata {
    name      = "backend"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = merge(local.labels, { "app.kubernetes.io/name" = "backend" })
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        "app.kubernetes.io/name" = "backend"
      }
    }

    template {
      metadata {
        labels = merge(local.labels, { "app.kubernetes.io/name" = "backend" })
      }

      spec {
        service_account_name            = kubernetes_service_account_v1.backend.metadata[0].name
        automount_service_account_token = false

        # Restrict the pod and its containers to an unprivileged runtime.
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
          fs_group        = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "backend"
          image             = terraform_data.app_image.output
          image_pull_policy = "Always"

          env {
            name  = "ROLE"
            value = "backend"
          }

          env {
            name  = "EXPECTED_CLIENT_DNS"
            value = local.service_dns.frontend
          }

          port {
            name           = "https"
            container_port = 8443
            protocol       = "TCP"
          }

          volume_mount {
            name       = "certs"
            mount_path = "/certs"
            read_only  = true
          }

          # Health checks use a separate HTTP port from the mTLS endpoint.
          liveness_probe {
            http_get {
              path   = "/healthz"
              port   = 8444
              scheme = "HTTP"
            }
            initial_delay_seconds = 5
            period_seconds        = 10
          }

          readiness_probe {
            http_get {
              path   = "/readyz"
              port   = 8444
              scheme = "HTTP"
            }
            initial_delay_seconds = 3
            period_seconds        = 5
          }

          resources {
            requests = {
              cpu    = "50m"
              memory = "64Mi"
            }
            limits = {
              cpu    = "250m"
              memory = "128Mi"
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            run_as_user                = 10001
            capabilities {
              drop = ["ALL"]
            }
          }

        }

        # Only Vault mode runs an agent to authenticate and render certificates.
        dynamic "container" {
          for_each = var.use_vault ? [1] : []
          content {
            name              = "vault-agent"
            image             = "hashicorp/vault:2.2.2"
            image_pull_policy = "IfNotPresent"
            command           = ["vault"]
            args              = ["agent", "-config=/etc/vault/agent.hcl"]

            volume_mount {
              name       = "agent-config"
              mount_path = "/etc/vault"
              read_only  = true
            }

            volume_mount {
              name       = "vault-ca"
              mount_path = "/etc/vault-ca"
              read_only  = true
            }

            volume_mount {
              name       = "jwt"
              mount_path = "/var/run/secrets/tokens"
              read_only  = true
            }

            volume_mount {
              name       = "certs"
              mount_path = "/vault/certs"
            }

            volume_mount {
              name       = "vault-token"
              mount_path = "/vault/token"
            }

            security_context {
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              run_as_non_root            = true
              run_as_user                = 10001
              capabilities {
                drop = ["ALL"]
              }
            }

            resources {
              requests = {
                cpu    = "25m"
                memory = "48Mi"
              }
              limits = {
                cpu    = "150m"
                memory = "128Mi"
              }
            }
          }

        }

        # Vault-rendered certificates use memory; static mode mounts a Kubernetes Secret.
        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "certs"
            empty_dir {
              medium = "Memory"
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [] : [1]
          content {
            name = "certs"
            secret {
              secret_name  = kubernetes_secret_v1.static_identity["backend"].metadata[0].name
              default_mode = "0440"
            }
          }
        }

        # Vault-only volumes provide configuration, trust, and an in-memory token.
        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "agent-config"
            config_map {
              name = kubernetes_config_map_v1.agent["backend"].metadata[0].name
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "vault-ca"
            secret {
              secret_name = kubernetes_secret_v1.vault_ca[0].metadata[0].name
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "vault-token"
            empty_dir {
              medium = "Memory"
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "jwt"
            projected {
              sources {
                # Vault checks the audience and service-account subject in this token.
                service_account_token {
                  audience           = "vault"
                  expiration_seconds = 3600
                  path               = "vault-jwt"
                }
              }
            }
          }
        }

      }
    }
  }

  depends_on = [
    terraform_data.app_image,
    kubernetes_network_policy_v1.backend_egress,
    kubernetes_network_policy_v1.backend_ingress
  ]
}

# Limit backend mTLS traffic to frontend pods; the node subnet can reach health probes.
resource "kubernetes_network_policy_v1" "backend_ingress" {
  metadata {
    name      = "backend-ingress"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name" = "backend"
      }
    }
    policy_types = ["Ingress"]

    ingress {
      from {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name" = "frontend"
          }
        }
      }
      ports {
        port     = "8443"
        protocol = "TCP"
      }
    }

    ingress {
      from {
        ip_block {
          cidr = "10.20.1.0/24"
        }
      }
      ports {
        port     = "8444"
        protocol = "TCP"
      }
    }
  }
}

# The browser-facing load balancer is restricted to the detected client IP.
resource "kubernetes_service_v1" "frontend" {
  metadata {
    name      = "frontend"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = local.labels

    annotations = {
      "service.beta.kubernetes.io/azure-load-balancer-resource-group" = local.infrastructure.resource_group_name
    }
  }

  spec {
    type                        = "LoadBalancer"
    load_balancer_ip            = local.infrastructure.ui_public_ip
    load_balancer_source_ranges = [local.infrastructure.client_ipv4_cidr]
    external_traffic_policy     = "Local"

    selector = {
      "app.kubernetes.io/name" = "frontend"
    }

    port {
      name        = "https"
      port        = 443
      target_port = 8443
      protocol    = "TCP"
    }
  }

  depends_on = [kubernetes_deployment_v1.frontend]
}

# Run the UI and its mTLS client, using the selected certificate source.
resource "kubernetes_deployment_v1" "frontend" {
  metadata {
    name      = "frontend"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
    labels    = merge(local.labels, { "app.kubernetes.io/name" = "frontend" })
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        "app.kubernetes.io/name" = "frontend"
      }
    }

    template {
      metadata {
        labels = merge(local.labels, { "app.kubernetes.io/name" = "frontend" })
      }

      spec {
        service_account_name            = kubernetes_service_account_v1.frontend.metadata[0].name
        automount_service_account_token = false

        # Apply the same non-root pod baseline as the backend.
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
          fs_group        = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "frontend"
          image             = terraform_data.app_image.output
          image_pull_policy = "Always"

          env {
            name  = "ROLE"
            value = "frontend"
          }

          # The frontend calls the backend by the DNS name in its certificate.
          env {
            name  = "BACKEND_URL"
            value = "https://${local.service_dns.backend}:8443"
          }

          env {
            name  = "USE_VAULT"
            value = tostring(var.use_vault)
          }

          port {
            name           = "https"
            container_port = 8443
            protocol       = "TCP"
          }

          port {
            name           = "health"
            container_port = 8444
            protocol       = "TCP"
          }

          volume_mount {
            name       = "certs"
            mount_path = "/certs"
            read_only  = true
          }

          volume_mount {
            name       = "ui-tls"
            mount_path = "/ui-tls"
            read_only  = true
          }

          liveness_probe {
            http_get {
              path   = "/healthz"
              port   = 8444
              scheme = "HTTP"
            }
            initial_delay_seconds = 5
            period_seconds        = 10
          }

          readiness_probe {
            http_get {
              path   = "/readyz"
              port   = 8444
              scheme = "HTTP"
            }
            initial_delay_seconds = 3
            period_seconds        = 5
          }

          resources {
            requests = {
              cpu    = "50m"
              memory = "64Mi"
            }
            limits = {
              cpu    = "300m"
              memory = "192Mi"
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            run_as_user                = 10001
            capabilities {
              drop = ["ALL"]
            }
          }

        }

        # The frontend uses the same agent and memory-volume pattern as the backend.
        dynamic "container" {
          for_each = var.use_vault ? [1] : []
          content {
            name              = "vault-agent"
            image             = "hashicorp/vault:2.2.2"
            image_pull_policy = "IfNotPresent"
            command           = ["vault"]
            args              = ["agent", "-config=/etc/vault/agent.hcl"]

            volume_mount {
              name       = "agent-config"
              mount_path = "/etc/vault"
              read_only  = true
            }

            volume_mount {
              name       = "vault-ca"
              mount_path = "/etc/vault-ca"
              read_only  = true
            }

            volume_mount {
              name       = "jwt"
              mount_path = "/var/run/secrets/tokens"
              read_only  = true
            }

            volume_mount {
              name       = "certs"
              mount_path = "/vault/certs"
            }

            volume_mount {
              name       = "vault-token"
              mount_path = "/vault/token"
            }

            security_context {
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              run_as_non_root            = true
              run_as_user                = 10001
              capabilities {
                drop = ["ALL"]
              }
            }

            resources {
              requests = {
                cpu    = "25m"
                memory = "48Mi"
              }
              limits = {
                cpu    = "150m"
                memory = "128Mi"
              }
            }
          }

        }

        # Mount either Vault-rendered certificates in memory or the static Secret.
        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "certs"
            empty_dir {
              medium = "Memory"
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [] : [1]
          content {
            name = "certs"
            secret {
              secret_name  = kubernetes_secret_v1.static_identity["frontend"].metadata[0].name
              default_mode = "0440"
            }
          }
        }

        # Browser HTTPS uses its own certificate, independent of workload mTLS.
        volume {
          name = "ui-tls"
          secret {
            secret_name  = kubernetes_secret_v1.ui_tls.metadata[0].name
            default_mode = "0440"
          }
        }

        # Provide the frontend agent with its own configuration and projected JWT.
        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "agent-config"
            config_map {
              name = kubernetes_config_map_v1.agent["frontend"].metadata[0].name
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "vault-ca"
            secret {
              secret_name = kubernetes_secret_v1.vault_ca[0].metadata[0].name
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "vault-token"
            empty_dir {
              medium = "Memory"
            }
          }
        }

        dynamic "volume" {
          for_each = var.use_vault ? [1] : []
          content {
            name = "jwt"
            projected {
              sources {
                service_account_token {
                  audience           = "vault"
                  expiration_seconds = 3600
                  path               = "vault-jwt"
                }
              }
            }
          }
        }

      }
    }
  }

  depends_on = [
    terraform_data.app_image,
    kubernetes_network_policy_v1.frontend
  ]
}

# Permit DNS and backend traffic, plus Vault access only in Vault mode.
resource "kubernetes_network_policy_v1" "frontend" {
  metadata {
    name      = "frontend-egress"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name" = "frontend"
      }
    }
    policy_types = ["Egress"]

    egress {
      to {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name" = "backend"
          }
        }
      }
      ports {
        port     = "8443"
        protocol = "TCP"
      }
    }

    egress {
      to {
        namespace_selector {}
      }
      ports {
        port     = "53"
        protocol = "UDP"
      }
      ports {
        port     = "53"
        protocol = "TCP"
      }
    }

    dynamic "egress" {
      for_each = var.use_vault ? [1] : []
      content {
        to {
          ip_block {
            cidr = "10.20.0.0/16"
          }
        }
        ports {
          port     = "8200"
          protocol = "TCP"
        }
      }
    }
  }
}

# Allow backend DNS queries and, in Vault mode, access to the Vault API.
resource "kubernetes_network_policy_v1" "backend_egress" {
  metadata {
    name      = "backend-egress"
    namespace = kubernetes_namespace_v1.demo.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name" = "backend"
      }
    }
    policy_types = ["Egress"]

    egress {
      to {
        namespace_selector {}
      }
      ports {
        port     = "53"
        protocol = "UDP"
      }
      ports {
        port     = "53"
        protocol = "TCP"
      }
    }

    dynamic "egress" {
      for_each = var.use_vault ? [1] : []
      content {
        to {
          ip_block {
            cidr = "10.20.0.0/16"
          }
        }
        ports {
          port     = "8200"
          protocol = "TCP"
        }
      }
    }
  }
}
