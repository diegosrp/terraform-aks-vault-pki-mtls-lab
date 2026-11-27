# Select Vault-issued short-lived certificates or the static-certificate comparison mode.
variable "use_vault" {
  description = "Use Vault PKI short-lived workload certificates when true; use the local static-certificate demo when false."
  type        = bool
  default     = true
}
