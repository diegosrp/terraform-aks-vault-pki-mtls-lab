# Expose the small set of values operators may customize for the lab deployment.
variable "location" {
  description = "Azure region for the lab resources."
  type        = string
  default     = "australiaeast"
}

variable "name_prefix" {
  description = "Short lowercase prefix for resource names."
  type        = string
  default     = "vault-aks-mtls"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,16}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must contain 3-18 lowercase letters, digits, or interior hyphens."
  }
}

variable "tags" {
  description = "Additional tags applied to taggable resources."
  type        = map(string)
  default     = {}
}
