variable "aws_region" {
  type        = string
  description = "AWS region for the starter."
  default     = "us-east-1"
}

variable "evidence_vault_bucket" {
  description = "Name of the pre-existing S3 evidence vault."
  type        = string
  default     = "cgep-lab-grc-evidence-vault-b0851804"
}

variable "evidence_retention_days" {
  description = "Default Object Lock retention, in days, for objects written to the evidence vault."
  type        = number
  default     = 365

  validation {
    condition     = var.evidence_retention_days >= 365
    error_message = "Evidence retention must be at least 365 days."
  }
}

variable "alert_email" {
  description = "Email address subscribed to security alerts. Empty disables the subscription."
  type        = string
  default     = ""
  sensitive   = true
}

variable "github_oidc_subject_main" {
  description = "GitHub OIDC subject claim for workflows on this repo's main branch (custom subject format with immutable IDs)."
  type        = string
  default     = "repo:WilliamAsare@24511043/cgep-healthcare-capstone@1488014934:ref:refs/heads/main"
}
