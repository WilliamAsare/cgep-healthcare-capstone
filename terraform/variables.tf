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
