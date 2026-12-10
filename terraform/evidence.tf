data "aws_caller_identity" "current" {}

######################################################################
# Evidence vault
#
# The vault is the Object Lock bucket built in Lab 2.5 (versioned,
# GOVERNANCE-mode default retention, encrypted, public access blocked).
# Object Lock can only be enabled at bucket creation, so the bucket is
# referenced here instead of recreated. Terraform manages its bucket
# policy and its default retention; the pipeline also checks retention on
# every uploaded object and records the vault config in the bundle.
######################################################################

locals {
  evidence_vault_name = var.evidence_vault_bucket
  evidence_vault_arn  = "arn:aws:s3:::${local.evidence_vault_name}"
}

data "aws_iam_policy_document" "evidence_vault" {
  statement {
    sid    = "DenyBucketDeletion"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions   = ["s3:DeleteBucket"]
    resources = [local.evidence_vault_arn]

    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions = ["s3:*"]

    resources = [
      local.evidence_vault_arn,
      "${local.evidence_vault_arn}/*"
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "evidence_vault" {
  bucket = local.evidence_vault_name
  policy = data.aws_iam_policy_document.evidence_vault.json
}

# Default retention for every new evidence object. GOVERNANCE so an admin
# with s3:BypassGovernanceRetention can still clean up the sandbox; 365 days
# so evidence outlives any assessment window. Production target: COMPLIANCE
# mode, 2190 days (HIPAA 164.316(b)(2)(i)), in a separate evidence account.
resource "aws_s3_bucket_object_lock_configuration" "evidence_vault" {
  bucket = local.evidence_vault_name

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.evidence_retention_days
    }
  }
}

# New evidence objects are encrypted with the evidence CMK (SSE-KMS).
# Objects written before this change keep their original SSE-S3 encryption.
resource "aws_s3_bucket_server_side_encryption_configuration" "evidence_vault" {
  bucket = local.evidence_vault_name

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }

    bucket_key_enabled = true
  }
}
