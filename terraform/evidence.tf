data "aws_caller_identity" "current" {}

######################################################################
# Evidence vault
#
# The vault is the Object Lock bucket built in Lab 2.5 (versioned,
# GOVERNANCE-mode default retention, encrypted, public access blocked).
# Object Lock can only be enabled at bucket creation, so the bucket is
# referenced here instead of recreated. Terraform manages its bucket
# policy; the pipeline checks Object Lock and per-object retention on
# every run and records the result in the evidence bundle.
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
