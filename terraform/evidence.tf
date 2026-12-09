data "aws_caller_identity" "current" {}

# Reference the existing evidence vault. Do not recreate or replace it.
locals {
  evidence_vault_name = var.evidence_vault_bucket
  cloudtrail_name     = "${local.name_prefix}-management-trail"
  evidence_vault_arn  = "arn:aws:s3:::${local.evidence_vault_name}"
  cloudtrail_arn      = "arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${local.cloudtrail_name}"
}

# Preserve existing bucket deletion protection and authorize CloudTrail.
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
    sid    = "AllowCloudTrailBucketAclCheck"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions   = ["s3:GetBucketAcl"]
    resources = [local.evidence_vault_arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }
  }

  statement {
    sid    = "AllowCloudTrailLogDelivery"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions = ["s3:PutObject"]

    resources = [
      "${local.evidence_vault_arn}/cloudtrail/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
    ]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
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

# This manages the existing bucket's policy. The existing deletion
# protection is retained alongside CloudTrail delivery permissions.
resource "aws_s3_bucket_policy" "evidence_vault" {
  bucket = local.evidence_vault_name
  policy = data.aws_iam_policy_document.evidence_vault.json
}

resource "aws_cloudtrail" "management" {
  name                          = local.cloudtrail_name
  s3_bucket_name                = local.evidence_vault_name
  s3_key_prefix                 = "cloudtrail"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  tags = {
    Name      = local.cloudtrail_name
    Purpose   = "AWS management event auditing"
    Framework = "HIPAA"
  }

  depends_on = [
    aws_s3_bucket_policy.evidence_vault
  ]
}
