######################################################################
# Customer-managed keys
#   phi      - PHI at rest (DynamoDB, uploads bucket, Lambda env vars)
#   evidence - the GRC evidence vault
#   audit    - CloudTrail logs, CloudWatch log groups, the alert topic
# Every key policy keeps the account root statement, so IAM policies in
# this account continue to govern who can use the key.
######################################################################

data "aws_iam_policy_document" "key_root_admin" {
  # In a key policy, "*" means this key only; the root statement delegates
  # control to IAM policies in this account (AWS default key policy pattern).
  #checkov:skip=CKV_AWS_109:Key policy resource "*" is scoped to the key itself
  #checkov:skip=CKV_AWS_111:Key policy resource "*" is scoped to the key itself
  #checkov:skip=CKV_AWS_356:Key policy resource "*" is scoped to the key itself
  statement {
    sid       = "EnableAccountRootAndIamPolicies"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "phi" {
  description             = "Customer-managed KMS key for Acme Health PHI"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.key_root_admin.json

  tags = {
    Name      = "acme-health-phi-key"
    Purpose   = "PHI encryption"
    Framework = "HIPAA"
  }
}

resource "aws_kms_alias" "phi" {
  name          = "alias/acme-health-phi"
  target_key_id = aws_kms_key.phi.key_id
}

# Separate CMK for the evidence vault. Evidence is not PHI, and keeping the
# keys apart means a change to the PHI key policy cannot touch the audit
# trail. Deleting this key would make every locked evidence object
# unreadable, so it gets the maximum deletion window. (prevent_destroy was
# removed when the capstone was decommissioned; see teardown.yml.)
resource "aws_kms_key" "evidence" {
  description             = "Customer-managed KMS key for the GRC evidence vault"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.key_root_admin.json

  tags = {
    Name      = "acme-health-evidence-key"
    Purpose   = "Evidence vault encryption"
    Framework = "HIPAA"
  }
}

resource "aws_kms_alias" "evidence" {
  name          = "alias/acme-health-evidence"
  target_key_id = aws_kms_key.evidence.key_id
}

# Audit key: AWS services that write audit data need explicit grants in
# the key policy, scoped by encryption context or source ARN.
data "aws_iam_policy_document" "audit_key" {
  #checkov:skip=CKV_AWS_356:Key policy resource "*" is scoped to the key itself
  source_policy_documents = [data.aws_iam_policy_document.key_root_admin.json]

  statement {
    sid       = "AllowCloudTrailToEncryptLogs"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }

    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:aws:cloudtrail:*:${data.aws_caller_identity.current.account_id}:trail/*"]
    }
  }

  statement {
    sid       = "AllowCloudTrailToDescribeKey"
    effect    = "Allow"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }

  statement {
    sid    = "AllowCloudWatchLogsInThisAccount"
    effect = "Allow"
    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${var.aws_region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:*"]
    }
  }

  statement {
    sid       = "AllowCloudWatchAlarmsToPublishEncryptedAlerts"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid       = "AllowEventBridgeToPublishEncryptedAlerts"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_kms_key" "audit" {
  description             = "Customer-managed KMS key for CloudTrail logs, CloudWatch log groups and security alerts"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.audit_key.json

  tags = {
    Name      = "acme-health-audit-key"
    Purpose   = "Audit log and alert encryption"
    Framework = "HIPAA"
  }
}

resource "aws_kms_alias" "audit" {
  name          = "alias/acme-health-audit"
  target_key_id = aws_kms_key.audit.key_id
}
