######################################################################
# Continuous monitoring and detection
#
# EventBridge receives every CloudTrail management event in the region.
# The rules in ../detections/data.json match high-risk changes to the
# PHI, audit and evidence controls and route them to an encrypted SNS
# topic. The same JSON file is unit-tested against sample CloudTrail
# events in policies/tests/detections_test.rego, so what is tested is
# exactly what is deployed.
######################################################################

locals {
  detections = jsondecode(file("${path.module}/../detections/data.json")).detections.rules
}

resource "aws_sns_topic" "security_alerts" {
  name              = "acme-health-security-alerts"
  kms_master_key_id = aws_kms_key.audit.arn

  tags = {
    Name      = "acme-health-security-alerts"
    Purpose   = "Security detection alerts"
    Framework = "HIPAA"
  }
}

data "aws_iam_policy_document" "security_alerts" {
  statement {
    sid       = "AllowEventBridgeRulesInThisAccount"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]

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

# Separate statement so CloudWatch alarms in this account (alarms.tf) can
# publish too; scoped to alarm ARNs with this stack's name prefix.
data "aws_iam_policy_document" "security_alerts_with_alarms" {
  source_policy_documents = [data.aws_iam_policy_document.security_alerts.json]

  statement {
    sid       = "AllowCloudWatchAlarmsInThisAccount"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudwatch:${var.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:acme-health-*"]
    }
  }
}

resource "aws_sns_topic_policy" "security_alerts" {
  arn    = aws_sns_topic.security_alerts.arn
  policy = data.aws_iam_policy_document.security_alerts_with_alarms.json
}

resource "aws_sns_topic_subscription" "security_alerts_email" {
  count     = nonsensitive(var.alert_email != "") ? 1 : 0
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_event_rule" "detection" {
  for_each = local.detections

  name          = "acme-health-${replace(each.key, "_", "-")}"
  description   = "${each.value.description} (HIPAA ${join(", ", each.value.hipaa)})"
  event_pattern = jsonencode(each.value.pattern)
  state         = "ENABLED"

  tags = {
    Detection = each.key
    Framework = "HIPAA"
  }
}

resource "aws_cloudwatch_event_target" "detection_to_sns" {
  for_each = local.detections

  rule      = aws_cloudwatch_event_rule.detection[each.key].name
  target_id = "security-alerts"
  arn       = aws_sns_topic.security_alerts.arn
}

######################################################################
# VPC flow logs for the starter VPC (network activity around the PHI
# Lambda), encrypted with the audit key.
######################################################################

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/${local.name_prefix}-flow-logs-${local.suffix}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.audit.arn
}

data "aws_iam_policy_document" "flow_logs_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "vpc_flow_logs" {
  name               = "acme-health-vpc-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_assume.json
}

data "aws_iam_policy_document" "flow_logs_write" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    resources = ["${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*"]
  }
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name   = "write-vpc-flow-logs"
  role   = aws_iam_role.vpc_flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs_write.json
}

resource "aws_flow_log" "vpc" {
  vpc_id          = aws_vpc.main.id
  traffic_type    = "ALL"
  log_destination = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn    = aws_iam_role.vpc_flow_logs.arn

  depends_on = [aws_iam_role_policy.vpc_flow_logs]
}

######################################################################
# Evidence collector: a read-only role for the scheduled
# continuous-evidence workflow. It can describe the deployed controls
# and write signed snapshots under snapshots/ in the evidence vault,
# nothing else. Trusted only for this repo's main branch.
######################################################################

data "aws_iam_policy_document" "collector_assume" {
  #checkov:skip=CKV_AWS_358:sub is pinned to this repo's main branch; the repo uses GitHub's immutable-ID subject format (owner@id/repo@id), which the check's pattern does not parse
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [var.github_oidc_subject_main]
    }
  }
}

resource "aws_iam_role" "evidence_collector" {
  name               = "acme-health-evidence-collector"
  assume_role_policy = data.aws_iam_policy_document.collector_assume.json
}

data "aws_iam_policy_document" "collector_permissions" {
  #checkov:skip=CKV_AWS_356:Describe/List calls below do not support resource-level scoping
  statement {
    sid    = "DescribeDeployedControls"
    effect = "Allow"
    actions = [
      "s3:ListAllMyBuckets",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketVersioning",
      "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketObjectLockConfiguration",
      "dynamodb:ListTables",
      "dynamodb:DescribeTable",
      "dynamodb:DescribeContinuousBackups",
      "lambda:ListFunctions",
      "lambda:GetFunctionConfiguration",
      "apigateway:GET",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetEventSelectors",
      "kms:ListAliases",
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "events:DescribeRule",
      "events:ListTargetsByRule",
      "sns:GetTopicAttributes",
      "ec2:DescribeFlowLogs",
      "cloudwatch:DescribeAlarms",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ListPreviousSnapshots"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [local.evidence_vault_arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["snapshots/*"]
    }
  }

  statement {
    sid       = "WriteSnapshotsToEvidenceVault"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${local.evidence_vault_arn}/snapshots/*"]
  }

  statement {
    sid       = "EncryptSnapshotsWithEvidenceKey"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.evidence.arn]
  }
}

resource "aws_iam_role_policy" "evidence_collector" {
  name   = "collect-control-state"
  role   = aws_iam_role.evidence_collector.id
  policy = data.aws_iam_policy_document.collector_permissions.json
}
