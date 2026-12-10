output "api_url" {
  value       = "${aws_apigatewayv2_api.intake.api_endpoint}/intake"
  description = "POST /intake endpoint."
}

output "intake_table" {
  value       = aws_dynamodb_table.intake.name
  description = "DynamoDB table holding patient submissions."
}

output "uploads_bucket" {
  value       = aws_s3_bucket.uploads.id
  description = "S3 bucket where intake attachments land."
}

output "lambda_function_name" {
  value = aws_lambda_function.intake.function_name
}

output "vpc_id" {
  value = aws_vpc.main.id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "evidence_vault_bucket" {
  value       = var.evidence_vault_bucket
  description = "Existing S3 bucket used for GRC evidence."
}

output "cloudtrail_arn" {
  value       = aws_cloudtrail.management.arn
  description = "Multi-region CloudTrail management event trail."
}

output "cloudtrail_bucket" {
  value       = aws_s3_bucket.cloudtrail.id
  description = "Dedicated bucket receiving CloudTrail management event logs."
}

output "kms_key_arn" {
  value       = aws_kms_key.phi.arn
  description = "Customer-managed KMS key protecting PHI in DynamoDB and S3."
}

output "evidence_kms_key_arn" {
  value       = aws_kms_key.evidence.arn
  description = "Customer-managed KMS key encrypting new objects in the evidence vault."
}

output "security_alerts_topic_arn" {
  value       = aws_sns_topic.security_alerts.arn
  description = "Encrypted SNS topic receiving EventBridge detection alerts."
}

output "evidence_collector_role_arn" {
  value       = aws_iam_role.evidence_collector.arn
  description = "Role assumed by the scheduled continuous-evidence workflow."
}
