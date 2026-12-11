# METADATA
# title: Runtime control verification (deployed AWS state)
# description: >
#   Evaluates the JSON produced by runtime/collect-control-state.sh: the
#   live configuration of the deployed controls, read back from AWS after
#   every apply and on a daily schedule. Plan-time policies prove the code
#   is right; these prove the account still matches it. A missing value
#   (resource gone, or the API call denied) fails the check.
# custom:
#   framework: HIPAA Security Rule
package compliance.runtime

import rego.v1

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

sse_kms(enc) if {
	some rule in enc.ServerSideEncryptionConfiguration.Rules
	rule.ApplyServerSideEncryptionByDefault.SSEAlgorithm == "aws:kms"
	count(object.get(rule.ApplyServerSideEncryptionByDefault, "KMSMasterKeyID", "")) > 0
}

# ---- individual checks (each defaults to false: absent data is a failure)

default uploads_kms := false

uploads_kms if sse_kms(input.uploads_bucket.encryption)

default uploads_tls := false

uploads_tls if {
	some s in as_list(input.uploads_bucket.policy.Statement)
	s.Effect == "Deny"
	"s3:*" in as_list(s.Action)
	"false" in as_list(s.Condition.Bool["aws:SecureTransport"])
}

default uploads_versioning := false

uploads_versioning if input.uploads_bucket.versioning.Status == "Enabled"

default uploads_public_access_blocked := false

uploads_public_access_blocked if {
	pab := input.uploads_bucket.public_access_block.PublicAccessBlockConfiguration
	pab.BlockPublicAcls
	pab.BlockPublicPolicy
	pab.IgnorePublicAcls
	pab.RestrictPublicBuckets
}

default dynamodb_kms := false

dynamodb_kms if {
	sse := input.dynamodb.table.SSEDescription
	sse.Status == "ENABLED"
	sse.SSEType == "KMS"
}

default dynamodb_pitr := false

dynamodb_pitr if input.dynamodb.backups.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus == "ENABLED"

default lambda_in_vpc := false

lambda_in_vpc if count(input.lambda.VpcConfig.SubnetIds) > 0

default lambda_tracing := false

lambda_tracing if input.lambda.TracingConfig.Mode == "Active"

default lambda_dlq := false

lambda_dlq if count(input.lambda.DeadLetterConfig.TargetArn) > 0

default lambda_env_kms := false

lambda_env_kms if count(input.lambda.KMSKeyArn) > 0

default api_access_logging := false

api_access_logging if count(input.api_stage.AccessLogSettings.DestinationArn) > 0

default api_throttling := false

api_throttling if {
	r := input.api_stage.DefaultRouteSettings
	r.ThrottlingRateLimit > 0
	r.ThrottlingRateLimit <= 50
	r.ThrottlingBurstLimit > 0
}

default trail_logging := false

trail_logging if {
	input.trail.status.IsLogging == true
	input.trail.config.IsMultiRegionTrail == true
}

default trail_integrity := false

trail_integrity if {
	input.trail.config.LogFileValidationEnabled == true
	count(input.trail.config.KmsKeyId) > 0
}

default trail_bucket_kms := false

trail_bucket_kms if sse_kms(input.cloudtrail_bucket.encryption)

default keys_rotating := false

keys_rotating if {
	input.key_rotation.phi.KeyRotationEnabled == true
	input.key_rotation.evidence.KeyRotationEnabled == true
	input.key_rotation.audit.KeyRotationEnabled == true
}

default vault_kms := false

vault_kms if sse_kms(input.vault.encryption)

default vault_retention := false

retention_days(dr) := dr.Days if dr.Days > 0

retention_days(dr) := dr.Years * 365 if object.get(dr, "Years", 0) > 0

vault_retention if {
	dr := input.vault.object_lock.ObjectLockConfiguration.Rule.DefaultRetention
	dr.Mode in {"GOVERNANCE", "COMPLIANCE"}
	retention_days(dr) >= 365
}

default detections_active := false

detections_active if {
	count(input.detections) > 0
	every d in input.detections {
		d.state == "ENABLED"
		some arn in d.target_arns
		endswith(arn, ":acme-health-security-alerts")
	}
}

default alert_topic_encrypted := false

alert_topic_encrypted if count(input.alert_topic.KmsMasterKeyId) > 0

default flow_logs_active := false

flow_logs_active if {
	some f in input.flow_logs
	f.FlowLogStatus == "ACTIVE"
	f.TrafficType == "ALL"
}

default alarms_routed := false

required_alarm_metrics := {"AWS/SQS:ApproximateNumberOfMessagesVisible", "AWS/Lambda:Errors", "AWS/ApiGateway:4xx"}

routed_alarm_metrics contains sprintf("%s:%s", [a.Namespace, a.MetricName]) if {
	some a in input.alarms
	a.ActionsEnabled == true
	some arn in a.AlarmActions
	endswith(arn, ":acme-health-security-alerts")
}

alarms_routed if count(required_alarm_metrics - routed_alarm_metrics) == 0

# ---- catalog: check -> gap, HIPAA control, what it verifies

catalog := {
	"uploads_kms": ["GAP-01", "164.312(a)(2)(iv)", "uploads bucket default encryption is SSE-KMS"],
	"dynamodb_kms": ["GAP-02", "164.312(a)(2)(iv)", "DynamoDB table encrypted with a customer-managed KMS key"],
	"uploads_tls": ["GAP-03", "164.312(e)(1)", "uploads bucket policy denies non-TLS requests"],
	"uploads_versioning": ["GAP-04", "164.308(a)(7)", "uploads bucket versioning is Enabled"],
	"dynamodb_pitr": ["GAP-04", "164.308(a)(7)", "DynamoDB point-in-time recovery is ENABLED"],
	"lambda_in_vpc": ["GAP-05", "164.312(e)(1)", "intake Lambda is attached to VPC subnets"],
	"lambda_tracing": ["GAP-06", "164.308(a)(1)(ii)(D)", "intake Lambda X-Ray tracing is Active"],
	"lambda_dlq": ["GAP-06", "164.308(a)(7)", "intake Lambda has a dead-letter queue"],
	"api_throttling": ["GAP-06", "164.308(a)(1)(ii)(D)", "API stage throttles at or below 50 rps"],
	"lambda_env_kms": ["GAP-07", "164.312(a)(2)(iv)", "Lambda environment encrypted with a customer-managed key"],
	"api_access_logging": ["GAP-08", "164.312(b)", "API stage writes access logs"],
	"uploads_public_access_blocked": ["GAP-09", "164.312(a)(1)", "uploads bucket blocks all public access"],
	"vault_kms": ["GAP-09", "164.312(c)(1)", "evidence vault default encryption is SSE-KMS"],
	"vault_retention": ["GAP-09", "164.316(b)(2)(i)", "evidence vault default retention >= 365 days"],
	"trail_logging": ["GAP-10", "164.312(b)", "CloudTrail is logging, multi-region"],
	"trail_integrity": ["GAP-10", "164.312(c)(2)", "CloudTrail log validation on and logs KMS-encrypted"],
	"trail_bucket_kms": ["GAP-10", "164.312(b)", "CloudTrail bucket default encryption is SSE-KMS"],
	"keys_rotating": ["GAP-01", "164.312(a)(2)(iv)", "PHI, evidence and audit keys have rotation enabled"],
	"detections_active": ["GAP-11", "164.308(a)(1)(ii)(D)", "every detection rule is ENABLED and targets the alert topic"],
	"alert_topic_encrypted": ["GAP-11", "164.308(a)(6)(ii)", "alert topic encrypted with a customer-managed key"],
	"flow_logs_active": ["GAP-11", "164.312(b)", "VPC flow logs ACTIVE for all traffic"],
	"alarms_routed": ["GAP-11", "164.308(a)(6)(ii)", "DLQ, Lambda error and API 4xx alarms are enabled and notify the alert topic"],
}

checks := {
	"uploads_kms": uploads_kms,
	"dynamodb_kms": dynamodb_kms,
	"uploads_tls": uploads_tls,
	"uploads_versioning": uploads_versioning,
	"dynamodb_pitr": dynamodb_pitr,
	"lambda_in_vpc": lambda_in_vpc,
	"lambda_tracing": lambda_tracing,
	"lambda_dlq": lambda_dlq,
	"api_throttling": api_throttling,
	"lambda_env_kms": lambda_env_kms,
	"api_access_logging": api_access_logging,
	"uploads_public_access_blocked": uploads_public_access_blocked,
	"vault_kms": vault_kms,
	"vault_retention": vault_retention,
	"trail_logging": trail_logging,
	"trail_integrity": trail_integrity,
	"trail_bucket_kms": trail_bucket_kms,
	"keys_rotating": keys_rotating,
	"detections_active": detections_active,
	"alert_topic_encrypted": alert_topic_encrypted,
	"flow_logs_active": flow_logs_active,
	"alarms_routed": alarms_routed,
}

# Machine-readable result per check, stored in the evidence bundle.
results := [{"check": id, "gap": meta[0], "hipaa": meta[1], "verifies": meta[2], "passed": checks[id]} |
	some id, meta in catalog
]

deny contains msg if {
	some id, meta in catalog
	checks[id] == false
	msg := sprintf("RUNTIME %s [HIPAA %s]: deployed state fails: %s (%s).", [meta[0], meta[1], meta[2], id])
}
