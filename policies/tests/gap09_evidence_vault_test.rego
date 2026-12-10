package compliance.hipaa.gap09_test

import rego.v1

compliant_policy := json.marshal({"Statement": [
	{
		"Sid": "DenyBucketDeletion",
		"Effect": "Deny",
		"Action": "s3:DeleteBucket",
	},
	{
		"Sid": "DenyInsecureTransport",
		"Effect": "Deny",
		"Action": "s3:*",
		"Condition": {"Bool": {"aws:SecureTransport": "false"}},
	},
]})

vault_policy(policy) := {
	"type": "aws_s3_bucket_policy",
	"name": "evidence_vault",
	"change": {"after": {"policy": policy}},
}

object_lock(mode, days) := {
	"type": "aws_s3_bucket_object_lock_configuration",
	"name": "evidence_vault",
	"change": {"after": {"rule": [{"default_retention": [{"mode": mode, "days": days}]}]}},
}

vault_violations(changes) := result if {
	result := data.compliance.hipaa.gap09.deny with input as {"resource_changes": changes}
}

test_detects_missing_vault_controls if {
	result := vault_violations([vault_policy("{\"Statement\": []}")])
	count(result) == 3
}

test_accepts_compliant_vault if {
	count(vault_violations([vault_policy(compliant_policy), object_lock("GOVERNANCE", 365)])) == 0
}

test_accepts_compliance_mode_six_years if {
	count(vault_violations([vault_policy(compliant_policy), object_lock("COMPLIANCE", 2190)])) == 0
}

test_accepts_retention_in_years if {
	lock := {
		"type": "aws_s3_bucket_object_lock_configuration",
		"name": "evidence_vault",
		"change": {"after": {"rule": [{"default_retention": [{"mode": "GOVERNANCE", "years": 6}]}]}},
	}
	count(vault_violations([vault_policy(compliant_policy), lock])) == 0
}

test_rejects_one_day_retention if {
	result := vault_violations([vault_policy(compliant_policy), object_lock("GOVERNANCE", 1)])
	count(result) == 1
	some m in result
	contains(m, "164.316(b)(2)(i)")
}

test_rejects_missing_object_lock_config if {
	result := vault_violations([vault_policy(compliant_policy)])
	count(result) == 1
}

test_accepts_array_values if {
	policy := json.marshal({"Statement": [{
		"Effect": "Deny",
		"Action": ["s3:*"],
		"Condition": {"Bool": {"aws:SecureTransport": ["false"]}},
	}]})
	count(vault_violations([vault_policy(policy), object_lock("GOVERNANCE", 365)])) == 0
}
