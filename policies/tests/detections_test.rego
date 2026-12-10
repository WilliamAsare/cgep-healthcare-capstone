package compliance.detections_test

# Unit tests for the deployed detection logic. data.detections.rules is
# loaded from detections/data.json, the same file Terraform deploys.
# Run with: opa test policies/ detections/

import data.compliance.lib.eventbridge.matches
import rego.v1

rules := data.detections.rules

api_call(source, name, params) := {
	"source": source,
	"detail-type": "AWS API Call via CloudTrail",
	"detail": {
		"eventSource": concat("", [trim_prefix(source, "aws."), ".amazonaws.com"]),
		"eventName": name,
		"userIdentity": {"type": "AssumedRole"},
		"requestParameters": params,
	},
}

matching_rules(event) := {name | some name, r in rules; matches(r.pattern, event)}

test_every_rule_documents_hipaa_controls if {
	every _, r in rules {
		count(r.hipaa) > 0
		count(r.description) > 0
	}
}

# --- audit logging
test_stop_logging_is_detected if {
	matching_rules(api_call("aws.cloudtrail", "StopLogging", {"name": "acme-health-intake-management-trail"})) == {"audit_logging_tampering"}
}

test_reading_trail_status_is_not_detected if {
	count(matching_rules(api_call("aws.cloudtrail", "GetTrailStatus", {}))) == 0
}

# --- keys
test_key_deletion_is_detected if {
	matching_rules(api_call("aws.kms", "ScheduleKeyDeletion", {"keyId": "alias/acme-health-phi"})) == {"key_tampering"}
}

test_normal_key_use_is_not_detected if {
	count(matching_rules(api_call("aws.kms", "GenerateDataKey", {"keyId": "alias/acme-health-phi"}))) == 0
}

# --- PHI, audit and evidence buckets
test_removing_uploads_encryption_is_detected if {
	e := api_call("aws.s3", "DeleteBucketEncryption", {"bucketName": "acme-health-intake-uploads-1a2b3c4d"})
	matching_rules(e) == {"phi_storage_protection_change"}
}

test_vault_policy_change_is_detected if {
	e := api_call("aws.s3", "PutBucketPolicy", {"bucketName": "cgep-lab-grc-evidence-vault-b0851804"})
	matching_rules(e) == {"phi_storage_protection_change"}
}

test_unrelated_bucket_is_ignored if {
	e := api_call("aws.s3", "DeleteBucketEncryption", {"bucketName": "someone-elses-bucket"})
	count(matching_rules(e)) == 0
}

test_reading_bucket_config_is_ignored if {
	e := api_call("aws.s3", "GetBucketEncryption", {"bucketName": "acme-health-intake-uploads-1a2b3c4d"})
	count(matching_rules(e)) == 0
}

# --- PHI database
test_disabling_pitr_is_detected if {
	e := api_call("aws.dynamodb", "UpdateContinuousBackups", {"tableName": "acme-health-intake-submissions-1a2b3c4d"})
	matching_rules(e) == {"phi_database_protection_change"}
}

test_other_tables_are_ignored if {
	e := api_call("aws.dynamodb", "UpdateContinuousBackups", {"tableName": "unrelated-table"})
	count(matching_rules(e)) == 0
}

# --- root user
test_root_console_sign_in_is_detected if {
	e := {
		"source": "aws.signin",
		"detail-type": "AWS Console Sign In via CloudTrail",
		"detail": {"eventName": "ConsoleLogin", "userIdentity": {"type": "Root"}},
	}
	matching_rules(e) == {"root_account_activity"}
}

test_iam_user_sign_in_is_not_detected if {
	e := {
		"source": "aws.signin",
		"detail-type": "AWS Console Sign In via CloudTrail",
		"detail": {"eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser"}},
	}
	count(matching_rules(e)) == 0
}

test_root_deleting_a_key_trips_two_rules if {
	e := object.union(
		api_call("aws.kms", "ScheduleKeyDeletion", {"keyId": "alias/acme-health-evidence"}),
		{"detail": {"userIdentity": {"type": "Root"}}},
	)
	matching_rules(e) == {"key_tampering", "root_account_activity"}
}
