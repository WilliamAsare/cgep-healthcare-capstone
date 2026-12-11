package compliance.runtime_test

import rego.v1

good := data.fixtures.compliant

denies(state) := result if {
	result := data.compliance.runtime.deny with input as state
}

failed_checks(state) := {r.check |
	some r in data.compliance.runtime.results with input as state
	r.passed == false
}

drift(patch) := object.union(good, patch)

test_compliant_account_passes_every_check if {
	count(denies(good)) == 0
	count(failed_checks(good)) == 0
}

test_every_check_maps_to_a_hipaa_control if {
	every _, meta in data.compliance.runtime.catalog {
		startswith(meta[0], "GAP-")
		count(meta[1]) > 0
	}
}

test_empty_state_fails_every_check if {
	count(denies({})) == count(data.compliance.runtime.catalog)
}

test_stopped_trail_is_caught if {
	failed_checks(drift({"trail": {"status": {"IsLogging": false}}})) == {"trail_logging"}
}

test_uploads_back_on_sse_s3_is_caught if {
	state := drift({"uploads_bucket": {"encryption": {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}}})
	failed_checks(state) == {"uploads_kms"}
}

test_disabled_pitr_is_caught if {
	state := drift({"dynamodb": {"backups": {"PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}}}})
	failed_checks(state) == {"dynamodb_pitr"}
}

test_one_day_vault_retention_is_caught if {
	state := drift({"vault": {"object_lock": {"ObjectLockConfiguration": {"Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}}}}})
	failed_checks(state) == {"vault_retention"}
}

test_disabled_detection_rule_is_caught if {
	rules := [object.union(d, {"state": "DISABLED"}) | some d in good.detections]
	failed_checks(drift({"detections": rules})) == {"detections_active"}
}

test_lambda_moved_out_of_vpc_is_caught if {
	failed_checks(drift({"lambda": {"VpcConfig": {"SubnetIds": []}}})) == {"lambda_in_vpc"}
}

test_key_rotation_off_is_caught if {
	failed_checks(drift({"key_rotation": {"audit": {"KeyRotationEnabled": false}}})) == {"keys_rotating"}
}

test_loosened_throttling_is_caught if {
	failed_checks(drift({"api_stage": {"DefaultRouteSettings": {"ThrottlingRateLimit": 5000}}})) == {"api_throttling"}
}

test_deny_message_cites_control if {
	some m in denies(drift({"trail": {"status": {"IsLogging": false}}}))
	contains(m, "[HIPAA 164.312(b)]")
}

test_alarm_with_actions_disabled_is_caught if {
	alarms := [object.union(a, {"ActionsEnabled": false}) | some a in good.alarms]
	failed_checks(drift({"alarms": alarms})) == {"alarms_routed"}
}

test_deleted_dlq_alarm_is_caught if {
	alarms := [a | some a in good.alarms; a.MetricName != "ApproximateNumberOfMessagesVisible"]
	failed_checks(drift({"alarms": alarms})) == {"alarms_routed"}
}
