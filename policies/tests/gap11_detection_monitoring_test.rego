package compliance.hipaa.gap11_test

import rego.v1

compliant := data.fixtures.capstone_fresh

denies(plan) := result if {
	result := data.compliance.hipaa.gap11.deny with input as plan
}

without_type(plan, t) := object.union(plan, {"resource_changes": [r | some r in plan.resource_changes; r.type != t]})

test_compliant_monitoring_passes if {
	count(denies(compliant)) == 0
}

test_missing_flow_logs_is_denied if {
	result := denies(without_type(compliant, "aws_flow_log"))
	count(result) == 1
	some m in result
	contains(m, "flow logs")
}

test_missing_detection_rules_is_denied if {
	result := denies(without_type(without_type(compliant, "aws_cloudwatch_event_rule"), "aws_cloudwatch_event_target"))
	count(result) == 2
}

test_disabled_rule_does_not_count if {
	changes := [r2 |
		some r in compliant.resource_changes
		r2 := disable_audit_rule(r)
	]
	result := denies(object.union(compliant, {"resource_changes": changes}))
	some m in result
	contains(m, "StopLogging")
}

disable_audit_rule(r) := object.union(r, {"change": {"after": {"state": "DISABLED"}}}) if {
	r.type == "aws_cloudwatch_event_rule"
	r.index == "audit_logging_tampering"
}

disable_audit_rule(r) := r if {
	not r.index == "audit_logging_tampering"
}

test_rule_without_target_is_denied if {
	changes := [r |
		some r in compliant.resource_changes
		not untargeted(r)
	]
	result := denies(object.union(compliant, {"resource_changes": changes}))
	some m in result
	contains(m, "key_tampering")
}

untargeted(r) if {
	r.type == "aws_cloudwatch_event_target"
	r.index == "key_tampering"
}

test_unencrypted_topic_is_denied if {
	config := [c | some c in compliant.configuration.root_module.resources; c.type != "aws_sns_topic"]
	plan := object.union(compliant, {"configuration": {"root_module": {"resources": config}}})
	result := denies(plan)
	some m in result
	contains(m, "encrypted")
}

test_missing_threshold_alarms_is_denied if {
	result := denies(without_type(compliant, "aws_cloudwatch_metric_alarm"))
	some m in result
	contains(m, "threshold alarm")
}

test_disabled_alarm_does_not_count if {
	changes := [r2 |
		some r in compliant.resource_changes
		r2 := disable_dlq_alarm(r)
	]
	result := denies(object.union(compliant, {"resource_changes": changes}))
	some m in result
	contains(m, "ApproximateNumberOfMessagesVisible")
}

disable_dlq_alarm(r) := object.union(r, {"change": {"after": {"actions_enabled": false}}}) if {
	r.type == "aws_cloudwatch_metric_alarm"
	r.index == "dlq-has-failed-intakes"
}

disable_dlq_alarm(r) := r if {
	not r.index == "dlq-has-failed-intakes"
}

test_alarms_without_topic_are_denied if {
	config := [c | some c in compliant.configuration.root_module.resources; c.type != "aws_cloudwatch_metric_alarm"]
	plan := object.union(compliant, {"configuration": {"root_module": {"resources": config}}})
	result := denies(plan)
	some m in result
	contains(m, "notify the security alert topic")
}
