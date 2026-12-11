# METADATA
# title: GAP-11 (baseline) Continuous detection and alerting
# description: >
#   Baseline control added beyond the starter's eight gaps. High-risk
#   changes to audit logging, encryption keys, PHI storage and the PHI
#   database, and any root-user activity, must be matched by an enabled
#   EventBridge rule that routes to an encrypted SNS alert topic. VPC flow
#   logs must capture all traffic.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.308(a)(1)(ii)(D)"
#     - "164.308(a)(6)(ii)"
#     - "164.312(b)"
#   severity: high
#   remediation: >
#     Keep the rules in detections/data.json deployed by
#     aws_cloudwatch_event_rule.detection with targets to
#     aws_sns_topic.security_alerts (encrypted with a customer KMS key), and
#     aws_flow_log.vpc with traffic_type = "ALL".
package compliance.hipaa.gap11

import data.compliance.lib.plan
import rego.v1

# Event names that must be covered by at least one enabled rule.
required_events := {
	"StopLogging", "DeleteTrail",
	"DisableKey", "ScheduleKeyDeletion",
	"DeleteBucketEncryption", "PutBucketPolicy",
	"UpdateContinuousBackups",
}

workload_present if count(plan.changes("aws_lambda_function", "intake")) > 0

rules := [r |
	some r in input.resource_changes
	r.type == "aws_cloudwatch_event_rule"
	object.get(r.change.after, "state", "ENABLED") == "ENABLED"
	is_string(r.change.after.event_pattern)
]

patterns := [json.unmarshal(r.change.after.event_pattern) | some r in rules]

covered_events contains name if {
	some p in patterns
	some name in object.get(object.get(p, "detail", {}), "eventName", [])
}

covers_root if {
	some p in patterns
	"Root" in object.get(object.get(object.get(p, "detail", {}), "userIdentity", {}), "type", [])
}

encrypted_topic if {
	some t in plan.changes("aws_sns_topic", "security_alerts")
	is_string(t.change.after.kms_master_key_id)
	count(t.change.after.kms_master_key_id) > 0
}

encrypted_topic if {
	c := plan.config_resource("aws_sns_topic", "security_alerts")
	some ref in plan.refs(c, "kms_master_key_id")
	startswith(ref, "aws_kms_key.")
}

targets_alert_topic if {
	c := plan.config_resource("aws_cloudwatch_event_target", "detection_to_sns")
	plan.references(c, "arn", "aws_sns_topic.security_alerts")
}

rule_has_target(rule) if {
	some t in input.resource_changes
	t.type == "aws_cloudwatch_event_target"
	object.get(t, "index", null) == object.get(rule, "index", null)
}

has_flow_logs if {
	some f in input.resource_changes
	f.type == "aws_flow_log"
	f.change.after.traffic_type == "ALL"
}

deny contains msg if {
	workload_present
	missing := required_events - covered_events
	count(missing) > 0
	msg := sprintf("GAP-11 [HIPAA 164.308(a)(1)(ii)(D)]: No enabled EventBridge rule detects %v. Fix: add them to detections/data.json.", [sort(missing)])
}

deny contains "GAP-11 [HIPAA 164.308(a)(1)(ii)(D)]: No enabled EventBridge rule detects root-user activity. Fix: keep root_account_activity in detections/data.json." if {
	workload_present
	not covers_root
}

deny contains "GAP-11 [HIPAA 164.308(a)(6)(ii)]: Detections need an SNS alert topic encrypted with a customer-managed KMS key. Fix: keep aws_sns_topic.security_alerts with kms_master_key_id = aws_kms_key.audit.arn." if {
	workload_present
	not encrypted_topic
}

deny contains "GAP-11 [HIPAA 164.308(a)(6)(ii)]: Detection rules must target the security alert topic. Fix: point aws_cloudwatch_event_target.detection_to_sns at aws_sns_topic.security_alerts." if {
	count(rules) > 0
	not targets_alert_topic
}

deny contains msg if {
	some r in rules
	not rule_has_target(r)
	msg := sprintf("GAP-11 [HIPAA 164.308(a)(6)(ii)]: Detection rule %v has no alert target. Fix: add a matching aws_cloudwatch_event_target.", [r.address])
}

deny contains "GAP-11 [HIPAA 164.312(b)]: VPC flow logs must capture all traffic in the workload VPC. Fix: keep aws_flow_log.vpc with traffic_type = \"ALL\"." if {
	workload_present
	not has_flow_logs
}

# ---- Threshold alarms on the PHI path (alarms.tf)

# Metrics that must each have an alarm routed to the alert topic.
required_alarm_metrics := {
	"AWS/SQS:ApproximateNumberOfMessagesVisible",
	"AWS/Lambda:Errors",
	"AWS/ApiGateway:4xx",
}

alarms := [a |
	some a in input.resource_changes
	a.type == "aws_cloudwatch_metric_alarm"
]

alarmed_metrics contains sprintf("%s:%s", [a.change.after.namespace, a.change.after.metric_name]) if {
	some a in alarms
	object.get(a.change.after, "actions_enabled", true) == true
	is_number(a.change.after.threshold)
}

alarms_route_to_topic if {
	some c in plan.config_resources
	c.type == "aws_cloudwatch_metric_alarm"
	some ref in plan.refs(c, "alarm_actions")
	ref in {"local.alarm_topic", "aws_sns_topic.security_alerts.arn", "aws_sns_topic.security_alerts"}
}

deny contains msg if {
	workload_present
	missing := required_alarm_metrics - alarmed_metrics
	count(missing) > 0
	msg := sprintf("GAP-11 [HIPAA 164.308(a)(1)(ii)(D)]: No enabled threshold alarm on %v. Fix: keep the alarms in terraform/alarms.tf.", [sort(missing)])
}

deny contains "GAP-11 [HIPAA 164.308(a)(6)(ii)]: Threshold alarms must notify the security alert topic. Fix: set alarm_actions = [aws_sns_topic.security_alerts.arn]." if {
	count(alarms) > 0
	not alarms_route_to_topic
}
