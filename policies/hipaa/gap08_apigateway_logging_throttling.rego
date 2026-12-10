# METADATA
# title: GAP-08 API Gateway access logging and throttling
# description: Every request to the PHI intake API must be logged, and the stage must be rate limited.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(b)"
#   severity: medium
#   remediation: >
#     On aws_apigatewayv2_stage.default add access_log_settings pointing at a
#     CloudWatch log group, and default_route_settings with throttling limits.
package compliance.hipaa.gap08

import data.compliance.lib.plan
import rego.v1

msg_logging := "GAP-08 [HIPAA 164.312(b)]: API Gateway stage must have access logging. Fix: add access_log_settings with a CloudWatch log group destination and a format."

msg_throttling := "GAP-08 [HIPAA 164.312(b)]: API Gateway stage must have request throttling. Fix: add default_route_settings with throttling_rate_limit and throttling_burst_limit."

stage_changes := plan.changes("aws_apigatewayv2_stage", "default")

has_format if {
	some r in stage_changes
	some s in object.get(r.change.after, "access_log_settings", [])
	is_string(s.format)
	count(s.format) > 0
}

has_access_logging if {
	has_format
	some r in stage_changes
	some s in object.get(r.change.after, "access_log_settings", [])
	is_string(s.destination_arn)
	count(s.destination_arn) > 0
}

has_access_logging if {
	has_format
	c := plan.config_resource("aws_apigatewayv2_stage", "default")
	some s in object.get(c.expressions, "access_log_settings", [])
	some ref in object.get(object.get(s, "destination_arn", {}), "references", [])
	startswith(ref, "aws_cloudwatch_log_group.")
}

has_throttling if {
	some r in stage_changes
	some s in object.get(r.change.after, "default_route_settings", [])
	s.throttling_rate_limit > 0
	s.throttling_burst_limit > 0
}

deny contains msg_logging if {
	count(stage_changes) > 0
	not has_access_logging
}

deny contains msg_throttling if {
	count(stage_changes) > 0
	not has_throttling
}
