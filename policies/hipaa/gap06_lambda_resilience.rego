# METADATA
# title: GAP-06 Intake Lambda resilience and activity monitoring
# description: >
#   Failed invocations must be captured (DLQ), execution must be traced
#   (X-Ray), and load must be bounded (reserved concurrency, or API Gateway
#   throttling as the compensating control when the account quota does not
#   allow a reservation).
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.308(a)(1)(ii)(D)"
#     - "164.308(a)(7)"
#   severity: medium
#   remediation: >
#     On aws_lambda_function.intake add dead_letter_config, tracing_config
#     { mode = "Active" }, and reserved_concurrent_executions (or keep
#     API Gateway throttling at or below 50 rps / burst 100).
package compliance.hipaa.gap06

import data.compliance.lib.plan
import rego.v1

msg_concurrency := "GAP-06 [HIPAA 164.308(a)(1)(ii)(D)]: Intake Lambda needs reserved concurrency, or API Gateway throttling at or below 50 rps / burst 100 as a compensating control. Fix: set reserved_concurrent_executions or default_route_settings on aws_apigatewayv2_stage.default."

msg_dlq := "GAP-06 [HIPAA 164.308(a)(7)]: Intake Lambda must send failed invocations to a dead-letter queue. Fix: add dead_letter_config { target_arn = aws_sqs_queue.lambda_dlq.arn }."

msg_tracing := "GAP-06 [HIPAA 164.308(a)(1)(ii)(D)]: Intake Lambda must have active X-Ray tracing. Fix: add tracing_config { mode = \"Active\" }."

lambda_changes := plan.changes("aws_lambda_function", "intake")

has_reserved_concurrency if {
	some r in lambda_changes
	r.change.after.reserved_concurrent_executions > 0
}

has_api_throttling if {
	some stage in plan.changes("aws_apigatewayv2_stage", "default")
	some settings in object.get(stage.change.after, "default_route_settings", [])
	settings.throttling_rate_limit > 0
	settings.throttling_rate_limit <= 50
	settings.throttling_burst_limit > 0
	settings.throttling_burst_limit <= 100
}

has_dlq if {
	some r in lambda_changes
	some cfg in object.get(r.change.after, "dead_letter_config", [])
	is_string(cfg.target_arn)
	count(cfg.target_arn) > 0
}

has_dlq if {
	c := plan.config_resource("aws_lambda_function", "intake")
	some cfg in object.get(c.expressions, "dead_letter_config", [])
	some ref in object.get(object.get(cfg, "target_arn", {}), "references", [])
	startswith(ref, "aws_sqs_queue.")
}

has_active_tracing if {
	some r in lambda_changes
	some cfg in object.get(r.change.after, "tracing_config", [])
	cfg.mode == "Active"
}

deny contains msg_concurrency if {
	count(lambda_changes) > 0
	not has_reserved_concurrency
	not has_api_throttling
}

deny contains msg_dlq if {
	count(lambda_changes) > 0
	not has_dlq
}

deny contains msg_tracing if {
	count(lambda_changes) > 0
	not has_active_tracing
}
