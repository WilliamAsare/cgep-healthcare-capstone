package compliance.hipaa.gap06

import rego.v1

# METADATA
# title: GAP-06 - Lambda resilience and monitoring
# custom:
#   framework: hipaa
#   controls:
#     - "164.308(a)(1)"
#   severity: high

has_reserved_concurrency(r) if {
    r.change.after.reserved_concurrent_executions > 0
}

has_api_throttling if {
    some stage in input.resource_changes
    stage.type == "aws_apigatewayv2_stage"
    stage.name == "default"

    some settings in object.get(stage.change.after, "default_route_settings", [])
    settings.throttling_rate_limit > 0
    settings.throttling_rate_limit <= 50
    settings.throttling_burst_limit > 0
    settings.throttling_burst_limit <= 100
}

has_dlq(r) if {
    some config in object.get(r.change.after, "dead_letter_config", [])
    is_string(config.target_arn)
    count(config.target_arn) > 0
}

has_dlq(r) if {
    some c in object.get(object.get(object.get(input, "configuration", {}), "root_module", {}), "resources", [])
    c.type == "aws_lambda_function"
    c.name == r.name
    some config in object.get(c.expressions, "dead_letter_config", [])
    some ref in object.get(object.get(config, "target_arn", {}), "references", [])
    ref == "aws_sqs_queue.lambda_dlq.arn"
}

has_active_tracing(r) if {
    some config in object.get(r.change.after, "tracing_config", [])
    config.mode == "Active"
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_lambda_function"
    r.name == "intake"
    not has_reserved_concurrency(r)
    not has_api_throttling
    msg := "GAP-06: Lambda intake requires reserved concurrency or API Gateway throttling (maximum 50 requests/second and burst 100)."
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_lambda_function"
    r.name == "intake"
    not has_dlq(r)
    msg := "GAP-06: Lambda intake must have a configured dead-letter queue."
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_lambda_function"
    r.name == "intake"
    not has_active_tracing(r)
    msg := "GAP-06: Lambda intake must have active X-Ray tracing."
}
