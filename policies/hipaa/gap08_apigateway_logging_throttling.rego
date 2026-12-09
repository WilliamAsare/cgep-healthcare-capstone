package compliance.hipaa.gap08

import rego.v1

# METADATA
# title: GAP-08 - API Gateway logging and throttling
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(b)"
#   severity: medium

has_access_logging(r) if {
    some settings in object.get(r.change.after, "access_log_settings", [])
    is_string(settings.destination_arn)
    count(settings.destination_arn) > 0
    is_string(settings.format)
    count(settings.format) > 0
}

has_access_logging(r) if {
    some settings in object.get(r.change.after, "access_log_settings", [])
    is_string(settings.format)
    count(settings.format) > 0
    some c in object.get(object.get(object.get(input, "configuration", {}), "root_module", {}), "resources", [])
    c.type == "aws_apigatewayv2_stage"
    c.name == r.name
    some configured in object.get(c.expressions, "access_log_settings", [])
    some ref in object.get(object.get(configured, "destination_arn", {}), "references", [])
    ref == "aws_cloudwatch_log_group.api_access.arn"
}

has_throttling(r) if {
    some settings in object.get(r.change.after, "default_route_settings", [])
    settings.throttling_rate_limit > 0
    settings.throttling_burst_limit > 0
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_apigatewayv2_stage"
    r.name == "default"
    not has_access_logging(r)
    msg := "GAP-08: API Gateway stage must have access logging configured."
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_apigatewayv2_stage"
    r.name == "default"
    not has_throttling(r)
    msg := "GAP-08: API Gateway stage must have request throttling configured."
}
