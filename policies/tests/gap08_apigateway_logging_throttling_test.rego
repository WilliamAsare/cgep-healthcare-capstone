package compliance.hipaa.gap08_test

import rego.v1

test_detects_missing_logging_and_throttling if {
    plan := {
        "resource_changes": [{
            "type": "aws_apigatewayv2_stage",
            "name": "default",
            "change": {
                "after": {
                    "access_log_settings": [],
                    "default_route_settings": []
                }
            }
        }]
    }

    result := data.compliance.hipaa.gap08.deny with input as plan
    count(result) == 2
}

test_accepts_configured_logging_and_throttling if {
    plan := {
        "resource_changes": [{
            "type": "aws_apigatewayv2_stage",
            "name": "default",
            "change": {
                "after": {
                    "access_log_settings": [{
                        "destination_arn": "arn:aws:logs:us-east-1:123456789012:log-group:api-access",
                        "format": "{\"requestId\":\"$context.requestId\"}"
                    }],
                    "default_route_settings": [{
                        "throttling_rate_limit": 50,
                        "throttling_burst_limit": 100
                    }]
                }
            }
        }]
    }

    result := data.compliance.hipaa.gap08.deny with input as plan
    count(result) == 0
}
