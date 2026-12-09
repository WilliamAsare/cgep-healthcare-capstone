package compliance.hipaa.gap06_test

import rego.v1

test_detects_missing_lambda_safeguards if {
    plan := {
        "resource_changes": [{
            "type": "aws_lambda_function",
            "name": "intake",
            "change": {
                "after": {
                    "reserved_concurrent_executions": -1,
                    "dead_letter_config": [],
                    "tracing_config": []
                }
            }
        }]
    }

    result := data.compliance.hipaa.gap06.deny with input as plan
    count(result) == 3
}

test_accepts_configured_lambda_safeguards if {
    plan := {
        "resource_changes": [{
            "type": "aws_lambda_function",
            "name": "intake",
            "change": {
                "after": {
                    "reserved_concurrent_executions": 10,
                    "dead_letter_config": [{
                        "target_arn": "arn:aws:sqs:us-east-1:123456789012:intake-dlq"
                    }],
                    "tracing_config": [{
                        "mode": "Active"
                    }]
                }
            }
        }]
    }

    result := data.compliance.hipaa.gap06.deny with input as plan
    count(result) == 0
}
