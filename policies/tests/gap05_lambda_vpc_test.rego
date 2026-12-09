package compliance.hipaa.gap05_test

import rego.v1

test_detects_lambda_without_vpc if {
    plan := {
        "resource_changes": [{
            "type": "aws_lambda_function",
            "name": "intake",
            "change": {
                "after": {
                    "function_name": "acme-health-intake"
                }
            }
        }]
    }

    violations := data.compliance.hipaa.gap05.deny with input as plan
    count(violations) == 1
}

test_accepts_lambda_with_vpc if {
    plan := {
        "resource_changes": [{
            "type": "aws_lambda_function",
            "name": "intake",
            "change": {
                "after": {
                    "function_name": "acme-health-intake",
                    "vpc_config": [{
                        "subnet_ids": ["subnet-private-001", "subnet-private-002"],
                        "security_group_ids": ["sg-hardened-001"]
                    }]
                }
            }
        }]
    }

    violations := data.compliance.hipaa.gap05.deny with input as plan
    count(violations) == 0
}
