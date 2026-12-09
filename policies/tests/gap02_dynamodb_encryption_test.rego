package compliance.hipaa.gap02_test

import rego.v1

test_detects_missing_customer_kms if {
    plan := {
        "resource_changes": [{
            "type": "aws_dynamodb_table",
            "name": "intake",
            "change": {
                "after": {
                    "name": "acme-health-intake-submissions"
                }
            }
        }]
    }

    violations := data.compliance.hipaa.gap02.deny with input as plan
    count(violations) == 1
}

test_accepts_customer_managed_kms if {
    plan := {
        "resource_changes": [{
            "type": "aws_dynamodb_table",
            "name": "intake",
            "change": {
                "after": {
                    "name": "acme-health-intake-submissions",
                    "server_side_encryption": [{
                        "enabled": true,
                        "kms_key_arn": "arn:aws:kms:us-east-1:123456789012:key/example"
                    }]
                }
            }
        }]
    }

    violations := data.compliance.hipaa.gap02.deny with input as plan
    count(violations) == 0
}
