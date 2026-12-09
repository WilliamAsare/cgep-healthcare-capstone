package compliance.hipaa.gap01_test

import rego.v1

test_detects_missing_customer_kms if {
    plan := {
        "resource_changes": [
            {
                "type": "aws_s3_bucket",
                "name": "uploads",
                "change": {
                    "after": {"bucket": "acme-uploads"}
                }
            }
        ]
    }

    violations := data.compliance.hipaa.gap01.deny with input as plan
    count(violations) == 1
}

test_accepts_customer_managed_kms if {
    plan := {
        "resource_changes": [
            {
                "type": "aws_s3_bucket",
                "name": "uploads",
                "change": {
                    "after": {"bucket": "acme-uploads"}
                }
            },
            {
                "type": "aws_s3_bucket_server_side_encryption_configuration",
                "name": "uploads",
                "change": {
                    "after": {
                        "bucket": "acme-uploads",
                        "rule": [
                            {
                                "apply_server_side_encryption_by_default": {
                                    "sse_algorithm": "aws:kms",
                                    "kms_master_key_id": "arn:aws:kms:us-east-1:123456789012:key/example"
                                }
                            }
                        ]
                    }
                }
            }
        ]
    }

    violations := data.compliance.hipaa.gap01.deny with input as plan
    count(violations) == 0
}
