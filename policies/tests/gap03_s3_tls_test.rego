package compliance.hipaa.gap03_test

import rego.v1

test_detects_missing_tls_policy if {
    plan := {
        "resource_changes": [{
            "type": "aws_s3_bucket",
            "name": "uploads",
            "change": {
                "after": {
                    "bucket": "acme-health-uploads"
                }
            }
        }]
    }

    violations := data.compliance.hipaa.gap03.deny with input as plan
    count(violations) == 1
}

test_accepts_tls_enforcing_policy if {
    plan := {
        "resource_changes": [
            {
                "type": "aws_s3_bucket",
                "name": "uploads",
                "change": {
                    "after": {
                        "bucket": "acme-health-uploads"
                    }
                }
            },
            {
                "type": "aws_s3_bucket_policy",
                "name": "uploads",
                "change": {
                    "after": {
                        "bucket": "acme-health-uploads",
                        "policy": json.marshal({
                            "Version": "2012-10-17",
                            "Statement": [{
                                "Effect": "Deny",
                                "Action": "s3:*",
                                "Resource": "*",
                                "Principal": "*",
                                "Condition": {
                                    "Bool": {
                                        "aws:SecureTransport": "false"
                                    }
                                }
                            }]
                        })
                    }
                }
            }
        ]
    }

    violations := data.compliance.hipaa.gap03.deny with input as plan
    count(violations) == 0
}
