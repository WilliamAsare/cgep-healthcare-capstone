package compliance.hipaa.gap04_test

import rego.v1

test_detects_missing_versioning if {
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

    violations := data.compliance.hipaa.gap04.deny with input as plan
    count(violations) == 1
}

test_accepts_enabled_versioning if {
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
                "type": "aws_s3_bucket_versioning",
                "name": "uploads",
                "change": {
                    "after": {
                        "bucket": "acme-health-uploads",
                        "versioning_configuration": [{
                            "status": "Enabled"
                        }]
                    }
                }
            }
        ]
    }

    violations := data.compliance.hipaa.gap04.deny with input as plan
    count(violations) == 0
}
