package compliance.hipaa.gap09_test

import rego.v1

test_detects_missing_evidence_vault_controls if {
    plan := {
        "resource_changes": [{
            "type": "aws_s3_bucket_policy",
            "name": "evidence_vault",
            "change": {"after": {"policy": "{\"Statement\": []}"}}
        }]
    }

    result := data.compliance.hipaa.gap09.deny with input as plan
    count(result) == 2
}

test_accepts_terraform_style_scalar_values if {
    policy := json.marshal({
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "s3:*",
                "Condition": {
                    "Bool": {
                        "aws:SecureTransport": "false"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": "s3:PutObject",
                "Principal": {
                    "Service": "cloudtrail.amazonaws.com"
                }
            }
        ]
    })

    plan := {
        "resource_changes": [{
            "type": "aws_s3_bucket_policy",
            "name": "evidence_vault",
            "change": {"after": {"policy": policy}}
        }]
    }

    result := data.compliance.hipaa.gap09.deny with input as plan
    count(result) == 0
}

test_accepts_array_values if {
    policy := json.marshal({
        "Statement": [
            {
                "Effect": "Deny",
                "Action": ["s3:*"],
                "Condition": {
                    "Bool": {
                        "aws:SecureTransport": ["false"]
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject"],
                "Principal": {
                    "Service": ["cloudtrail.amazonaws.com"]
                }
            }
        ]
    })

    plan := {
        "resource_changes": [{
            "type": "aws_s3_bucket_policy",
            "name": "evidence_vault",
            "change": {"after": {"policy": policy}}
        }]
    }

    result := data.compliance.hipaa.gap09.deny with input as plan
    count(result) == 0
}
