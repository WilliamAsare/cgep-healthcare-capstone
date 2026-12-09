package compliance.hipaa.gap07_test

import rego.v1

test_detects_wildcard_permissions if {
    plan := {
        "resource_changes": [{
            "type": "aws_iam_role_policy",
            "name": "lambda_inline",
            "change": {
                "after": {
                    "policy": json.marshal({
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Action": ["dynamodb:*", "s3:*"],
                            "Resource": "*"
                        }]
                    })
                }
            }
        }]
    }

    result := data.compliance.hipaa.gap07.deny with input as plan
    count(result) == 1
}

test_accepts_specific_permissions if {
    plan := {
        "resource_changes": [{
            "type": "aws_iam_role_policy",
            "name": "lambda_inline",
            "change": {
                "after": {
                    "policy": json.marshal({
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                            "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/intake"
                        }]
                    })
                }
            }
        }]
    }

    result := data.compliance.hipaa.gap07.deny with input as plan
    count(result) == 0
}
