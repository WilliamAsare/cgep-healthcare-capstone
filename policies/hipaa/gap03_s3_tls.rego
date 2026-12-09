package compliance.hipaa.gap03

import rego.v1

# METADATA
# title: GAP-03 - Enforce TLS for S3 PHI uploads
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   severity: high

has_tls_deny(policy) if {
    some statement in policy.Statement
    statement.Effect == "Deny"
    statement.Action == "s3:*"
    statement.Condition.Bool["aws:SecureTransport"] == "false"
}

has_tls_policy(bucket_name) if {
    some p in input.resource_changes
    p.type == "aws_s3_bucket_policy"
    p.change.after.bucket == bucket_name

    policy := json.unmarshal(p.change.after.policy)
    has_tls_deny(policy)
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket"
    r.name == "uploads"

    not has_tls_policy(r.change.after.bucket)

    msg := "GAP-03: S3 uploads bucket must deny requests that do not use TLS."
}
