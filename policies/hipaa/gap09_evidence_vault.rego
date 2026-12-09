package compliance.hipaa.gap09

import rego.v1

# METADATA
# title: GAP-09 - Evidence vault protection
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(c)(1)"
#   severity: high

policy_statements(r) := statements if {
    raw := r.change.after.policy
    parsed := json.unmarshal(raw)
    statements := object.get(parsed, "Statement", [])
}

has_action(s, expected) if {
    action := object.get(s, "Action", null)
    is_string(action)
    action == expected
}

has_action(s, expected) if {
    action := object.get(s, "Action", [])
    is_array(action)
    expected in action
}

has_secure_transport_deny(s) if {
    condition := object.get(s, "Condition", {})
    bool_conditions := object.get(condition, "Bool", {})
    secure_transport := object.get(bool_conditions, "aws:SecureTransport", null)
    secure_transport == "false"
}

has_secure_transport_deny(s) if {
    condition := object.get(s, "Condition", {})
    bool_conditions := object.get(condition, "Bool", {})
    secure_transport := object.get(bool_conditions, "aws:SecureTransport", [])
    is_array(secure_transport)
    "false" in secure_transport
}

has_cloudtrail_principal(s) if {
    principal := object.get(s, "Principal", {})
    service := object.get(principal, "Service", null)
    service == "cloudtrail.amazonaws.com"
}

has_cloudtrail_principal(s) if {
    principal := object.get(s, "Principal", {})
    service := object.get(principal, "Service", [])
    is_array(service)
    "cloudtrail.amazonaws.com" in service
}

has_tls_deny(r) if {
    some s in policy_statements(r)
    object.get(s, "Effect", "") == "Deny"
    has_action(s, "s3:*")
    has_secure_transport_deny(s)
}

has_cloudtrail_delivery(r) if {
    some s in policy_statements(r)
    object.get(s, "Effect", "") == "Allow"
    has_cloudtrail_principal(s)
    has_action(s, "s3:PutObject")
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket_policy"
    r.name == "evidence_vault"
    not has_tls_deny(r)
    msg := "GAP-09: Evidence vault bucket policy must deny non-TLS requests."
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket_policy"
    r.name == "evidence_vault"
    not has_cloudtrail_delivery(r)
    msg := "GAP-09: Evidence vault must allow CloudTrail log delivery."
}
