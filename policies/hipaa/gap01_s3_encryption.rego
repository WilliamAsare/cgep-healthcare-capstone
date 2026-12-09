package compliance.hipaa.gap01

import rego.v1

# METADATA
# title: GAP-01 - Customer-managed encryption for S3 PHI
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high

has_customer_kms_encryption if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket_server_side_encryption_configuration"
    r.name == "uploads"
    some rule in r.change.after.rule
    rule.apply_server_side_encryption_by_default.sse_algorithm == "aws:kms"
    is_string(rule.apply_server_side_encryption_by_default.kms_master_key_id)
    count(rule.apply_server_side_encryption_by_default.kms_master_key_id) > 0
}

has_customer_kms_encryption if {
    some c in object.get(object.get(object.get(input, "configuration", {}), "root_module", {}), "resources", [])
    c.type == "aws_s3_bucket_server_side_encryption_configuration"
    c.name == "uploads"
    some rule in object.get(c.expressions, "rule", [])
    some encryption in object.get(rule, "apply_server_side_encryption_by_default", [])
    object.get(object.get(encryption, "sse_algorithm", {}), "constant_value", "") == "aws:kms"
    some ref in object.get(object.get(encryption, "kms_master_key_id", {}), "references", [])
    ref == "aws_kms_key.phi.arn"
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket"
    r.name == "uploads"
    not has_customer_kms_encryption
    msg := "GAP-01: S3 uploads bucket must use customer-managed SSE-KMS encryption."
}
