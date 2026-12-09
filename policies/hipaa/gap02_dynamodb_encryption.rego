package compliance.hipaa.gap02

import rego.v1

# METADATA
# title: GAP-02 - Customer-managed encryption for DynamoDB PHI
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high

has_customer_kms(r) if {
    some encryption in object.get(r.change.after, "server_side_encryption", [])
    encryption.enabled == true
    is_string(encryption.kms_key_arn)
    count(encryption.kms_key_arn) > 0
}

has_customer_kms(r) if {
    some c in object.get(object.get(object.get(input, "configuration", {}), "root_module", {}), "resources", [])
    c.type == "aws_dynamodb_table"
    c.name == r.name
    some encryption in object.get(c.expressions, "server_side_encryption", [])
    object.get(object.get(encryption, "enabled", {}), "constant_value", false) == true
    some ref in object.get(object.get(encryption, "kms_key_arn", {}), "references", [])
    ref == "aws_kms_key.phi.arn"
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_dynamodb_table"
    r.name == "intake"
    not has_customer_kms(r)
    msg := "GAP-02: DynamoDB intake table must use customer-managed KMS encryption."
}
