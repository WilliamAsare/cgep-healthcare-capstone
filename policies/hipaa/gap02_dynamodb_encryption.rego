# METADATA
# title: GAP-02 DynamoDB intake table encrypted with the customer-managed KMS key
# description: Patient submissions must be encrypted at rest under a key Acme Health controls, not the AWS-owned default key.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high
#   remediation: >
#     Add a server_side_encryption block to aws_dynamodb_table.intake with
#     enabled = true and kms_key_arn = aws_kms_key.phi.arn.
package compliance.hipaa.gap02

import data.compliance.lib.plan
import rego.v1

msg := "GAP-02 [HIPAA 164.312(a)(2)(iv)]: DynamoDB intake table must be encrypted with the customer-managed KMS key. Fix: add server_side_encryption { enabled = true, kms_key_arn = aws_kms_key.phi.arn } to aws_dynamodb_table.intake."

has_customer_kms if {
	some r in plan.changes("aws_dynamodb_table", "intake")
	some sse in object.get(r.change.after, "server_side_encryption", [])
	sse.enabled == true
	is_string(sse.kms_key_arn)
	count(sse.kms_key_arn) > 0
}

has_customer_kms if {
	c := plan.config_resource("aws_dynamodb_table", "intake")
	some sse in object.get(c.expressions, "server_side_encryption", [])
	plan.const(sse, "enabled", false) == true
	some ref in object.get(object.get(sse, "kms_key_arn", {}), "references", [])
	startswith(ref, "aws_kms_key.")
}

deny contains msg if {
	count(plan.changes("aws_dynamodb_table", "intake")) > 0
	not has_customer_kms
}
