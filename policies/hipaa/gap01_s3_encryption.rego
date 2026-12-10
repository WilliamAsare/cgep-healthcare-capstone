# METADATA
# title: GAP-01 S3 uploads bucket encrypted with the customer-managed KMS key
# description: PHI attachments must be encrypted with SSE-KMS under a key Acme Health controls.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high
#   remediation: >
#     Add aws_s3_bucket_server_side_encryption_configuration.uploads with
#     sse_algorithm = "aws:kms" and kms_master_key_id = aws_kms_key.phi.arn.
package compliance.hipaa.gap01

import data.compliance.lib.plan
import rego.v1

msg := "GAP-01 [HIPAA 164.312(a)(2)(iv)]: S3 uploads bucket must use SSE-KMS with the customer-managed key. Fix: add aws_s3_bucket_server_side_encryption_configuration.uploads with sse_algorithm \"aws:kms\" and kms_master_key_id = aws_kms_key.phi.arn."

# Planned values (known after the first apply).
has_customer_kms_encryption if {
	some r in plan.changes("aws_s3_bucket_server_side_encryption_configuration", "uploads")
	some rule in r.change.after.rule
	some sse in plan.as_list(rule.apply_server_side_encryption_by_default)
	sse.sse_algorithm == "aws:kms"
	is_string(sse.kms_master_key_id)
	count(sse.kms_master_key_id) > 0
}

# Configuration (works on a first-time plan, when the key ARN is unknown).
has_customer_kms_encryption if {
	c := plan.config_resource("aws_s3_bucket_server_side_encryption_configuration", "uploads")
	some rule in object.get(c.expressions, "rule", [])
	some sse in object.get(rule, "apply_server_side_encryption_by_default", [])
	plan.const(sse, "sse_algorithm", "") == "aws:kms"
	some ref in object.get(object.get(sse, "kms_master_key_id", {}), "references", [])
	startswith(ref, "aws_kms_key.")
}

deny contains msg if {
	count(plan.changes("aws_s3_bucket", "uploads")) > 0
	not has_customer_kms_encryption
}
