# METADATA
# title: GAP-09 (baseline) Evidence vault bucket policy
# description: >
#   Baseline control added beyond the starter's eight gaps. The evidence
#   vault must refuse non-TLS access, block bucket deletion, encrypt new
#   objects with a customer-managed KMS key, and lock every new object for
#   at least 365 days, so pipeline evidence cannot be read in clear text,
#   removed wholesale, or quietly expire.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(c)(1)"
#     - "164.316(b)(2)(i)"
#   severity: high
#   remediation: >
#     Keep DenyInsecureTransport and DenyBucketDeletion statements in
#     data.aws_iam_policy_document.evidence_vault, and keep
#     aws_s3_bucket_object_lock_configuration.evidence_vault with a default
#     retention of at least 365 days in GOVERNANCE or COMPLIANCE mode, and
#     aws_s3_bucket_server_side_encryption_configuration.evidence_vault with
#     sse_algorithm = "aws:kms" and a customer-managed key.
package compliance.hipaa.gap09

import data.compliance.lib.plan
import rego.v1

msg_tls := "GAP-09 [HIPAA 164.312(c)(1)]: Evidence vault bucket policy must deny non-TLS requests. Fix: keep the DenyInsecureTransport statement."

msg_delete := "GAP-09 [HIPAA 164.316(b)(2)(i)]: Evidence vault bucket policy must deny s3:DeleteBucket. Fix: keep the DenyBucketDeletion statement."

vault_policies := [r.change.after.policy |
	some r in plan.changes("aws_s3_bucket_policy", "evidence_vault")
	is_string(r.change.after.policy)
]

has_tls_deny(policy) if {
	some s in plan.json_statements(policy)
	s.Effect == "Deny"
	"s3:*" in plan.as_list(s.Action)
	"false" in plan.as_list(s.Condition.Bool["aws:SecureTransport"])
}

has_delete_deny(policy) if {
	some s in plan.json_statements(policy)
	s.Effect == "Deny"
	some action in plan.as_list(s.Action)
	action in {"s3:DeleteBucket", "s3:*"}
}

deny contains msg_tls if {
	some policy in vault_policies
	not has_tls_deny(policy)
}

deny contains msg_delete if {
	some policy in vault_policies
	not has_delete_deny(policy)
}

msg_retention := "GAP-09 [HIPAA 164.316(b)(2)(i)]: Evidence vault must lock new objects for at least 365 days (GOVERNANCE or COMPLIANCE). Fix: keep aws_s3_bucket_object_lock_configuration.evidence_vault with default_retention days >= 365."

min_retention_days := 365

lock_changes := plan.changes("aws_s3_bucket_object_lock_configuration", "evidence_vault")

retention_days(dr) := object.get(dr, "days", 0) if object.get(dr, "days", 0) > 0

retention_days(dr) := dr.years * 365 if object.get(dr, "years", 0) > 0

has_retention if {
	some r in lock_changes
	some rule in object.get(r.change.after, "rule", [])
	some dr in object.get(rule, "default_retention", [])
	dr.mode in {"GOVERNANCE", "COMPLIANCE"}
	retention_days(dr) >= min_retention_days
}

deny contains msg_retention if {
	count(plan.changes("aws_s3_bucket_policy", "evidence_vault")) > 0
	not has_retention
}

msg_kms := "GAP-09 [HIPAA 164.312(c)(1)]: Evidence vault must encrypt new objects with a customer-managed KMS key. Fix: keep aws_s3_bucket_server_side_encryption_configuration.evidence_vault with sse_algorithm \"aws:kms\" and kms_master_key_id = aws_kms_key.evidence.arn."

has_vault_kms if {
	some r in plan.changes("aws_s3_bucket_server_side_encryption_configuration", "evidence_vault")
	some rule in object.get(r.change.after, "rule", [])
	some sse in object.get(rule, "apply_server_side_encryption_by_default", [])
	sse.sse_algorithm == "aws:kms"
	is_string(sse.kms_master_key_id)
	count(sse.kms_master_key_id) > 0
}

has_vault_kms if {
	c := plan.config_resource("aws_s3_bucket_server_side_encryption_configuration", "evidence_vault")
	some rule in object.get(c.expressions, "rule", [])
	some sse in object.get(rule, "apply_server_side_encryption_by_default", [])
	plan.const(sse, "sse_algorithm", "") == "aws:kms"
	some ref in object.get(object.get(sse, "kms_master_key_id", {}), "references", [])
	startswith(ref, "aws_kms_key.")
}

deny contains msg_kms if {
	count(plan.changes("aws_s3_bucket_policy", "evidence_vault")) > 0
	not has_vault_kms
}
