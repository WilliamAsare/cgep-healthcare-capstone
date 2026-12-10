# METADATA
# title: GAP-09 (baseline) Evidence vault bucket policy
# description: >
#   Baseline control added beyond the starter's eight gaps. The evidence
#   vault must refuse non-TLS access and block bucket deletion, so pipeline
#   evidence cannot be read in clear text or removed wholesale.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(c)(1)"
#     - "164.316(b)(2)(i)"
#   severity: high
#   remediation: >
#     Keep DenyInsecureTransport and DenyBucketDeletion statements in
#     data.aws_iam_policy_document.evidence_vault.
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
