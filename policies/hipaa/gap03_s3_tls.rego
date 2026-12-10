# METADATA
# title: GAP-03 S3 uploads bucket denies non-TLS requests
# description: PHI in transit to and from the uploads bucket must be protected by TLS.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(e)(1)"
#   severity: high
#   remediation: >
#     Attach an aws_s3_bucket_policy to aws_s3_bucket.uploads with a Deny
#     statement on s3:* when aws:SecureTransport is "false".
package compliance.hipaa.gap03

import data.compliance.lib.plan
import rego.v1

msg := "GAP-03 [HIPAA 164.312(e)(1)]: S3 uploads bucket must deny requests that do not use TLS. Fix: attach a bucket policy with Deny s3:* when aws:SecureTransport = \"false\"."

denies_all_s3(actions) if "s3:*" in actions

# Rendered JSON policy (planned values).
tls_deny_json(policy_string) if {
	some s in plan.json_statements(policy_string)
	s.Effect == "Deny"
	denies_all_s3(plan.as_list(s.Action))
	"false" in plan.as_list(s.Condition.Bool["aws:SecureTransport"])
}

# aws_iam_policy_document as written in configuration.
tls_deny_doc(doc_name) if {
	some s in plan.policy_doc_statements(doc_name)
	plan.const(s, "effect", "Allow") == "Deny"
	denies_all_s3(plan.const(s, "actions", []))
	some cond in object.get(s, "condition", [])
	plan.const(cond, "test", "") == "Bool"
	plan.const(cond, "variable", "") == "aws:SecureTransport"
	"false" in plan.const(cond, "values", [])
}

# Planned values: bucket name and policy are both known.
has_tls_policy if {
	some b in plan.changes("aws_s3_bucket", "uploads")
	bucket_name := b.change.after.bucket
	some p in input.resource_changes
	p.type == "aws_s3_bucket_policy"
	p.change.after.bucket == bucket_name
	tls_deny_json(p.change.after.policy)
}

# Configuration: a bucket policy wired to the uploads bucket whose
# policy document carries the TLS deny.
has_tls_policy if {
	some c in plan.config_resources
	c.type == "aws_s3_bucket_policy"
	plan.references(c, "bucket", "aws_s3_bucket.uploads")
	tls_deny_doc(plan.policy_doc_name(c, "policy"))
}

deny contains msg if {
	count(plan.changes("aws_s3_bucket", "uploads")) > 0
	not has_tls_policy
}
