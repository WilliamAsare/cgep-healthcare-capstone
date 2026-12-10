# METADATA
# title: GAP-04 S3 uploads bucket versioning enabled
# description: Versioning keeps prior copies of PHI so an overwrite or delete can be recovered.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.308(a)(7)"
#   severity: high
#   remediation: >
#     Add aws_s3_bucket_versioning for aws_s3_bucket.uploads with
#     versioning_configuration { status = "Enabled" }.
package compliance.hipaa.gap04

import data.compliance.lib.plan
import rego.v1

msg := "GAP-04 [HIPAA 164.308(a)(7)]: S3 uploads bucket must have versioning enabled. Fix: add aws_s3_bucket_versioning with status = \"Enabled\" for aws_s3_bucket.uploads."

has_versioning if {
	some b in plan.changes("aws_s3_bucket", "uploads")
	bucket_name := b.change.after.bucket
	some v in input.resource_changes
	v.type == "aws_s3_bucket_versioning"
	v.change.after.bucket == bucket_name
	some cfg in v.change.after.versioning_configuration
	cfg.status == "Enabled"
}

has_versioning if {
	some c in plan.config_resources
	c.type == "aws_s3_bucket_versioning"
	plan.references(c, "bucket", "aws_s3_bucket.uploads")
	some cfg in object.get(c.expressions, "versioning_configuration", [])
	plan.const(cfg, "status", "") == "Enabled"
}

deny contains msg if {
	count(plan.changes("aws_s3_bucket", "uploads")) > 0
	not has_versioning
}
