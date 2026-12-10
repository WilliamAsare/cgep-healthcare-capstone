# METADATA
# title: GAP-10 (baseline) CloudTrail management-event trail
# description: >
#   Baseline control added beyond the starter's eight gaps. AWS API activity
#   must be recorded in every region, with tamper-evident log files, in a
#   dedicated log bucket.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(b)"
#     - "164.312(c)(2)"
#   severity: high
#   remediation: >
#     Configure aws_cloudtrail.management with is_multi_region_trail,
#     enable_logging and enable_log_file_validation set to true, an
#     event_selector for all management events, and s3_bucket_name pointing
#     at the dedicated aws_s3_bucket.cloudtrail.
package compliance.hipaa.gap10

import data.compliance.lib.plan
import rego.v1

trails := plan.changes("aws_cloudtrail", "management")

deny contains "GAP-10 [HIPAA 164.312(b)]: CloudTrail must be a multi-region trail. Fix: set is_multi_region_trail = true." if {
	some r in trails
	object.get(r.change.after, "is_multi_region_trail", false) != true
}

deny contains "GAP-10 [HIPAA 164.312(b)]: CloudTrail logging must be enabled. Fix: set enable_logging = true." if {
	some r in trails
	object.get(r.change.after, "enable_logging", false) != true
}

deny contains "GAP-10 [HIPAA 164.312(c)(2)]: CloudTrail log file validation must be enabled. Fix: set enable_log_file_validation = true." if {
	some r in trails
	object.get(r.change.after, "enable_log_file_validation", false) != true
}

has_management_events(r) if {
	some selector in object.get(r.change.after, "event_selector", [])
	selector.include_management_events == true
	selector.read_write_type == "All"
}

deny contains "GAP-10 [HIPAA 164.312(b)]: CloudTrail must capture read and write management events. Fix: add event_selector { read_write_type = \"All\", include_management_events = true }." if {
	some r in trails
	not has_management_events(r)
}

# Dedicated bucket: s3_bucket_name must reference a Terraform-managed bucket
# (aws_s3_bucket.*), not a shared bucket passed in by name.
has_dedicated_bucket if {
	c := plan.config_resource("aws_cloudtrail", "management")
	some ref in plan.refs(c, "s3_bucket_name")
	startswith(ref, "aws_s3_bucket.")
}

deny contains "GAP-10 [HIPAA 164.312(b)]: CloudTrail must deliver to a dedicated, Terraform-managed log bucket. Fix: point s3_bucket_name at aws_s3_bucket.cloudtrail.id." if {
	count(trails) > 0
	object.get(input, "configuration", null) != null
	not has_dedicated_bucket
}
