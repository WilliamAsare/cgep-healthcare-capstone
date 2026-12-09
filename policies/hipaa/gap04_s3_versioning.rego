package compliance.hipaa.gap04

import rego.v1

# METADATA
# title: GAP-04 - Enable versioning for S3 PHI uploads
# custom:
#   framework: hipaa
#   controls:
#     - "164.308(a)(7)"
#   severity: high

has_versioning(bucket_name) if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket_versioning"
    r.change.after.bucket == bucket_name
    r.change.after.versioning_configuration[0].status == "Enabled"
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket"
    r.name == "uploads"

    not has_versioning(r.change.after.bucket)

    msg := "GAP-04: S3 uploads bucket must have versioning enabled."
}
