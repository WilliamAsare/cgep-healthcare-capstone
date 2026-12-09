package compliance.hipaa.gap10

import rego.v1

# METADATA
# title: GAP-10 - CloudTrail management event logging
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(b)"
#   severity: high

has_management_events(r) if {
    some selector in object.get(r.change.after, "event_selector", [])
    selector.include_management_events == true
    selector.read_write_type == "All"
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_cloudtrail"
    r.name == "management"
    object.get(r.change.after, "is_multi_region_trail", false) != true
    msg := "GAP-10: CloudTrail must be configured as a multi-region trail."
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_cloudtrail"
    r.name == "management"
    object.get(r.change.after, "enable_logging", false) != true
    msg := "GAP-10: CloudTrail logging must be enabled."
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_cloudtrail"
    r.name == "management"
    object.get(r.change.after, "enable_log_file_validation", false) != true
    msg := "GAP-10: CloudTrail log file validation must be enabled."
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_cloudtrail"
    r.name == "management"
    not has_management_events(r)
    msg := "GAP-10: CloudTrail must capture read and write management events."
}
