package compliance.hipaa.gap10_test

import rego.v1

test_detects_missing_cloudtrail_controls if {
    plan := {
        "resource_changes": [{
            "type": "aws_cloudtrail",
            "name": "management",
            "change": {"after": {
                "is_multi_region_trail": false,
                "enable_logging": false,
                "enable_log_file_validation": false,
                "event_selector": []
            }}
        }]
    }
    result := data.compliance.hipaa.gap10.deny with input as plan
    count(result) == 4
}

test_accepts_configured_cloudtrail if {
    plan := {
        "resource_changes": [{
            "type": "aws_cloudtrail",
            "name": "management",
            "change": {"after": {
                "is_multi_region_trail": true,
                "enable_logging": true,
                "enable_log_file_validation": true,
                "event_selector": [{
                    "include_management_events": true,
                    "read_write_type": "All"
                }]
            }}
        }]
    }
    result := data.compliance.hipaa.gap10.deny with input as plan
    count(result) == 0
}
