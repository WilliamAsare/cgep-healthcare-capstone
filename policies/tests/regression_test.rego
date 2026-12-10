package compliance.regression_test

# Whole-suite regression tests on first-time plans (no prior state), where
# names, ARNs and rendered policy JSON are still unknown. These are the
# conditions a grader sees when they plan a fresh copy of the repo.

import rego.v1

starter := data.fixtures.starter_fresh

capstone := data.fixtures.capstone_fresh

# Every deny message from every HIPAA policy, for whatever input is in scope.
denies contains msg if {
	some pkg in data.compliance.hipaa
	some msg in pkg.deny
}

all_denies(plan) := result if {
	result := denies with input as plan
}

gap_ids(msgs) := {substring(m, 0, 6) | some m in msgs}

# The unmodified starter must trip every one of the eight named gaps, plus
# GAP-11, because it has no detection or alerting either.
test_starter_trips_all_eight_gaps if {
	gap_ids(all_denies(starter)) == {"GAP-01", "GAP-02", "GAP-03", "GAP-04", "GAP-05", "GAP-06", "GAP-07", "GAP-08", "GAP-11"}
}

# This repo's Terraform must pass cleanly on a first-time plan.
test_capstone_fresh_plan_passes if {
	count(all_denies(capstone)) == 0
}

# Every deny message cites a HIPAA Security Rule control ID and a fix.
test_every_message_cites_control_and_fix if {
	msgs := all_denies(starter)
	count(msgs) > 0
	every m in msgs {
		contains(m, "[HIPAA 164.")
		contains(m, "Fix:")
	}
}

# Re-introducing the starter's jsonencode() wildcard policy on a fresh plan
# must fail closed rather than pass because the JSON is unknown.
test_gap07_fails_closed_when_policy_unknown if {
	msgs := data.compliance.hipaa.gap07.deny with input as starter
	count(msgs) == 1
}

# Re-introducing GAP-01 into this repo (drop the SSE-KMS block) is caught.
test_reintroduced_gap01_is_caught if {
	changes := [r | some r in capstone.resource_changes; r.type != "aws_s3_bucket_server_side_encryption_configuration"]
	config := [c | some c in capstone.configuration.root_module.resources; c.type != "aws_s3_bucket_server_side_encryption_configuration"]
	plan := object.union(capstone, {"resource_changes": changes, "configuration": {"root_module": {"resources": config}}})
	gap_ids(all_denies(plan)) == {"GAP-01"}
}

# Re-introducing a wildcard into the policy document is caught.
test_reintroduced_wildcard_in_policy_doc_is_caught if {
	config := [c2 |
		some c in capstone.configuration.root_module.resources
		c2 := wildcard_doc(c)
	]
	plan := object.union(capstone, {"configuration": {"root_module": {"resources": config}}})
	gap_ids(all_denies(plan)) == {"GAP-07"}
}

wildcard_doc(c) := object.union(c, {"expressions": {"statement": [{"effect": {"constant_value": "Allow"}, "actions": {"constant_value": ["dynamodb:*"]}}]}}) if {
	c.mode == "data"
	c.name == "lambda_inline"
}

wildcard_doc(c) := c if {
	not c.mode == "data"
}

wildcard_doc(c) := c if {
	c.mode == "data"
	c.name != "lambda_inline"
}
