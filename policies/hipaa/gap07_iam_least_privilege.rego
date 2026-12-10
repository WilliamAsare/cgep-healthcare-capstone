# METADATA
# title: GAP-07 Intake Lambda IAM policy grants no wildcard actions
# description: >
#   The Lambda role must only hold the specific actions the handler uses.
#   If the policy cannot be read at plan time (an inline jsonencode() whose
#   values are still unknown), the gate fails closed instead of guessing.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(1)"
#     - "164.308(a)(4)"
#   severity: high
#   remediation: >
#     Replace wildcard actions such as dynamodb:* and s3:* with the exact
#     actions needed (dynamodb:PutItem, s3:PutObject, ...), and express the
#     policy with data.aws_iam_policy_document so it is verifiable at plan time.
package compliance.hipaa.gap07

import data.compliance.lib.plan
import rego.v1

msg_wildcard := "GAP-07 [HIPAA 164.312(a)(1)]: Lambda IAM policy must not grant wildcard actions (e.g. dynamodb:*, s3:*). Fix: list only the actions the handler calls."

msg_unverifiable := "GAP-07 [HIPAA 164.312(a)(1)]: Lambda IAM policy cannot be verified at plan time. Fix: define it with data.aws_iam_policy_document so its actions are visible to the gate."

is_broad_action(action) if action == "*"

is_broad_action(action) if endswith(action, ":*")

policy_changes := plan.changes("aws_iam_role_policy", "lambda_inline")

# Planned policy JSON is known (normal case after the first apply).
policy_known if {
	some r in policy_changes
	is_string(r.change.after.policy)
}

broad_in_json if {
	some r in policy_changes
	is_string(r.change.after.policy)
	some s in plan.json_statements(r.change.after.policy)
	s.Effect == "Allow"
	some action in plan.as_list(s.Action)
	is_broad_action(action)
}

# Policy JSON unknown: read the policy document from configuration.
doc_name := plan.policy_doc_name(plan.config_resource("aws_iam_role_policy", "lambda_inline"), "policy")

doc_actions_static if {
	every s in plan.policy_doc_statements(doc_name) {
		is_array(plan.const(s, "actions", null))
	}
}

broad_in_doc if {
	some s in plan.policy_doc_statements(doc_name)
	plan.const(s, "effect", "Allow") == "Allow"
	some action in plan.const(s, "actions", [])
	is_broad_action(action)
}

deny contains msg_wildcard if broad_in_json

deny contains msg_wildcard if {
	not policy_known
	broad_in_doc
}

deny contains msg_unverifiable if {
	count(policy_changes) > 0
	not policy_known
	not doc_actions_static
}
