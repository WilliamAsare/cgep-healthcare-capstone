package compliance.hipaa.gap07

import rego.v1

# METADATA
# title: GAP-07 - Lambda IAM least privilege
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(1)"
#   severity: high

is_broad_action(action) if {
    action == "*"
}

is_broad_action(action) if {
    endswith(action, ":*")
}

has_broad_permissions(policy) if {
    some statement in policy.Statement
    statement.Effect == "Allow"
    actions := statement.Action
    is_string(actions)
    is_broad_action(actions)
}

has_broad_permissions(policy) if {
    some statement in policy.Statement
    statement.Effect == "Allow"
    some action in statement.Action
    is_broad_action(action)
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_iam_role_policy"
    r.name == "lambda_inline"

    policy := json.unmarshal(r.change.after.policy)
    has_broad_permissions(policy)

    msg := "GAP-07: Lambda IAM policy must not grant wildcard actions."
}
