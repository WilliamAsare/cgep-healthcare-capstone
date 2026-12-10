# METADATA
# title: Shared Terraform plan helpers
# description: >
#   Helpers used by the HIPAA policies to read both the planned values
#   (resource_changes) and the static configuration block of a
#   `terraform show -json` plan. The configuration block matters on a
#   first-time plan, when ARNs and generated names are still unknown.
package compliance.lib.plan

import rego.v1

# All resources declared in the root module's configuration.
config_resources := object.get(object.get(object.get(input, "configuration", {}), "root_module", {}), "resources", [])

# Planned resource changes of a given type and name.
changes(type, name) := [r |
	some r in input.resource_changes
	r.type == type
	r.name == name
]

# Configuration entry for a managed resource.
config_resource(type, name) := c if {
	some c in config_resources
	object.get(c, "mode", "managed") == "managed"
	c.type == type
	c.name == name
}

# Configuration entry for a data source.
config_data(type, name) := c if {
	some c in config_resources
	c.mode == "data"
	c.type == type
	c.name == name
}

# References recorded for one expression of a configuration entry.
refs(c, attr) := object.get(object.get(object.get(c, "expressions", {}), attr, {}), "references", [])

# Constant value recorded for one expression, or the default.
const(expr, attr, default_value) := object.get(object.get(expr, attr, {}), "constant_value", default_value)

# True if a configuration expression references the given address.
references(c, attr, address) if {
	some ref in refs(c, attr)
	ref == address
}

# Name of the aws_iam_policy_document data source an expression points at.
policy_doc_name(c, attr) := name if {
	some ref in refs(c, attr)
	startswith(ref, "data.aws_iam_policy_document.")
	parts := split(ref, ".")
	count(parts) == 3
	name := parts[2]
}

# Statements of an aws_iam_policy_document, as written in configuration.
policy_doc_statements(name) := object.get(config_data("aws_iam_policy_document", name).expressions, "statement", [])

# Normalise an IAM Action / Resource value (string or list) to a list.
as_list(x) := [x] if is_string(x)

as_list(x) := x if is_array(x)

as_list(x) := [x] if is_object(x)

# Parsed JSON policy statements from a rendered policy string.
json_statements(policy_string) := as_list(object.get(json.unmarshal(policy_string), "Statement", []))
