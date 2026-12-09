package compliance.hipaa.gap05

import rego.v1

# METADATA
# title: GAP-05 - Deploy Lambda inside the approved VPC
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   severity: high

has_vpc_config(r) if {
    some vpc in object.get(r.change.after, "vpc_config", [])
    count(object.get(vpc, "subnet_ids", [])) > 0
    count(object.get(vpc, "security_group_ids", [])) > 0
}

has_vpc_config(r) if {
    some c in object.get(object.get(object.get(input, "configuration", {}), "root_module", {}), "resources", [])
    c.type == "aws_lambda_function"
    c.name == r.name
    some vpc in object.get(c.expressions, "vpc_config", [])
    some subnet_ref in object.get(object.get(vpc, "subnet_ids", {}), "references", [])
    subnet_ref == "aws_subnet.private"
    some sg_ref in object.get(object.get(vpc, "security_group_ids", {}), "references", [])
    sg_ref == "aws_security_group.lambda.id"
}

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_lambda_function"
    r.name == "intake"
    not has_vpc_config(r)
    msg := "GAP-05: Intake Lambda must be deployed inside the approved VPC with subnets and security groups."
}
