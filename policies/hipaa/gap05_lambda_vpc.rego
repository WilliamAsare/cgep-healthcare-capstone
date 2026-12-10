# METADATA
# title: GAP-05 Intake Lambda runs inside the starter VPC
# description: The PHI-handling function must run in the starter's private subnets behind a security group, not in the default Lambda network.
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(e)(1)"
#   severity: high
#   remediation: >
#     Add vpc_config to aws_lambda_function.intake with
#     subnet_ids = aws_subnet.private[*].id and a restrictive security group.
package compliance.hipaa.gap05

import data.compliance.lib.plan
import rego.v1

msg := "GAP-05 [HIPAA 164.312(e)(1)]: Intake Lambda must run inside the starter VPC. Fix: add vpc_config with subnet_ids = aws_subnet.private[*].id and security_group_ids = [aws_security_group.lambda.id]."

has_vpc_config if {
	some r in plan.changes("aws_lambda_function", "intake")
	some vpc in object.get(r.change.after, "vpc_config", [])
	count(object.get(vpc, "subnet_ids", [])) > 0
	count(object.get(vpc, "security_group_ids", [])) > 0
}

has_vpc_config if {
	c := plan.config_resource("aws_lambda_function", "intake")
	some vpc in object.get(c.expressions, "vpc_config", [])
	some subnet_ref in object.get(object.get(vpc, "subnet_ids", {}), "references", [])
	startswith(subnet_ref, "aws_subnet.")
	some sg_ref in object.get(object.get(vpc, "security_group_ids", {}), "references", [])
	startswith(sg_ref, "aws_security_group.")
}

deny contains msg if {
	count(plan.changes("aws_lambda_function", "intake")) > 0
	not has_vpc_config
}
