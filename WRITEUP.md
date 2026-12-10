# Acme Health Healthcare GRC Capstone

## Framework and scope

The primary framework selected for this capstone is the **HIPAA Security Rule**.
The project governs the Acme Health patient intake workload, which processes
protected health information (PHI). The implementation combines Terraform
security controls, OPA/Rego policy tests, a GitHub Actions policy and deployment
pipeline, and OSCAL component documentation.

This project demonstrates technical safeguards and evidence collection. It
does not establish legal HIPAA compliance or replace an organization's risk
analysis, policies, workforce training, or business associate obligations.

## Architecture and control implementation

The workload uses API Gateway, Lambda, DynamoDB, S3, KMS, SQS, CloudWatch,
and CloudTrail in AWS us-east-1.

Terraform configures a customer-managed KMS key with automatic rotation and
uses it for DynamoDB and the patient-upload S3 bucket. The uploads bucket has
versioning enabled and a bucket policy denying non-TLS requests.

The Lambda function runs in private subnets, uses a restricted security group,
and has scoped application permissions for DynamoDB, S3, KMS, and SQS. An SQS
dead-letter queue and active X-Ray tracing provide additional operational
safeguards. API Gateway uses IAM authorization, access logging, and request
throttling. CloudTrail records multi-region management events and validates
log files.

The evidence vault is an existing S3 bucket configured with versioning,
Object Lock governance retention, encryption, public-access blocking, and
transport-security enforcement. The pipeline uses GitHub OIDC and separate
planning and production roles. It generates a Terraform plan, runs policy
checks, applies the reviewed plan through the production environment, signs
evidence with Cosign keyless signing, and uploads evidence to S3.

## Policy coverage

The repository contains ten HIPAA-focused Rego policy modules and
corresponding test modules:

- GAP-01: S3 customer-managed encryption.
- GAP-02: DynamoDB customer-managed encryption.
- GAP-03: S3 TLS enforcement.
- GAP-04: S3 versioning.
- GAP-05: Lambda VPC placement.
- GAP-06: Lambda resilience safeguards.
- GAP-07: Lambda IAM permissions.
- GAP-08: API Gateway logging and throttling.
- GAP-09: Evidence vault protections.
- GAP-10: CloudTrail configuration.

OPA unit tests and Conftest plan checks are integrated into CI. A compliant
Terraform fixture passes the policy gate. A separate pull request deliberately
removes the S3 customer-managed encryption configuration; the policy gate
rejects that plan. The successful documentation pull request was merged, and
the intentionally non-compliant policy-gate pull request was closed without
merging.

## Design decisions and trade-offs

The pipeline uses GitHub OIDC rather than long-lived AWS access keys.
The plan and production roles separate read-oriented planning from deployment.
Cosign keyless signing binds evidence to the GitHub Actions OIDC identity.
SHA-256 checksums support integrity verification, while S3 Object Lock provides
retention protection.

The evidence vault is reused rather than replaced. CloudTrail currently writes
to the evidence vault under a dedicated prefix. The course brief calls for a
dedicated CloudTrail bucket, so this remains a design deviation.

The Terraform configuration currently creates a VPC and its subnets rather
than importing and reusing the starter's existing VPC. Lambda is deployed in
private subnets in this VPC. This is another deviation from the brief and
should be corrected in a future revision.

Lambda reserved concurrency is not configured. The AWS account concurrency
quota prevented setting a reserved allocation while preserving the account's
minimum unreserved concurrency. API Gateway throttling is enabled as a
compensating control, but it is not equivalent to reserved concurrency.
The policy and OSCAL documentation must not represent reserved concurrency
as deployed.

The GitHub production environment provides an approval boundary before
deployment. The pipeline retains separate pull-request policy validation and
main-branch deployment behavior.

## Remaining limitations

- Reuse the starter VPC rather than creating a second VPC.
- Move CloudTrail delivery to a dedicated log bucket.
- Configure Lambda reserved concurrency when account quota permits.
- Review and further scope deployment-role permissions.
- Validate the OSCAL component and profile using the course-required
  OSCAL/Trestle tooling.
- Confirm Object Lock retention on the final uploaded evidence bundle itself.
- Confirm the starter's documented `make test` workflow independently.

## What I would complete with another sprint

I would align the Terraform configuration to the starter VPC, separate the
CloudTrail log destination from the evidence vault, and complete a formal
least-privilege review of the GitHub production role. I would also add
automated OSCAL validation and evidence-retention verification to CI.

## Verification

The repository's GitHub Actions workflow runs Terraform formatting and
validation, OPA tests, Conftest policy checks, Terraform planning and apply,
Cosign signing, and evidence upload. The successful workflow run and the
deliberately failing policy-gate pull request provide CI evidence.

For local verification, run:

```bash
opa test policies/ -v
conftest test terraform/fixtures/gap01-compliant-plan.json -p policies --all-namespaces
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform validate
```

The final evidence bundle should be downloaded from the S3 run prefix and
verified using its SHA-256 manifest and Cosign certificate identity.
