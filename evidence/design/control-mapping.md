# Acme Health Capstone: HIPAA Control Mapping

## 1. Primary framework

Primary framework: HIPAA Security Rule.

The Acme Health Patient Intake API processes protected health information (PHI).
HIPAA is therefore the primary framework for this capstone.

SOC 2 and CMMC mappings may be included as secondary references.

## 2. Gap-to-control mapping

| Gap | Security weakness | HIPAA control | Planned remediation |
|---|---|---|---|
| GAP-01 | S3 uploads bucket lacks customer-managed encryption key | 164.312(a)(2)(iv) | Customer-managed KMS key and SSE-KMS |
| GAP-02 | DynamoDB uses AWS-owned encryption key | 164.312(a)(2)(iv) | Customer-managed KMS key |
| GAP-03 | S3 bucket does not deny non-TLS requests | 164.312(e)(1) | Bucket policy enforcing aws:SecureTransport |
| GAP-04 | S3 bucket has no versioning | 164.308(a)(7) | Enable bucket versioning |
| GAP-05 | Lambda is not deployed inside the VPC | 164.312(e)(1) | Configure Lambda VPC attachment and security group |
| GAP-06 | Lambda lacks concurrency limits, DLQ, and X-Ray | 164.308(a)(1)(ii)(D), 164.308(a)(7) | Add operational safeguards and monitoring |
| GAP-07 | Lambda IAM policy grants excessive permissions | 164.312(a)(1), 164.308(a)(4) | Apply least-privilege IAM permissions |
| GAP-08 | API Gateway lacks access logging and request throttling | 164.312(b) | Enable access logging and throttling |

Note: GAP-06 is mapped to the HIPAA Security Management Process at
164.308(a)(1)(ii)(D), information system activity review, with the DLQ
supporting the contingency plan at 164.308(a)(7).
This is a supporting mapping, not a claim that HIPAA explicitly requires
each individual Lambda feature.

## 3. Planned governance layers

### Layer 1: Terraform baseline
- Customer-managed KMS encryption for PHI data stores.
- S3 evidence vault with Object Lock.
- CloudTrail management event logging.
- Remediation of selected workload gaps.
- Secure network and IAM configuration.

### Layer 2: Rego policies
- At least five policies.
- Policies must detect material security gaps.
- Each policy must identify its HIPAA control mapping.
- Tests must demonstrate both compliant and non-compliant cases.

### Layer 3: GitHub Actions
- Terraform formatting and validation.
- Terraform plan generation.
- Conftest policy evaluation.
- Controlled deployment.
- Cosign evidence signing.
- Evidence upload to the S3 vault.

### Layer 4: OSCAL
- Component definition for the governed workload.
- Implemented requirements linked to HIPAA control references.
- Evidence references and implementation descriptions.

## 4. Implementation principles

- Reuse the existing VPC and workload resources.
- Do not deploy duplicate infrastructure.
- Do not commit credentials, state files, or sensitive PHI.
- Review Terraform plans before applying changes.
- Keep evidence traceable to the relevant control and implementation.
- Separate policy testing from infrastructure deployment.
