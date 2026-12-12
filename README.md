# Acme Health Patient Intake API: HIPAA GRC Capstone

> **Status: decommissioned (December 2026).** The capstone was graded and the AWS stack, test data and evidence vault were destroyed with [`teardown.yml`](.github/workflows/teardown.yml) to return the account to zero cost. The code, policies, tests, OSCAL and pipeline history remain as the record; the `scripts/verify-evidence.sh` S3 checks will no longer find objects. Redeploy with `make deploy` or a push to `main`.

CGE-P capstone. A fork of [`cgep-app-starter`](https://github.com/GRCEngClub/cgep-app-starter) with the governance layers wrapped around it. **Primary framework: HIPAA Security Rule.** Design reasoning is in [WRITEUP.md](WRITEUP.md).

| Layer | Where |
|---|---|
| Terraform baseline (starter + KMS, hardening, CloudTrail, vault, monitoring) | [`terraform/`](terraform/) |
| Plan-time policy suite: 11 Rego policies with tests | [`policies/`](policies/) |
| Detection rules (deployed by Terraform, unit-tested in Rego) | [`detections/data.json`](detections/data.json) |
| Threshold alarms on the PHI path | [`terraform/alarms.tf`](terraform/alarms.tf) |
| Runtime checks against live AWS state | [`runtime/`](runtime/) |
| Artifact-to-control traceability (generated, CI-checked) | [`docs/TRACEABILITY.md`](docs/TRACEABILITY.md) |
| Pipeline: Plan, Policy check, Apply, Sign, Upload | [`.github/workflows/grc-gate.yml`](.github/workflows/grc-gate.yml) |
| Daily signed control snapshots | [`.github/workflows/continuous-evidence.yml`](.github/workflows/continuous-evidence.yml) |
| OSCAL catalog, profile, component definition | [`oscal/`](oscal/) |
| Evidence verification | [`scripts/verify-evidence.sh`](scripts/verify-evidence.sh) |

## Control-to-code matrix

Each row reads left to right: the HIPAA safeguard, the Terraform that implements it, the plan-time policy that blocks a regression in a PR, the runtime check that confirms the deployed account still matches, and the detection rule that alerts on a live change.

| HIPAA control | Implemented by (Terraform) | Blocked at PR by | Verified in AWS by | Alerted on by |
|---|---|---|---|---|
| 164.312(a)(2)(iv) Encryption | `aws_kms_key.phi`, `aws_s3_bucket_server_side_encryption_configuration.uploads`, `aws_dynamodb_table.intake`, `aws_lambda_function.intake` (`kms_key_arn`) | `gap01`, `gap02` | `uploads_kms`, `dynamodb_kms`, `lambda_env_kms`, `keys_rotating` | `key_tampering`, `phi_storage_protection_change` |
| 164.312(e)(1) Transmission security | `aws_s3_bucket_policy.uploads_tls`, `aws_lambda_function.intake` (`vpc_config`), `aws_security_group.lambda`, VPC endpoints | `gap03`, `gap05` | `uploads_tls`, `lambda_in_vpc` | `phi_storage_protection_change` |
| 164.308(a)(7) Contingency | `aws_s3_bucket_versioning.uploads`, `aws_dynamodb_table.intake` (PITR), `aws_sqs_queue.lambda_dlq` | `gap04`, `gap06` | `uploads_versioning`, `dynamodb_pitr`, `lambda_dlq` | `phi_database_protection_change`; DLQ alarm |
| 164.308(a)(1)(ii)(D) Activity review | `aws_lambda_function.intake` (X-Ray), `aws_apigatewayv2_stage.default` (throttling), `aws_cloudwatch_event_rule.detection`, `aws_cloudwatch_metric_alarm.workload` | `gap06`, `gap11` | `lambda_tracing`, `api_throttling`, `detections_active`, `alarms_routed` | all five rules; Lambda-error and API 4xx/5xx alarms |
| 164.312(a)(1), 164.308(a)(4) Access control | `data.aws_iam_policy_document.lambda_inline`, `aws_apigatewayv2_route.intake` (AWS_IAM), `aws_s3_bucket_public_access_block.uploads` | `gap07` | `uploads_public_access_blocked` | `root_account_activity` |
| 164.312(b) Audit controls | `aws_cloudtrail.management` (+ S3 data events), `aws_s3_bucket.cloudtrail`, `aws_cloudwatch_log_group.api_access`, `aws_flow_log.vpc` | `gap08`, `gap10`, `gap11` | `api_access_logging`, `trail_logging`, `trail_bucket_kms`, `flow_logs_active` | `audit_logging_tampering` |
| 164.312(c)(1) Integrity | `aws_s3_bucket_policy.evidence_vault`, `aws_s3_bucket_server_side_encryption_configuration.evidence_vault`, `aws_kms_key.evidence` | `gap09` | `vault_kms` | `phi_storage_protection_change` |
| 164.312(c)(2) Authentication of ePHI | `aws_cloudtrail.management` (log validation, `kms_key_id`), Cosign signing in both workflows | `gap10` | `trail_integrity` | `audit_logging_tampering` |
| 164.316(b)(2)(i) Retention | `aws_s3_bucket_object_lock_configuration.evidence_vault` (365 days) | `gap09` | `vault_retention` | `phi_storage_protection_change` |
| 164.308(a)(6)(ii) Response and reporting | `aws_sns_topic.security_alerts` (audit-key encrypted), `aws_cloudwatch_event_target.detection_to_sns`, alarm actions | `gap11` | `alert_topic_encrypted`, `detections_active`, `alarms_routed` | (is the alert path) |

The reverse direction, artifact to control, is in [`docs/TRACEABILITY.md`](docs/TRACEABILITY.md), generated from the OSCAL and checked in CI for staleness and orphaned references. The machine-readable form is [`oscal/components/acme-health-intake.json`](oscal/components/acme-health-intake.json), and each policy file carries its controls in its metadata block.

## Verify it

**Policies, detections and runtime checks** (no AWS needed):

```bash
opa test policies/ detections/ -v   # 11 plan-time policies + detection-rule tests
opa test runtime/ -v                # deployed-state checks, incl. drift scenarios
```

The regression tests run the whole suite against a first-time plan of the unmodified starter (all eight gaps must fire) and of this repo (nothing may fire).

**OSCAL** (no AWS needed): `pip install compliance-trestle && scripts/validate-oscal.sh`

**Evidence chain.** Pick any successful run of `grc-gate.yml` on `main`. With read access to the vault:

```bash
scripts/verify-evidence.sh latest        # or a specific run ID
```

It recomputes the bundle's SHA-256, verifies the Cosign signature against the public Sigstore log (identity: this repo's `grc-gate.yml` on `refs/heads/main`), checks S3 Object Lock retention on the stored object, and prints `CHAIN INTACT`. Without AWS access, download the run's `signed-evidence-bundle` artifact and use `scripts/verify-evidence.sh --local <dir>`; the run log shows the retention and encryption check.

Each bundle includes `runtime-results.json`, the deployed-state checks run right after apply. Daily snapshots from `continuous-evidence.yml` are under `snapshots/` in the vault and as the `control-snapshot` artifact on each run. That job retries AWS calls, fails if the previous snapshot is over 36 hours old, keeps the artifact even if the vault upload fails, and opens one tracking issue on failure.

**Gate decisions.** One PR passed the gate and merged, and one re-introduced a gap in Terraform and was blocked. Both are listed in [WRITEUP.md](WRITEUP.md#how-the-pipeline-produces-evidence).

**Scanners in the gate, all blocking:** gitleaks (secrets), tflint (Terraform lint), Semgrep (`p/default`, `p/terraform`, `p/github-actions`, `p/secrets`; 0 findings), Checkov (IaC; 0 open, every exception annotated inline with its reason), OPA tests, trestle, and Conftest on the real plan.

## Run the workload

```bash
make creds  AWS_PROFILE=<profile>
make deploy AWS_PROFILE=<profile>
make test   AWS_PROFILE=<profile>   # SigV4-signed; credentials go to curl on stdin
make destroy AWS_PROFILE=<profile>
```

`make test` should return `{"submission_id": "...", "status": "received"}`. State lives in an S3 backend (see `terraform/main.tf`); point it at your own bucket before deploying into another account. Set an `ALERT_EMAIL` repository secret to subscribe an address to security alerts; it is passed only to the plan step and marked sensitive in Terraform.

The starter's original docs are kept as [WORKLOAD.md](WORKLOAD.md), [GAPS.md](GAPS.md) and [FRAMEWORKS.md](FRAMEWORKS.md). Licensed MIT, see [LICENSE](LICENSE).
