# Acme Health: GRC Engineering Capstone Write-up

## Primary framework

The primary framework is the **HIPAA Security Rule** (45 CFR Part 164, Subpart C). The Patient Intake API exists to collect patient information, so every record it stores is PHI, and HIPAA is the obligation Acme Health already has today rather than one it is pursuing for a sale or a pilot. Its technical safeguards (encryption at 164.312(a)(2)(iv), transmission security at 164.312(e)(1), audit controls at 164.312(b), integrity at 164.312(c)) line up one-to-one with the gaps the starter ships with, which keeps the policy suite and the OSCAL mapping honest instead of stretched. SOC 2 Type II would have suited the continuous-evidence story, and CMMC L2 would have mapped neatly to NIST control IDs, but neither is the reason this system needs protecting.

Scope note: this project implements and evidences technical safeguards. It is not a legal HIPAA compliance determination and does not cover the administrative pieces a real program needs (risk analysis, workforce training, BAAs).

## Control coverage

All eight starter gaps are closed in Terraform and blocked from coming back by a policy. Three baseline policies (GAP-09, GAP-10, GAP-11) cover the evidence vault, CloudTrail and continuous detection, which the brief requires or implies but `GAPS.md` does not number. The README has the full control-to-code matrix, including the runtime check and detection rule for each control.

| Gap | HIPAA control(s) | Closed in Terraform | Enforced by policy |
|---|---|---|---|
| GAP-01 S3 uploads not under a CMK | 164.312(a)(2)(iv) | `aws_kms_key.phi` (rotation on), `aws_s3_bucket_server_side_encryption_configuration.uploads` | `gap01_s3_encryption.rego` |
| GAP-02 DynamoDB on AWS-owned key | 164.312(a)(2)(iv) | `server_side_encryption` on `aws_dynamodb_table.intake` | `gap02_dynamodb_encryption.rego` |
| GAP-03 No TLS-only bucket policy | 164.312(e)(1) | `aws_s3_bucket_policy.uploads_tls` | `gap03_s3_tls.rego` |
| GAP-04 No versioning | 164.308(a)(7) | `aws_s3_bucket_versioning.uploads` | `gap04_s3_versioning.rego` |
| GAP-05 Lambda outside the VPC | 164.312(e)(1) | `vpc_config` into the starter's `aws_subnet.private`, egress-only `aws_security_group.lambda`, gateway endpoints for S3 and DynamoDB | `gap05_lambda_vpc.rego` |
| GAP-06 No concurrency limit, DLQ, X-Ray | 164.308(a)(1)(ii)(D), 164.308(a)(7) | `aws_sqs_queue.lambda_dlq`, `tracing_config { mode = "Active" }`, API throttling. **Reserved concurrency not set** (see trade-offs) | `gap06_lambda_resilience.rego` |
| GAP-07 `dynamodb:*` and `s3:*` | 164.312(a)(1), 164.308(a)(4) | `data.aws_iam_policy_document.lambda_inline` with four exact actions | `gap07_iam_least_privilege.rego` |
| GAP-08 No access logging or throttling | 164.312(b) | `access_log_settings` to `aws_cloudwatch_log_group.api_access` (90 days), 50 rps / burst 100. **No WAF** | `gap08_apigateway_logging_throttling.rego` |
| GAP-09 (baseline) Evidence vault | 164.312(c)(1), 164.316(b)(2)(i) | `aws_s3_bucket_policy.evidence_vault` (TLS only, no bucket deletion) `aws_s3_bucket_object_lock_configuration.evidence_vault` (365-day GOVERNANCE default retention) and SSE-KMS under `aws_kms_key.evidence` on the Lab 2.5 Object Lock vault | `gap09_evidence_vault.rego` |
| GAP-10 (baseline) CloudTrail | 164.312(b), 164.312(c)(2) | `aws_cloudtrail.management`: multi-region, log file validation, all management events plus S3 data events on the uploads bucket, logs encrypted with `aws_kms_key.audit`, dedicated `aws_s3_bucket.cloudtrail` | `gap10_cloudtrail.rego` |
| GAP-11 (baseline) Detection and alerting | 164.308(a)(1)(ii)(D), 164.308(a)(6)(ii), 164.312(b) | `aws_cloudwatch_event_rule.detection` (five rules from `detections/data.json`), `aws_sns_topic.security_alerts` (audit-key encrypted), `aws_flow_log.vpc` | `gap11_detection_monitoring.rego` |

Every policy has a metadata block (framework, control IDs, severity, remediation), its own `_test.rego` with passing and failing fixtures, and a deny message that starts with the gap and the control, for example `GAP-01 [HIPAA 164.312(a)(2)(iv)]: ... Fix: ...`. A developer reading a red PR sees what broke, which safeguard it maps to, and what to change.

`policies/tests/regression_test.rego` runs the whole suite against two first-time plans: the unmodified starter (all eight gaps must fire, plus GAP-11) and this repo (nothing may fire). It also re-introduces GAP-01 and a wildcard action into this repo's configuration and checks that exactly that gap fires.

There are three layers of tests, run on every PR: plan-time policy tests (`policies/`), detection-rule tests that replay sample CloudTrail events against the deployed EventBridge patterns (`policies/tests/detections_test.rego`), and runtime-check tests that feed compliant and drifted AWS states to the deployed-state checks (`runtime/tests/`). 67 tests in all.

## Design decisions

**Close in Terraform and enforce in policy, for every gap.** I closed all eight in code, because a policy that only blocks future regressions leaves today's deployment exposed. Each one also has a policy, because the closing code is a single deleted block away from reopening. The one place I leaned on policy alone is the compensating control in GAP-06: the gate accepts either reserved concurrency or API throttling at or below 50 rps, and it rejects looser throttling.

**Policies read the plan's configuration, not just planned values.** On a first apply, generated names and ARNs are unknown, so a policy that only reads `change.after` can miss things or flag things that are fine. Each policy checks the planned values first and falls back to the static configuration block. For GAP-07 that was not enough: an inline `jsonencode()` policy that references unknown ARNs renders as unknown, so a wildcard would slip through on a fresh plan. I moved the Lambda policy to `aws_iam_policy_document` (whose `actions` stay readable in the configuration), and the policy fails closed with a "cannot be verified" message if it ever sees an unreadable policy again.

**One CMK for PHI, a second for evidence.** A single key with automatic rotation protects both PHI stores; separate keys per store would give finer revocation, but for one workload with one data owner it would double the key-policy surface for little benefit. The evidence vault gets its own key, because evidence is not PHI and a change to the PHI key policy should never be able to touch the audit trail. Deleting the evidence key would make every locked object unreadable regardless of Object Lock, so it has a 30-day deletion window and `prevent_destroy`.

**Region: us-east-1.** No data-residency constraint applies to a US telehealth company, and it is where the state bucket and the Lab 2.5 vault already live.

**Object Lock: GOVERNANCE mode, 365 days, set in Terraform.** COMPLIANCE mode is the stronger chain-of-custody claim, since not even root can shorten it. For a 30-day sandbox project it also means evidence I can never clean up if I get the retention period wrong. 365 days comfortably outlives any assessment of this project; the GAP-09 policy blocks any change that drops it lower, and a Terraform variable validation refuses values under 365. GOVERNANCE still blocks normal deletes and overwrites of locked versions; bypassing it takes an explicit `s3:BypassGovernanceRetention` permission plus a bypass header on the request. The plan role does not have that permission. The production role does today, through its `s3:*` grant, which is one more reason it is first on the scoping list below. In production I would use COMPLIANCE with six-year retention to match 164.316(b)(2)(i).

**Apply after a manual approval, post-merge.** The apply job runs in the `production` GitHub environment, which requires approval. The gate decides whether apply can happen; a human decides when. With one engineer and a PHI workload, I would rather add a click than give a merge button direct deploy rights. The apply job runs the exact `tfplan` file that passed the gate, so what was approved is what was applied.

**Two OIDC roles, no stored keys.** A read-only plan role (trusted for `main` and for pull requests) and a production role (trusted only for the `production` environment). A PR from a branch can plan but can never apply.

**Single AWS account.** Acceptable for 30 days and noted as the first production change. A separate evidence account means a compromise of the workload account cannot touch the evidence.

**Dedicated CloudTrail bucket and a third key for audit data.** The trail originally wrote under a prefix in the evidence vault. I moved it to its own versioned, TLS-only bucket so audit logs and pipeline evidence get separate access policies and retention decisions. CloudTrail, the API access logs, the VPC flow logs and the alert topic are encrypted with an audit key whose policy grants CloudTrail, CloudWatch Logs and EventBridge only what they need, scoped by source ARN or encryption context. I kept those grants off the PHI key on purpose: a service principal with rights on the audit key should have no path to PHI.

**Detection: EventBridge on CloudTrail, rules as data.** CloudTrail alone is a record you search after the fact. EventBridge already receives every CloudTrail management event, so five rules match the changes that would quietly undo a safeguard (stopping the trail, disabling or deleting a key, changing encryption, policy, versioning or Object Lock on a PHI, audit or evidence bucket, turning off DynamoDB backups) plus any root-user activity, and publish to an encrypted SNS topic within seconds. The patterns live in `detections/data.json`. Terraform deploys that file and the Rego tests replay sample CloudTrail events against it, so a rule cannot be edited without its tests running. I chose this over AWS Config, which bills per recorded configuration item, and over CloudWatch metric filters, which need CloudTrail delivered to CloudWatch Logs first. Config is on the next-sprint list for its managed rules and remediation.

**Verify the deployed account, not just the plan.** A plan proves the code is right; it does not prove the account still matches it. `runtime/collect-control-state.sh` reads the live configuration of every control back from AWS, and `runtime/policies/runtime.rego` checks it with 22 checks mapped to the same HIPAA controls. It runs right after every apply, and its results are signed into that run's evidence bundle. It also runs daily from `continuous-evidence.yml`, which assumes a read-only collector role, stores a signed snapshot under `snapshots/` in the vault, and fails the run (so GitHub notifies me) when anything has drifted. A missing value counts as a failure, so a deleted resource or a denied API call cannot pass.

**Thresholds, not just change events.** EventBridge catches someone changing a safeguard; it says nothing about the workload failing or being probed. CloudWatch alarms cover that: any message in the dead-letter queue (a PHI submission was lost), five or more Lambda errors in five minutes, and sustained API 4xx or 5xx responses. Noise is reduced three ways: alarms notify only on a state change rather than every period, missing data counts as healthy, and the API alarms need two bad five-minute periods out of three before they fire, so a single burst of bad requests does not page anyone. The thresholds are starting points for a low-volume API and are meant to be tuned from real traffic.

**Evidence collection that handles failure.** Both workflows retry signing with backoff, because the public Sigstore log is an external dependency (one run failed on a Sigstore outage before this was added). The daily job also retries AWS calls with backoff, keeps the snapshot as a run artifact even if the vault upload fails (a dead-letter copy), fails when the previous snapshot is more than 36 hours old so a missed day is visible, and on any failure opens a single tracking issue (or comments on the open one) instead of a new issue per run. The collector role can list only the `snapshots/` prefix and write only there.

**Traceability in both directions, checked in CI.** The README matrix goes control to artifact. `docs/TRACEABILITY.md` goes artifact to control and is generated from the OSCAL, the detection rules and the runtime check catalog. The gate regenerates it and fails if it is stale, if OSCAL names a Terraform resource or Rego package that no longer exists, or if a catalog control has nothing implementing it. The mapping cannot quietly drift from the code.

**Scanners that block.** gitleaks, Semgrep, tflint and Checkov run in the gate and fail the PR on any finding. Semgrep's first blocking run caught a real issue I had just introduced (a secret exposed in the workflow-level `env:`), which is the point of making it blocking. Checkov is at zero open findings; the 15 exceptions are annotated inline with the reason (for example, `"*"` in a KMS key policy means the key itself, and reserved concurrency is blocked by the account quota). All third-party actions are pinned to full commit SHAs.

**The starter VPC is reused.** `aws_vpc.main` and its subnets are the starter's own resources. The Lambda moved into the existing private subnets. Gateway endpoints for S3 and DynamoDB and interface endpoints for CloudWatch Logs and X-Ray let it work without a NAT gateway.

**SigV4 on the API.** The intake route requires `AWS_IAM` authorization, which goes beyond the eight gaps; an unauthenticated PHI endpoint is hard to defend under 164.312(a)(1). `make test` signs its request with `curl --aws-sigv4`.

## How the pipeline produces evidence

One workflow, `.github/workflows/grc-gate.yml`:

1. **Plan.** `terraform plan` of the real code with the read-only role, then `terraform show -json`. On a pull request this plans the PR's own changes.
2. **Policy check.** gitleaks, `opa test` (plan-time policies, detection rules and runtime checks), Checkov, trestle OSCAL validation, then Conftest against the plan JSON. Any failure fails the job, the results go to the job summary with control IDs, and branch protection blocks the merge.
3. **Apply.** On `main` only, after `production` approval, `terraform apply` of the saved plan. The runtime checks then read the deployed configuration back from AWS.
4. **Sign.** The job builds `evidence-bundle.tar.gz` (plan JSON, plan summary, Conftest results, OPA test output, Checkov results, OSCAL validation, apply log, the live control state and its 22 runtime check results, the vault's Object Lock configuration, a receipt, and a SHA-256 manifest), signs it with `cosign sign-blob` using GitHub OIDC (keyless, logged in Rekor), and verifies its own signature.
5. **Upload.** The bundle, Sigstore bundle, digest and receipt go to `s3://cgep-lab-grc-evidence-vault-b0851804/runs/<run-id>/`. A final step reads retention and encryption on each object and fails the run if the lock is missing or ends less than 365 days out, or if the object is not SSE-KMS. If any runtime check failed, the run fails after the evidence is stored, so drift is recorded as well as flagged.

Run [`48489835170`](https://github.com/WilliamAsare/cgep-healthcare-capstone/actions/runs/48489835170) (merge of #10) is the reference evidence run and the one the OSCAL component's back-matter links to. It waited for `production` approval, applied the monitoring stack (19 added, 1 changed, 0 destroyed), passed all 21 runtime checks against the live account, and stored a bundle that is SSE-KMS under the evidence CMK and locked in GOVERNANCE mode until 2027-12-10. Run [`48490257883`](https://github.com/WilliamAsare/cgep-healthcare-capstone/actions/runs/48490257883) is the first daily snapshot from `continuous-evidence.yml`: read-only collector role, 21/21 checks passed, signed and stored under `snapshots/2026-12-10-48490257883/`. `scripts/verify-evidence.sh latest` checks the newest run.

Gate decisions in PR history:

- **Passed and merged: [#3](https://github.com/WilliamAsare/cgep-healthcare-capstone/pull/3).** The close-out PR. The gate planned its real Terraform and passed (OPA 29/29, Conftest 20/20, OSCAL valid). Merging it triggered run [`48474939475`](https://github.com/WilliamAsare/cgep-healthcare-capstone/actions/runs/48474939475), which applied 5 adds and 2 in-place changes, signed the bundle (`Verified OK`) and uploaded it to the vault.
- **Blocked: [#4](https://github.com/WilliamAsare/cgep-healthcare-capstone/pull/4).** Deletes `aws_s3_bucket_server_side_encryption_configuration.uploads` from `terraform/main.tf`. The gate planned that code and failed on exactly one rule, `GAP-01 [HIPAA 164.312(a)(2)(iv)]` (19 passed, 1 failed). The `main` ruleset requires the gate, so GitHub blocked the merge; the PR is closed unmerged. (An earlier attempt, #2, edited a hand-built plan fixture rather than Terraform. #4 replaces it as the real test.)

One finding from that first full run: its retention step showed the vault's default retention was **1 day**. The check passed because a lock existed, but the evidence would have been deletable two days later. I moved the default retention into Terraform at 365 days, added a GAP-09 rule that rejects anything shorter, and made the pipeline fail when a stored object's lock ends less than 365 days out. Evidence from runs before that fix carries the original 1-day lock.

A second finding came from the first grading of this repo: gitleaks flagged `curl --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY"` in the Makefile's smoke test. Those were shell variables, not credentials, but the pattern is exactly what a leaked key looks like, and putting a secret on a command line exposes it in the process list anyway. The smoke test now passes credentials to curl on stdin (`--config -`), and gitleaks runs as the first step of the gate so the same mistake fails the PR instead of the review.

## Trade-offs

- **Detections fire on my own deploys too.** The rules alert on any matching change, including ones made by the pipeline. For one engineer that is acceptable and even useful as a change log. With a team I would add an `userIdentity.arn` exclusion for the production role and route those events to a separate, lower-priority topic.
- **Detection covers configuration changes, not data access anomalies.** CloudTrail S3 data events record every read and write of a PHI attachment, but nothing yet alerts on unusual access volume. That is a GuardDuty S3 Protection or Athena-on-CloudTrail job.

- **API throttling stands in for reserved concurrency.** The sandbox account's Lambda concurrency quota leaves no room for a reservation without dropping below AWS's unreserved minimum. Throttling bounds load at the front door but does not stop other functions in the account from starving this one. OSCAL marks 164.308(a)(1)(ii)(D) as `partial` for this reason.
- **The evidence vault is referenced, not created, by this Terraform.** Object Lock has to be enabled when a bucket is created, and the Lab 2.5 vault already had it. Terraform manages its bucket policy, default encryption and default retention, and the pipeline still reads the retention and encryption of every uploaded object rather than trusting the configuration. The Lab 2.5 vault originally used SSE-S3; it now encrypts new objects with the evidence CMK. Objects written before that change keep SSE-S3, since S3 does not re-encrypt existing objects.
- **The production role is still broad.** It has service-level wildcards (`ec2:*`, `s3:*`, ...) on `*` so Terraform can manage the stack. Separating plan from apply and gating apply behind approval limits who can use it, but the permissions themselves need scoping.
- **365 days in GOVERNANCE mode is not six years in COMPLIANCE mode.** Enough to prove the mechanism and survive grading; not what HIPAA documentation retention expects. OSCAL marks 164.316(b)(2)(i) as `partial`.

## What I would do with another sprint

1. Request a Lambda concurrency quota increase and set `reserved_concurrent_executions`, then tighten GAP-06 to require it.
2. Move the evidence vault to its own account in COMPLIANCE mode with six-year retention, with cross-account write-only access for the production role.
3. Scope the production role to the resource ARNs in this stack, using CloudTrail data from a few applies to build the list.
4. Turn on AWS Config with the HIPAA conformance pack and automatic remediation for the controls the runtime checks already cover.
5. Exclude pipeline-originated events from the detection rules and add GuardDuty with S3 Protection for anomalous PHI access.
6. Sign Lambda packages with AWS Signer and enforce a code-signing configuration.

## What I didn't get to

- **WAF** on the API (part of GAP-08). An HTTP API cannot attach WAF directly, so this means moving to a REST API or putting CloudFront in front. Logging and throttling are in place.
- **Lambda reserved concurrency** (part of GAP-06), as above.
- **Six-year evidence retention and a separate evidence account.**
- **Lambda code signing and S3 cross-region replication** (both annotated as Checkov exceptions with the reason).
- **A written incident response runbook.** Detection and alert routing exist; who responds and how is an organizational process this repo does not cover. OSCAL marks 164.308(a)(6)(ii) as `partial` for that reason.
