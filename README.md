# Acme Health Patient Intake API: HIPAA GRC Capstone

CGE-P capstone. A fork of [`cgep-app-starter`](https://github.com/GRCEngClub/cgep-app-starter) with the four governance layers wrapped around it. **Primary framework: HIPAA Security Rule.** Design reasoning is in [WRITEUP.md](WRITEUP.md).

| Layer | Where |
|---|---|
| Terraform baseline (starter + KMS, hardening, CloudTrail, vault policy) | [`terraform/`](terraform/) |
| Rego policy suite, 10 policies with tests | [`policies/`](policies/) |
| Pipeline: Plan, Policy check, Apply, Sign, Upload | [`.github/workflows/grc-gate.yml`](.github/workflows/grc-gate.yml) |
| OSCAL catalog, profile, component definition | [`oscal/`](oscal/) |
| Evidence verification | [`scripts/verify-evidence.sh`](scripts/verify-evidence.sh) |

## Verify it

**Policies** (no AWS needed). Unit tests plus regression tests that run the whole suite against a first-time plan of the unmodified starter (all eight gaps must fire) and of this repo (nothing may fire):

```bash
opa test policies/ -v
```

**OSCAL** (no AWS needed):

```bash
pip install compliance-trestle
scripts/validate-oscal.sh
```

**Evidence chain.** Pick any successful run of the pipeline on `main`. With read access to the vault:

```bash
scripts/verify-evidence.sh latest        # or a run ID, e.g. 48468019786
```

It recomputes the bundle's SHA-256, verifies the Cosign signature against the public Sigstore log (certificate identity must be this repo's `grc-gate.yml` on `refs/heads/main`), checks S3 Object Lock retention on the stored object, and prints `CHAIN INTACT`.

Without AWS access, download the `signed-evidence-bundle` artifact from the run and use `scripts/verify-evidence.sh --local <dir>`. The retention check for that run is in its "Verify retention on the stored objects" step log.

**Gate decisions.** The pull request history has one PR that passed the gate and merged, and one that re-introduced a gap in Terraform and was blocked. Both are listed in [WRITEUP.md](WRITEUP.md#how-the-pipeline-produces-evidence).

## Run the workload

```bash
make creds  AWS_PROFILE=<profile>
make deploy AWS_PROFILE=<profile>
make test   AWS_PROFILE=<profile>   # SigV4-signed, since the route requires AWS_IAM auth
make destroy AWS_PROFILE=<profile>
```

`make test` should return `{"submission_id": "...", "status": "received"}`. State lives in an S3 backend (see `terraform/main.tf`); point it at your own bucket before deploying into another account.

The starter's original docs are kept as [WORKLOAD.md](WORKLOAD.md), [GAPS.md](GAPS.md) and [FRAMEWORKS.md](FRAMEWORKS.md).
