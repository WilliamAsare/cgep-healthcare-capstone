#!/usr/bin/env bash
# Verify one pipeline run's evidence bundle the way an assessor would:
#   1. SHA-256 of the bundle matches the recorded digest
#   2. Cosign signature verifies against the public Sigstore log, and the
#      signing certificate belongs to this repo's workflow on main
#   3. The stored object is under an active S3 Object Lock retention
#
# Usage:
#   scripts/verify-evidence.sh <github-run-id>     # pull from the S3 vault
#   scripts/verify-evidence.sh latest
#   scripts/verify-evidence.sh --local <dir>        # no AWS access: verify a
#       bundle downloaded from the run's "signed-evidence-bundle" artifact.
#       Checks 1 and 2 only; check 3 is in the run log ("Verify retention").
#
# Needs: cosign, jq, sha256sum, and for S3 mode the aws CLI with read
# access to the vault.
set -euo pipefail

LOCAL_DIR=""
if [ "${1:-}" = "--local" ]; then
  LOCAL_DIR="$(cd "${2:?usage: $0 --local <dir>}" && pwd)"
  RUN_ID="local"
else
  RUN_ID="${1:?usage: $0 <github-run-id|latest|--local dir>}"
fi
BUCKET="${EVIDENCE_BUCKET:-cgep-lab-grc-evidence-vault-b0851804}"
REPO="${GITHUB_REPO:-WilliamAsare/cgep-healthcare-capstone}"
IDENTITY="https://github.com/${REPO}/.github/workflows/grc-gate.yml@refs/heads/main"
ISSUER="https://token.actions.githubusercontent.com"

TOOLS="cosign jq sha256sum"
[ -n "$LOCAL_DIR" ] || TOOLS="aws $TOOLS"
for tool in $TOOLS; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done

if [ "$RUN_ID" = "latest" ]; then
  RUN_ID=$(aws s3 ls "s3://${BUCKET}/runs/" | awk '{print $2}' | tr -d '/' | sort -n | tail -1)
  [ -n "$RUN_ID" ] || { echo "no runs found in s3://${BUCKET}/runs/" >&2; exit 1; }
fi

PREFIX="runs/${RUN_ID}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

if [ -n "$LOCAL_DIR" ]; then
  echo "Evidence: $LOCAL_DIR"
  cp "$LOCAL_DIR/evidence-bundle.tar.gz" "$LOCAL_DIR/evidence-bundle.sigstore.json" .
  cp "$LOCAL_DIR/evidence-bundle.tar.gz.sha256" digest.sha256
else
  echo "Evidence: s3://${BUCKET}/${PREFIX}/"
  aws s3 cp --quiet "s3://${BUCKET}/${PREFIX}/evidence-bundle.tar.gz" .
  aws s3 cp --quiet "s3://${BUCKET}/${PREFIX}/evidence-bundle.sigstore.json" .

  # Newer runs store evidence-bundle.tar.gz.sha256; earlier runs stored
  # evidence-bundle.sha256 (which also lists the sigstore bundle).
  if aws s3 cp --quiet "s3://${BUCKET}/${PREFIX}/evidence-bundle.tar.gz.sha256" digest.sha256 2>/dev/null; then :;
  else aws s3 cp --quiet "s3://${BUCKET}/${PREFIX}/evidence-bundle.sha256" digest.sha256; fi
fi

echo
echo "[1/3] SHA-256 recompute"
grep ' evidence-bundle.tar.gz$' digest.sha256 > bundle.sha256
sha256sum -c bundle.sha256

echo
echo "[2/3] Cosign signature (Sigstore public log)"
cosign verify-blob evidence-bundle.tar.gz \
  --bundle evidence-bundle.sigstore.json \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"

echo
echo "[3/3] S3 Object Lock retention"
if [ -n "$LOCAL_DIR" ]; then
  echo "skipped in --local mode: see the run's \"Verify retention on the stored objects\" step"
else
RET=$(aws s3api get-object-retention --bucket "$BUCKET" --key "${PREFIX}/evidence-bundle.tar.gz" --output json)
MODE=$(echo "$RET" | jq -r '.Retention.Mode // empty')
UNTIL=$(echo "$RET" | jq -r '.Retention.RetainUntilDate // empty')
if [ -z "$MODE" ] || [ -z "$UNTIL" ]; then
  echo "FAIL: no Object Lock retention on the bundle" >&2
  exit 1
fi
if [ "$(date -u -d "$UNTIL" +%s)" -le "$(date -u +%s)" ]; then
  echo "FAIL: retention expired at $UNTIL" >&2
  exit 1
fi
echo "mode=${MODE} retain-until=${UNTIL}"
fi

echo
echo "Bundle contents:"
tar -tzf evidence-bundle.tar.gz | sed 's/^/  /'
if tar -xzf evidence-bundle.tar.gz receipt.json 2>/dev/null; then
  echo
  jq '{framework, commit, run_id, policy_gate}' receipt.json 2>/dev/null || true
fi

echo
if [ -n "$LOCAL_DIR" ]; then
  echo "SIGNATURE AND DIGEST INTACT (retention verified in the pipeline run log)"
else
  echo "CHAIN INTACT (run ${RUN_ID})"
fi
