#!/usr/bin/env bash
# Permanently delete every object version and delete marker in a bucket.
# Usage: scripts/empty-bucket.sh BUCKET [--bypass-governance]
# --bypass-governance removes objects still under Object Lock GOVERNANCE
# retention (needs s3:BypassGovernanceRetention). Irreversible.
set -euo pipefail

BUCKET="${1:?usage: $0 BUCKET [--bypass-governance]}"
BYPASS=()
[ "${2:-}" = "--bypass-governance" ] && BYPASS=(--bypass-governance-retention)

if ! aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  echo "$BUCKET: not found, nothing to empty"
  exit 0
fi

# Each batch (up to 1000 keys) goes to the CLI as a file: passed inline it
# can exceed the OS argument-length limit.
BATCH_FILE=$(mktemp)
trap 'rm -f "$BATCH_FILE"' EXIT

total=0
while :; do
  aws s3api list-object-versions --bucket "$BUCKET" --max-items 1000 --output json \
    | jq -c '{Objects: ([(.Versions // [])[], (.DeleteMarkers // [])[]] | map({Key, VersionId})), Quiet: true}' > "$BATCH_FILE"
  n=$(jq '.Objects | length' "$BATCH_FILE")
  [ "$n" -eq 0 ] && break
  aws s3api delete-objects --bucket "$BUCKET" --delete "file://$BATCH_FILE" "${BYPASS[@]}" --output json \
    | jq -r '(.Errors // [])[] | "  error: \(.Key) \(.Code) \(.Message)"'
  total=$((total + n))
  echo "$BUCKET: deleted $total object versions so far"
done
echo "$BUCKET: empty ($total object versions removed)"
