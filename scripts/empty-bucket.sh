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

total=0
while :; do
  batch=$(aws s3api list-object-versions --bucket "$BUCKET" --max-items 1000 --output json \
    | jq -c '{Objects: ([(.Versions // [])[], (.DeleteMarkers // [])[]] | map({Key, VersionId})), Quiet: true}')
  n=$(echo "$batch" | jq '.Objects | length')
  [ "$n" -eq 0 ] && break
  aws s3api delete-objects --bucket "$BUCKET" --delete "$batch" "${BYPASS[@]}" --output json \
    | jq -r '(.Errors // [])[] | "  error: \(.Key) \(.Code) \(.Message)"'
  total=$((total + n))
  echo "$BUCKET: deleted $total object versions so far"
done
echo "$BUCKET: empty ($total object versions removed)"
