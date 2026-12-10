#!/usr/bin/env bash
# Smoke test: POST a sample intake to the deployed API.
# The route uses AWS_IAM authorization, so the request is SigV4-signed with
# whatever credentials are in the environment (see `make creds`).
set -euo pipefail

cd "$(dirname "$0")/../terraform"
API_URL=$(terraform output -raw api_url)
REGION=$(echo "$API_URL" | sed -E 's#https://[^.]+\.execute-api\.([^.]+)\..*#\1#')

: "${AWS_ACCESS_KEY_ID:?export credentials first, e.g. eval \"\$(aws configure export-credentials --format env)\"}"

echo "POST $API_URL (SigV4, region $REGION)"
# Credentials go to curl on stdin as a config line, not on the command line,
# so they never appear in the process list or in shell history.
printf 'user = "%s:%s"\n' "${AWS_ACCESS_KEY_ID}" "${AWS_SECRET_ACCESS_KEY}" |
  curl -sS -X POST "$API_URL" --config - \
    --aws-sigv4 "aws:amz:${REGION}:execute-api" \
    ${AWS_SESSION_TOKEN:+-H "x-amz-security-token: ${AWS_SESSION_TOKEN}"} \
    -H 'content-type: application/json' \
    -d '{
          "patient_id": "P-0001",
          "fields": {"reason": "smoke-test"}
        }' \
  | python3 -m json.tool
