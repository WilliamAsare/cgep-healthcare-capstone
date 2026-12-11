#!/usr/bin/env bash
# Collect the live configuration of every deployed control into one JSON
# document (stdout). Read-only. Any call that fails yields null, which the
# runtime policies treat as drift rather than as a pass.
#
# Used by the grc-gate apply job (post-deploy verification) and by the
# scheduled continuous-evidence workflow.
set -uo pipefail

REGION="${AWS_REGION:-us-east-1}"
PREFIX="acme-health-intake"
VAULT="${EVIDENCE_BUCKET:-cgep-lab-grc-evidence-vault-b0851804}"
TRAIL="${PREFIX}-management-trail"
DETECTIONS_FILE="$(cd "$(dirname "$0")/.." && pwd)/detections/data.json"

q() { "$@" --region "$REGION" --output json 2>/dev/null || echo null; }
first_name() { "$@" --region "$REGION" --output text 2>/dev/null | awk 'NF{print $1; exit}'; }

ACCOUNT=$(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo unknown)

UPLOADS=$(first_name aws s3api list-buckets --query "Buckets[?starts_with(Name,'${PREFIX}-uploads-')].Name")
TRAIL_BUCKET=$(first_name aws s3api list-buckets --query "Buckets[?starts_with(Name,'${PREFIX}-cloudtrail-')].Name")
TABLE=$(first_name aws dynamodb list-tables --query "TableNames[?starts_with(@,'${PREFIX}-submissions-')]")
FUNCTION=$(first_name aws lambda list-functions --query "Functions[?starts_with(FunctionName,'${PREFIX}-handler-')].FunctionName")
API_ID=$(first_name aws apigatewayv2 get-apis --query "Items[?starts_with(Name,'${PREFIX}-api-')].ApiId")

bucket_state() {
  local b="$1"
  if [ -z "$b" ]; then echo null; return; fi
  local policy
  policy=$(aws s3api get-bucket-policy --bucket "$b" --region "$REGION" --query Policy --output text 2>/dev/null || echo "")
  jq -n \
    --arg name "$b" \
    --argjson encryption "$(q aws s3api get-bucket-encryption --bucket "$b")" \
    --argjson versioning "$(q aws s3api get-bucket-versioning --bucket "$b")" \
    --argjson public_access_block "$(q aws s3api get-public-access-block --bucket "$b")" \
    --argjson policy "$( [ -n "$policy" ] && echo "$policy" || echo null)" \
    '{name: $name, encryption: $encryption, versioning: $versioning, public_access_block: $public_access_block, policy: $policy}'
}

key_rotation() {
  local key_id
  key_id=$(aws kms describe-key --key-id "alias/$1" --region "$REGION" --query KeyMetadata.KeyId --output text 2>/dev/null || echo "")
  if [ -z "$key_id" ]; then echo null; return; fi
  q aws kms get-key-rotation-status --key-id "$key_id"
}

LAMBDA=$( [ -n "$FUNCTION" ] && q aws lambda get-function-configuration --function-name "$FUNCTION" || echo null)
VPC_ID=$(echo "$LAMBDA" | jq -r '.VpcConfig.VpcId // empty')

DETECTIONS=$(jq -r '.detections.rules | keys[]' "$DETECTIONS_FILE" | while read -r key; do
  name="acme-health-${key//_/-}"
  jq -n --arg key "$key" --arg name "$name" \
    --argjson rule "$(q aws events describe-rule --name "$name")" \
    --argjson targets "$(q aws events list-targets-by-rule --rule "$name")" \
    '{key: $key, name: $name, state: ($rule.State // null), event_pattern: ($rule.EventPattern // null), target_arns: [($targets.Targets // [])[].Arn]}'
done | jq -s .)

# shellcheck disable=SC2016  # '$default' is the literal API Gateway stage name
jq -n \
  --arg collected_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg account "$ACCOUNT" \
  --arg region "$REGION" \
  --argjson uploads_bucket "$(bucket_state "$UPLOADS")" \
  --argjson cloudtrail_bucket "$(bucket_state "$TRAIL_BUCKET")" \
  --argjson vault "$(jq -n --argjson e "$(q aws s3api get-bucket-encryption --bucket "$VAULT")" --argjson l "$(q aws s3api get-object-lock-configuration --bucket "$VAULT")" '{encryption: $e, object_lock: $l}')" \
  --argjson dynamodb "$( [ -n "$TABLE" ] && jq -n --argjson t "$(q aws dynamodb describe-table --table-name "$TABLE")" --argjson b "$(q aws dynamodb describe-continuous-backups --table-name "$TABLE")" '{table: $t.Table, backups: $b.ContinuousBackupsDescription}' || echo null)" \
  --argjson lambda "$LAMBDA" \
  --argjson api_stage "$( [ -n "$API_ID" ] && q aws apigatewayv2 get-stage --api-id "$API_ID" --stage-name '$default' || echo null)" \
  --argjson trail "$(jq -n --argjson s "$(q aws cloudtrail get-trail-status --name "$TRAIL")" --argjson d "$(q aws cloudtrail describe-trails --trail-name-list "$TRAIL")" '{status: $s, config: ($d.trailList[0] // null)}')" \
  --argjson key_rotation "$(jq -n --argjson phi "$(key_rotation acme-health-phi)" --argjson evidence "$(key_rotation acme-health-evidence)" --argjson audit "$(key_rotation acme-health-audit)" '{phi: $phi, evidence: $evidence, audit: $audit}')" \
  --argjson detections "$DETECTIONS" \
  --argjson alert_topic "$(q aws sns get-topic-attributes --topic-arn "arn:aws:sns:${REGION}:${ACCOUNT}:acme-health-security-alerts" | jq '.Attributes // null')" \
  --argjson flow_logs "$( [ -n "$VPC_ID" ] && q aws ec2 describe-flow-logs --filter "Name=resource-id,Values=$VPC_ID" | jq '.FlowLogs // []' || echo null)" \
  --argjson alarms "$(q aws cloudwatch describe-alarms --alarm-name-prefix acme-health- | jq '[(.MetricAlarms // [])[] | {AlarmName, Namespace, MetricName, Threshold, ActionsEnabled, AlarmActions, StateValue}]')" \
  '{collected_at: $collected_at, account: $account, region: $region,
    uploads_bucket: $uploads_bucket, cloudtrail_bucket: $cloudtrail_bucket, vault: $vault,
    dynamodb: $dynamodb, lambda: $lambda, api_stage: $api_stage, trail: $trail,
    key_rotation: $key_rotation, detections: $detections, alert_topic: $alert_topic, flow_logs: $flow_logs,
    alarms: $alarms}'
