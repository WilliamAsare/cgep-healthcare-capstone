#!/usr/bin/env bash
# Validate the OSCAL catalog, profile and component definition with
# compliance-trestle. trestle only validates inside a trestle workspace,
# so this copies oscal/ into a throwaway workspace first.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

command -v trestle >/dev/null || { echo "install compliance-trestle first: pip install compliance-trestle" >&2; exit 2; }

cd "$WORK"
trestle init >/dev/null
# Lay files out the way trestle expects: <model-dir>/<name>/<model>.json
stage() {
  local src="$1" dir="$2" model="$3" name
  name="$(basename "$src" .json)"
  mkdir -p "$dir/$name"
  cp "$src" "$dir/$name/$model.json"
  echo "$src|$dir/$name/$model.json"
}

mapfile -t pairs < <(
  for f in "$REPO_ROOT"/oscal/catalogs/*.json;   do stage "$f" catalogs catalog; done
  for f in "$REPO_ROOT"/oscal/profiles/*.json;   do stage "$f" profiles profile; done
  for f in "$REPO_ROOT"/oscal/components/*.json; do stage "$f" component-definitions component-definition; done
)

status=0
for pair in "${pairs[@]}"; do
  src="${pair%%|*}"; staged="${pair#*|}"
  rel="${src#"$REPO_ROOT"/}"
  if trestle validate -f "$staged" >"$WORK/out.txt" 2>&1; then
    echo "VALID    $rel"
  else
    echo "INVALID  $rel"
    cat "$WORK/out.txt"
    status=1
  fi
done
exit $status
