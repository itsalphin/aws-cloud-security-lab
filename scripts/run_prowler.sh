#!/usr/bin/env bash
# Run Prowler 5.54.0 against the lab account (us-east-1 only, read-only) and write OCSF JSON
# to reports/prowler/. Uses a local `prowler` if it is 5.54.0, otherwise the official
# Docker image prowlercloud/prowler:5.54.0 with short-lived credentials exported from
# your CLI profile (nothing is written to disk inside the container).
#
#   PROFILE=cloudlab-scanner scripts/run_prowler.sh
#
# Cost: Prowler only makes read/list/describe calls; it does not call Cost Explorer.
set -euo pipefail

VERSION="5.54.0"
PROFILE="${PROFILE:-${AWS_PROFILE:-}}"
REGION="${REGION:-us-east-1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/reports/prowler"
NAME="prowler-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"

if command -v prowler >/dev/null 2>&1 && prowler --version 2>/dev/null | grep -q "$VERSION"; then
  prowler aws ${PROFILE:+--profile "$PROFILE"} --region "$REGION" \
    --output-formats json-ocsf html --output-directory "$OUT" --output-filename "$NAME" || true
elif command -v docker >/dev/null 2>&1; then
  creds="$(aws configure export-credentials ${PROFILE:+--profile "$PROFILE"} --format env-no-export)"
  env_args=()
  while IFS= read -r line; do [ -n "$line" ] && env_args+=(-e "$line"); done <<< "$creds"
  docker run --rm "${env_args[@]}" -e AWS_DEFAULT_REGION="$REGION" \
    -v "$OUT:/home/prowler/output" "prowlercloud/prowler:$VERSION" \
    aws --region "$REGION" --output-formats json-ocsf html \
    --output-directory /home/prowler/output --output-filename "$NAME" || true
else
  echo "Need either prowler $VERSION (pip install prowler==$VERSION) or Docker." >&2
  exit 2
fi
# Prowler exits 3 when it finds FAILs; that is expected here.
ls -1 "$OUT/$NAME".* 2>/dev/null || { echo "Prowler produced no output" >&2; exit 1; }
echo "OCSF: $OUT/$NAME.ocsf.json"
