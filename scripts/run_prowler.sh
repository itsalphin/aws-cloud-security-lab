#!/usr/bin/env bash
# Run Prowler 5.54.0 against the lab account (read-only) and write OCSF JSON to
# reports/prowler/. Uses a local `prowler` if it is 5.54.0, otherwise the official
# Docker image prowlercloud/prowler:5.54.0 with short-lived credentials exported from
# your CLI profile (nothing is written to disk inside the container).
#
#   PROFILE=cloudlab-scanner scripts/run_prowler.sh
#
# By default it keeps Prowler's own defaults and scans $REGION (us-east-1) only. Each of
# these changes one setting (results §7 and §8 explain why they matter for GT-06/08/22):
#   ALL_REGIONS=1  scan every enabled region instead of $REGION only
#   SCAN_UNUSED=1  add --scan-unused-services (e.g. security groups attached to nothing)
#   OBJECT_ACL=1   turn on the object-ACL check: a copy of Prowler's own config.yaml with
#                  s3_bucket_object_public_enabled set to True and nothing else changed
#   CHECKS="a b"   run only these checks
#   LABEL=name     added to the output file name
#
# Cost: Prowler only makes read/list/describe calls; it does not call Cost Explorer.
set -euo pipefail

VERSION="5.54.0"
IMAGE="prowlercloud/prowler:$VERSION"
PROFILE="${PROFILE:-${AWS_PROFILE:-}}"
REGION="${REGION:-us-east-1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/reports/prowler"
NAME="prowler-$(date -u +%Y%m%dT%H%M%SZ)${LABEL:+-$LABEL}"
mkdir -p "$OUT"

if command -v prowler >/dev/null 2>&1 && prowler --version 2>/dev/null | grep -q "$VERSION"; then
  runner=local
elif command -v docker >/dev/null 2>&1; then
  runner=docker
else
  echo "Need either prowler $VERSION (pip install prowler==$VERSION) or Docker." >&2
  exit 2
fi

args=(--output-formats json-ocsf html --output-filename "$NAME")
[ "${ALL_REGIONS:-0}" = 1 ] || args+=(--region "$REGION")
[ "${SCAN_UNUSED:-0}" = 1 ] && args+=(--scan-unused-services)
# shellcheck disable=SC2206 # CHECKS is a space-separated list on purpose
[ -n "${CHECKS:-}" ] && args+=(--checks ${CHECKS})

config=""
if [ "${OBJECT_ACL:-0}" = 1 ]; then
  config="$OUT/$NAME.config.yaml"
  if [ "$runner" = docker ]; then
    docker run --rm --entrypoint cat "$IMAGE" /home/prowler/prowler/config/config.yaml > "$config"
  else
    py="$(head -1 "$(command -v prowler)" | sed 's/^#!//')"
    cp "$("$py" -c 'import os, prowler; print(os.path.join(os.path.dirname(prowler.__file__), "config", "config.yaml"))')" "$config"
  fi
  sed -i.bak 's/^  s3_bucket_object_public_enabled: False$/  s3_bucket_object_public_enabled: True/' "$config"
  rm -f "$config.bak"
  if [ "$(grep -c '^  s3_bucket_object_public_enabled: True$' "$config")" != 1 ]; then
    echo "Could not turn on s3_bucket_object_public_enabled in $config" >&2
    exit 1
  fi
  echo "Prowler config: $config (default config.yaml, object-ACL check on)"
fi

echo "Prowler $VERSION ($runner): ${args[*]}"
if [ "$runner" = local ]; then
  prowler aws ${PROFILE:+--profile "$PROFILE"} "${args[@]}" --output-directory "$OUT" \
    ${config:+--config-file "$config"} || true
else
  creds="$(aws configure export-credentials ${PROFILE:+--profile "$PROFILE"} --format env-no-export)"
  env_args=()
  while IFS= read -r line; do [ -n "$line" ] && env_args+=(-e "$line"); done <<< "$creds"
  mounts=(-v "$OUT:/home/prowler/output")
  [ -n "$config" ] && mounts+=(-v "$config:/home/prowler/custom-config.yaml:ro")
  docker run --rm "${env_args[@]}" -e AWS_DEFAULT_REGION="$REGION" "${mounts[@]}" "$IMAGE" \
    aws "${args[@]}" --output-directory /home/prowler/output \
    ${config:+--config-file /home/prowler/custom-config.yaml} || true
fi
# Prowler exits 3 when it finds FAILs; that is expected here.
ls -1 "$OUT/$NAME".* 2>/dev/null || { echo "Prowler produced no output" >&2; exit 1; }
echo "OCSF: $OUT/$NAME.ocsf.json"
