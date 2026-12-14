#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/validate-security-observatory.sh <target-org-alias> [RunLocalTests|RunSpecifiedTests|RunAllTestsInOrg] [specified-tests]

Examples:
  scripts/validate-security-observatory.sh my-sandbox
  scripts/validate-security-observatory.sh my-sandbox RunSpecifiedTests Security_Observatory_All
EOF
}

write_section() {
  printf '\n=== %s ===\n' "$1"
}

target_org="${1:-}"
test_level="${2:-RunLocalTests}"
specified_tests="${3:-}"

if [[ -z "$target_org" ]]; then
  usage
  exit 1
fi

case "$test_level" in
  RunLocalTests|RunSpecifiedTests|RunAllTestsInOrg)
    ;;
  *)
    printf 'Unsupported test level: %s\n' "$test_level" >&2
    usage
    exit 1
    ;;
esac

if [[ "$test_level" == "RunSpecifiedTests" && -z "$specified_tests" ]]; then
  printf 'RunSpecifiedTests requires a comma-separated test list as the third argument.\n' >&2
  usage
  exit 1
fi

write_section "Git pre-check"
git status --short

write_section "Salesforce CLI"
sf version

write_section "Target org display"
sf org display --target-org "$target_org"

write_section "Dry-run deploy validation"
deploy_command=(
  sf project deploy start
  --dry-run
  --source-dir force-app/main/default
  --target-org "$target_org"
  --test-level "$test_level"
)

if [[ "$test_level" == "RunSpecifiedTests" ]]; then
  deploy_command+=(--tests "$specified_tests")
fi

printf 'Command:'
printf ' %q' "${deploy_command[@]}"
printf '\n'

"${deploy_command[@]}"
