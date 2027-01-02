#!/usr/bin/env bash
set -Eeuo pipefail

main() {
  if (( $# < 2 )); then
    printf 'usage: find-polluter.sh PATH AUDIT_MODULE...\n' >&2
    return 2
  fi
  local watched="$1" module status
  shift
  if [[ -e "$watched" || -L "$watched" ]]; then
    printf 'Path already exists; cannot attribute its creation.\n' >&2
    return 2
  fi
  for module in "$@"; do
    case "$module" in
      tools.source_syntax|tools.terminology_guard|tools.mock_audit|tools.readme_audit|tools.privacy_guard|tools.agent_customizations_audit) ;;
      *) printf 'Expected a supported public project audit.\n' >&2; return 2 ;;
    esac
  done
  for module in "$@"; do
    status=0
    python3 -m "$module" </dev/null || status=$?
    if [[ -e "$watched" || -L "$watched" ]]; then
      printf 'Path appeared during %s (exit %d).\n' "$module" "$status" >&2
      return 1
    fi
    if (( status != 0 )); then
      printf '%s failed (exit %d); investigation incomplete.\n' "$module" "$status" >&2
      return "$status"
    fi
  done
  printf 'Path absent after %d completed audits.\n' "$#"
}
main "$@"
