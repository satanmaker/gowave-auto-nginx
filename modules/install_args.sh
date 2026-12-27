#!/usr/bin/env bash
# modules/install_args.sh - install argument contract shared by the CLI and the wizard
set -Eeuo pipefail

GOWAVE_INSTALL_USAGE="Usage: gowave-auto.sh install [--panel-only|--mode all-in-one|panel-only] [--protocol-pack 1|2|3|4] <panel-domain> <reality-domain> <email> [vision]"
GOWAVE_INSTALL_MODE="all-in-one"
GOWAVE_INSTALL_POSITIONAL=()
GOWAVE_INSTALL_PROTOCOL_PACK="auto"

# Parse an `install` invocation without touching the host. The three positional
# arguments keep their meaning; the mode is only ever a flag. Results are left
# in GOWAVE_INSTALL_MODE, GOWAVE_INSTALL_PROTOCOL_PACK and
# GOWAVE_INSTALL_POSITIONAL so the caller can run the
# mutation under its own lock.
parse_install_arguments() {
    GOWAVE_INSTALL_MODE="all-in-one"
    GOWAVE_INSTALL_POSITIONAL=()
    GOWAVE_INSTALL_PROTOCOL_PACK="auto"

    while (( $# > 0 )); do
        case "$1" in
            --protocol-pack)
                if (( $# < 2 )); then
                    echo "Error: --protocol-pack requires 1, 2, 3 or 4." >&2
                    return 2
                fi
                case "$2" in
                    1|2|3|4) GOWAVE_INSTALL_PROTOCOL_PACK="$2" ;;
                    *)
                        echo "Error: invalid protocol pack: $2 (expected 1, 2, 3 or 4)." >&2
                        return 2
                        ;;
                esac
                shift 2
                ;;
            --protocol-pack=*)
                case "${1#*=}" in
                    1|2|3|4) GOWAVE_INSTALL_PROTOCOL_PACK="${1#*=}" ;;
                    *)
                        echo "Error: invalid protocol pack: ${1#*=} (expected 1, 2, 3 or 4)." >&2
                        return 2
                        ;;
                esac
                shift
                ;;
            --panel-only)
                GOWAVE_INSTALL_MODE="panel-only"
                shift
                ;;
            --mode)
                if (( $# < 2 )); then
                    echo "Error: --mode requires all-in-one or panel-only." >&2
                    return 2
                fi
                case "$2" in
                    all-in-one|panel-only)
                        GOWAVE_INSTALL_MODE="$2"
                        ;;
                    *)
                        echo "Error: unsupported installation mode: $2 (expected all-in-one or panel-only)." >&2
                        return 2
                        ;;
                esac
                shift 2
                ;;
            --mode=*)
                case "${1#*=}" in
                    all-in-one|panel-only)
                        GOWAVE_INSTALL_MODE="${1#*=}"
                        ;;
                    *)
                        echo "Error: unsupported installation mode: ${1#*=} (expected all-in-one or panel-only)." >&2
                        return 2
                        ;;
                esac
                shift
                ;;
            --)
                shift
                while (( $# > 0 )); do
                    GOWAVE_INSTALL_POSITIONAL+=("$1")
                    shift
                done
                ;;
            -*)
                echo "Error: unknown install option: $1" >&2
                echo "$GOWAVE_INSTALL_USAGE" >&2
                return 2
                ;;
            *)
                GOWAVE_INSTALL_POSITIONAL+=("$1")
                shift
                ;;
        esac
    done

    if [[ "$GOWAVE_INSTALL_MODE" == "panel-only" && ${#GOWAVE_INSTALL_POSITIONAL[@]} -ge 4 ]]; then
        echo "Error: --panel-only deploys no traffic plane, so it accepts no Vision domain." >&2
        return 2
    fi

    if [[ "$GOWAVE_INSTALL_MODE" == "panel-only" && "$GOWAVE_INSTALL_PROTOCOL_PACK" != "auto" ]]; then
        echo "Error: --panel-only deploys no traffic node, so it accepts no --protocol-pack." >&2
        return 2
    fi

    local vision_arg=""
    if (( ${#GOWAVE_INSTALL_POSITIONAL[@]} >= 4 )); then
        vision_arg="${GOWAVE_INSTALL_POSITIONAL[3]:-}"
    else
        vision_arg="${GOWAVE_VISION_DOMAIN:-${VISION_DOMAIN:-}}"
    fi
    if [[ "$GOWAVE_INSTALL_PROTOCOL_PACK" != "auto" ]]; then
        case "$GOWAVE_INSTALL_PROTOCOL_PACK" in
            2|4)
                if [[ -z "$vision_arg" ]]; then
                    echo "Error: --protocol-pack $GOWAVE_INSTALL_PROTOCOL_PACK requires a Vision domain." >&2
                    return 2
                fi
                ;;
            1|3)
                if [[ -n "$vision_arg" ]]; then
                    echo "Error: --protocol-pack $GOWAVE_INSTALL_PROTOCOL_PACK excludes the Vision domain." >&2
                    return 2
                fi
                ;;
        esac
    fi

    return 0
}

# The installation mode the state records.
#
# An absent file is the not-yet-installed case and answers `all-in-one`. A file
# that exists but cannot be read or parsed is *not* the same thing: inventing a
# mode from it feeds a guess into every caller that writes configuration, so this
# answers nothing and returns 1, and the caller names the state error.
installation_mode_from_state() {
    local state_file="${1:-${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}}"
    if [[ ! -f "$state_file" ]]; then
        echo "all-in-one"
        return 0
    fi
    python3 - "$state_file" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        mode = json.load(handle).get("installationMode", "")
except (OSError, ValueError, AttributeError) as error:
    print(str(error), file=sys.stderr)
    raise SystemExit(1)
if mode not in ("all-in-one", "panel-only"):
    print(f"installationMode is {mode!r}", file=sys.stderr)
    raise SystemExit(1)
print(mode)
PY
}
