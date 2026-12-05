#!/usr/bin/env bash
# modules/acme.sh - ACME failure classification and contact-only retry
set -Eeuo pipefail

# Certbot's own output names the account contact, so a failure is classified
# from the log and the log itself is never printed. Only these categories are
# acted on; anything else keeps the caller's original diagnostic.
acme_failure_kind() {
    local log="${1:?an ACME log path is required}"
    if grep -Eq 'invalidContact|contact email has invalid domain|valid public suffix' "$log" 2>/dev/null; then
        printf 'invalid_contact'
    elif grep -Eq 'rateLimited|too many (certificates|failed authorizations)' "$log" 2>/dev/null; then
        printf 'rate_limit'
    else
        printf 'other'
    fi
}

# acme_should_correct_contact KIND INTERACTIVE ATTEMPT
# Only the interactive installer may replace a rejected contact, and only once:
# a repeated rejection is the CA's answer, not something a second prompt fixes.
acme_should_correct_contact() {
    local kind="$1" interactive="$2" attempt="$3"
    [[ "$kind" == "invalid_contact" ]] && (( interactive == 1 )) && (( attempt == 0 ))
}

# acme_acquire_with_contact_correction ACQUIRE EMAIL_REF INTERACTIVE [ROLLBACK] [READ_EMAIL] [MESSAGE]
#
# ACQUIRE runs one certificate attempt and sets ACME_LAST_ERROR. On the first
# `invalid_contact` result the caller's own safe ROLLBACK runs, then exactly one
# corrected email is read and ACQUIRE is retried. A non-interactive caller and
# any other failure never prompt: they keep the actionable cause and fail. The
# email is a name reference so the corrected value reaches the plan and the
# remaining orders instead of dying in this function.
acme_acquire_with_contact_correction() {
    local acquire="$1" email_ref="$2" interactive="$3"
    local rollback="${4:-true}" read_email="${5:-wizard_read_email}"
    local message="${6:-The certificate authority rejected the ACME contact email.}"
    local -n email="$email_ref"
    local attempt=0 kind="" corrected
    while true; do
        if "$acquire"; then
            return 0
        fi
        kind="${ACME_LAST_ERROR:-other}"
        "$rollback" || true
        if acme_should_correct_contact "$kind" "$interactive" "$attempt"; then
            printf '%s\n' "$message" >&2
            corrected=$("$read_email") || return 1
            email="$corrected"
            attempt=1
            continue
        fi
        case "$kind" in
            invalid_contact)
                printf 'Error: the CA rejected the ACME contact email. It only receives CA notices; it is not the Panel login. Correct the contact and retry.\n' >&2
                ;;
            rate_limit)
                printf 'Error: the CA rate-limited this request; retrying the same input will not help.\n' >&2
                ;;
        esac
        return 1
    done
}
