#!/usr/bin/env bash
# modules/wizard.sh - the interactive setup wizard
#
# Collects an installation plan from the operator, validates it, and hands the
# panel host back to cmd_install in the same shape the positional arguments
# produce. Nothing here mutates the host: the plan is data until cmd_install
# acts on it.
set -Eeuo pipefail

_wizard_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=modules/i18n.sh
source "$_wizard_dir/i18n.sh"
# The wizard validates a field through the same contract the positional path
# uses, so the same answer is refused on both.
# shellcheck source=modules/preflight.sh
source "$_wizard_dir/preflight.sh"
# SSH bootstrap for unauthenticated reachability check
# shellcheck source=modules/ssh_bootstrap.sh
source "$_wizard_dir/ssh_bootstrap.sh"
# The exit country asked of a traffic node after it serves.
# shellcheck source=modules/geoip.sh
source "$_wizard_dir/geoip.sh"
# The draft an interrupted run leaves behind, and the checkpoints the install
# reads back on the next one.
# shellcheck source=modules/draft.sh
source "$_wizard_dir/draft.sh"

GOWAVE_PLAN_VARIANT=""
GOWAVE_PLAN_SHARED_DOMAIN="no"
# 1 when the operator has answered the shared-domain question, either in this
# run or in the restored draft. `no` on its own is also the initial value, so a
# resume must be able to tell an answer from a default.
GOWAVE_PLAN_SHARED_ANSWERED=0
# The certificate count whose shared-domain consent the operator already gave,
# so re-running the checks at review does not ask the same question twice.
GOWAVE_PLAN_SHARED_CONFIRMED_COUNT=""
# The reviewed names the consent was given for. A domain edit that keeps the
# certificate count would otherwise reuse a yes for a different SAN set.
GOWAVE_PLAN_SHARED_CONFIRMED_SCOPE=""
GOWAVE_PLAN_PANEL_VISION="no"
GOWAVE_PLAN_PANEL_NAME=""
GOWAVE_PLAN_REALITY_NAME=""
# The cover domain is an owned name of its own, empty until the operator selects
# one at review: the plan never guesses it from the Panel domain's suffix.
GOWAVE_PLAN_COVER_DOMAIN=""
GOWAVE_PLAN_COVER_WWW="no"
GOWAVE_PLAN_VISION_NAME=""
GOWAVE_PLAN_LOCAL_PACK=""
GOWAVE_PLAN_EMAIL=""
GOWAVE_PLAN_NODE_COUNT=0
GOWAVE_PLAN_NODE_NAMES=()
GOWAVE_PLAN_NODE_REALITY=()
GOWAVE_PLAN_NODE_VISION=()
GOWAVE_PLAN_NODE_PACK=()
GOWAVE_PLAN_NODE_SERVER_ROUTING=()
# The draft identity each planned node was reviewed under. It travels beside
# the other node arrays because a node held out of a resumed batch compacts
# them: a key derived from the remaining position would name a sibling.
GOWAVE_PLAN_NODE_KEYS=()
# Components a resumed reconciliation held out of the batch, as summary rows.
# They are shown and stored with the batch they were removed from, but they are
# not failures: offering a blind retry would mutate a Node whose identity the
# resume could not confirm.
GOWAVE_HELD_NODES=()
# Display names for the Panel and the subscriptions, independent of DNS: the
# local node's name and one per remote node. Empty means "the product default".
GOWAVE_PLAN_LOCAL_LABEL=""
GOWAVE_PLAN_NODE_LABELS=()
# The names the last resolution check could not answer. The repair step walks
# this list instead of restarting collection, so a name that does not resolve
# costs the operator the field that holds it and nothing else.
GOWAVE_PLAN_UNRESOLVED=()
GOWAVE_PLAN_CASCADE_COUNT=0
GOWAVE_PLAN_CASCADE_IDS=()
GOWAVE_PLAN_CASCADE_ENTRIES=()
GOWAVE_PLAN_CASCADE_EXITS=()
GOWAVE_PLAN_CASCADE_COMPOSITIONS=()
GOWAVE_PLAN_CASCADE_DIRECT_ENTRY=()
GOWAVE_PLAN_CASCADE_DIRECT_EXIT=()
GOWAVE_PLAN_CASCADE_ACCESS=()
# The client-routing preset the operator chose: `none` leaves every Panel
# subscription template as it is. It is asked at review, so a resumed plan and a
# positional install both start from `none`. The default is `:-` because this
# file is sourced by every entrypoint: a bare assignment would overwrite the
# value an acceptance run hands in through the environment.
GOWAVE_PLAN_ROUTING_PRESET="${GOWAVE_PLAN_ROUTING_PRESET:-}"
GOWAVE_PLAN_SERVER_ROUTING_PRESET="${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-}"

wizard_reset_plan() {
    GOWAVE_PLAN_VARIANT=""
    GOWAVE_PLAN_ROUTING_PRESET=""
    GOWAVE_PLAN_SERVER_ROUTING_PRESET=""
    GOWAVE_PLAN_SHARED_DOMAIN="no"
    GOWAVE_PLAN_SHARED_CONFIRMED_COUNT=""
    GOWAVE_PLAN_SHARED_CONFIRMED_SCOPE=""
    GOWAVE_PLAN_PANEL_VISION="no"
    GOWAVE_PLAN_PANEL_NAME=""
    GOWAVE_PLAN_REALITY_NAME=""
    GOWAVE_PLAN_COVER_DOMAIN=""
    GOWAVE_PLAN_COVER_WWW="no"
    GOWAVE_PLAN_VISION_NAME=""
    GOWAVE_PLAN_LOCAL_PACK=""
    GOWAVE_PLAN_EMAIL=""
    GOWAVE_PLAN_NODE_COUNT=0
    GOWAVE_PLAN_NODE_NAMES=()
    GOWAVE_PLAN_NODE_REALITY=()
    GOWAVE_PLAN_NODE_VISION=()
    GOWAVE_PLAN_NODE_PACK=()
    GOWAVE_PLAN_NODE_SERVER_ROUTING=()
    GOWAVE_PLAN_NODE_KEYS=()
    GOWAVE_PLAN_LOCAL_LABEL=""
    GOWAVE_PLAN_NODE_LABELS=()
    GOWAVE_PLAN_UNRESOLVED=()
    GOWAVE_PLAN_CASCADE_COUNT=0
    GOWAVE_PLAN_CASCADE_IDS=()
    GOWAVE_PLAN_CASCADE_ENTRIES=()
    GOWAVE_PLAN_CASCADE_EXITS=()
    GOWAVE_PLAN_CASCADE_COMPOSITIONS=()
    GOWAVE_PLAN_CASCADE_DIRECT_ENTRY=()
    GOWAVE_PLAN_CASCADE_DIRECT_EXIT=()
    GOWAVE_PLAN_CASCADE_ACCESS=()
}

# The wizard is the only entrypoint that reads answers, and only when the
# operator gave it nothing to work with.
wizard_should_run() {
    (( $# == 0 )) && [[ -t 0 ]]
}

wizard_normalize_name() {
    local name="${1,,}"
    printf '%s' "${name%.}"
}

wizard_validate_hostname() {
    preflight_validate_hostname "$1"
}

wizard_validate_email() {
    preflight_validate_email "$1"
}

# Every name the plan already holds, as "owner<TAB>name". The owner label comes
# from the catalog because it is printed inside the duplicate refusal.
_wizard_plan_pairs() {
    local i
    if [[ -n "$GOWAVE_PLAN_PANEL_NAME" ]]; then
        printf '%s\t%s\n' "$(t wizard.owner.panel_host)" "$GOWAVE_PLAN_PANEL_NAME"
    fi
    if [[ -n "$GOWAVE_PLAN_REALITY_NAME" ]]; then
        printf '%s\t%s\n' "$(t wizard.owner.panel_reality)" "$GOWAVE_PLAN_REALITY_NAME"
    fi
    if [[ -n "$GOWAVE_PLAN_COVER_DOMAIN" ]]; then
        printf '%s\t%s\n' "$(t wizard.owner.panel_cover)" "$GOWAVE_PLAN_COVER_DOMAIN"
    fi
    if [[ -n "$GOWAVE_PLAN_VISION_NAME" ]]; then
        printf '%s\t%s\n' "$(t wizard.owner.panel_vision)" "$GOWAVE_PLAN_VISION_NAME"
    fi
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        printf '%s\t%s\n' "$(tf wizard.owner.node "$((i + 1))")" "${GOWAVE_PLAN_NODE_NAMES[$i]}"
        if [[ -n "${GOWAVE_PLAN_NODE_REALITY[$i]}" ]]; then
            printf '%s\t%s\n' "$(tf wizard.owner.node_reality "$((i + 1))")" \
                "${GOWAVE_PLAN_NODE_REALITY[$i]}"
        fi
        if [[ -n "${GOWAVE_PLAN_NODE_VISION[$i]}" ]]; then
            printf '%s\t%s\n' "$(tf wizard.owner.node_vision "$((i + 1))")" \
                "${GOWAVE_PLAN_NODE_VISION[$i]}"
        fi
    done
}

# Prints the owner of an already-used name and returns 1; returns 0 when free.
wizard_plan_name_owner() {
    local candidate owner name
    candidate=$(wizard_normalize_name "$1")
    while IFS=$'\t' read -r owner name; do
        [[ -n "$name" ]] || continue
        if [[ "$(wizard_normalize_name "$name")" == "$candidate" ]]; then
            printf '%s' "$owner"
            return 1
        fi
    done < <(_wizard_plan_pairs)
    return 0
}

_wizard_prompt_read() {
    local prompt="$1" answer=""
    printf '%s' "$prompt" >&2
    if ! IFS= read -r answer; then
        printf '\n' >&2
        return 1
    fi
    printf '%s' "$answer"
}

wizard_read_yes_no() {
    local prompt="$1" default="${2:-no}" answer
    while true; do
        answer=$(_wizard_prompt_read "$prompt") || return 1
        case "${answer,,}" in
            y|yes|д|да) return 0 ;;
            n|no|н|нет) return 1 ;;
            "") if [[ "$default" == "yes" ]]; then return 0; else return 1; fi ;;
            *) printf '%s\n' "$(t wizard.yes_no.invalid)" >&2 ;;
        esac
    done
}

wizard_read_protocol_pack() {
    local default="${1:-1}" answer
    while true; do
        printf '%s' "$(tf wizard.pack.menu "$default")" >&2
        if ! IFS= read -r answer; then
            printf '\n' >&2
            return 1
        fi
        answer="${answer:-$default}"
        case "$answer" in
            1|2|3|4) printf '%s' "$answer"; return 0 ;;
            *) printf '%s\n' "$(t wizard.pack.invalid)" >&2 ;;
        esac
    done
}

wizard_read_hostname() {
    local prompt="$1" allow_empty="${2:-no}" answer
    while true; do
        answer=$(_wizard_prompt_read "$prompt") || return 1
        answer=$(wizard_normalize_name "$answer")
        if [[ -z "$answer" ]]; then
            if [[ "$allow_empty" == "yes" ]]; then
                return 0
            fi
            printf '%s\n' "$(t wizard.name.empty)" >&2
            continue
        fi
        if wizard_validate_hostname "$answer"; then
            printf '%s' "$answer"
            return 0
        fi
        printf '%s\n' "$(tf wizard.name.invalid "$answer")" >&2
    done
}

# A hostname the plan does not hold yet. A duplicate is refused at the field, so
# the operator corrects that one answer and keeps every earlier one: losing the
# card to a name the plan already has would discard the Panel and the previous
# node. `pending` lists the names this card has already read (space separated).
wizard_read_plan_hostname() {
    local prompt="$1" allow_empty="${2:-no}" pending="${3:-}"
    local answer owner name
    while true; do
        answer=$(wizard_read_hostname "$prompt" "$allow_empty") || return 1
        if [[ -z "$answer" ]]; then
            return 0
        fi
        if ! owner=$(wizard_plan_name_owner "$answer"); then
            printf '%s\n' "$(tf wizard.name.duplicate "$answer" "$owner")" >&2
            continue
        fi
        for name in $pending; do
            if [[ "$(wizard_normalize_name "$name")" == "$answer" ]]; then
                printf '%s\n' "$(tf wizard.name.duplicate "$answer" "$(t wizard.owner.same_card)")" >&2
                continue 2
            fi
        done
        printf '%s' "$answer"
        return 0
    done
}

# Display names for the Panel and the subscriptions, independent of DNS. Trimming
# happens here rather than at the caller: " ams-01" and "ams-01 " are one name to
# the product, and two names that differ only by case read as one in a list.
wizard_normalize_label() {
    local label="$1"
    label="${label#"${label%%[![:space:]]*}"}"
    label="${label%"${label##*[![:space:]]}"}"
    printf '%s' "$label"
}

_wizard_label_pairs() {
    local i
    if [[ -n "$GOWAVE_PLAN_LOCAL_LABEL" ]]; then
        printf '%s\t%s\n' "$(t wizard.owner.local_node)" "$GOWAVE_PLAN_LOCAL_LABEL"
    fi
    for i in "${!GOWAVE_PLAN_NODE_LABELS[@]}"; do
        printf '%s\t%s\n' "$(tf wizard.owner.node_label "$((i + 1))")" "${GOWAVE_PLAN_NODE_LABELS[$i]}"
    done
}

# Prints the owner of a label the plan already holds and returns 1; 0 when free.
wizard_plan_label_owner() {
    local candidate owner label
    candidate=$(wizard_normalize_label "$1")
    while IFS=$'\t' read -r owner label; do
        [[ -n "$label" ]] || continue
        if [[ "${label,,}" == "${candidate,,}" ]]; then
            printf '%s' "$owner"
            return 1
        fi
    done < <(_wizard_label_pairs)
    return 0
}

# The Panel stores a node name in `nodes.name` as `varchar(64)`, and the name
# also reaches profile tags, Host remarks and the `node add` positional. Any
# non-blank name within that length is accepted — the operator's own words,
# spaces included — and a control character is the one shape a display name
# never needs. The identifier rule this replaced refused the `NL 1` default.
WIZARD_LABEL_MAX=64

wizard_validate_label() {
    local label
    label=$(wizard_normalize_label "$1")
    [[ -n "$label" ]] || return 1
    [[ "$label" != *[[:cntrl:]]* ]] || return 1
    (( ${#label} <= WIZARD_LABEL_MAX ))
}

# A display name: trimmed, non-blank, unique in the plan. A refusal names the
# owner and repeats only this question.
wizard_read_label() {
    local prompt="$1" answer owner
    while true; do
        answer=$(_wizard_prompt_read "$prompt") || return 1
        answer=$(wizard_normalize_label "$answer")
        if [[ -z "$answer" ]]; then
            printf '%s\n' "$(t wizard.name.label_empty)" >&2
            continue
        fi
        if ! wizard_validate_label "$answer"; then
            printf '%s\n' "$(t wizard.name.label_charset)" >&2
            continue
        fi
        if ! owner=$(wizard_plan_label_owner "$answer"); then
            printf '%s\n' "$(tf wizard.name.label_duplicate "$answer" "$owner")" >&2
            continue
        fi
        printf '%s' "$answer"
        return 0
    done
}

# Every node name the Panel inventory and the pending plan hold, one per line.
#
# Args: inventory text (may be empty). The plan half names the answers this run
# already accepted, so a node named earlier is never suggested again.
_wizard_known_node_names() {
    local inventory="${1:-}" name
    if [[ -n "$inventory" ]]; then
        while IFS=$'\t' read -r name _; do
            [[ -n "$name" ]] && printf '%s\n' "$name"
        done <<< "$inventory"
    fi
    while IFS=$'\t' read -r _ name; do
        [[ -n "$name" ]] && printf '%s\n' "$name"
    done < <(_wizard_label_pairs)
}

# The next free `<base> <N>`, counting the names the Panel and the plan hold.
#
# One more than the highest trailing number among names that read `<base> N`,
# case-insensitively, or `1` when none does. `NL` and a typed `ams-01` are both
# bases the reader can run this against, which is what makes a collision an
# offered name rather than a discarded answer.
#
# Args: base, inventory text (may be empty). Prints the suggestion.
wizard_node_name_suggestion() {
    local base="$1" inventory="${2:-}" name lower_name lower_base tail highest=0 number
    lower_base="${base,,}"
    while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        lower_name="${name,,}"
        [[ "$lower_name" == "$lower_base "* ]] || continue
        tail="${lower_name#"$lower_base "}"
        [[ "$tail" =~ ^[0-9]+$ ]] || continue
        number=$((10#$tail))
        (( number > highest )) && highest=$number
    done < <(_wizard_known_node_names "$inventory")
    printf '%s %d' "$base" "$((highest + 1))"
}

# Whether a name is already held, and by whom.
#
# The plan is checked first because it can name the owner; the Panel inventory
# answers for every registered node. Case alone is not a difference.
#
# Args: name, inventory text (may be empty). Prints the owner and returns 1 when
# the name is taken; prints nothing and returns 0 when it is free.
wizard_node_name_owner() {
    local candidate owner label inventory="${2:-}"
    candidate=$(wizard_normalize_label "$1")
    if owner=$(wizard_plan_label_owner "$candidate"); then
        :
    else
        printf '%s' "$owner"
        return 1
    fi
    if [[ -n "$inventory" ]]; then
        while IFS=$'\t' read -r label _; do
            [[ -n "$label" ]] || continue
            if [[ "${label,,}" == "${candidate,,}" ]]; then
                printf '%s' "$(t wizard.owner.panel_node)"
                return 1
            fi
        done <<< "$inventory"
    fi
    return 0
}

# The occupied names the operator can act on, one per line.
#
# A Panel row is listed when its `countryCode` is this node's country or its
# address is this node's address, so the answer to "what is called what here"
# is not every node of a large Panel. The names this run already accepted are
# listed too: they are this node's own neighbours, and the operator cannot see
# them anywhere else before the plan is applied.
#
# Args: country (may be empty), address (may be empty), inventory text.
wizard_node_name_list() {
    local country="$1" address="$2" inventory="${3:-}"
    local name row_address _port _uuid row_country
    if [[ -n "$inventory" ]]; then
        while IFS=$'\t' read -r name row_address _port _uuid row_country; do
            [[ -n "$name" ]] || continue
            if [[ -z "$country" && -z "$address" ]] \
                || [[ -n "$country" && "${row_country^^}" == "${country^^}" ]] \
                || [[ -n "$address" && "$row_address" == "$address" ]]; then
                printf '%s\n' "$name"
            fi
        done <<< "$inventory"
    fi
    while IFS=$'\t' read -r _ name; do
        [[ -n "$name" ]] && printf '%s\n' "$name"
    done < <(_wizard_label_pairs)
}

# Split a pasted name into a leading flag and the name after it.
#
# A regional-indicator pair is four UTF-8 bytes per letter, `F0 9F 87 A6` to
# `F0 9F 87 BF`, the last byte being the letter's index in the alphabet. Reading
# bytes instead of characters keeps this independent of the locale the wizard
# runs under, and the pair is removed as the exact string it matched.
#
# Args: typed name. Prints the code (empty when none) and the name on two lines.
wizard_split_name_flag() {
    local name first second code=""
    local -a bytes=()
    name=$(wizard_normalize_label "$1")
    read -r -a bytes <<< "$(printf '%s' "$name" | head -c 8 | od -An -tu1 -v)"
    if (( ${#bytes[@]} >= 8 )) \
        && [[ "${bytes[0]}" == 240 && "${bytes[1]}" == 159 && "${bytes[2]}" == 135 ]] \
        && [[ "${bytes[4]}" == 240 && "${bytes[5]}" == 159 && "${bytes[6]}" == 135 ]] \
        && (( bytes[3] >= 166 && bytes[3] <= 191 && bytes[7] >= 166 && bytes[7] <= 191 )); then
        first=$(printf "\\$(printf '%03o' $(( 65 + bytes[3] - 166 )))")
        second=$(printf "\\$(printf '%03o' $(( 65 + bytes[7] - 166 )))")
        code="$first$second"
        if country_is_assigned "$code"; then
            name="${name#"$(country_flag "$code")"}"
            name=$(wizard_normalize_label "$name")
        else
            code=""
        fi
    fi
    printf '%s\n%s' "$code" "$name"
}

# One node's display name, asked once its exit country is confirmed.
#
# The default is the next free `<country> <N>`; an occupied name is answered
# with the next free number for the typed name as a new suggestion, and Enter
# accepts it. A wholly rewritten name is stored as typed, with no code added. A
# pasted flag is removed from the name and, when no country is known yet, is the
# country: one flag in the label, never two.
#
# Args: country code (may be empty), the node's address (may be empty). Prints
# the accepted name and leaves the country the name implies in
# `GOWAVE_NODE_NAME_COUNTRY`. `list` or `?` prints the occupied names and asks
# again.
wizard_read_node_name() {
    local country="$1" address="${2:-}" inventory="" rc=0 suggestion answer owner flag_country
    GOWAVE_NODE_NAME_COUNTRY="$country"
    inventory=$(wizard_panel_inventory_names) || rc=$?
    if (( rc != 0 )); then
        inventory=""
        printf '%s\n' "$(t wizard.name.inventory_unreadable)" >&2
    fi
    suggestion=""
    [[ -n "$country" ]] && suggestion=$(wizard_node_name_suggestion "$country" "$inventory")
    while true; do
        if [[ -n "$suggestion" ]]; then
            answer=$(_wizard_prompt_read "$(tf wizard.name.node_prompt "$suggestion")") || return 1
        else
            answer=$(_wizard_prompt_read "$(t wizard.name.node_prompt_plain)") || return 1
        fi
        answer=$(wizard_normalize_label "$answer")
        case "${answer,,}" in
            list|\?)
                printf '%s\n' "$(t wizard.name.list_heading)" >&2
                wizard_node_name_list "$GOWAVE_NODE_NAME_COUNTRY" "$address" "$inventory" >&2
                continue
                ;;
        esac
        [[ -n "$answer" ]] || answer="$suggestion"
        { IFS= read -r flag_country; IFS= read -r answer; } <<< "$(wizard_split_name_flag "$answer")"
        if [[ -z "$GOWAVE_NODE_NAME_COUNTRY" && -n "$flag_country" ]]; then
            GOWAVE_NODE_NAME_COUNTRY="$flag_country"
            suggestion=$(wizard_node_name_suggestion "$flag_country" "$inventory")
        fi
        if ! wizard_validate_label "$answer"; then
            printf '%s\n' "$(t wizard.name.label_charset)" >&2
            continue
        fi
        if owner=$(wizard_node_name_owner "$answer" "$inventory"); then
            printf '%s' "$answer"
            return 0
        fi
        printf '%s\n' "$(tf wizard.name.label_duplicate "$answer" "$owner")" >&2
        suggestion=$(wizard_node_name_suggestion "$answer" "$inventory")
    done
}

# Records a display name next to the host it belongs to.
wizard_register_label() {
    local role="$1" label="$2"
    if [[ "$role" == "panel" ]]; then
        GOWAVE_PLAN_LOCAL_LABEL="$label"
    else
        GOWAVE_PLAN_NODE_LABELS+=("$label")
    fi
}

# The retry wrapper in `modules/acme.sh` is language-neutral; the wizard
# supplies its message so the positional path renders no catalog entry of its
# own.
wizard_acme_contact_message() {
    t wizard.acme.contact_rejected
}

# The registered domain of the Panel, only when it can be read without guessing.
#
# A Panel name under a role label (`panel.`, `ui.`, `admin.`, …) names its
# registered domain in the remainder, and that remainder keeps every label it
# had, so `panel.example.co.uk` suggests `example.co.uk`. Any other name offers
# no guess: taking the last two labels would turn `panel.example.co.uk` into
# `co.uk`, which is a public suffix and not a registration.
wizard_cover_domain_suggestion() {
    local panel="$1" first rest
    first="${panel%%.*}"
    rest="${panel#*.}"
    [[ "$rest" != "$panel" ]] || return 0
    case "${first,,}" in
        panel | ui | admin | cp | dashboard | control) ;;
        *) return 0 ;;
    esac
    [[ "$rest" == *.* ]] || return 0
    printf '%s' "$rest"
}

# Decides `www` from DNS, never from the operator's answer: the alias is added
# only when it answers on the same addresses as the domain and no other planned
# role already owns it. Every omission carries its reason.
wizard_cover_alias_decision() {
    local domain="$1" www="www.$1" domain_ips="" www_ips="" owner=""
    GOWAVE_PLAN_COVER_WWW="no"
    domain_ips=$(wizard_resolve_ipv4_all "$domain" | paste -sd' ' -)
    if [[ -z "$domain_ips" ]]; then
        printf '%s\n' "$(tf wizard.cover.www_omitted "$domain" "$(t wizard.cover.reason_domain)")"
        return 0
    fi
    if ! owner=$(wizard_plan_name_owner "$www"); then
        printf '%s\n' "$(tf wizard.cover.www_omitted "$domain" "$(tf wizard.cover.reason_role "$owner")")"
        return 0
    fi
    www_ips=$(wizard_resolve_ipv4_all "$www" | paste -sd' ' -)
    if [[ -z "$www_ips" ]]; then
        printf '%s\n' "$(tf wizard.cover.www_omitted "$domain" "$(t wizard.cover.reason_missing)")"
        return 0
    fi
    if [[ "$www_ips" != "$domain_ips" ]]; then
        printf '%s\n' "$(tf wizard.cover.www_omitted "$domain" "$(t wizard.cover.reason_foreign)")"
        return 0
    fi
    GOWAVE_PLAN_COVER_WWW="yes"
    printf '%s\n' "$(tf wizard.cover.www_added "$domain" "$domain")"
}

# One input, no second question: the domain is required for a new Panel that runs a
# cover site, and the alias is a reviewed consequence of its DNS.
wizard_read_cover_domain() {
    local suggestion="" answer="" owner=""
    suggestion=$(wizard_cover_domain_suggestion "$GOWAVE_PLAN_PANEL_NAME")
    while true; do
        if [[ -n "$suggestion" ]]; then
            answer=$(_wizard_prompt_read "$(tf wizard.cover.suggestion "$suggestion")") || return 1
            [[ -z "$answer" ]] && answer="$suggestion"
        else
            answer=$(_wizard_prompt_read "$(t wizard.cover.prompt)") || return 1
            if [[ -z "$answer" ]]; then
                printf '%s\n' "$(t wizard.cover.required)" >&2
                continue
            fi
        fi
        answer=$(wizard_normalize_name "$answer")
        if ! wizard_validate_hostname "$answer"; then
            printf '%s\n' "$(tf wizard.name.invalid "$answer")" >&2
            continue
        fi
        if ! wizard_resolve_ipv4_all "$answer" | grep -q .; then
            printf '%s\n' "$(tf wizard.cover.unresolved "$answer")" >&2
            continue
        fi
        if ! owner=$(wizard_plan_name_owner "$answer"); then
            printf '%s\n' "$(tf wizard.name.duplicate "$answer" "$owner")" >&2
            continue
        fi
        GOWAVE_PLAN_COVER_DOMAIN="$answer"
        wizard_cover_alias_decision "$answer"
        return 0
    done
}

wizard_read_email() {
    local answer
    while true; do
        answer=$(_wizard_prompt_read "$(t wizard.name.email)") || return 1
        if wizard_validate_email "$answer"; then
            printf '%s' "$answer"
            return 0
        fi
        printf '%s\n' "$(t wizard.email.invalid)" >&2
    done
}

wizard_select_language() {
    local configured="${GOWAVE_WIZARD_LANG:-}" answer
    if [[ -n "$configured" ]] && wizard_language_for "$configured" >/dev/null 2>&1; then
        set_wizard_language "$configured"
        return 0
    fi
    while true; do
        answer=$(_wizard_prompt_read "$(t wizard.language.prompt)") || return 1
        if set_wizard_language "$answer"; then
            return 0
        fi
        printf '%s\n' "$(t wizard.language.invalid)" >&2
    done
}

wizard_select_variant() {
    local answer
    while true; do
        printf '%s\n' "$(t wizard.variant.prompt)" >&2
        printf '%s\n' "$(t wizard.variant.option.all_in_one)" >&2
        printf '%s\n' "$(t wizard.variant.option.panel_only)" >&2
        printf '%s\n' "$(t wizard.variant.option.multi_node)" >&2
        printf '%s\n' "$(t wizard.variant.trial_note)" >&2
        answer=$(_wizard_prompt_read "> ") || return 1
        case "${answer,,}" in
            1|all-in-one|all_in_one|aio)
                GOWAVE_PLAN_VARIANT="all-in-one"
                return 0
                ;;
            2|panel-only|panel_only|panel)
                GOWAVE_PLAN_VARIANT="panel-only"
                return 0
                ;;
            3|multi-node|multi_node|multi)
                GOWAVE_PLAN_VARIANT="multi-node"
                return 0
                ;;
            *)
                printf '%s\n' "$(t wizard.variant.invalid)" >&2
                ;;
        esac
    done
}

wizard_read_node_count() {
    local answer
    while true; do
        answer=$(_wizard_prompt_read "$(t wizard.nodes.prompt)") || return 1
        if [[ "$answer" =~ ^[0-9]+$ ]] && (( 10#$answer >= 1 )); then
            printf '%s' "$((10#$answer))"
            return 0
        fi
        printf '%s\n' "$(t wizard.nodes.invalid)" >&2
    done
}

# The client-routing choice. A number rather than a name, because the answer
# decides which Panel templates change and the operator should not have to spell
# a file. An answer outside the list repeats only this question.
# The routing choices in one table: the printed options, the accepted range and
# the stored value all come from here, so a fourth line cannot be added to the
# menu without the prompt learning to accept it.
_wizard_routing_table() {
    printf '%s\t%s\n' "none" "wizard.routing.option_none"
    printf '%s\t%s\n' "full-tunnel" "wizard.routing.option_full"
    printf '%s\t%s\n' "split-ru" "wizard.routing.option_split"
}

wizard_read_routing_preset() {
    local answer="" value="" key="" index=0 count=0
    local -a values=() keys=()
    while IFS=$'\t' read -r value key; do
        values+=("$value")
        keys+=("$key")
    done < <(_wizard_routing_table)
    count=${#values[@]}
    printf '%s\n' "$(t wizard.routing.intro)" >&2
    for key in "${keys[@]}"; do
        printf '%s\n' "$(t "$key")" >&2
    done
    while true; do
        # End of input is the no-change answer: the default leaves every Panel
        # template alone, so a scripted plan that never reaches this question
        # behaves exactly as one that answered 1.
        if ! answer=$(_wizard_prompt_read "$(tf wizard.routing.prompt "$count")"); then
            printf '%s' "none"
            return 0
        fi
        if [[ -z "$answer" ]]; then
            printf '%s' "none"
            return 0
        fi
        if [[ "$answer" =~ ^[0-9]+$ ]] && (( 10#$answer >= 1 && 10#$answer <= count )); then
            index=$((10#$answer - 1))
            printf '%s' "${values[$index]}"
            return 0
        fi
        printf '%s\n' "$(tf wizard.routing.invalid "$count")" >&2
    done
}

# Shared server-side local bypass preset catalog, reader, and summary.
# Reused by both the installation/add-node wizard and the interactive `r` menu
# so both flows validate identical choices and display identical consequences.
_wizard_server_routing_table() {
    printf '%s\t%s\n' "off" "wizard.server_routing.option_off"
    printf '%s\t%s\n' "RU" "wizard.server_routing.option_ru"
    printf '%s\t%s\n' "CN" "wizard.server_routing.option_cn"
    printf '%s\t%s\n' "IR" "wizard.server_routing.option_ir"
}

wizard_normalize_server_routing_preset() {
    local raw="${1:-}"
    case "${raw^^}" in
        1|OFF) printf 'off' ;;
        2|RU) printf 'RU' ;;
        3|CN) printf 'CN' ;;
        4|IR) printf 'IR' ;;
        *) return 1 ;;
    esac
}

wizard_read_server_routing_preset() {
    local target_label="${1:-node}" current="${2:-off}"
    local answer="" value="" key="" normalized="" count=0
    local -a keys=()
    if ! current=$(wizard_normalize_server_routing_preset "$current"); then
        current="off"
    fi
    while IFS=$'\t' read -r value key; do
        keys+=("$key")
    done < <(_wizard_server_routing_table)
    count=${#keys[@]}
    printf '%s\n' "$(tf wizard.server_routing.intro "$target_label")" >&2
    for key in "${keys[@]}"; do
        printf '%s\n' "$(t "$key")" >&2
    done
    while true; do
        if ! answer=$(_wizard_prompt_read "$(tf wizard.server_routing.prompt "$count" "$current")"); then
            printf '%s' "$current"
            return 0
        fi
        if [[ -z "$answer" ]]; then
            printf '%s' "$current"
            return 0
        fi
        if normalized=$(wizard_normalize_server_routing_preset "$answer"); then
            printf '%s' "$normalized"
            return 0
        fi
        printf '%s\n' "$(tf wizard.server_routing.invalid "$count")" >&2
    done
}

wizard_server_routing_summary() {
    local preset="${1:-off}" target_label="${2:-node}" normalized=""
    if ! normalized=$(wizard_normalize_server_routing_preset "$preset"); then
        normalized="off"
    fi
    case "$normalized" in
        RU) printf '%s\n' "$(tf wizard.server_routing.summary_ru "$target_label")" ;;
        CN) printf '%s\n' "$(tf wizard.server_routing.summary_cn "$target_label")" ;;
        IR) printf '%s\n' "$(tf wizard.server_routing.summary_ir "$target_label")" ;;
        *)  printf '%s\n' "$(tf wizard.server_routing.summary_off "$target_label")" ;;
    esac
    printf '%s\n' "$(t wizard.server_routing.summary_exit_note)"
    printf '%s\n' "$(t wizard.server_routing.summary_cascade_scope)"
    printf '%s\n' "$(t wizard.server_routing.summary_ads_note)"
    if [[ "$normalized" != "off" ]]; then
        printf '%s\n' "$(t routing.warn.sni_spoof)"
    fi
}

# Registers one host. Validates the whole set before assigning anything, so a
# rejected reality name leaves the plan exactly as it was.
wizard_register_host() {
    local role="$1" panel_name="$2" reality="$3" vision="${4:-}"
    local -a names=() owners=()
    local i j taken

    names+=("$panel_name")
    owners+=("$(_wizard_owner_label "$role" "host")")
    names+=("$reality")
    owners+=("$(_wizard_owner_label "$role" "reality")")
    if [[ -n "$vision" ]]; then
        names+=("$vision")
        owners+=("$(_wizard_owner_label "$role" "Vision")")
    fi

    for i in "${!names[@]}"; do
        if ! wizard_validate_hostname "${names[$i]}"; then
            printf '%s\n' "$(tf wizard.name.invalid "${names[$i]}")" >&2
            return 1
        fi
        if taken=$(wizard_plan_name_owner "${names[$i]}"); then
            :
        else
            printf '%s\n' "$(tf wizard.name.duplicate "${names[$i]}" "$taken")" >&2
            return 1
        fi
        for j in "${!names[@]}"; do
            if (( j >= i )); then
                continue
            fi
            if [[ "$(wizard_normalize_name "${names[$j]}")" == "$(wizard_normalize_name "${names[$i]}")" ]]; then
                printf '%s\n' "$(tf wizard.name.duplicate "${names[$i]}" "${owners[$j]}")" >&2
                return 1
            fi
        done
    done

    if [[ "$role" == "panel" ]]; then
        GOWAVE_PLAN_PANEL_NAME="${names[0]}"
        GOWAVE_PLAN_REALITY_NAME="${names[1]}"
        GOWAVE_PLAN_VISION_NAME="${names[2]:-}"
        if [[ -n "$GOWAVE_PLAN_VISION_NAME" ]]; then
            GOWAVE_PLAN_PANEL_VISION="yes"
        else
            GOWAVE_PLAN_PANEL_VISION="no"
        fi
    else
        # The key is the position this node is being planned at, captured before
        # the append so a later compaction cannot renumber it.
        GOWAVE_PLAN_NODE_KEYS+=("node-$(( ${#GOWAVE_PLAN_NODE_NAMES[@]} + 1 ))")
        GOWAVE_PLAN_NODE_NAMES+=("${names[0]}")
        GOWAVE_PLAN_NODE_REALITY+=("${names[1]}")
        GOWAVE_PLAN_NODE_VISION+=("${names[2]:-}")
    fi
    return 0
}

_wizard_owner_label() {
    local role="$1" kind="$2"
    local index=$(( ${#GOWAVE_PLAN_NODE_NAMES[@]} + 1 ))
    if [[ "$role" == "panel" ]]; then
        case "$kind" in
            host) t wizard.owner.panel_host ;;
            reality) t wizard.owner.panel_reality ;;
            *) t wizard.owner.panel_vision ;;
        esac
    else
        case "$kind" in
            host) tf wizard.owner.node "$index" ;;
            reality) tf wizard.owner.node_reality "$index" ;;
            *) tf wizard.owner.node_vision "$index" ;;
        esac
    fi
}

# C = 2 + v_panel + 2N + k.
wizard_certificate_count() {
    local panel_vision="$1" nodes="$2" vision_nodes="$3"
    local count=2
    if [[ "$panel_vision" == "yes" ]]; then
        count=$((count + 1))
    fi
    count=$((count + 2 * nodes + vision_nodes))
    printf '%s' "$count"
}

# Largest node count that still fits the 50-per-7-days ceiling.
# vision_mode: none (k=0), all (k=N), or fixed (k=$3).
wizard_certificate_ceiling() {
    local panel_vision="$1" vision_mode="${2:-none}" fixed_k="${3:-0}"
    local nodes=0 k=0
    while true; do
        case "$vision_mode" in
            none) k=0 ;;
            all) k=$nodes ;;
            *) k=$fixed_k ;;
        esac
        if (( $(wizard_certificate_count "$panel_vision" "$nodes" "$k") > 50 )); then
            printf '%s' "$((nodes - 1))"
            return 0
        fi
        nodes=$((nodes + 1))
    done
}

wizard_plan_vision_count() {
    local count=0 vision
    for vision in "${GOWAVE_PLAN_NODE_VISION[@]}"; do
        if [[ -n "$vision" ]]; then
            count=$((count + 1))
        fi
    done
    printf '%s' "$count"
}

wizard_plan_certificate_count() {
    wizard_certificate_count "$GOWAVE_PLAN_PANEL_VISION" "$GOWAVE_PLAN_NODE_COUNT" "$(wizard_plan_vision_count)"
}

wizard_plan_certificate_ceiling() {
    local vision_count
    vision_count=$(wizard_plan_vision_count)
    if (( vision_count == 0 )); then
        wizard_certificate_ceiling "$GOWAVE_PLAN_PANEL_VISION" none
    elif (( vision_count == GOWAVE_PLAN_NODE_COUNT )); then
        wizard_certificate_ceiling "$GOWAVE_PLAN_PANEL_VISION" all
    else
        wizard_certificate_ceiling "$GOWAVE_PLAN_PANEL_VISION" fixed "$vision_count"
    fi
}

# Separate registered domains spend separate budgets; a shared one has to fit
# the whole cluster inside the 50-per-7-days limit, and even then it needs an
# explicit confirmation because the rest of that domain competes for the same
# budget. The consent belongs to the plan it was given for, so it is recorded
# against the reviewed names and the certificate count: review re-runs this
# check, and a yes for twelve certificates on one SAN set must not be read as a
# yes for twenty, or for the same count after a domain changed.
wizard_plan_certificate_scope() {
    local index
    {
        printf 'panel=%s\n' "$GOWAVE_PLAN_PANEL_NAME"
        printf 'reality=%s\n' "$GOWAVE_PLAN_REALITY_NAME"
        printf 'vision=%s\n' "$GOWAVE_PLAN_VISION_NAME"
        printf 'cover=%s\n' "$GOWAVE_PLAN_COVER_DOMAIN"
        printf 'cover_www=%s\n' "$GOWAVE_PLAN_COVER_WWW"
        for index in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
            printf 'node=%s|%s|%s\n' \
                "${GOWAVE_PLAN_NODE_NAMES[$index]}" \
                "${GOWAVE_PLAN_NODE_REALITY[$index]}" \
                "${GOWAVE_PLAN_NODE_VISION[$index]:-}"
        done
        printf 'count=%s\n' "$(wizard_plan_certificate_count)"
    } | sha256sum | cut -d' ' -f1
}

wizard_certificate_preflight() {
    local count ceiling message scope
    count=$(wizard_plan_certificate_count)
    if [[ "$GOWAVE_PLAN_SHARED_DOMAIN" != "yes" ]]; then
        printf '%s\n' "$(t wizard.cert.separate)"
        return 0
    fi
    printf '%s\n' "$(t wizard.cert.remaining_unknown)"
    ceiling=$(wizard_plan_certificate_ceiling)
    if (( count > 50 )); then
        printf '%s\n' "$(tf wizard.cert.shared_refused "$count")" >&2
        printf '%s\n' "$(tf wizard.cert.ceiling "$ceiling")" >&2
        GOWAVE_PLAN_SHARED_CONFIRMED_COUNT=""
        GOWAVE_PLAN_SHARED_CONFIRMED_SCOPE=""
        return 1
    fi
    scope=$(wizard_plan_certificate_scope)
    if [[ "$GOWAVE_PLAN_SHARED_CONFIRMED_SCOPE" == "$scope" ]]; then
        return 0
    fi
    message=$(tf wizard.cert.shared_within "$count" "$ceiling")
    if wizard_read_yes_no "$message" no; then
        GOWAVE_PLAN_SHARED_CONFIRMED_COUNT="$count"
        GOWAVE_PLAN_SHARED_CONFIRMED_SCOPE="$scope"
        return 0
    fi
    return 1
}

wizard_resolve_name() {
    local name="$1"
    local resolver="${GOWAVE_WIZARD_RESOLVER:-getent}"
    "$resolver" ahostsv4 "$name" >/dev/null 2>&1
}

# Control names answer from the same resolver the plan names use. A planned name
# that fails while these answer is a record to fix; when none answers, the
# installing host's resolver is the problem and the plan is unproven, not wrong.
wizard_resolver_works() {
    local probe
    local -a controls=(debian.org nginx.org)
    if [[ -n "${GOWAVE_WIZARD_CONTROL_NAMES:-}" ]]; then
        read -r -a controls <<< "$GOWAVE_WIZARD_CONTROL_NAMES"
    fi
    for probe in "${controls[@]}"; do
        [[ -z "$probe" ]] && continue
        if wizard_resolve_name "$probe"; then
            return 0
        fi
    done
    return 1
}

# Every IPv4 answer a name gives, each once. The onboarding refuses to pick one
# from a set, so this keeps the whole answer instead of the first line.
wizard_resolve_ipv4_all() {
    local name="$1"
    local resolver="${GOWAVE_WIZARD_RESOLVER:-getent}"
    "$resolver" ahostsv4 "$name" 2>/dev/null | awk 'NF { print $1 }' | sort -u
}

# The one IPv4 the caller may act on.
#
# 0 — prints exactly one address (a literal address is returned without a lookup)
# 2 — the name answers with several addresses; the caller must not choose one
# 1 — the name does not resolve, or no address was given
#
# A name that answers with several addresses is ambiguous: pinning one while
# SSH reaches another is the mismatch this decision prevents. Choosing the first
# line, as an earlier version did, made that mismatch possible.
wizard_resolve_ipv4() {
    local name="$1" address=""
    local -a answers=()
    if [[ "$name" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
        if preflight_validate_address "$name"; then
            printf '%s' "$name"
            return 0
        fi
        printf '%s\n' "$(tf wizard.ssh.address_invalid "$name")" >&2
        return 1
    fi
    while IFS= read -r address; do
        [[ -n "$address" ]] && answers+=("$address")
    done < <(wizard_resolve_ipv4_all "$name" || true)
    case "${#answers[@]}" in
        0) return 1 ;;
        1) printf '%s' "${answers[0]}"; return 0 ;;
        *)
            printf '%s\n' "$(tf wizard.ssh.address_ambiguous "$name" "${answers[*]}")" >&2
            return 2
            ;;
    esac
}

# Every planned name with the review field that owns it, one "field<TAB>name"
# per line in plan order. A name an operator has to fix is answered by the one
# field that asked for it, so the repair step never re-asks a card.
wizard_plan_name_fields() {
    local i
    printf 'panel_domain\t%s\n' "$GOWAVE_PLAN_PANEL_NAME"
    printf 'reality_domain\t%s\n' "$GOWAVE_PLAN_REALITY_NAME"
    if [[ -n "$GOWAVE_PLAN_COVER_DOMAIN" ]]; then
        printf 'cover_domain\t%s\n' "$GOWAVE_PLAN_COVER_DOMAIN"
    fi
    if [[ -n "${GOWAVE_PLAN_VISION_NAME:-}" ]]; then
        printf 'vision_domain\t%s\n' "$GOWAVE_PLAN_VISION_NAME"
    fi
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        printf 'node_name_%s\t%s\n' "$i" "${GOWAVE_PLAN_NODE_NAMES[$i]}"
        printf 'node_reality_%s\t%s\n' "$i" "${GOWAVE_PLAN_NODE_REALITY[$i]}"
        if [[ -n "${GOWAVE_PLAN_NODE_VISION[$i]:-}" ]]; then
            printf 'node_vision_%s\t%s\n' "$i" "${GOWAVE_PLAN_NODE_VISION[$i]}"
        fi
    done
}

# The review field that owns one planned name. Returns 1 with the field on
# stdout when it is found, 0 when the plan does not hold the name.
wizard_plan_field_for_name() {
    local wanted field name
    wanted=$(wizard_normalize_name "$1")
    while IFS=$'\t' read -r field name; do
        if [[ "$(wizard_normalize_name "$name")" == "$wanted" ]]; then
            printf '%s' "$field"
            return 1
        fi
    done < <(wizard_plan_name_fields)
    return 0
}

# Every planned name must answer before the first ACME order exists.
wizard_check_plan_names() {
    local -a names=() failed=()
    local name
    names+=("$GOWAVE_PLAN_PANEL_NAME")
    names+=("$GOWAVE_PLAN_REALITY_NAME")
    if [[ -n "$GOWAVE_PLAN_COVER_DOMAIN" ]]; then
        names+=("$GOWAVE_PLAN_COVER_DOMAIN")
    fi
    if [[ -n "$GOWAVE_PLAN_VISION_NAME" ]]; then
        names+=("$GOWAVE_PLAN_VISION_NAME")
    fi
    names+=("${GOWAVE_PLAN_NODE_NAMES[@]}")
    names+=("${GOWAVE_PLAN_NODE_REALITY[@]}")
    for name in "${GOWAVE_PLAN_NODE_VISION[@]}"; do
        if [[ -n "$name" ]]; then
            names+=("$name")
        fi
    done
    for name in "${names[@]}"; do
        if ! wizard_resolve_name "$name"; then
            failed+=("$name")
        fi
    done
    GOWAVE_PLAN_UNRESOLVED=("${failed[@]}")
    if (( ${#failed[@]} > 0 )); then
        # A resolver that answers nothing makes every planned name fail; that is
        # not evidence a record is wrong, so the operator is offered a recheck
        # instead of being sent to edit answers that may already be correct.
        if ! wizard_resolver_works; then
            GOWAVE_PLAN_DNS_STATE="resolver"
            printf '%s\n' "$(tf wizard.dns.resolver "${failed[*]}")" >&2
            return 2
        fi
        GOWAVE_PLAN_DNS_STATE="record"
        printf '%s\n' "$(tf wizard.dns.failed "${failed[*]}")" >&2
        return 1
    fi
    GOWAVE_PLAN_DNS_STATE="ok"
    return 0
}

# Sends each name that does not resolve back to the field that asked for it and
# re-reads exactly that answer; every other answer stays as it was. Returns 1
# only when the terminal stops answering, so a corrected plan keeps going.
_wizard_repair_unresolved_names() {
    local name field
    for name in "${GOWAVE_PLAN_UNRESOLVED[@]}"; do
        if ! field=$(wizard_plan_field_for_name "$name"); then
            printf '%s\n' \
                "$(tf wizard.dns.repair "$(_wizard_review_label "$field")" "$name")" >&2
            _wizard_review_edit_field "$field" quiet || return 1
        fi
    done
    GOWAVE_PLAN_UNRESOLVED=()
    return 0
}

# The single authorization step both collection and review run: certificate
# budget first, then resolution, with a failure routed to the field it names.
# A declined shared-budget consent is an answer and goes back to the review menu
# whole; only an exceeded ceiling is a field error, and the field it names is the
# node count that produced it.
wizard_authorize_plan() {
    if ! wizard_certificate_preflight; then
        if [[ "$GOWAVE_PLAN_SHARED_DOMAIN" == "yes" ]] \
            && (( $(wizard_plan_certificate_count) > 50 )); then
            printf '%s\n' \
                "$(tf wizard.cert.fix_node_count "$(wizard_plan_certificate_ceiling)")" >&2
            _wizard_review_edit_field node_count quiet || return 1
            wizard_certificate_preflight || return 1
        else
            return 1
        fi
    fi
    local names_rc=0
    wizard_check_plan_names || names_rc=$?
    if (( names_rc == 0 )); then
        return 0
    fi
    # A resolver failure preserves every answer: recheck it, and only a real
    # failure after a successful lookup is routed back to the field it names.
    while (( names_rc == 2 )); do
        if ! wizard_read_yes_no "$(tf wizard.dns.recheck)" yes; then
            return 1
        fi
        names_rc=0
        wizard_check_plan_names || names_rc=$?
    done
    if (( names_rc == 0 )); then
        return 0
    fi
    _wizard_repair_unresolved_names || return 1
    wizard_check_plan_names
}

# Checks SSH reachability for all remote nodes in the plan using ssh-keyscan.
# Returns 0 if all reachable, 1 if any unreachable. Prints status for each.
# Only runs during interactive wizard flow; the positional path never calls this.
wizard_check_ssh_reachable() {
    local i host port scanned expected
    local -a failed=()

    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        host="${GOWAVE_PLAN_NODE_NAMES[$i]}"
        port="${GOWAVE_SSH_PORT:-22}"

        printf '%s\n' "$(tf ssh_reach.prompt "$host")"
        if ! scanned=$(ssh_bootstrap_scan "$host" "$port" 2>&1); then
            # Distinguish timeout/refused from other errors
            case "$scanned" in
                *"timed out"*|*"Timeout"*)
                    printf '%s\n' "$(tf ssh_reach.timeout "$host")" >&2
                    ;;
                *"refused"*|*"Connection refused"*)
                    printf '%s\n' "$(tf ssh_reach.refused "$host")" >&2
                    ;;
                *"banner"*)
                    printf '%s\n' "$(t ssh_reach.banner)" >&2
                    ;;
                *)
                    printf '%s\n' "$(tf ssh_reach.fail "$host")" >&2
                    ;;
            esac
            failed+=("$host")
            continue
        fi

        # A here-string keeps the writer out of a pipeline: a reader that exits
        # before the write finishes would otherwise fail with SIGPIPE, and
        # `pipefail` plus `errexit` would abandon the reachability check.
        expected=$(ssh_bootstrap_fingerprint <<<"$scanned")
        if [[ -z "$expected" ]]; then
            printf '%s\n' "$(t ssh_reach.banner)" >&2
            failed+=("$host")
            continue
        fi

        # If the plan carries a fingerprint, verify it matches
        if [[ -n "${GOWAVE_SSH_FINGERPRINT:-}" ]]; then
            if ! ssh_bootstrap_fingerprint_matches "$GOWAVE_SSH_FINGERPRINT" "$expected"; then
                printf '%s\n' "$(tf ssh_reach.mismatch "$GOWAVE_SSH_FINGERPRINT" "$host")" >&2
                failed+=("$host")
                continue
            fi
        fi

        printf '%s\n' "$(tf ssh_reach.ok "$host")"
    done

    if (( ${#failed[@]} > 0 )); then
        return 1
    fi
    return 0
}

# Verify the Panel API this host runs.
#
# The Panel answers plaintext HTTP on 3000 and NGINX terminates TLS on 443 in
# front of it, so the probe names the Panel's own health route over the
# loopback: speaking TLS to 3000 could never succeed, and /api/health is not a
# route the Panel answers. This host is the only Panel the installer manages,
# so there is no second address to fall back on.
# Args: panel_address (the domain the Panel is served as, for the message)
# Returns 0 if the loopback answers, 1 otherwise.
wizard_verify_panel_api() {
    local panel_address="${1:-127.0.0.1}"
    local health="http://127.0.0.1:3000/api/system/health"
    local inventory_rc=0

    printf '%s\n' "$(tf wizard.add_node.panel_checking "$panel_address")"
    if ! curl -q --noproxy '*' -fsS --max-time 10 -o /dev/null "$health" 2>/dev/null; then
        printf '%s\n' "$(t wizard.add_node.panel_unreachable)" >&2
        return 1
    fi
    # A health response proves the listener, not this Panel's own state. The
    # credentials file and the node list are what an add-node action needs, and
    # a Node password or key is not requested until both are readable.
    wizard_panel_inventory_names >/dev/null || inventory_rc=$?
    case "$inventory_rc" in
        0) ;;
        4)
            printf '%s\n' "$(t wizard.add_node.panel_access_unavailable)" >&2
            return 1
            ;;
        3)
            printf '%s\n' "$(t wizard.add_node.panel_inventory_unreadable)" >&2
            return 1
            ;;
        *)
            printf '%s\n' "$(t wizard.add_node.panel_not_provisioned)" >&2
            return 1
            ;;
    esac
    printf '%s\n' "$(tf wizard.add_node.panel_verified "$panel_address")"
    return 0
}

wizard_plan_summary() {
    local i vision
    printf '%s\n' "$(t wizard.plan.summary)"
    printf '%s\n' "$(tf wizard.plan.panel_host "Panel" "$GOWAVE_PLAN_PANEL_NAME" "$GOWAVE_PLAN_REALITY_NAME" "${GOWAVE_PLAN_VISION_NAME:-none}")"
    if [[ -n "${GOWAVE_PLAN_LOCAL_PACK:-}" ]]; then
        printf '%s\n' "$(tf wizard.pack.plan "$GOWAVE_PLAN_LOCAL_PACK")"
    fi
    # The cover domain is its own owned name, so the plan states whether one was
    # selected instead of showing a suffix-derived guess as if it were chosen.
    if [[ -n "$GOWAVE_PLAN_COVER_DOMAIN" ]]; then
        local cover_display="$GOWAVE_PLAN_COVER_DOMAIN"
        if [[ "$GOWAVE_PLAN_COVER_WWW" == "yes" ]]; then
            cover_display="$cover_display, www.$GOWAVE_PLAN_COVER_DOMAIN"
        fi
        printf '%s\n' "$(tf wizard.plan.cover "$cover_display")"
    else
        printf '%s\n' "$(t wizard.plan.cover_none)"
    fi
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        vision="${GOWAVE_PLAN_NODE_VISION[$i]:-}"
        # A Node's first name is its transport plus cover site, never a
        # Panel: the summary labels it by what the name serves, so an operator
        # reading the plan cannot mistake the Node for a second Panel.
        printf '%s\n' "$(tf wizard.plan.node_host "node $((i + 1))" "${GOWAVE_PLAN_NODE_NAMES[$i]}" "${GOWAVE_PLAN_NODE_REALITY[$i]}" "${vision:-none}")"
        printf '  %s\n' "$(tf wizard.pack.plan "${GOWAVE_PLAN_NODE_PACK[$i]:-1}")"
    done
    printf '%s\n' "$(tf wizard.plan.certificates "$(wizard_plan_certificate_count)")"
    # The exit country is a fact about a node's own outbound route, and that
    # route only exists once the node does. Review therefore marks it as still to
    # come instead of opening SSH to a server the operator has not agreed to yet.
    printf '%s\n' "$(t wizard.plan.country_pending)"
    printf '%s\n' "$(t wizard.plan.names_pending)"
    if [[ "$GOWAVE_PLAN_SHARED_DOMAIN" == "yes" ]]; then
        printf '%s\n' "$(t wizard.plan.shared)"
    else
        printf '%s\n' "$(t wizard.plan.separate)"
    fi
    printf '%s\n' "$(wizard_routing_plan_line)"
    if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" ]]; then
        wizard_server_routing_summary "${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-off}" "$(t wizard.owner.local_node)"
        printf '%s\n' "$(tf wizard.server_dns.plan_auto "$(t wizard.owner.local_node)")"
    else
        printf '%s\n' "$(t wizard.server_dns.plan_panel_only)"
    fi
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        wizard_server_routing_summary "${GOWAVE_PLAN_NODE_SERVER_ROUTING[$i]:-off}" "${GOWAVE_PLAN_NODE_NAMES[$i]}"
        printf '%s\n' "$(tf wizard.server_dns.plan_auto "${GOWAVE_PLAN_NODE_NAMES[$i]}")"
    done
    wizard_cascade_summary
}

_wizard_plan_node_keys() {
    local i
    if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" && -n "$GOWAVE_PLAN_PANEL_NAME" ]]; then
        printf '%s\n' "local-node"
    fi
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        printf 'node-%d\n' "$((i + 1))"
    done
}

_wizard_plan_node_display() {
    local key="$1" idx
    if [[ "$key" == "local-node" ]]; then
        printf 'local-node (%s)' "${GOWAVE_PLAN_PANEL_NAME:-local}"
    elif [[ "$key" == node-* ]]; then
        idx=$(( ${key#node-} - 1 ))
        printf '%s (%s)' "$key" "${GOWAVE_PLAN_NODE_NAMES[$idx]:-$key}"
    else
        printf '%s' "$key"
    fi
}

_wizard_plan_node_routing_preset() {
    local key="$1" idx
    if [[ "$key" == "local-node" ]]; then
        printf '%s' "${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-off}"
    elif [[ "$key" == node-* ]]; then
        idx=$(( ${key#node-} - 1 ))
        printf '%s' "${GOWAVE_PLAN_NODE_SERVER_ROUTING[$idx]:-off}"
    else
        printf 'off'
    fi
}

_wizard_cascade_pair_exists() {
    local cand_entry="$1" cand_exit="$2" i
    for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
        if [[ "${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}" == "$cand_entry" && "${GOWAVE_PLAN_CASCADE_EXITS[$i]}" == "$cand_exit" ]]; then
            return 0
        fi
    done
    return 1
}

_wizard_cascade_is_entry() {
    local cand="$1" i
    for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
        [[ "${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}" == "$cand" ]] && return 0
    done
    return 1
}

_wizard_cascade_is_exit() {
    local cand="$1" i
    for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
        [[ "${GOWAVE_PLAN_CASCADE_EXITS[$i]}" == "$cand" ]] && return 0
    done
    return 1
}

_wizard_cascade_participant_keys() {
    local i key out="" seen=" "
    for ((i = 0; i < ${GOWAVE_PLAN_CASCADE_COUNT:-0}; i++)); do
        for key in "${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}" "${GOWAVE_PLAN_CASCADE_EXITS[$i]}"; do
            [[ -n "$key" && "$seen" != *" $key "* ]] || continue
            seen="$seen$key "
            out="${out:+$out }$key"
        done
    done
    printf '%s' "$out"
}

_wizard_cascade_next_id() {
    local seq=1 i taken cand
    while true; do
        cand="cascade-$seq"
        taken=0
        for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
            if [[ "${GOWAVE_PLAN_CASCADE_IDS[$i]:-}" == "$cand" ]]; then
                taken=1
                break
            fi
        done
        if (( taken == 0 )); then
            printf '%s' "$cand"
            return 0
        fi
        ((seq++))
    done
}

_wizard_cascade_prune_invalid() {
    local -a valid_keys=() new_ids=() new_entries=() new_exits=() new_comps=() new_d_entry=() new_d_exit=() new_access=()
    local k i ent ext found_ent found_ext
    while IFS= read -r k; do
        [[ -n "$k" ]] && valid_keys+=("$k")
    done < <(_wizard_plan_node_keys)
    for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
        ent="${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}"
        ext="${GOWAVE_PLAN_CASCADE_EXITS[$i]}"
        found_ent=0
        found_ext=0
        for k in "${valid_keys[@]}"; do
            [[ "$k" == "$ent" ]] && found_ent=1
            [[ "$k" == "$ext" ]] && found_ext=1
        done
        if (( found_ent == 1 && found_ext == 1 )); then
            new_ids+=("${GOWAVE_PLAN_CASCADE_IDS[$i]}")
            new_entries+=("$ent")
            new_exits+=("$ext")
            new_comps+=("${GOWAVE_PLAN_CASCADE_COMPOSITIONS[$i]}")
            new_d_entry+=("${GOWAVE_PLAN_CASCADE_DIRECT_ENTRY[$i]}")
            new_d_exit+=("${GOWAVE_PLAN_CASCADE_DIRECT_EXIT[$i]}")
            new_access+=("${GOWAVE_PLAN_CASCADE_ACCESS[$i]:-protected}")
        fi
    done
    GOWAVE_PLAN_CASCADE_IDS=("${new_ids[@]}")
    GOWAVE_PLAN_CASCADE_ENTRIES=("${new_entries[@]}")
    GOWAVE_PLAN_CASCADE_EXITS=("${new_exits[@]}")
    GOWAVE_PLAN_CASCADE_COMPOSITIONS=("${new_comps[@]}")
    GOWAVE_PLAN_CASCADE_DIRECT_ENTRY=("${new_d_entry[@]}")
    GOWAVE_PLAN_CASCADE_DIRECT_EXIT=("${new_d_exit[@]}")
    GOWAVE_PLAN_CASCADE_ACCESS=("${new_access[@]}")
    GOWAVE_PLAN_CASCADE_COUNT=${#GOWAVE_PLAN_CASCADE_ENTRIES[@]}
}

_wizard_cascade_exits() {
    local entry="$1" i destinations=""
    for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
        [[ "${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}" == "$entry" ]] || continue
        destinations+="${destinations:+, }$(_wizard_plan_node_display "${GOWAVE_PLAN_CASCADE_EXITS[$i]}")"
    done
    printf '%s' "$destinations"
}

cascade_prompt_access() {
    local entry="$1" destinations="$2" previous="$3" answer
    printf '%s\n' "$(tf cascade.shared_scope "$entry" "$destinations")" "$(t cascade.shared_warning)" >&2
    answer=$(_wizard_prompt_read "$(t cascade.shared_prompt)") || return 1
    case "${answer,,}" in
        y|yes|д|да) CASCADE_PROMPT_ACCESS=shared ;;
        ""|n|no|н|нет) CASCADE_PROMPT_ACCESS=protected ;;
        *) printf '%s\n' "$(t wizard.yes_no.invalid)" >&2; return 1 ;;
    esac
    if [[ -n "$previous" && "$previous" != "$CASCADE_PROMPT_ACCESS" ]]; then
        printf '%s\n' "$(tf cascade.mode_conflict "$previous")" >&2
        return 1
    fi
}

wizard_cascade_summary() {
    local i ent ext cid comp d_entry d_exit sr_preset perms
    (( GOWAVE_PLAN_CASCADE_COUNT == 0 )) && return 0
    printf '%s\n' "$(tf wizard.cascade.summary_header "$GOWAVE_PLAN_CASCADE_COUNT")"
    for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
        cid="${GOWAVE_PLAN_CASCADE_IDS[$i]}"
        ent="${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}"
        ext="${GOWAVE_PLAN_CASCADE_EXITS[$i]}"
        comp="${GOWAVE_PLAN_CASCADE_COMPOSITIONS[$i]}"
        d_entry="${GOWAVE_PLAN_CASCADE_DIRECT_ENTRY[$i]}"
        d_exit="${GOWAVE_PLAN_CASCADE_DIRECT_EXIT[$i]}"
        sr_preset=$(_wizard_plan_node_routing_preset "$ent")
        printf '%s\n' "$(tf wizard.cascade.summary_pair "$cid" \
            "$(_wizard_plan_node_display "$ent")" "$(_wizard_plan_node_display "$ext")" \
            "$comp" "$d_entry" "$d_exit" "$sr_preset")"
        perms="Cascade"
        if [[ "$d_entry" == "yes" ]]; then
            perms="$perms, direct Entry ($ent)"
        fi
        if [[ "$d_exit" == "yes" ]]; then
            perms="$perms, direct Exit ($ext)"
        fi
        if [[ "${GOWAVE_PLAN_CASCADE_ACCESS[$i]:-protected}" == shared ]]; then
            printf '%s\n' "$(tf cascade.shared_records "$cid" "$perms")"
            printf '%s\n' "$(tf cascade.shared_scope "$ent" "$(_wizard_cascade_exits "$ent")")"
            printf '%s\n' "$(t cascade.shared_reminder)"
        else
            printf '%s\n' "$(tf wizard.cascade.summary_permissions "$cid" "$perms")"
            printf '%s\n' "$(t cascade.reapply_reminder)"
        fi
        if [[ "$ent" == "local-node" ]]; then
            printf '%s\n' "$(t wizard.cascade.local_entry_warn)"
        fi
    done
}

cascade_prompt_connection_set() {
    local entry_label="$1" exit_label="$2" choice=""
    CASCADE_PROMPT_COMPOSITION="cascade+direct-exit"
    CASCADE_PROMPT_DIRECT_ENTRY="no"
    CASCADE_PROMPT_DIRECT_EXIT="yes"
    printf '  1) %s\n' "$(t wizard.cascade.composition_default)" >&2
    printf '  2) %s\n' "$(t wizard.cascade.composition_only)" >&2
    printf '  3) %s\n' "$(t wizard.cascade.composition_custom)" >&2
    choice=$(_wizard_prompt_read "$(tf wizard.cascade.composition_prompt "$entry_label" "$exit_label")") || return 1
    case "${choice,,}" in
        ""|1|cascade+direct-exit)
            CASCADE_PROMPT_COMPOSITION="cascade+direct-exit"
            CASCADE_PROMPT_DIRECT_ENTRY="no"
            CASCADE_PROMPT_DIRECT_EXIT="yes"
            ;;
        2|cascade-only)
            CASCADE_PROMPT_COMPOSITION="cascade-only"
            CASCADE_PROMPT_DIRECT_ENTRY="no"
            CASCADE_PROMPT_DIRECT_EXIT="no"
            ;;
        3|custom)
            CASCADE_PROMPT_COMPOSITION="custom"
            if wizard_read_yes_no "$(t wizard.cascade.direct_entry_prompt)" no; then
                CASCADE_PROMPT_DIRECT_ENTRY="yes"
            else
                CASCADE_PROMPT_DIRECT_ENTRY="no"
            fi
            if wizard_read_yes_no "$(t wizard.cascade.direct_exit_prompt)" yes; then
                CASCADE_PROMPT_DIRECT_EXIT="yes"
            else
                CASCADE_PROMPT_DIRECT_EXIT="no"
            fi
            ;;
        *)
            printf '%s\n' "$(t wizard.cascade.invalid_choice)" >&2
            ;;
    esac
    return 0
}

wizard_collect_cascades() {
    if [[ ! -t 0 ]]; then
        return 0
    fi
    local -a all_nodes=() eligible_entries=() eligible_exits=()
    local k e x has_exit choice entry_key exit_key comp d_entry d_exit cid
    while IFS= read -r k; do
        [[ -n "$k" ]] && all_nodes+=("$k")
    done < <(_wizard_plan_node_keys)
    (( ${#all_nodes[@]} >= 2 )) || return 0

    if ! wizard_read_yes_no "$(t wizard.cascade.enable_prompt)" no; then
        return 0
    fi

    while true; do
        eligible_entries=()
        for e in "${all_nodes[@]}"; do
            if _wizard_cascade_is_exit "$e"; then
                continue
            fi
            has_exit=0
            for x in "${all_nodes[@]}"; do
                [[ "$x" == "$e" ]] && continue
                _wizard_cascade_is_entry "$x" && continue
                _wizard_cascade_pair_exists "$e" "$x" && continue
                has_exit=1
                break
            done
            if (( has_exit == 1 )); then
                eligible_entries+=("$e")
            fi
        done
        if (( ${#eligible_entries[@]} == 0 )); then
            printf '%s\n' "$(t wizard.cascade.summary_no_more_pairs)" >&2
            break
        fi

        while true; do
            local idx=1
            for e in "${eligible_entries[@]}"; do
                printf '  %d) %s\n' "$idx" "$(_wizard_plan_node_display "$e")" >&2
                ((idx++))
            done
            choice=$(_wizard_prompt_read "$(tf wizard.cascade.select_entry "${#eligible_entries[@]}")") || return 1
            if [[ "$choice" == "0" ]]; then
                return 0
            fi
            if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#eligible_entries[@]} )); then
                entry_key="${eligible_entries[$((choice - 1))]}"
                break
            fi
            printf '%s\n' "$(t wizard.cascade.invalid_choice)" >&2
        done

        if [[ "$entry_key" == "local-node" ]]; then
            printf '%s\n' "$(t wizard.cascade.local_entry_warn)"
        fi

        eligible_exits=()
        for x in "${all_nodes[@]}"; do
            [[ "$x" == "$entry_key" ]] && continue
            _wizard_cascade_is_entry "$x" && continue
            _wizard_cascade_pair_exists "$entry_key" "$x" && continue
            eligible_exits+=("$x")
        done

        while true; do
            local idx=1
            for x in "${eligible_exits[@]}"; do
                printf '  %d) %s\n' "$idx" "$(_wizard_plan_node_display "$x")" >&2
                ((idx++))
            done
            choice=$(_wizard_prompt_read "$(tf wizard.cascade.select_exit "$(_wizard_plan_node_display "$entry_key")" "${#eligible_exits[@]}")") || return 1
            if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#eligible_exits[@]} )); then
                exit_key="${eligible_exits[$((choice - 1))]}"
                break
            fi
            printf '%s\n' "$(t wizard.cascade.invalid_choice)" >&2
        done

        if ! cascade_prompt_connection_set \
            "$(_wizard_plan_node_display "$entry_key")" "$(_wizard_plan_node_display "$exit_key")"; then
            return 1
        fi
        comp="$CASCADE_PROMPT_COMPOSITION"
        d_entry="$CASCADE_PROMPT_DIRECT_ENTRY"
        d_exit="$CASCADE_PROMPT_DIRECT_EXIT"
        local i previous="" destinations=""
        for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
            if [[ "${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}" == "$entry_key" ]]; then
                previous="${GOWAVE_PLAN_CASCADE_ACCESS[$i]:-protected}"
                break
            fi
        done
        destinations=$(_wizard_cascade_exits "$entry_key")
        cascade_prompt_access "$(_wizard_plan_node_display "$entry_key")" \
            "${destinations:+$destinations, }$(_wizard_plan_node_display "$exit_key")" "$previous" || return 1

        cid=$(_wizard_cascade_next_id)
        GOWAVE_PLAN_CASCADE_IDS+=("$cid")
        GOWAVE_PLAN_CASCADE_ENTRIES+=("$entry_key")
        GOWAVE_PLAN_CASCADE_EXITS+=("$exit_key")
        GOWAVE_PLAN_CASCADE_COMPOSITIONS+=("$comp")
        GOWAVE_PLAN_CASCADE_DIRECT_ENTRY+=("$d_entry")
        GOWAVE_PLAN_CASCADE_DIRECT_EXIT+=("$d_exit")
        GOWAVE_PLAN_CASCADE_ACCESS+=("$CASCADE_PROMPT_ACCESS")
        GOWAVE_PLAN_CASCADE_COUNT=${#GOWAVE_PLAN_CASCADE_ENTRIES[@]}
        draft_save_plan || true

        local remaining=0
        for e in "${all_nodes[@]}"; do
            _wizard_cascade_is_exit "$e" && continue
            for x in "${all_nodes[@]}"; do
                [[ "$x" == "$e" ]] && continue
                _wizard_cascade_is_entry "$x" && continue
                _wizard_cascade_pair_exists "$e" "$x" && continue
                remaining=1
                break 2
            done
        done
        if (( remaining == 0 )); then
            break
        fi
        if ! wizard_read_yes_no "$(t wizard.cascade.add_another_prompt)" no; then
            break
        fi
    done
    return 0
}

_wizard_resolve_planned_node_selector() {
    local key="$1" state_file="${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}"
    local ck_uuid="" planned_domain="" idx=""
    if [[ "$key" == node-* ]]; then
        idx=$(( ${key#node-} - 1 ))
        planned_domain="${GOWAVE_PLAN_NODE_NAMES[$idx]:-}"
        ck_uuid=$(draft_checkpoint_field "$key" node_uuid 2>/dev/null || true)
        [[ "$ck_uuid" == "missing" ]] && ck_uuid=""
    fi
    if [[ -n "$ck_uuid" && "$ck_uuid" =~ ^[a-fA-F0-9-]{36}$ ]]; then
        printf '%s' "$ck_uuid"
        return 0
    fi
    if [[ -f "$state_file" ]]; then
        python3 - "$state_file" "$key" "$planned_domain" <<'PY'
import json
import sys

state_path, key, planned_domain = sys.argv[1:4]
try:
    state = json.load(open(state_path, encoding="utf-8"))
except (OSError, ValueError):
    print("")
    raise SystemExit(0)

if key == "local-node":
    print(state.get("localNodeUuid") or "")
    raise SystemExit(0)

for node in state.get("nodes") or []:
    if not isinstance(node, dict):
        continue
    if planned_domain and (
        node.get("nodeDomain") == planned_domain
        or node.get("domain") == planned_domain
        or node.get("name") == planned_domain
    ):
        print(node.get("uuid") or node.get("name") or "")
        raise SystemExit(0)
print("")
PY
        return 0
    fi
    if [[ -n "$planned_domain" ]]; then
        printf '%s' "$planned_domain"
    elif [[ "$key" == "local-node" ]]; then
        printf '%s' "${GOWAVE_PLAN_PANEL_NAME:-local-node}"
    fi
}

wizard_apply_cascades() {
    local i cid ent ext comp d_entry d_exit entry_sel exit_sel default_user_id
    local -a cmd=()
    (( ${GOWAVE_PLAN_CASCADE_COUNT:-0} == 0 )) && return 0
    default_user_id=$(python3 - "${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as state_file:
    user_id = json.load(state_file).get("defaultUserId")
if type(user_id) is not int or user_id <= 0:
    sys.exit("Missing or invalid defaultUserId in installer state")
print(user_id)
PY
    ) || return 1
    printf '%s\n' "$(tf wizard.cascade.applying "$GOWAVE_PLAN_CASCADE_COUNT")"
    for ((i = 0; i < GOWAVE_PLAN_CASCADE_COUNT; i++)); do
        cid="${GOWAVE_PLAN_CASCADE_IDS[$i]}"
        ent="${GOWAVE_PLAN_CASCADE_ENTRIES[$i]}"
        ext="${GOWAVE_PLAN_CASCADE_EXITS[$i]}"
        comp="${GOWAVE_PLAN_CASCADE_COMPOSITIONS[$i]}"
        d_entry="${GOWAVE_PLAN_CASCADE_DIRECT_ENTRY[$i]}"
        d_exit="${GOWAVE_PLAN_CASCADE_DIRECT_EXIT[$i]}"
        entry_sel=$(_wizard_resolve_planned_node_selector "$ent")
        exit_sel=$(_wizard_resolve_planned_node_selector "$ext")
        if [[ -z "$entry_sel" || -z "$exit_sel" ]]; then
            printf '%s\n' "$(tf wizard.cascade.apply_failed "$cid")" >&2
            return 1
        fi
        cmd=(
            cmd_cascade add
            --entry "$entry_sel"
            --exit "$exit_sel"
            --id "$cid"
            --composition "$comp"
        )
        if [[ "$comp" == "custom" ]]; then
            if [[ "$d_entry" == "yes" ]]; then
                cmd+=(--direct-entry)
            else
                cmd+=(--no-direct-entry)
            fi
            if [[ "$d_exit" == "yes" ]]; then
                cmd+=(--direct-exit)
            else
                cmd+=(--no-direct-exit)
            fi
        fi
        case "${GOWAVE_PLAN_CASCADE_ACCESS[$i]:-protected}" in
            shared) cmd+=(--shared-access) ;;
            protected) ;;
            *) return 1 ;;
        esac
        cmd+=(--default-user-id "$default_user_id" --yes)
        if ! "${cmd[@]}"; then
            printf '%s\n' "$(tf wizard.cascade.apply_failed "$cid")" >&2
            return 1
        fi
    done
    return 0
}

# What the chosen preset does per family, as one plan line.
#
# The Xray caveat is part of the line, not a footnote: `/v2ray-json` is an array
# of complete configs, so a client imports it as a config rather than adding it
# as a subscription link.
# The routing line of the completion summary. It lives here, with the rest of
# the wizard's vocabulary, because `cmd_install` renders no catalog entry of its
# own.
wizard_routing_notice() {
    if [[ -n "${GOWAVE_PLAN_ROUTING_PRESET:-}" && "${GOWAVE_PLAN_ROUTING_PRESET}" != "none" ]]; then
        printf 'Client Routing:      %s\n' "$(wizard_routing_plan_line)"
        printf '%s\n' "$(t wizard.plan.routing_xray_note)"
    fi
}

# One row per choice and family: the value the draft stores, the family, how
# that family changes, and the name the summary prints. `subscription_presets.py`
# holds the module's own table; a test compares the two, so a family added to
# one cannot be missing from the other.
_wizard_routing_effects() {
    printf '%s\t%s\t%s\t%s\n' "none" "xray-json" "unchanged" "Xray JSON"
    printf '%s\t%s\t%s\t%s\n' "none" "mihomo" "unchanged" "Mihomo"
    printf '%s\t%s\t%s\t%s\n' "none" "singbox" "unchanged" "sing-box"
    printf '%s\t%s\t%s\t%s\n' "none" "stash" "unchanged" "Stash"
    printf '%s\t%s\t%s\t%s\n' "full-tunnel" "xray-json" "unchanged" "Xray JSON"
    printf '%s\t%s\t%s\t%s\n' "full-tunnel" "mihomo" "changed" "Mihomo"
    printf '%s\t%s\t%s\t%s\n' "full-tunnel" "singbox" "unchanged" "sing-box"
    printf '%s\t%s\t%s\t%s\n' "full-tunnel" "stash" "unchanged" "Stash"
    printf '%s\t%s\t%s\t%s\n' "split-ru" "xray-json" "changed" "Xray JSON"
    printf '%s\t%s\t%s\t%s\n' "split-ru" "mihomo" "changed" "Mihomo"
    printf '%s\t%s\t%s\t%s\n' "split-ru" "singbox" "changed" "sing-box"
    printf '%s\t%s\t%s\t%s\n' "split-ru" "stash" "changed" "Stash"
}

_wizard_join_labels() {
    local out="" item
    for item in "$@"; do
        out+="${out:+, }$item"
    done
    printf '%s' "$out"
}

wizard_routing_plan_line() {
    local choice="${GOWAVE_PLAN_ROUTING_PRESET:-none}" value="" family="" effect="" label=""
    local -a changed=() unchanged=()
    while IFS=$'\t' read -r value family effect label; do
        [[ "$value" == "$choice" ]] || continue
        if [[ "$effect" == "changed" ]]; then
            changed+=("$label")
        else
            unchanged+=("$label")
        fi
    done < <(_wizard_routing_effects)
    case "$choice" in
        full-tunnel)
            tf wizard.plan.routing_full \
                "$(_wizard_join_labels "${changed[@]}")" \
                "$(_wizard_join_labels "${unchanged[@]}")" ;;
        split-ru)
            tf wizard.plan.routing_split "$(_wizard_join_labels "${changed[@]}")" ;;
        *)
            t wizard.plan.routing_none ;;
    esac
}

wizard_resume_require_recovery() {
    if ! recovery_require_settled_journal; then
        printf '%s\n' "$(t wizard.draft.recovery_required)" >&2
        return 1
    fi
}

wizard_resume_panel_unverified() {
    printf '%s\n' "$(t wizard.draft.panel_unverified)" >&2
}

# Offer the plan an interrupted run left on this host.
#
# 0 — the saved answers are restored into `GOWAVE_PLAN_*`, and collection asks
#     only for what the draft never answered
# 1 — no draft, or the operator chose to start over: collect from scratch
# 3 — the operator left the menu; nothing was changed, and the draft stays, so
#     a later run can still continue it
# 4 — the draft could not be read
#
# A draft written by a different installer revision is not a dead end: the
# operator is told which draft it is and given the same three answers, because
# only they can decide whether the plan is still the one they want.
#
# Starting over abandons the draft without touching the deployment it
# described: an abandoned plan is not an uninstall, a compensation or a rerun.
draft_offer_resume() {
    local document answer saved_revision rc=0
    document=$(draft_load 2>/dev/null) || rc=$?
    if (( rc == 3 )); then
        # No draft: every install that never reached review meets this.
        return 1
    elif (( rc == 5 )); then
        # The stored plan is in an older schema's vocabulary: it cannot be
        # restored, and offering to continue it would end at the first save the
        # store refuses. The refusal names what it held so the domains can be
        # re-entered, then a new plan is collected. The deployment is untouched.
        printf '%s\n' "$(tf wizard.draft.outdated "$GOWAVE_DRAFT_PATH")" >&2
        draft_legacy_summary "$GOWAVE_DRAFT_PATH" >&2 || true
        wizard_reset_plan
        draft_abandon
        return 1
    elif (( rc != 0 )); then
        printf '%s\n' "$(tf wizard.draft.unreadable "$rc")" >&2
        return 4
    fi
    # A plan is only meaningful in the vocabulary that collected it, so a draft
    # another revision wrote is not resumed here: the store would refuse every
    # answer this run tried to save, and the operator would learn that at the
    # end instead of now. It stays on the host for the installer that wrote it.
    if ! saved_revision=$(printf '%s' "$document" | draft_document_revision); then
        saved_revision="unreadable"
    fi
    local mismatch=0
    if [[ "$saved_revision" != "$(draft_installer_revision)" ]]; then
        # The comparison sits behind the offer, not in front of it: a mismatch is
        # a choice about somebody's plan, and refusing it silently left them with
        # a file they could neither continue nor replace.
        mismatch=1
        printf '%s\n' "$(tf wizard.draft.revision "$saved_revision" \
            "$(draft_installer_revision)" "${GOWAVE_DRAFT_PATH}")" >&2
    fi
    if ! draft_restore <<< "$document"; then
        printf '%s\n' "$(tf wizard.draft.unreadable 1)" >&2
        return 4
    fi
    printf '\n%s\n' "$(t wizard.draft.found)"
    printf '%s\n' "$(t wizard.draft.continue)"
    printf '%s\n' "$(t wizard.draft.new)"
    printf '%s\n' "$(t wizard.draft.abandon)"
    while true; do
        answer=$(_wizard_prompt_read "> ") || return 3
        case "${answer,,}" in
            1 | continue | c)
                if (( mismatch )); then
                    # This run adopts the draft's identity, which is what
                    # continuing the plan it describes means: every save then
                    # matches the record instead of fighting it.
                    GOWAVE_INSTALLER_REVISION="$saved_revision"
                fi
                printf '%s\n' "$(t wizard.draft.restored)"
                return 0
                ;;
            2 | new | over)
                # The menu just promised the saved plan is forgotten, so it is
                # forgotten here rather than whenever collection next saves: a
                # run that stops before the first answer must not leave the old
                # plan on disk to be offered again as if nothing had been chosen.
                wizard_reset_plan
                draft_abandon
                return 1
                ;;
            3 | leave | abandon | quit)
                return 3
                ;;
            *)
                printf '%s\n' "$(t wizard.draft.invalid)" >&2
                ;;
        esac
    done
}

wizard_collect_plan() {
    local panel reality vision i resume_rc=0

    wizard_reset_plan
    # A saved plan replaces the questions it already answers. With no draft
    # every guard below is empty and the collection asks the whole card, which
    # is the path this function has always taken.
    draft_offer_resume || resume_rc=$?
    case "$resume_rc" in
        0) GOWAVE_DRAFT_RESUMED=1 ;;
        3) return 3 ;;
        4) return 1 ;;
        *) GOWAVE_DRAFT_RESUMED=0 ;;
    esac
    if [[ -z "${GOWAVE_WIZARD_LANG:-}" ]] || ! wizard_language_for "${GOWAVE_WIZARD_LANG:-}" >/dev/null 2>&1; then
        wizard_select_language || return 1
    fi
    if [[ -z "$GOWAVE_PLAN_VARIANT" ]]; then
        wizard_select_variant || return 1
        # Saved after the variant, because a plan without a topology is not a
        # draft the schema accepts: this is the first answer that makes one.
        draft_save_plan || true
    fi

    # The Panel card is one answer in the draft: its names are registered
    # together, so a saved Panel domain implies the reality and Vision
    # answers that were given with it.
    if [[ -z "$GOWAVE_PLAN_PANEL_NAME" ]]; then
        panel=$(wizard_read_plan_hostname "$(t wizard.name.panel)") || return 1
        reality=$(wizard_read_plan_hostname "$(t wizard.name.reality)" no "$panel") || return 1
        vision=""
        if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" ]]; then
            if [[ -z "${GOWAVE_PLAN_LOCAL_PACK:-}" ]]; then
                GOWAVE_PLAN_LOCAL_PACK=$(wizard_read_protocol_pack 1) || return 1
            fi
            case "$GOWAVE_PLAN_LOCAL_PACK" in
                2|4)
                    vision=$(wizard_read_plan_hostname "$(t wizard.name.vision)" no "$panel $reality") || return 1
                    ;;
            esac
        fi
        wizard_register_host panel "$panel" "$reality" "$vision" || return 1
        draft_save_plan || true
    fi
    if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" && -z "${GOWAVE_PLAN_LOCAL_PACK:-}" ]]; then
        local default_local_pack=1
        if [[ -n "${GOWAVE_PLAN_VISION_NAME:-}" ]]; then
            default_local_pack=2
        fi
        GOWAVE_PLAN_LOCAL_PACK=$(wizard_read_protocol_pack "$default_local_pack") || return 1
        if [[ "$GOWAVE_PLAN_LOCAL_PACK" == "2" || "$GOWAVE_PLAN_LOCAL_PACK" == "4" ]]; then
            if [[ -z "${GOWAVE_PLAN_VISION_NAME:-}" ]]; then
                vision=$(wizard_read_plan_hostname "$(t wizard.name.vision)" no "$GOWAVE_PLAN_PANEL_NAME $GOWAVE_PLAN_REALITY_NAME") || return 1
                wizard_register_host panel "$GOWAVE_PLAN_PANEL_NAME" "$GOWAVE_PLAN_REALITY_NAME" "$vision" || return 1
            fi
        fi
        draft_save_plan || true
    fi
    # The cover domain is required for a Panel that runs the static reality
    # site: it is the domain the built-in site answers on, not a property of the
    # Panel's own name. A Panel-only host runs no such site and asks nothing, and
    # a plan fed from a pipe keeps the documented non-interactive default.
    if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" && -z "$GOWAVE_PLAN_COVER_DOMAIN" && -t 0 ]]; then
        wizard_read_cover_domain || return 1
        draft_save_plan || true
    fi
    if [[ -z "$GOWAVE_PLAN_EMAIL" ]]; then
        GOWAVE_PLAN_EMAIL=$(wizard_read_email) || return 1
        draft_save_plan || true
    fi
    if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" && -z "${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-}" && -t 0 ]]; then
        GOWAVE_PLAN_SERVER_ROUTING_PRESET=$(wizard_read_server_routing_preset "$(t wizard.owner.local_node)" "off") || return 1
        draft_save_plan || true
    fi

    # A Panel-only host has no local node, so its nodes are the whole traffic
    # plane; only the All-in-One variant ends at the local host.
    if [[ "$GOWAVE_PLAN_VARIANT" != "all-in-one" ]]; then
        if (( GOWAVE_PLAN_NODE_COUNT == 0 )); then
            GOWAVE_PLAN_NODE_COUNT=$(wizard_read_node_count) || return 1
            draft_save_plan || true
        fi
        for ((i = 1; i <= GOWAVE_PLAN_NODE_COUNT; i++)); do
            local node_name node_reality node_vision="" node_sr=""
            # A node the draft already holds is not asked again; a node the
            # interruption never reached is asked whole. The two answers of one
            # card are saved together, so the saved count is the whole card.
            if (( ${#GOWAVE_PLAN_NODE_NAMES[@]} < i )); then
                node_name=$(wizard_read_plan_hostname "$(tf wizard.name.node "$i")") || return 1
                node_reality=$(wizard_read_plan_hostname \
                    "$(tf wizard.name.node_reality "$i")" no "$node_name") || return 1
                local node_pack=""
                node_pack=$(wizard_read_protocol_pack 1) || return 1
                GOWAVE_PLAN_NODE_PACK[i - 1]="$node_pack"
                case "$node_pack" in
                    2|4)
                        node_vision=$(wizard_read_plan_hostname "$(t wizard.name.vision)" no "$node_name $node_reality") || return 1
                        ;;
                esac
                if ! wizard_register_host node "$node_name" "$node_reality" "$node_vision"; then
                    return 1
                fi
            elif [[ -z "${GOWAVE_PLAN_NODE_PACK[i - 1]:-}" ]]; then
                local default_node_pack=1
                if [[ -n "${GOWAVE_PLAN_NODE_VISION[i - 1]:-}" ]]; then
                    default_node_pack=2
                fi
                GOWAVE_PLAN_NODE_PACK[i - 1]=$(wizard_read_protocol_pack "$default_node_pack") || return 1
            fi
            if [[ -z "${GOWAVE_PLAN_NODE_SERVER_ROUTING[$((i - 1))]:-}" && -t 0 ]]; then
                node_sr=$(wizard_read_server_routing_preset "${GOWAVE_PLAN_NODE_NAMES[$((i - 1))]}" "off") || return 1
                GOWAVE_PLAN_NODE_SERVER_ROUTING[$((i - 1))]="$node_sr"
            fi
            draft_save_plan || true
        done
    fi

    # A restored draft already holds these two answers; asking again would be
    # the one part of the plan a resume recollected.
    if (( GOWAVE_PLAN_SHARED_ANSWERED == 0 )); then
        if wizard_read_yes_no "$(t wizard.shared_domain.prompt)" no; then
            GOWAVE_PLAN_SHARED_DOMAIN="yes"
        else
            GOWAVE_PLAN_SHARED_DOMAIN="no"
        fi
        GOWAVE_PLAN_SHARED_ANSWERED=1
    fi

    # Asked last, so the plan review shows the choice next to everything it
    # changes. Only a terminal can answer it: the wizard is the only entrypoint
    # that reads answers and it runs only when stdin is a terminal, so a plan
    # fed from a pipe keeps the no-change default instead of hanging on a
    # prompt nobody can see.
    if [[ -z "${GOWAVE_PLAN_ROUTING_PRESET:-}" && -t 0 ]]; then
        GOWAVE_PLAN_ROUTING_PRESET=$(wizard_read_routing_preset) || return 1
    fi

    if (( GOWAVE_PLAN_CASCADE_COUNT == 0 )); then
        wizard_collect_cascades || return 1
    fi

    wizard_plan_summary
    wizard_authorize_plan || return 1
    # The review that follows is the confirmation: it shows the same plan again
    # and its start action re-runs these checks, so a [y/N] here would ask the
    # operator to approve one plan twice.
    #
    # The authorization is recorded against exactly these answers. An edit that
    # follows is saved without it, so a corrected plan passes review again.
    draft_save_plan --reviewed || true
    return 0
}

# Current value of one review field. The action list and the field editor both
# read it, and two copies of this case would drift.
_wizard_review_value() {
    local field="$1"
    case "$field" in
        variant) printf '%s' "$GOWAVE_PLAN_VARIANT" ;;
        panel_domain) printf '%s' "$GOWAVE_PLAN_PANEL_NAME" ;;
        reality_domain) printf '%s' "$GOWAVE_PLAN_REALITY_NAME" ;;
        cover_domain) printf '%s' "$GOWAVE_PLAN_COVER_DOMAIN" ;;
        cover_www) printf '%s' "$GOWAVE_PLAN_COVER_WWW" ;;
        vision_domain) printf '%s' "${GOWAVE_PLAN_VISION_NAME:-}" ;;
        email) printf '%s' "$GOWAVE_PLAN_EMAIL" ;;
        shared_domain) printf '%s' "$GOWAVE_PLAN_SHARED_DOMAIN" ;;
        server_routing_preset) printf '%s' "${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-off}" ;;
        node_count) printf '%s' "$GOWAVE_PLAN_NODE_COUNT" ;;
        node_name_*) printf '%s' "${GOWAVE_PLAN_NODE_NAMES[${field#node_name_}]}" ;;
        node_reality_*) printf '%s' "${GOWAVE_PLAN_NODE_REALITY[${field#node_reality_}]}" ;;
        node_vision_*) printf '%s' "${GOWAVE_PLAN_NODE_VISION[${field#node_vision_}]:-}" ;;
        node_server_routing_*) printf '%s' "${GOWAVE_PLAN_NODE_SERVER_ROUTING[${field#node_server_routing_}]:-off}" ;;
        local_pack) printf '%s' "${GOWAVE_PLAN_LOCAL_PACK:-}" ;;
        node_pack_*) printf '%s' "${GOWAVE_PLAN_NODE_PACK[${field#node_pack_}]:-1}" ;;
    esac
}

# Localized label of one review field; a node field carries its ordinal.
_wizard_review_label() {
    local field="$1" index=0
    case "$field" in
        node_name_*|node_reality_*|node_vision_*|node_server_routing_*|node_pack_*)
            index=$(( ${field##*_} + 1 ))
            ;;
    esac
    case "$field" in
        variant) t plan_review.field.variant ;;
        panel_domain) t plan_review.field.panel_domain ;;
        reality_domain) t plan_review.field.reality_domain ;;
        cover_domain) t plan_review.field.cover_domain ;;
        cover_www) t plan_review.field.cover_www ;;
        vision_domain) t plan_review.field.vision_domain ;;
        email) t plan_review.field.email ;;
        shared_domain) t plan_review.field.shared_domain ;;
        server_routing_preset) t plan_review.field.server_routing_preset ;;
        node_count) t plan_review.field.node_count ;;
        node_name_*) tf plan_review.field.node_name "$index" ;;
        node_reality_*) tf plan_review.field.node_reality "$index" ;;
        node_vision_*) tf plan_review.field.node_vision "$index" ;;
        node_server_routing_*) tf plan_review.field.node_server_routing "$index" ;;
        local_pack) t wizard.pack.field ;;
        node_pack_*) printf '%s %d' "$(t wizard.pack.field)" "$index" ;;
    esac
}

# Applies one reviewed answer: 0 changed, 1 refused with the reason printed, 2
# nothing to change. An empty answer keeps the current value everywhere,
# including Vision: the selection the operator already made survives Enter, and
# turning Vision off is the explicit `off` answer, never an accidental blank line.
_wizard_review_apply() {
    local field="$1" new_value="$2" node_idx taken owner checkpoint="" state
    if (( GOWAVE_DRAFT_RESUMED == 1 )); then
        case "$field" in
            variant | panel_domain | reality_domain | vision_domain | cover_domain | cover_www | local_pack)
                checkpoint=panel ;;
            node_name_* | node_reality_* | node_vision_* | node_pack_*)
                checkpoint="node-$(( ${field##*_} + 1 ))" ;;
        esac
        if [[ -n "$checkpoint" ]]; then
            state=$(draft_checkpoint_state "$checkpoint")
            if [[ "$state" == verified || "$state" == indeterminate ]]; then
                printf '%s\n' "$(t plan_review.completed_identity)" >&2
                return 1
            fi
        fi
    fi
    if [[ -z "$new_value" ]]; then
        case "$field" in
            cover_domain) ;;
            *) return 2 ;;
        esac
    fi
    case "$field" in
        vision_domain|node_vision_*)
            case "${new_value,,}" in
                off|none|no|нет|-) new_value="" ;;
            esac
            ;;
    esac
    case "$field" in
        cover_domain)
            # Empty is a value here: it is how a plan that selected no cover
            # domain stays without one, and how the operator removes an domain.
            if [[ -n "$new_value" ]]; then
                new_value=$(wizard_normalize_name "$new_value")
                if ! wizard_validate_hostname "$new_value"; then
                    printf '%s\n' "$(tf wizard.name.invalid "$new_value")" >&2
                    return 1
                fi
                if [[ "$new_value" != "$GOWAVE_PLAN_COVER_DOMAIN" ]] \
                    && ! taken=$(wizard_plan_name_owner "$new_value"); then
                    printf '%s\n' "$(tf wizard.name.duplicate "$new_value" "$taken")" >&2
                    return 1
                fi
            fi
            GOWAVE_PLAN_COVER_DOMAIN="$new_value"
            if [[ -z "$new_value" ]]; then
                GOWAVE_PLAN_COVER_WWW="no"
            fi
            ;;
        cover_www)
            if [[ -z "$GOWAVE_PLAN_COVER_DOMAIN" ]]; then
                printf '%s\n' "$(t wizard.cover.needs_domain)" >&2
                return 1
            fi
            case "${new_value,,}" in
                y|yes|д|да) new_value="yes" ;;
                n|no|н|нет) new_value="no" ;;
                *) printf '%s\n' "$(t wizard.yes_no.invalid)" >&2; return 1 ;;
            esac
            GOWAVE_PLAN_COVER_WWW="$new_value"
            ;;
        variant)
            case "${new_value,,}" in
                1|all-in-one|all_in_one|aio) new_value="all-in-one" ;;
                2|panel-only|panel_only|panel) new_value="panel-only" ;;
                3|multi-node|multi_node|multi) new_value="multi-node" ;;
                *) printf '%s\n' "$(t wizard.variant.invalid)" >&2; return 1 ;;
            esac
            GOWAVE_PLAN_VARIANT="$new_value"
            _wizard_cascade_prune_invalid
            ;;
        panel_domain)
            if ! wizard_validate_hostname "$new_value"; then
                printf '%s\n' "$(tf wizard.name.invalid "$new_value")" >&2
                return 1
            fi
            if [[ "$new_value" != "$GOWAVE_PLAN_PANEL_NAME" ]] \
                && ! taken=$(wizard_plan_name_owner "$new_value"); then
                printf '%s\n' "$(tf wizard.name.duplicate "$new_value" "$taken")" >&2
                return 1
            fi
            GOWAVE_PLAN_PANEL_NAME="$new_value"
            ;;
        reality_domain)
            if ! wizard_validate_hostname "$new_value"; then
                printf '%s\n' "$(tf wizard.name.invalid "$new_value")" >&2
                return 1
            fi
            if [[ "$new_value" != "$GOWAVE_PLAN_REALITY_NAME" ]] \
                && ! taken=$(wizard_plan_name_owner "$new_value"); then
                printf '%s\n' "$(tf wizard.name.duplicate "$new_value" "$taken")" >&2
                return 1
            fi
            GOWAVE_PLAN_REALITY_NAME="$new_value"
            ;;
        vision_domain)
            if [[ -n "$new_value" ]] && ! wizard_validate_hostname "$new_value"; then
                printf '%s\n' "$(tf wizard.name.invalid "$new_value")" >&2
                return 1
            fi
            if [[ -n "$new_value" && "$new_value" != "$GOWAVE_PLAN_VISION_NAME" ]] \
                && ! taken=$(wizard_plan_name_owner "$new_value"); then
                printf '%s\n' "$(tf wizard.name.duplicate "$new_value" "$taken")" >&2
                return 1
            fi
            GOWAVE_PLAN_VISION_NAME="$new_value"
            if [[ -n "$new_value" ]]; then
                GOWAVE_PLAN_PANEL_VISION="yes"
            else
                GOWAVE_PLAN_PANEL_VISION="no"
            fi
            ;;
        email)
            if ! wizard_validate_email "$new_value"; then
                printf '%s\n' "$(t wizard.email.invalid)" >&2
                return 1
            fi
            GOWAVE_PLAN_EMAIL="$new_value"
            ;;
        shared_domain)
            case "${new_value,,}" in
                y|yes|д|да) new_value="yes" ;;
                n|no|н|нет) new_value="no" ;;
                *) printf '%s\n' "$(t wizard.yes_no.invalid)" >&2; return 1 ;;
            esac
            GOWAVE_PLAN_SHARED_DOMAIN="$new_value"
            ;;
        server_routing_preset)
            if [[ "$GOWAVE_PLAN_VARIANT" == "panel-only" ]]; then
                return 1
            fi
            if ! new_value=$(wizard_normalize_server_routing_preset "$new_value"); then
                printf '%s\n' "$(tf wizard.server_routing.invalid 4)" >&2
                return 1
            fi
            GOWAVE_PLAN_SERVER_ROUTING_PRESET="$new_value"
            ;;
        node_count)
            if ! [[ "$new_value" =~ ^[0-9]+$ ]] || (( 10#$new_value < 1 )); then
                printf '%s\n' "$(t wizard.nodes.invalid)" >&2
                return 1
            fi
            new_value=$((10#$new_value))
            if (( new_value > GOWAVE_PLAN_NODE_COUNT )); then
                for ((node_idx = GOWAVE_PLAN_NODE_COUNT + 1; node_idx <= new_value; node_idx++)); do
                    local node_name node_reality node_vision="" node_pack=""
                    node_name=$(wizard_read_plan_hostname "$(tf wizard.name.node "$node_idx")") || return 1
                    node_reality=$(wizard_read_plan_hostname \
                        "$(tf wizard.name.node_reality "$node_idx")" no "$node_name") || return 1
                    node_pack=$(wizard_read_protocol_pack 1) || return 1
                    GOWAVE_PLAN_NODE_PACK[node_idx - 1]="$node_pack"
                    case "$node_pack" in
                        2|4)
                            node_vision=$(wizard_read_plan_hostname "$(t wizard.name.vision)" no "$node_name $node_reality") || return 1
                            ;;
                    esac
                    if ! wizard_register_host node "$node_name" "$node_reality" "$node_vision"; then
                        return 1
                    fi
                    local node_label
                    node_label=$(wizard_read_label "$(tf wizard.name.node_label "$node_idx")") || return 1
                    wizard_register_label node "$node_label"
                done
            elif (( new_value < GOWAVE_PLAN_NODE_COUNT )); then
                if (( GOWAVE_DRAFT_RESUMED == 1 )); then
                    for ((node_idx = new_value + 1; node_idx <= GOWAVE_PLAN_NODE_COUNT; node_idx++)); do
                        state=$(draft_checkpoint_state "node-$node_idx")
                        if [[ "$state" == verified || "$state" == indeterminate ]]; then
                            printf '%s\n' "$(t plan_review.completed_identity)" >&2
                            return 1
                        fi
                    done
                fi
                GOWAVE_PLAN_NODE_NAMES=("${GOWAVE_PLAN_NODE_NAMES[@]:0:new_value}")
                GOWAVE_PLAN_NODE_REALITY=("${GOWAVE_PLAN_NODE_REALITY[@]:0:new_value}")
                GOWAVE_PLAN_NODE_VISION=("${GOWAVE_PLAN_NODE_VISION[@]:0:new_value}")
                GOWAVE_PLAN_NODE_PACK=("${GOWAVE_PLAN_NODE_PACK[@]:0:new_value}")
                GOWAVE_PLAN_NODE_SERVER_ROUTING=("${GOWAVE_PLAN_NODE_SERVER_ROUTING[@]:0:new_value}")
            fi
            GOWAVE_PLAN_NODE_COUNT="$new_value"
            _wizard_cascade_prune_invalid
            ;;
        node_name_*)
            node_idx="${field#node_name_}"
            if ! wizard_validate_hostname "$new_value"; then
                printf '%s\n' "$(tf wizard.name.invalid "$new_value")" >&2
                return 1
            fi
            if [[ "$new_value" != "${GOWAVE_PLAN_NODE_NAMES[$node_idx]}" ]] \
                && ! taken=$(wizard_plan_name_owner "$new_value"); then
                printf '%s\n' "$(tf wizard.name.duplicate "$new_value" "$taken")" >&2
                return 1
            fi
            GOWAVE_PLAN_NODE_NAMES[$node_idx]="$new_value"
            ;;
        node_reality_*)
            node_idx="${field#node_reality_}"
            if ! wizard_validate_hostname "$new_value"; then
                printf '%s\n' "$(tf wizard.name.invalid "$new_value")" >&2
                return 1
            fi
            if [[ "$new_value" != "${GOWAVE_PLAN_NODE_REALITY[$node_idx]}" ]] \
                && ! taken=$(wizard_plan_name_owner "$new_value"); then
                printf '%s\n' "$(tf wizard.name.duplicate "$new_value" "$taken")" >&2
                return 1
            fi
            GOWAVE_PLAN_NODE_REALITY[$node_idx]="$new_value"
            ;;
        node_vision_*)
            node_idx="${field#node_vision_}"
            if [[ -n "$new_value" ]] && ! wizard_validate_hostname "$new_value"; then
                printf '%s\n' "$(tf wizard.name.invalid "$new_value")" >&2
                return 1
            fi
            if [[ -n "$new_value" && "$new_value" != "${GOWAVE_PLAN_NODE_VISION[$node_idx]}" ]] \
                && ! taken=$(wizard_plan_name_owner "$new_value"); then
                printf '%s\n' "$(tf wizard.name.duplicate "$new_value" "$taken")" >&2
                return 1
            fi
            GOWAVE_PLAN_NODE_VISION[$node_idx]="$new_value"
            ;;
        node_server_routing_*)
            node_idx="${field#node_server_routing_}"
            if ! new_value=$(wizard_normalize_server_routing_preset "$new_value"); then
                printf '%s\n' "$(tf wizard.server_routing.invalid 4)" >&2
                return 1
            fi
            GOWAVE_PLAN_NODE_SERVER_ROUTING[$node_idx]="$new_value"
            ;;
        local_pack)
            case "$new_value" in
                1|3)
                    GOWAVE_PLAN_LOCAL_PACK="$new_value"
                    GOWAVE_PLAN_VISION_NAME=""
                    GOWAVE_PLAN_PANEL_VISION="no"
                    ;;
                2|4)
                    if [[ -z "${GOWAVE_PLAN_VISION_NAME:-}" ]]; then
                        printf '%s\n' "$(t wizard.pack.vision_required)" >&2
                        return 1
                    fi
                    GOWAVE_PLAN_LOCAL_PACK="$new_value"
                    GOWAVE_PLAN_PANEL_VISION="yes"
                    ;;
                *)
                    printf '%s\n' "$(t wizard.pack.invalid)" >&2
                    return 1
                    ;;
            esac
            ;;
        node_pack_*)
            node_idx="${field#node_pack_}"
            case "$new_value" in
                1|3)
                    GOWAVE_PLAN_NODE_PACK[$node_idx]="$new_value"
                    GOWAVE_PLAN_NODE_VISION[$node_idx]=""
                    ;;
                2|4)
                    if [[ -z "${GOWAVE_PLAN_NODE_VISION[$node_idx]:-}" ]]; then
                        printf '%s\n' "$(t wizard.pack.vision_required)" >&2
                        return 1
                    fi
                    GOWAVE_PLAN_NODE_PACK[$node_idx]="$new_value"
                    ;;
                *)
                    printf '%s\n' "$(t wizard.pack.invalid)" >&2
                    return 1
                    ;;
            esac
            ;;
    esac
    return 0
}

# One field: show the current value, read one answer, apply it. A refused answer
# leaves the plan as it was and the editor open, so the operator fixes the field
# instead of retyping the card that answered it. A caller that re-runs the
# checks itself passes `quiet`, so one failure is reported once instead of once
# per nested check.
_wizard_review_edit_field() {
    local field="$1" check="${2:-yes}" label new_value rc=0
    label=$(_wizard_review_label "$field")
    printf '%s\n' "$(tf plan_review.current_value "$(_wizard_review_value "$field")")"
    if [[ "$field" == vision_domain || "$field" == node_vision_* ]]; then
        new_value=$(_wizard_prompt_read "$(tf plan_review.enter_new_vision "$label")") || return 1
    elif [[ "$field" == cover_domain ]]; then
        new_value=$(_wizard_prompt_read "$(tf plan_review.enter_new_cover "$label")") || return 1
    else
        new_value=$(_wizard_prompt_read "$(tf plan_review.enter_new "$label")") || return 1
    fi
    _wizard_review_apply "$field" "$new_value" || rc=$?
    if (( rc == 0 )) && [[ "$check" == "yes" ]] \
        && wizard_certificate_preflight && wizard_check_plan_names; then
        printf '%s\n' "$(t plan_review.updated)"
    fi
    return 0
}

# Numbered editor for one group of fields. Returns 1 only when the terminal stops
# answering: a refused value keeps the editor open on the same group.
_wizard_review_edit_group() {
    local title="$1"
    shift
    local -a keys=("$@")
    local choice index key
    while true; do
        printf '\n%s\n' "$title"
        for ((index = 0; index < ${#keys[@]}; index++)); do
            key="${keys[$index]}"
            printf '  %d) %s [%s]\n' "$((index + 1))" \
                "$(_wizard_review_label "$key")" "$(_wizard_review_value "$key")"
        done
        printf '  0) %s\n' "$(t plan_review.back)"
        choice=$(_wizard_prompt_read "$(t plan_review.choose_field)") || return 1
        if [[ "$choice" == "0" ]]; then
            return 0
        fi
        if ! [[ "$choice" =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#keys[@]} )); then
            printf '%s\n' "$(t plan_review.invalid_choice)" >&2
            continue
        fi
        _wizard_review_edit_field "${keys[$((choice - 1))]}" || return 1
    done
}

# Plan review: start, edit the Panel and plan settings, edit one node, or cancel.
# Nothing here touches a server; start re-runs the dependent checks, so a plan
# refused during editing cannot be started without passing them. Returns 0 to
# deploy, 3 when the operator cancels, and 1 when the terminal stops answering.
wizard_review_plan() {
    local choice index
    local -a panel_keys=(variant panel_domain reality_domain vision_domain)
    panel_keys+=(email shared_domain node_count cover_domain cover_www)
    if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" ]]; then
        panel_keys+=(local_pack server_routing_preset)
    fi
    while true; do
        printf '\n%s\n' "$(t plan_review.title)"
        wizard_plan_summary
        printf '\n  1) %s\n' "$(t plan_review.confirm)"
        printf '  2) %s\n' "$(t plan_review.edit_panel)"
        for ((index = 0; index < GOWAVE_PLAN_NODE_COUNT; index++)); do
            printf '  %d) %s\n' "$((index + 3))" "$(tf plan_review.edit_node "$((index + 1))")"
        done
        local -a _rev_nodes=()
        while IFS= read -r _rk; do
            [[ -n "$_rk" ]] && _rev_nodes+=("$_rk")
        done < <(_wizard_plan_node_keys)
        if (( ${#_rev_nodes[@]} >= 2 )); then
            printf '  c) %s\n' "$(t plan_review.edit_cascades)"
        fi
        printf '  0) %s\n\n' "$(t plan_review.cancel)"
        choice=$(_wizard_prompt_read "$(t plan_review.edit_field)") || return 1
        case "$choice" in
            c|C)
                if (( ${#_rev_nodes[@]} >= 2 )); then
                    GOWAVE_PLAN_CASCADE_COUNT=0
                    GOWAVE_PLAN_CASCADE_IDS=()
                    GOWAVE_PLAN_CASCADE_ENTRIES=()
                    GOWAVE_PLAN_CASCADE_EXITS=()
                    GOWAVE_PLAN_CASCADE_COMPOSITIONS=()
                    GOWAVE_PLAN_CASCADE_DIRECT_ENTRY=()
                    GOWAVE_PLAN_CASCADE_DIRECT_EXIT=()
                    GOWAVE_PLAN_CASCADE_ACCESS=()
                    wizard_collect_cascades || return 1
                    draft_save_plan || true
                else
                    printf '%s\n' "$(t plan_review.invalid_choice)" >&2
                fi
                ;;
            1)
                # Authorization is the plan's, not the screen's: every failure
                # re-reads the field it names and nothing else, and only a plan
                # that passes both checks leaves the review.
                if wizard_authorize_plan; then
                    draft_save_plan --reviewed || true
                    return 0
                fi
                ;;
            2)
                _wizard_review_edit_group "$(t plan_review.panel_title)" \
                    "${panel_keys[@]}" || return 1
                # The corrected plan is saved without the authorization the
                # previous review gave: the answers changed, so the approval
                # that named the old ones no longer covers these.
                draft_save_plan || true
                ;;
            0)
                printf '%s\n' "$(t plan_review.cancelled)"
                return 3
                ;;
            *)
                if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 3 && choice - 3 < GOWAVE_PLAN_NODE_COUNT )); then
                    index=$((choice - 3))
                    _wizard_review_edit_group "$(tf plan_review.node_title "$((index + 1))")" \
                        "node_name_$index" "node_reality_$index" "node_vision_$index" "node_pack_$index" "node_server_routing_$index" || return 1
                    draft_save_plan || true
                else
                    printf '%s\n' "$(t plan_review.invalid_choice)" >&2
                fi
                ;;
        esac
    done
}
# Hands the panel host to cmd_install exactly as the positional path would.
wizard_apply_plan() {
    GOWAVE_INSTALL_POSITIONAL=()
    # The cover domain reaches the install as documented non-interactive input;
    # the positional contract keeps its three or four names.
    GOWAVE_COVER_DOMAIN="$GOWAVE_PLAN_COVER_DOMAIN"
    GOWAVE_COVER_WWW="$GOWAVE_PLAN_COVER_WWW"
    GOWAVE_INSTALL_PROTOCOL_PACK=""
    case "$GOWAVE_PLAN_VARIANT" in
        panel-only)
            GOWAVE_INSTALL_MODE="panel-only"
            GOWAVE_SERVER_ROUTING_PRESET=""
            GOWAVE_INSTALL_POSITIONAL=("$GOWAVE_PLAN_PANEL_NAME" "$GOWAVE_PLAN_REALITY_NAME" "$GOWAVE_PLAN_EMAIL")
            ;;
        all-in-one|multi-node)
            GOWAVE_INSTALL_MODE="all-in-one"
            GOWAVE_SERVER_ROUTING_PRESET="${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-}"
            GOWAVE_INSTALL_PROTOCOL_PACK="${GOWAVE_PLAN_LOCAL_PACK:-1}"
            GOWAVE_INSTALL_POSITIONAL=("$GOWAVE_PLAN_PANEL_NAME" "$GOWAVE_PLAN_REALITY_NAME" "$GOWAVE_PLAN_EMAIL" "$GOWAVE_PLAN_VISION_NAME")
            ;;
        *)
            return 1
            ;;
    esac
    return 0
}

# The nodes the Panel already holds, one
# "name<TAB>address<TAB>port<TAB>uuid<TAB>countryCode" per line.
#
# Only the management token can confirm the inventory before SSH access.
# 0 is a read inventory, 1 a Panel that did not answer — never a "the name is
# free" answer.
# Args: optional state file and node uuid, for an association check.
wizard_panel_inventory_names() {
    local root
    local -a association_args=("$@")
    root=$(cd "$_wizard_dir/.." && pwd)
    PYTHONPATH="$root${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}" "${association_args[@]}" <<'PY'
import json
import sys
from pathlib import Path

from modules.api_client import GoWaveAPIError, GoWaveClient

if not Path(sys.argv[1]).is_file():
    raise SystemExit(2)
try:
    client = GoWaveClient.management(sys.argv[1])
except GoWaveAPIError:
    raise SystemExit(4)
if len(sys.argv) == 4:
    try:
        with open(sys.argv[2], encoding="utf-8") as handle:
            state = json.load(handle)
        node_uuid = sys.argv[3]
        candidates = [node for node in state["nodes"] if node.get("uuid") == node_uuid]
        if len(candidates) != 1:
            raise SystemExit(1)
        node = candidates[0]
        profile_uuid = node.get("profileUuid")
        if node_uuid == state.get("localNodeUuid"):
            profile_uuid = state.get("profileUuid")
        raise SystemExit(0 if client.verify_node_associations(node_uuid, profile_uuid, node.get("hostUuids")) else 1)
    except (GoWaveAPIError, OSError, ValueError, KeyError, AttributeError, TypeError):
        raise SystemExit(1)
try:
    nodes = client.list_nodes()
except GoWaveAPIError as exc:
    raise SystemExit(4 if exc.status_code in (401, 403) else 3)
except (OSError, ValueError, KeyError, AttributeError, TypeError):
    raise SystemExit(3)
for node in nodes:
    if isinstance(node, dict) and node.get("name"):
        print("%s\t%s\t%s\t%s\t%s" % (
            node["name"],
            node.get("address") or "-",
            node.get("port") or "-",
            node.get("uuid") or "-",
            node.get("countryCode") or "-",
        ))
PY
}

# Read one node back from the Panel that was just told about it.
#
# 0 — the Panel lists the name with a uuid, at the address and port the
#     registration used; prints that uuid.
# 1 — the Panel answered and the node is not there as registered; prints
#     `missing`, or `moved<TAB>address<TAB>port` for the identity it holds.
# 2 — the Panel's list could not be read, so nothing about this node was
#     disproved.
#
# The Panel is the authority on what it registered: `node add` exiting 0 is a
# claim about a command, and only this read makes it a claim about the Panel.
wizard_verify_node_registration() {
    local name="$1" address="${2:-}" port="${3:-}"
    local inventory="" rc=0 line held_address held_port held_uuid _country reason

    inventory=$(wizard_panel_inventory_names) || rc=$?
    if (( rc != 0 )); then
        return 2
    fi
    if [[ -z "$name" ]]; then
        printf 'missing'
        return 1
    fi
    line=$(printf '%s\n' "$inventory" | awk -F'\t' -v want="$name" \
        'tolower($1) == tolower(want) { print; exit }')
    if [[ -z "$line" ]]; then
        printf 'missing'
        return 1
    fi
    IFS=$'\t' read -r _ held_address held_port held_uuid _country <<< "$line"
    reason=""
    if [[ -n "$address" && "$held_address" != "-" && "$held_address" != "$address" ]]; then
        reason="moved"
    fi
    if [[ -n "$port" && "$held_port" != "-" && "$held_port" != "$port" ]]; then
        reason="moved"
    fi
    if [[ -n "$reason" ]]; then
        printf 'moved\t%s\t%s' "$held_address" "$held_port"
        return 1
    fi
    if [[ -z "$held_uuid" || "$held_uuid" == "-" ]]; then
        printf 'missing'
        return 1
    fi
    printf '%s' "$held_uuid"
    return 0
}

# Asks for the Node name with the Panel's own inventory in hand.
#
# A collision is refused here, before the SSH session and before the remote
# server is touched; an unreadable inventory is reported as a failed read that
# the operator may repeat, so the question is never answered against a list
# nobody checked.
wizard_read_panel_node_name() {
    local panel_address="$1"
    local inventory="" count="" name taken rc=0

    inventory=$(wizard_panel_inventory_names) || rc=$?
    while (( rc != 0 )); do
        printf '%s\n' "$(tf wizard.add_node.inventory_unavailable "$panel_address")" >&2
        if ! wizard_read_yes_no "$(t wizard.add_node.inventory_retry)" no; then
            printf '%s\n' "$(t wizard.add_node.cancelled)" >&2
            return 1
        fi
        rc=0
        inventory=$(wizard_panel_inventory_names) || rc=$?
    done
    count=0
    [[ -n "$inventory" ]] && count=$(printf '%s\n' "$inventory" | wc -l)
    printf '%s\n' "$(tf wizard.add_node.inventory_checked "$count")" >&2

    while true; do
        name=$(wizard_read_label "$(t menu.prompt.node_name)") || return 1
        taken=$(printf '%s\n' "$inventory" | awk -F'\t' -v want="$name" \
            'tolower($1) == tolower(want) { print $2; exit }')
        if [[ -n "$taken" ]]; then
            printf '%s\n' "$(tf wizard.add_node.name_taken "$name" "$taken")" >&2
            continue
        fi
        printf '%s' "$name"
        return 0
    done
}

wizard_missing_terminal() {
    printf '%s\n' "$(t wizard.missing_tty)" >&2
    if [[ -n "${GOWAVE_INSTALL_USAGE:-}" ]]; then
        printf '%s\n' "$GOWAVE_INSTALL_USAGE" >&2
    fi
    return 2
}

# The exit country of this server, asked once its node is serving.
#
# The request is made here, not on the Panel's behalf: it leaves through the same
# outbound route the traffic does, which for the local node is this host. Nothing
# is asked when no wizard is running, so a positional install neither prompts the
# operator nor contacts a lookup service for them.
#
# Args: node label. Prints the confirmed code, or nothing.
wizard_local_exit_country() {
    local label="$1" suggestion=""
    country_asking || return 0
    suggestion=$(country_lookup_here)
    country_confirm "$label" "$suggestion"
}

# The local node's exit country and display name, asked in that order.
#
# The address is the Panel's own, and its probe already ran before the first
# mutation, so this step is the node answering (the caller installs and verifies
# it first), then its country, then its name — the same order a Node takes.
# Both answers are optional: a failed lookup and an empty answer leave the
# historical name rather than aborting an install past its mutation point.
#
# Args: node address, the name a previous run registered (optional). Prints
# `<country><TAB><name>`. A registered node keeps its name: the name is asked
# only when this run has no name for it yet.
wizard_local_node_identity() {
    local address="$1" known_name="${2:-}"
    local country="" name="${known_name:-${local_node_name:-local-node}}" name_file=""
    country=$(wizard_local_exit_country "$name") || country=""
    if [[ -z "$known_name" ]] && wizard_should_run; then
        # The reader runs in this shell, with its name on a file rather than in
        # a command substitution: the country it adopts from a pasted flag is a
        # variable of the shell, and a subshell would drop it.
        name_file=$(mktemp "${TMPDIR:-/tmp}/gowave-local-name.XXXXXX")
        if declare -F track_temp_dir >/dev/null 2>&1; then
            track_temp_dir "$name_file"
        fi
        if wizard_read_node_name "$country" "$address" > "$name_file"; then
            name=$(cat "$name_file")
            country="${GOWAVE_NODE_NAME_COUNTRY:-$country}"
        else
            name=""
        fi
        rm -f -- "$name_file"
    fi
    [[ -n "$name" ]] || name="local-node"
    printf '%s\t%s' "$country" "$name"
}

# Count a result list by state into the three counters the exit code reads.
#
# VERIFIED is a registration the Panel confirmed, UNVERIFIED one it could not
# confirm from this host, and every other state is a failure. The counters are
# globals because the caller prints the same records it counts and re-counts
# them after a retry has rewritten some.
#
# Args: array_name
_onboard_tally() {
    local -n tally_results="$1"
    local result state _
    _ONBOARD_VERIFIED=0
    _ONBOARD_UNVERIFIED=0
    _ONBOARD_FAILED=0
    _ONBOARD_SKIPPED=0
    _ONBOARD_HELD=0
    for result in "${tally_results[@]}"; do
        state=""
        IFS=$'\t' read -r _ state _ _ <<< "$result"
        case "$state" in
            VERIFIED) _ONBOARD_VERIFIED=$((_ONBOARD_VERIFIED + 1)) ;;
            UNVERIFIED) _ONBOARD_UNVERIFIED=$((_ONBOARD_UNVERIFIED + 1)) ;;
            SKIPPED) _ONBOARD_SKIPPED=$((_ONBOARD_SKIPPED + 1)) ;;
            HELD) _ONBOARD_HELD=$((_ONBOARD_HELD + 1)) ;;
            *) _ONBOARD_FAILED=$((_ONBOARD_FAILED + 1)) ;;
        esac
    done
}

# One node at a time: the Panel host holds the mutation lock and the
# temporary-access lifecycle is per host.
#
# The Panel is deployed and verified before this runs, so a failed node is
# retried here rather than by repeating the installation. That is why the offer
# is not limited to a mixed batch: with every node failed the alternative would
# be a second Panel deployment over a Panel that is already serving.
#
# Args: [panel display] [panel address]
# Returns 0 when every planned node's registration and required cleanup were
# verified, 2 when any node failed or could not be confirmed. 1 is the failed
# Panel deployment, which ends the install before this function is reached.
# Prints a per-node summary to stdout.
wizard_onboard_nodes() {
    local panel_display="${1:-}"
    local panel_address="${2:-127.0.0.1}"
    local i host reality vision label
    local -a node_results=()
    local record=""

    # A component the resume held out of the batch belongs on the same screen as
    # the nodes that were attempted: it is why the run is partial, and leaving it
    # out made the summary describe a smaller deployment than the plan.
    if (( ${#GOWAVE_HELD_NODES[@]} > 0 )); then
        node_results=("${GOWAVE_HELD_NODES[@]}")
    fi

    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        host="${GOWAVE_PLAN_NODE_NAMES[$i]}"
        reality="${GOWAVE_PLAN_NODE_REALITY[$i]}"
        vision="${GOWAVE_PLAN_NODE_VISION[$i]:-}"
        label="${GOWAVE_PLAN_NODE_LABELS[$i]:-}"

        record=""
        local identity_key="${GOWAVE_PLAN_NODE_KEYS[$i]:-node-$((i + 1))}" checkpoint_state
        # The plan holds no display name; a resumed run reads the one the Panel
        # registered from the checkpoint that recorded it, and only a node that
        # never reached a verdict falls back to its transport name.
        if [[ -z "$label" ]]; then
            label=$(draft_checkpoint_field "$identity_key" node_name)
            [[ "$label" == "missing" ]] && label=""
        fi
        if (( GOWAVE_DRAFT_RESUMED == 1 )); then
            checkpoint_state=$(draft_checkpoint_state "$identity_key")
            case "$checkpoint_state" in
                verified | indeterminate)
                    _wizard_recheck_verified_node record "$host" "$panel_address" \
                        "$identity_key" "${label:-$host}" "$reality" "$vision"
                    node_results+=("$record")
                    continue
                    ;;
            esac
        fi
        if ! GOWAVE_NODE_SERVER_ROUTING_PRESET="${GOWAVE_PLAN_NODE_SERVER_ROUTING[$i]:-}" \
            GOWAVE_NODE_PROTOCOL_PACK="${GOWAVE_PLAN_NODE_PACK[$i]:-1}" \
            GOWAVE_CASCADE_PLANNED="$(( ${GOWAVE_PLAN_CASCADE_COUNT:-0} > 0 ? 1 : 0 ))" \
            GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS="$(_wizard_cascade_participant_keys)" \
            GOWAVE_NODE_PLAN_KEY="$identity_key" \
            _wizard_onboard_record record "$host" "$reality" "$vision" "$label" "" \
            "$panel_address" "$identity_key"; then
            : # the record carries the outcome; the failing status is not needed here
        fi
        node_results+=("$record")
        if (( ${GOWAVE_ONBOARD_STOP:-0} == 1 )); then
            _store_node_results node_results || true
            _print_onboarding_summary node_results "$panel_display"
            return 3
        fi
    done

    if ! _store_node_results node_results; then
        printf '%s\n' "$(t wizard.summary.persist_failed)" >&2
        _print_onboarding_summary node_results "$panel_display"
        return 2
    fi
    _print_onboarding_summary node_results "$panel_display"

    _onboard_tally node_results
    if (( _ONBOARD_FAILED > 0 )); then
        _offer_selective_retry node_results "$panel_address" "$panel_display" || return 2
        # The exit code is read from the records the retry wrote, not from the
        # first pass: a batch whose failures were all repaired ends clean, and
        # one that still has a failed node keeps the partial-success code.
        _onboard_tally node_results
    fi

    if (( _ONBOARD_FAILED == 0 && _ONBOARD_UNVERIFIED == 0 && _ONBOARD_SKIPPED == 0 \
        && _ONBOARD_HELD == 0 )); then
        return 0
    fi
    # A ready Panel with any failed or unconfirmed node is a partial run, even
    # when no node registered: the Panel's failure code belongs to a Panel that
    # did not deploy, and this one is serving.
    return 2
}

# Run one Node's onboarding and read the registration back from the Panel.
#
# The Node's own output is printed for the operator (redacted); the outcome
# travels in `result_var` as one tab-separated record:
#
#   <node>  VERIFIED    <uuid>          <address>:<port>
#   <node>  UNVERIFIED  unreadable      <address>:<port>
#   <node>  FAILED      <phase>         <reason>
#
# VERIFIED means the Panel's own node list answered with this name, address,
# port and uuid. UNVERIFIED means the Panel could not be read from this host,
# so nothing about the node was disproved — a remote Panel's token is not this
# host's to hold. FAILED with phase `verify` means the Panel was read and does
# not hold what `node add` just claimed, so the claim lost. FAILED at
# `add_node`, `revoke` or `stop_agent` runs after the registration, so its
# reason starts with the registration the Panel holds when the readback names
# one: a node that is registered with its cleanup unfinished is not the same
# state as one that was never registered.
#
# The record is data because the summary localizes it; the display keeps the
# Node's lines, with the machine markers that carried the identity stripped.
#
# Args: result variable, node, reality, vision, label, address, panel
# address, checkpoint key
# Returns 0 for VERIFIED and UNVERIFIED, 1 for FAILED.
_wizard_onboard_record() {
    local -n record_out="$1"
    local host="$2" reality="$3" vision="${4:-}" label="${5:-}" node_ip="${6:-}"
    local panel_address="${7:-127.0.0.1}"
    local identity_key="${8:-}"
    local scratch stderr_file stdout_output stderr_output output result identity
    local node_name node_address node_port phase detail readback readback_rc

    # A tracked scratch directory, not a bare file: the cleanup helper removes
    # the directory it is given, so handing it `dirname` of a /tmp file would
    # delete /tmp itself when the onboarding finishes.
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/wizard_onboard.XXXXXX")
    stderr_file="$scratch/stderr"
    : > "$stderr_file"
    if declare -F track_temp_dir >/dev/null 2>&1; then
        track_temp_dir "$scratch"
    fi

    # The assignment is guarded rather than followed by `$?`: a bare failing
    # assignment ends the run under `set -e` as soon as no caller happens to
    # hold this function in a `||` list.
    local cascade_planned_env="${GOWAVE_CASCADE_PLANNED:-0}"
    local cascade_participants_env="${GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS:-}"
    local node_plan_key_env="${identity_key:-${GOWAVE_NODE_PLAN_KEY:-}}"
    result=0
    stdout_output=$(GOWAVE_CASCADE_PLANNED="$cascade_planned_env" \
        GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS="$cascade_participants_env" \
        GOWAVE_NODE_PLAN_KEY="$node_plan_key_env" \
        GOWAVE_NODE_PROTOCOL_PACK="${GOWAVE_NODE_PROTOCOL_PACK:-1}" \
        ssh_bootstrap_onboard_one "$host" "$reality" "$vision" "$label" "$node_ip" \
        "$identity_key" 2>"$stderr_file") || result=$?
    stderr_output=$(cat "$stderr_file" 2>/dev/null || true)
    : > "$stderr_file"
    if declare -F release_temp_dir >/dev/null 2>&1; then
        release_temp_dir "$scratch"
    else
        rm -rf -- "$scratch"
    fi

    identity=$(printf '%s\n' "$stderr_output" | sed -n 's/^NODE-IDENTITY://p' | tail -1)
    # The name the Panel registered. The onboarding asks it after the country, so
    # a caller that did not know it (the add-node menu) reads it here instead of
    # asking it before the country.
    GOWAVE_ONBOARDED_NODE_NAME="${label:-}"
    if [[ -n "$identity" ]]; then
        IFS=$'\t' read -r GOWAVE_ONBOARDED_NODE_NAME _ _ <<< "$identity"
    fi
    output=$(printf '%s\n%s' "$stdout_output" "$stderr_output" \
        | sed -e '/^PHASE:/d' -e '/^FAILED-PHASE:/d' -e '/^NODE-IDENTITY:/d')
    printf '%s\n' "$(_redact_secrets "$output")"

    if (( result == 2 )); then
        # The operator answered the unreachable-address check with "skip". No
        # key was authorised and nothing was registered, so the node is a
        # deliberate omission rather than a failure: it is not retried, and no
        # checkpoint records work that did not happen.
        record_out=$(printf '%s\t%s\t%s\t%s' "$host" "SKIPPED" "address" "${node_ip:-}:-")
        printf '%s\n' "$(tf wizard.ssh.skipped "$host")" >&2
        return 0
    fi
    if (( result == 3 )); then
        # "stop": the run ends here, and the caller must not go on to the next
        # node or offer a retry.
        GOWAVE_ONBOARD_STOP=1
        record_out=$(printf '%s\t%s\t%s\t%s' "$host" "STOPPED" "address" "${node_ip:-}:-")
        printf '%s\n' "$(tf wizard.ssh.stopped "$host")" >&2
        return 1
    fi
    if (( result != 0 )); then
        phase=$(printf '%s\n' "$stderr_output" | sed -nE 's/^FAILED-PHASE:(add_node|revoke|machine_binding)$/\1/p' | tail -1)
        if [[ -z "$phase" ]]; then
            phase=$(printf '%s\n' "$stderr_output" | sed -n 's/^PHASE://p' | tail -1)
        fi
        [[ -n "$phase" ]] || phase="unknown"
        detail=$(printf '%s\n' "$output" | grep -v '^==' | grep -v '^PHASE:' | tail -1)
        [[ -n "$detail" ]] || detail="onboarding failed"
        # The cleanup stages run after `node add`, so a failure here can leave a
        # node the Panel already holds. The registration is read back and named
        # in the reason: registered-with-a-cleanup-still-pending and never
        # registered are different states, and only the first one makes a retry
        # that would register the node a second time.
        case "$phase" in
            add_node | revoke | stop_agent)
                node_name="${label:-$host}"
                node_address=""
                node_port=""
                if [[ -n "$identity" ]]; then
                    IFS=$'\t' read -r node_name node_address node_port <<< "$identity"
                fi
                readback=""
                if readback=$(wizard_verify_node_registration "$node_name" "$node_address" \
                        "$node_port"); then
                    detail="$(tf wizard.summary.registered_before_failure "$readback" \
                        "${node_address}:${node_port}"); $detail"
                fi
                ;;
        esac
        record_out=$(printf '%s\t%s\t%s\t%s' "$host" "FAILED" "$phase" "$(_redact_secrets "$detail")")
        if [[ -n "$identity_key" ]]; then
            draft_checkpoint "$identity_key" failed "$phase" 1 || true
        fi
        return 1
    fi

    node_name="${label:-$host}"
    node_address=""
    node_port=""
    if [[ -n "$identity" ]]; then
        IFS=$'\t' read -r node_name node_address node_port <<< "$identity"
    fi
    readback=""
    readback_rc=0
    readback=$(wizard_verify_node_registration "$node_name" "$node_address" "$node_port") \
        || readback_rc=$?
    case "$readback_rc" in
        0)
            record_out=$(printf '%s\t%s\t%s\t%s' "$host" "VERIFIED" "$readback" \
                "${node_address}:${node_port}")
            if [[ -n "$identity_key" ]]; then
                draft_checkpoint "$identity_key" verified complete 1 "$readback" "$node_name" || true
            fi
            return 0
            ;;
        2)
            record_out=$(printf '%s\t%s\t%s\t%s' "$host" "UNVERIFIED" "unreadable" \
                "${node_address}:${node_port}")
            if [[ -n "$identity_key" ]]; then
                draft_checkpoint "$identity_key" indeterminate verification 1 || true
            fi
            return 0
            ;;
        *)
            : # the Panel answered and contradicts the registration
            ;;
    esac
    if [[ "$readback" == moved* ]]; then
        detail="moved ${readback#moved$'\t'}"
        detail="${detail//$'\t'/:}"
    else
        detail="missing"
    fi
    record_out=$(printf '%s\t%s\t%s\t%s' "$host" "FAILED" "verify" "$detail")
    if [[ -n "$identity_key" ]]; then
        draft_checkpoint "$identity_key" failed verification 1 || true
    fi
    return 1
}

_wizard_recheck_verified_node() {
    local -n recheck_out="$1"
    local host="$2" panel_address="$3" identity_key="$4" registered_name="$5"
    local reality="$6" vision="$7" domain
    local readback="" rc=0 expected_uuid reason=""
    # The machine is checked before the Panel is read in this node's favour: a
    # verification that adopted whatever answered would defeat the binding.
    if ! _node_binding_confirmed "$identity_key" "$host"; then
        recheck_out=$(printf '%s\t%s\t%s\t%s' "$host" "UNVERIFIED" "machine" "${host}:-")
        draft_checkpoint "$identity_key" indeterminate verification 1 || true
        printf '%s\n' "$(tf wizard.summary.held_binding "$host")" >&2
        return 1
    fi
    expected_uuid=$(draft_checkpoint_field "$identity_key" node_uuid)
    readback=$(wizard_verify_node_registration "$registered_name" "" "") || rc=$?
    # The verdict starts undecided: `2` is a Panel that did not answer and `1` is
    # a readback that could not be taken, so neither is a disagreement about
    # identity. Only a readback that answers with another UUID is one.
    case "$rc" in
        0) reason="" ;;
        2) reason="unreadable" ;;
        *) reason="identity" ;;
    esac
    if (( rc == 0 )) && [[ "$expected_uuid" != "missing" && "$readback" == "$expected_uuid" ]] \
        && wizard_panel_inventory_names "${STATE_FILE:-}" "$expected_uuid"; then
        reason=""
        for domain in "$host" "$reality" ${vision:+"$vision"}; do
            if ! verify_public_tls_sni "$domain" "$host:443" 1; then
                reason="tls"
                break
            fi
        done
        if [[ -z "$reason" ]] && ! verify_node_security_readback "$host"; then
            reason="security"
        fi
        if [[ -z "$reason" ]]; then
            recheck_out=$(printf '%s\t%s\t%s\t%s' "$host" "VERIFIED" "$readback" "${host}:-")
            draft_checkpoint "$identity_key" verified complete 1 "" "$registered_name" || true
            return 0
        fi
    fi
    if [[ -z "$reason" ]]; then
        reason="identity"
    fi
    recheck_out=$(printf '%s\t%s\t%s\t%s' "$host" "UNVERIFIED" "$reason" "${host}:-")
    draft_checkpoint "$identity_key" indeterminate verification 1 || true
}

# The operator-facing reason for a FAILED record: a localized sentence when the
# Panel contradicted the registration, the Node's own redacted line otherwise.
_wizard_failure_reason() {
    local phase="$1" detail="$2"
    if [[ "$phase" == "verify" ]]; then
        if [[ "$detail" == moved* ]]; then
            printf '%s' "$(tf wizard.summary.moved "${detail#moved }")"
        else
            printf '%s' "$(t wizard.summary.not_listed)"
        fi
        return 0
    fi
    printf '%s' "$detail"
}

# The Panel step is done and the nodes are not: said in its own words, because
# an "installation complete" banner over a node that still has to be onboarded
# is the screen that made a running install look finished.
wizard_panel_installed_notice() {
    printf '%s\n' "$(tf wizard.summary.panel "$1")"
}

# Localized first-login block for interactive Setup Wizard runs only.
# Positional installs render pure English in gowave-auto.sh without calling the catalog.
wizard_print_first_login_guide() {
    local login_url="$1" note_state="${2:-unverified}" admin_username="${3:-}"
    printf '%s\n' "$(t wizard.first_login.title)"
    printf '%s\n' "$(tf wizard.first_login.open_browser "$login_url")"
    case "$note_state" in
        verified)
            printf '%s\n' "$(tf wizard.first_login.username "$admin_username")"
            printf '%s\n' "$(t wizard.first_login.password_auto)"
            printf '%s\n' "$(t wizard.first_login.menu_hint)"
            printf '%s\n' "$(t wizard.first_login.after_exit)"
            printf '%s\n' "cat /root/gowave-credentials.txt"
            printf '%s\n' "$(t wizard.first_login.cat_auto_finish)"
            printf '%s\n' "$(t wizard.first_login.password_change_warn)"
            ;;
        absent)
            printf '%s\n' "$(t wizard.first_login.note_absent)"
            ;;
        *)
            printf '%s\n' "$(t wizard.first_login.note_unverified)"
            ;;
    esac
}

# Redact secrets from output.
# Args: text
_redact_secrets() {
    local text="$1"
    # Redact SSH passwords (common patterns)
    text=$(printf '%s\n' "$text" | sed -E 's/(password|secret|token|key)=[^[:space:]]+/\1=***REDACTED***/gi')
    # Redact private key content
    text=$(printf '%s\n' "$text" | sed -E 's/-----BEGIN [A-Z ]+PRIVATE KEY-----[^-]*-----END [A-Z ]+PRIVATE KEY-----/***PRIVATE KEY REDACTED***/g')
    # Redact SSH private key files
    text=$(printf '%s\n' "$text" | sed -E 's/ssh-ed25519 [A-Za-z0-9+/=]+/ssh-ed25519 ***REDACTED***/g')
    printf '%s' "$text"
}

# Print a detailed onboarding summary.
#
# Each node is one line: the verified ones with the uuid the Panel answered
# with, the unconfirmed ones as such, and the failed ones with the stage and a
# reason the operator can act on. The count is what the install's completion
# line depends on, and the last line says what to do next, because the summary
# is the final screen of a run that stopped at a node.
#
# Args: array_name (reference to array of results), panel display
# The operator-facing reason a resume held a component out of the batch. The
# checkpoint records a schema reason code; the screen says what to inspect.
_wizard_held_reason() {
    case "$1" in
        AMBIGUOUS | INCOMPATIBLE) printf '%s' "$(t wizard.summary.held_identity)" ;;
        REAPPLY_FAILED) printf '%s' "$(t wizard.summary.held_reapply)" ;;
        MISSING | MISSING_UUID | MISSING_EVIDENCE) printf '%s' "$(t wizard.summary.held_missing)" ;;
        *) printf '%s' "$(t wizard.summary.held_unknown)" ;;
    esac
}

_print_onboarding_summary() {
    local -n results="$1"
    local panel_display="${2:-}"
    local result host state first second reason
    local verified=0 failed=0 total=0 unverified_registration=0 held=0

    printf '\n%s\n' "$(t wizard.summary.header)"
    if [[ -n "$panel_display" ]]; then
        printf '  %s\n' "$(tf wizard.summary.panel "$panel_display")"
    fi
    for result in "${results[@]}"; do
        total=$((total + 1))
        IFS=$'\t' read -r host state first second <<< "$result"
        case "$state" in
            VERIFIED)
                verified=$((verified + 1))
                printf '  %s: %s\n' "$host" "$(tf wizard.summary.success "$first")"
                ;;
            SKIPPED)
                printf '  %s: %s\n' "$host" "$(t wizard.summary.skipped)"
                ;;
            STOPPED)
                printf '  %s: %s\n' "$host" "$(t wizard.summary.stopped)"
                ;;
            HELD)
                held=$((held + 1))
                printf '  %s: %s\n' "$host" \
                    "$(tf wizard.summary.held "$(_wizard_held_reason "$first")")"
                ;;
            UNVERIFIED)
                case "$first" in
                    identity) printf '  %s: %s\n' "$host" "$(t wizard.summary.resume_identity)" ;;
                    unreadable)
                        unverified_registration=1
                        printf '  %s: %s\n' "$host" "$(t wizard.summary.resume_unreadable)"
                        ;;
                    tls) printf '  %s: %s\n' "$host" "$(t wizard.summary.resume_tls)" ;;
                    machine)
                        printf '  %s: %s\n' "$host" "$(t wizard.summary.resume_machine)"
                        ;;
                    security) printf '  %s: %s\n' "$host" "$(t wizard.summary.resume_security)" ;;
                    *)
                        unverified_registration=1
                        printf '  %s: %s\n' "$host" "$(t wizard.summary.unverified)"
                        ;;
                esac
                ;;
            *)
                failed=$((failed + 1))
                reason=$(_wizard_failure_reason "$first" "$second")
                printf '  %s: %s (phase: %s, reason: %s)\n' \
                    "$host" "$(t wizard.summary.failed)" "$first" "$reason"
                ;;
        esac
    done
    printf '  %s\n' "$(tf wizard.summary.count "$verified" "$total")"
    if (( failed > 0 )); then
        if (( verified > 0 )); then
            printf '%s\n' "$(t wizard.summary.next_partial)"
        else
            printf '%s\n' "$(t wizard.summary.next_all_failed)"
        fi
    elif (( unverified_registration )); then
        # Nothing failed, but a registration this host could not confirm is not
        # readiness either: the exit code is nonzero, so the screen says why.
        printf '%s\n' "$(t wizard.summary.next_unverified)"
    elif (( held > 0 )); then
        # A held component was not attempted, so it is not offered for retry:
        # the operator reconciles it explicitly before the next resume.
        printf '%s\n' "$(t wizard.summary.next_held)"
    fi
}

# Store node results for potential retry.
# Args: array_name (reference to array of results)
_store_node_results() {
    local -n results="$1"
    local directory="${GOWAVE_STATE_DIR:-/opt/gowave}" temporary
    temporary=$(mktemp "$directory/.wizard_node_results.XXXXXX") || return 1
    if ! printf '%s\n' "${results[@]}" > "$temporary" || ! sync "$temporary" \
        || ! mv -fT -- "$temporary" "$directory/wizard_node_results"; then
        rm -f -- "$temporary"
        return 1
    fi
    sync "$directory"
}

# The registration a failed cleanup may have left behind.
#
# `node add` runs before the cleanup stages, so a node that failed at `revoke`
# or `stop_agent` is already in the Panel. Registering it again is what a blind
# retry would attempt; reading the Panel first is what lets the retry keep the
# registration it finds. Only a Panel on this host answers — a remote Panel's
# token is not this installer's to hold — and `node add` itself refuses a name
# it already holds, so an unreadable inventory falls back to the onboarding,
# which meets that refusal rather than creating a duplicate.
#
# Args: host
# Returns 0 and prints `uuid<TAB>address<TAB>port` when the Panel holds the
# planned name; 1 when it does not hold it or cannot be read here.
_retry_held_registration() {
    local host="$1"
    local i name="" inventory rc=0 line held_name held_address held_port held_uuid _country
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        if [[ "${GOWAVE_PLAN_NODE_NAMES[$i]}" == "$host" ]]; then
            name="${GOWAVE_PLAN_NODE_LABELS[$i]:-$host}"
            break
        fi
    done
    [[ -n "$name" ]] || name="$host"
    inventory=$(wizard_panel_inventory_names) || rc=$?
    (( rc == 0 )) || return 1
    line=$(printf '%s\n' "$inventory" | awk -F'\t' -v want="$name" \
        'tolower($1) == tolower(want) { print; exit }')
    [[ -n "$line" ]] || return 1
    IFS=$'\t' read -r held_name held_address held_port held_uuid _country <<< "$line"
    [[ -n "$held_uuid" && "$held_uuid" != "-" ]] || return 1
    printf '%s\t%s\t%s' "$held_uuid" "$held_address" "$held_port"
}

# The management address a node was registered at, read from the deployment
# state. Trusted SSH is pinned by that address, so a client hostname is only the
# fallback when the record does not carry one.
_node_management_address() {
    local uuid="$1" state_file="${GOWAVE_STATE_FILE:-${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}}"
    [[ -n "$uuid" && -f "$state_file" ]] || return 1
    python3 - "$state_file" "$uuid" <<'PYADDR'
import json
import sys

state = json.load(open(sys.argv[1]))
for node in state.get("nodes") or []:
    if node.get("uuid") == sys.argv[2]:
        print(node.get("address") or "", end="")
        break
PYADDR
}

# Whether a retry may touch this Node: its checkpoint records a machine the
# trusted readback still answers with. A missing or unreadable record is a
# refusal — a retry mutates a host, and the wrong host is a second Node.
_node_binding_confirmed() {
    local identity="$1" host="$2" recorded observed digest target
    [[ -n "$identity" ]] || return 1
    declare -F draft_checkpoint_binding_digest >/dev/null 2>&1 || return 1
    declare -F recovery_observe_node_binding >/dev/null 2>&1 || return 1
    recorded=$(draft_checkpoint_binding_digest "$identity") || return 1
    [[ -n "$recorded" ]] || return 1
    target=$(_node_management_address "$(draft_checkpoint_field "$identity" node_uuid)") || true
    [[ -n "$target" ]] || target="$host"
    observed=$(recovery_observe_node_binding "$target" "${GOWAVE_SSH_PORT:-22}") || return 1
    digest=$(printf '%s' "$observed" | python3 -c '
import json
import sys

print(json.load(sys.stdin).get("digest", ""), end="")
' 2>/dev/null) || digest=""
    [[ "$digest" == "$recorded" ]]
}

# Retry a single failed node and put its new record back in the result list.
#
# Only the chosen node is onboarded again: the sibling's record, the Panel step
# and everything the first pass completed are left where they are, and the row
# that is replaced is this node's own. The one exception is a failure at a
# stage that runs after `node add`: when the Panel already holds that node, the
# retry keeps the registration instead of asking for a second node by the same
# name, and the row stays failed because the cleanup is still unverified.
#
# Args: results array, host, panel address
_retry_single_node() {
    local -n retry_results="$1"
    local host="$2" panel_address="${3:-127.0.0.1}"
    local i j state phase held held_uuid held_address held_port record
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        if [[ "${GOWAVE_PLAN_NODE_NAMES[$i]}" == "$host" ]]; then
            # The record this retry would replace is read before it is
            # rewritten: its stage is what says whether the failed attempt got
            # as far as registering the node.
            state=""
            phase=""
            for j in "${!retry_results[@]}"; do
                if [[ "${retry_results[$j]%%$'\t'*}" == "$host" ]]; then
                    IFS=$'\t' read -r _ state phase _ <<< "${retry_results[$j]}"
                    break
                fi
            done
            local pre_mutation=0
            case "$phase" in
                add_node | revoke | stop_agent)
                    if held=$(_retry_held_registration "$host"); then
                        IFS=$'\t' read -r held_uuid held_address held_port <<< "$held"
                        printf '%s\n' "$(tf wizard.retry.held "$host" "$held_address" \
                            "$held_port" "$held_uuid")"
                        return 1
                    fi
                    ;;
                scan | authorise)
                    # The attempt stopped before a key was granted or a
                    # registration written, so there is no machine to bind and
                    # nothing on the Node a retry could collide with.
                    pre_mutation=1
                    ;;
            esac
            record=""
            if (( pre_mutation == 0 )) && ! _node_binding_confirmed \
                "${GOWAVE_PLAN_NODE_KEYS[$i]:-node-$((i + 1))}" "$host"; then
                # A retry mutates the Node; without a recorded machine that
                # still answers, the operator reconciles it explicitly.
                printf '%s\n' "$(tf wizard.retry.held_binding "$host")" >&2
                return 1
            fi
            local identity_key="${GOWAVE_PLAN_NODE_KEYS[$i]:-node-$((i + 1))}"
            if ! GOWAVE_NODE_SERVER_ROUTING_PRESET="${GOWAVE_PLAN_NODE_SERVER_ROUTING[$i]:-}" \
                GOWAVE_NODE_PROTOCOL_PACK="${GOWAVE_PLAN_NODE_PACK[$i]:-1}" \
                GOWAVE_CASCADE_PLANNED="$(( ${GOWAVE_PLAN_CASCADE_COUNT:-0} > 0 ? 1 : 0 ))" \
                GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS="$(_wizard_cascade_participant_keys)" \
                GOWAVE_NODE_PLAN_KEY="$identity_key" \
                _wizard_onboard_record record "$host" "${GOWAVE_PLAN_NODE_REALITY[$i]}" \
                "${GOWAVE_PLAN_NODE_VISION[$i]:-}" "${GOWAVE_PLAN_NODE_LABELS[$i]:-}" "" \
                "$panel_address" "$identity_key"; then
                true
            fi
            state=""
            IFS=$'\t' read -r _ state _ _ <<< "$record"
            for j in "${!retry_results[@]}"; do
                if [[ "${retry_results[$j]%%$'\t'*}" == "$host" ]]; then
                    retry_results[$j]="$record"
                fi
            done
            case "$state" in
                VERIFIED | UNVERIFIED)
                    printf '%s\n' "$(tf wizard.retry.succeeded "$host")"
                    return 0
                    ;;
                *)
                    printf '%s\n' "$(tf wizard.retry.failed "$host")" >&2
                    return 1
                    ;;
            esac
        fi
    done
    printf '%s\n' "$(tf wizard.retry.not_found "$host")" >&2
    return 1
}

# Read-only retry diagnostics for a failed node.
# Reads the recovery journal through modules/recovery.py and checks VPS reachability.
#
# Returns 0 when the node's partial state answered at least one of the two
# independent records — a journal it is named in, or an SSH server that answers —
# and 1 when neither did. A retry is a mutation of a host whose state is then
# unknown: it may be half-provisioned from the failed attempt, and rerunning the
# onboarding over that is the one thing this check exists to avoid.
#
# Args: host
_retry_diagnostics() {
    local host="$1"
    local journal_file="${GOWAVE_JOURNAL_FILE:-/opt/gowave/recovery/journal.json}"
    local state_file="${GOWAVE_STATE_FILE:-/opt/gowave/state.json}"
    local credentials_file="${GOWAVE_CREDENTIALS_FILE:-/root/gowave-credentials.txt}"
    local journal_read=0 ssh_answered=0

    printf '\n%s\n' "$(tf wizard.diagnostics.header "$host")"

    # 1. Check Panel registration state via recovery journal
    if [[ -f "$journal_file" ]]; then
        printf '%s\n' "$(t wizard.diagnostics.journal_found)"
        local journal_output
        if journal_output=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -c "
import sys
sys.path.insert(0, '$SCRIPT_DIR')
from modules.recovery import load_journal_file, validate_journal
try:
    data = load_journal_file('$journal_file')
    validate_journal(data)
    print('STATE=' + data.get('state', 'UNKNOWN'))
    print('OP=' + data.get('op', 'UNKNOWN'))
    if 'entities' in data:
        for entity in data['entities']:
            if entity.get('type') == 'node' and entity.get('uuid') == '$host':
                print('NODE_STATE=' + entity.get('action', 'UNKNOWN'))
                break
except Exception as e:
    print('ERROR=' + str(e))
" 2>&1); then
            local state=$(printf '%s\n' "$journal_output" | grep '^STATE=' | cut -d= -f2)
            local op=$(printf '%s\n' "$journal_output" | grep '^OP=' | cut -d= -f2)
            local node_state=$(printf '%s\n' "$journal_output" | grep '^NODE_STATE=' | cut -d= -f2)
            local error=$(printf '%s\n' "$journal_output" | grep '^ERROR=' | cut -d= -f2-)

            if [[ -n "$error" ]]; then
                printf '%s\n' "$(tf wizard.diagnostics.journal_error "$error")"
            else
                journal_read=1
                printf '%s\n' "$(tf wizard.diagnostics.journal_state "$op" "$state")"
                if [[ -n "$node_state" ]]; then
                    printf '%s\n' "$(tf wizard.diagnostics.node_state "$node_state")"
                fi
            fi
        else
            printf '%s\n' "$(t wizard.diagnostics.journal_unreadable)"
        fi
    else
        printf '%s\n' "$(t wizard.diagnostics.journal_missing)"
    fi

    # 2. Check VPS SSH reachability (unauthenticated scan)
    printf '%s\n' "$(t wizard.diagnostics.ssh_check)"
    local port="${GOWAVE_SSH_PORT:-22}"
    # Declared before the scan so the refusal below can read it when the scan
    # itself failed: an unset value would abort the probe under `nounset`.
    local scanned fingerprint=""
    if scanned=$(ssh_bootstrap_scan "$host" "$port" 2>/dev/null); then
        fingerprint=$(ssh_bootstrap_fingerprint <<<"$scanned")
        if [[ -n "$fingerprint" ]]; then
            ssh_answered=1
            printf '%s\n' "$(tf wizard.diagnostics.ssh_ok "$host" "$fingerprint")"
        else
            printf '%s\n' "$(t wizard.diagnostics.ssh_banner)"
        fi
    else
        printf '%s\n' "$(tf wizard.diagnostics.ssh_unreachable "$host")"
    fi

    # 3. Check if VPS has managed state (basic connectivity)
    #
    # The probe refuses a host key that does not match the trusted value, the way
    # `wizard_check_ssh_reachable` does: `StrictHostKeyChecking=no` accepted any
    # key and wrote it into known_hosts, so a mismatched host answered "managed
    # state" and left a trusted entry behind.
    printf '%s\n' "$(t wizard.diagnostics.vps_check)"
    local trusted_fingerprint="${GOWAVE_SSH_FINGERPRINT:-}"
    if [[ -n "$trusted_fingerprint" && -z "$fingerprint" ]]; then
        # Nothing to compare the trusted value with: `StrictHostKeyChecking=no`
        # would accept whatever key this host presents, so the probe refuses.
        printf '%s\n' "$(tf wizard.diagnostics.ssh_unverified "$host" "$trusted_fingerprint")" >&2
    elif [[ -n "$trusted_fingerprint" && "$fingerprint" != "$trusted_fingerprint" ]]; then
        printf '%s\n' "$(tf wizard.diagnostics.ssh_mismatch "$host" "$trusted_fingerprint")" >&2
    elif ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -p "$port" "root@$host" 'true' 2>/dev/null; then
        printf '%s\n' "$(t wizard.diagnostics.vps_managed)"
    else
        printf '%s\n' "$(t wizard.diagnostics.vps_unmanaged)"
    fi

    printf '%s\n' "$(t wizard.diagnostics.footer)"
    (( journal_read == 1 || ssh_answered == 1 ))
}

# Offer selective retry of failed nodes.
#
# The list is the failure record, so every failed node is offered; the choice is
# where the run is refused. A node neither record answered for cannot be retried
# safely, and a retry that the operator has not confirmed does not start. The
# other results are read, not rewritten: the sibling's row and the Panel stay as
# the first pass left them, and only the retried node's row is replaced. The menu
# is printed again after each attempt so the numbers below a reprinted summary
# still name the nodes that are still failed.
#
# Args: array_name (reference to array of results), panel address, panel
# display
_offer_selective_retry() {
    local -n results="$1"
    local panel_address="${2:-127.0.0.1}" panel_display="${3:-}"
    local -a failed_nodes=()
    local -a retryable=()
    local -a still_retryable=()
    local result host state i
    # The helpers take an array by name. Passing them this function's own
    # nameref name would make their `local -n` a reference to itself, which
    # reads empty, so the caller's name travels instead.
    local results_name="$1"

    for result in "${results[@]}"; do
        state=""
        IFS=$'\t' read -r host state _ _ <<< "$result"
        if [[ "$state" == "FAILED" ]]; then
            failed_nodes+=("$host")
        fi
    done

    if (( ${#failed_nodes[@]} == 0 )); then
        return 0
    fi

    # Show diagnostics for each failed node and keep which ones answered.
    for host in "${failed_nodes[@]}"; do
        if _retry_diagnostics "$host"; then
            retryable+=("$host")
        fi
    done

    local choice retry_host confirmed
    while true; do
        printf '\n%s\n' "$(t wizard.retry.offer)"
        i=1
        for host in "${failed_nodes[@]}"; do
            printf '  %d) %s\n' "$i" "$host"
            ((i++))
        done
        printf '  %d) %s\n' "$i" "$(t wizard.retry.skip)"
        printf '%s' "$(t wizard.retry.prompt)"
        if ! IFS= read -r choice; then
            printf '\n'
            return 1
        fi
        if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#failed_nodes[@]} )); then
            retry_host="${failed_nodes[choice-1]}"
            confirmed=0
            for host in "${retryable[@]}"; do
                [[ "$host" == "$retry_host" ]] && confirmed=1
            done
            if (( confirmed == 0 )); then
                printf '%s\n' "$(tf wizard.retry.unverifiable "$retry_host")"
                continue
            fi
            if ! wizard_read_yes_no "$(tf wizard.retry.confirm "$retry_host")" no; then
                printf '%s\n' "$(tf wizard.retry.declined "$retry_host")"
                continue
            fi
            printf '%s\n' "$(tf wizard.retry.retrying "$retry_host")"
            _retry_single_node "$results_name" "$retry_host" "$panel_address" || true
            if ! _store_node_results "$results_name"; then
                printf '%s\n' "$(t wizard.summary.persist_failed)" >&2
                _print_onboarding_summary "$results_name" "$panel_display"
                return 2
            fi
            _print_onboarding_summary "$results_name" "$panel_display"

            # The list and the screen would otherwise disagree: the menu is
            # rebuilt from the records the retry just wrote, so a node that now
            # verified is no longer offered, and it is printed again under the
            # summary so the numbers still name the nodes they are asked about.
            failed_nodes=()
            for result in "${results[@]}"; do
                state=""
                IFS=$'\t' read -r host state _ _ <<< "$result"
                if [[ "$state" == "FAILED" ]]; then
                    failed_nodes+=("$host")
                fi
            done
            if (( ${#failed_nodes[@]} == 0 )); then
                return 0
            fi
            still_retryable=()
            for host in "${retryable[@]}"; do
                for result in "${failed_nodes[@]}"; do
                    if [[ "$result" == "$host" ]]; then
                        still_retryable+=("$host")
                    fi
                done
            done
            retryable=("${still_retryable[@]}")
        elif (( choice == ${#failed_nodes[@]} + 1 )); then
            printf '%s\n' "$(t wizard.retry.skipped)"
            return 0
        else
            printf '%s\n' "$(t wizard.retry.invalid)"
        fi
    done
}


# ask: prompt when a terminal is present (default). yes: run without prompting,
# for an operator who already consented. never: send nothing at all.
reachability_mode() {
    printf '%s\n' "${GOWAVE_REACHABILITY:-ask}"
}

reachability_country() {
    local answer code
    printf '%s' "$(tf wizard.reachability.country_choice)" >&2
    read -r answer || return 1
    case "$answer" in
        1) answer=RU ;;
        2) answer=CN ;;
        3) answer=IR ;;
        4)
            printf '%s' "$(tf wizard.reachability.country_code)" >&2
            read -r answer || return 1
            ;;
    esac
    code=$(country_normalize "$answer") || {
        printf '%s\n' "$(tf wizard.country.invalid "$answer")" >&2
        return 1
    }
    if ! country_is_assigned "$code"; then
        printf '%s\n' "$(tf wizard.country.invalid "$code")" >&2
        return 1
    fi
    printf '%s\n' "$code"
}

# The run-wide consent and country for the external reachability check.
#
# Args: every address the run will probe, for the consent text. Sets
# `GOWAVE_REACHABILITY_STATE` (`on`/`off`) and `GOWAVE_REACHABILITY_COUNTRY`,
# and asks at most once per run: a later node reuses both rather than asking a
# second consent or a second country. A refusal, `GOWAVE_REACHABILITY=never`,
# and a run without a terminal send nothing at all.
reachability_prepare() {
    local mode answer country
    [[ "${GOWAVE_REACHABILITY_PREPARED:-0}" == "1" ]] && return 0
    GOWAVE_REACHABILITY_PREPARED=1
    GOWAVE_REACHABILITY_STATE=off
    mode=$(reachability_mode)
    [[ "$mode" == "never" ]] && return 0
    if [[ "$mode" != "yes" ]]; then
        # No terminal means no consent, and consent is the gate for sending
        # anything to a third party.
        [[ -t 0 ]] || return 0
        printf '%s\n' "$(tf wizard.reachability.consent_plan "$*")"
        read -r answer || answer=""
        case "$answer" in
            [yY]*) ;;
            *)
                printf '%s\n' "$(t wizard.reachability.skipped)"
                return 0
                ;;
        esac
    fi
    country=$(reachability_country) || return 0
    GOWAVE_REACHABILITY_STATE=on
    GOWAVE_REACHABILITY_COUNTRY="$country"
}

# One address, probed only when the run consented.
#
# Args: stage, domain, address (resolved when omitted). Returns 0 when nothing
# was sent, 4 when every probe answered and none reached the address, and the
# client's own code otherwise.
reachability_probe() {
    local stage="$1" domain="$2" ip="${3:-}"
    local root="${SCRIPT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
    [[ "${GOWAVE_REACHABILITY_STATE:-off}" == "on" ]] || return 0
    [[ -n "$ip" ]] || ip=$(resolve_panel_ipv4 "$domain" 2>/dev/null) || ip=""
    [[ -n "$ip" ]] || return 0
    python3 "$root/modules/reachability.py" \
        --country "$GOWAVE_REACHABILITY_COUNTRY" --host "$domain" --ip "$ip" --stage "$stage"
}

# What to do about an address the probes did not reach.
#
# Args: domain, country. Returns 0 to keep the node, 2 to skip it, 3 to stop the
# run. A run without a terminal keeps it: nobody is there to answer, and this
# check never blocks an unattended install.
reachability_decide() {
    local domain="$1" country="$2" answer
    [[ -t 0 ]] || return 0
    printf '%s\n' "$(tf wizard.reachability.unreachable "$domain" "$country")" >&2
    printf '%s\n' "$(t wizard.reachability.continue)" >&2
    printf '%s\n' "$(t wizard.reachability.skip)" >&2
    printf '%s\n' "$(t wizard.reachability.stop)" >&2
    while true; do
        answer=$(_wizard_prompt_read "> ") || return 3
        case "${answer,,}" in
            1 | continue | keep | c) return 0 ;;
            2 | skip | s) return 2 ;;
            3 | stop | quit | q) return 3 ;;
            *) printf '%s\n' "$(t wizard.reachability.invalid)" >&2 ;;
        esac
    done
}

# The Panel's own address, checked once before and once after its deployment.
#
# Args: stage, domain, the planned node names (optional). The consent names every
# host this run may send, so one answer covers the whole plan; the nodes
# themselves are probed when their own onboarding resolves them.
reachability_offer() {
    local stage="$1" domain="$2"
    shift 2
    local ip="" name
    local -a planned=()
    ip=$(resolve_panel_ipv4 "$domain" 2>/dev/null) || ip=""
    planned=("$domain${ip:+ ($ip)}")
    for name in "$@"; do
        [[ -n "$name" ]] && planned+=("$name")
    done
    reachability_prepare "${planned[@]}"
    reachability_probe "$stage" "$domain" "$ip" || true
    return 0
}
