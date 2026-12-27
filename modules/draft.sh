#!/usr/bin/env bash
# modules/draft.sh - the durable, secret-free deployment draft
#
# The wizard collects a plan over several minutes and then spends a great deal
# more of them installing it. An interruption used to cost every answer, and a
# restart could not tell a half-finished deployment from an untouched host.
# This module is the shell side of `modules/deployment_state.py`: it turns the
# `GOWAVE_PLAN_*` variables into the plan document, restores them from it, and
# records one checkpoint per Panel, local node and remote node.
#
# Only answers the operator gave, and the verdicts the installer reached, are
# written. Passwords, keys and temporary SSH material never reach the draft:
# the schema refuses unknown fields, and this module has none to offer.
#
# A host without python3 still installs. Draft persistence is an aid, not a
# prerequisite, so every function here degrades to a no-op when the store
# cannot run, and no installation step depends on it.
set -Eeuo pipefail

_draft_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Where the draft lives. The tests point it at a temporary directory; the
# installer keeps the system path the operator guides document.
_draft_default_path="/var/lib/gowave-auto-nginx/deployment/active.json"
GOWAVE_DRAFT_PATH="${GOWAVE_DRAFT_PATH:-$_draft_default_path}"
# `install` for the setup wizard, `node_add` for the menu's add-node path.
GOWAVE_DRAFT_KIND="${GOWAVE_DRAFT_KIND:-install}"
# Set to 1 by `draft_offer_resume` when this process continued a saved plan:
# the install reads it to decide whether verified components may be checked
# instead of built again.
GOWAVE_DRAFT_RESUMED=0
GOWAVE_DRAFT_OPERATION=""
GOWAVE_DRAFT_REVIEWED="no"

# The identity of *this installer's content*, not of the commit it sits on.
#
# A saved plan is invalidated when the code that would run it changes. A checkout
# that only moved on — a `README.md` edit, a commit from another change — runs the
# same installer, so the identity is a digest over the scripts that decide what a
# run does: `gowave-auto.sh` and every regular file under `modules/`, sorted by
# name and hashed in that order. `GOWAVE_INSTALLER_REVISION` stays the caller's
# override for a build that knows its own identity.
# Args: optional tree root (defaults to this checkout)
draft_installer_revision() {
    local root="${1:-}" digest
    if [[ -n "${GOWAVE_INSTALLER_REVISION:-}" ]]; then
        printf '%s' "$GOWAVE_INSTALLER_REVISION"
        return 0
    fi
    if [[ -n "$root" ]]; then
        root=$(cd "$root" && pwd)
    else
        root=$(cd "$_draft_dir/.." && pwd)
    fi
    digest=$(cd "$root" && {
        {
            printf '%s\n' "gowave-auto.sh"
            find modules -type f -print
        } | LC_ALL=C sort | while IFS= read -r path; do
            printf '%s\n' "$path"
            cat "$path"
        done | sha256sum | cut -c1-12
    } 2>/dev/null) || digest=""
    printf 'd-%s' "${digest:-000000000000}"
}

_draft_available() {
    command -v python3 >/dev/null 2>&1 && [[ -f "$_draft_dir/deployment_state.py" ]] || return 1
    # The system draft is root's: its directory is private to the owner the
    # installer runs as. An unprivileged invocation has no draft to keep and
    # must not fail over one, so it installs exactly as it did before drafts
    # existed. A caller that names its own path — the tests — is unaffected.
    if [[ "$GOWAVE_DRAFT_PATH" == "$_draft_default_path" ]] && (( EUID != 0 )); then
        return 1
    fi
    return 0
}

# One process boundary, one JSON document each way: the store owns the schema,
# the locking and the atomic replace, and this module owns nothing but the
# translation.
_draft_cli() {
    local root
    root=$(cd "$_draft_dir/.." && pwd)
    PYTHONPATH="$root${PYTHONPATH:+:$PYTHONPATH}" \
        python3 -m modules.deployment_state --path "$GOWAVE_DRAFT_PATH" "$@"
}

# An empty answer is written as `-` and read back as the empty string, because
# `read` would otherwise collapse the tab that ends the line.
_draft_blank() {
    if [[ "$1" == "-" ]]; then
        printf ''
    else
        printf '%s' "$1"
    fi
}

# The accepted answers as the plan document, for `--plan` and `--save`.
#
# A plan that has not reached a topology is not a draft: the schema requires
# one, and a document without it would fail validation rather than record
# progress. The caller saves after every accepted answer, so an interruption
# during collection keeps the answers given so far.
draft_plan_document() {
    local -a node_arguments=()
    local -a cascade_arguments=()
    local i
    for i in "${!GOWAVE_PLAN_NODE_NAMES[@]}"; do
        node_arguments+=(
            "${GOWAVE_PLAN_NODE_NAMES[$i]:-}"
            "${GOWAVE_PLAN_NODE_REALITY[$i]:-}"
            "${GOWAVE_PLAN_NODE_VISION[$i]:-}"
            "${GOWAVE_PLAN_NODE_SERVER_ROUTING[$i]:-}"
            "${GOWAVE_PLAN_NODE_PACK[$i]:-1}"
        )
    done
    for i in "${!GOWAVE_PLAN_CASCADE_ENTRIES[@]}"; do
        cascade_arguments+=(
            "${GOWAVE_PLAN_CASCADE_IDS[$i]:-cascade-$((i + 1))}"
            "${GOWAVE_PLAN_CASCADE_ENTRIES[$i]:-}"
            "${GOWAVE_PLAN_CASCADE_EXITS[$i]:-}"
            "${GOWAVE_PLAN_CASCADE_COMPOSITIONS[$i]:-cascade+direct-exit}"
            "${GOWAVE_PLAN_CASCADE_DIRECT_ENTRY[$i]:-no}"
            "${GOWAVE_PLAN_CASCADE_DIRECT_EXIT[$i]:-yes}"
            "${GOWAVE_PLAN_CASCADE_ACCESS[$i]:-protected}"
        )
    done
    python3 - \
        "$GOWAVE_DRAFT_KIND" "${GOWAVE_PLAN_VARIANT:-}" "$(wizard_language)" \
        "$(draft_installer_revision)" \
        "${GOWAVE_PLAN_PANEL_NAME:-}" "${GOWAVE_PLAN_REALITY_NAME:-}" "${GOWAVE_PLAN_VISION_NAME:-}" \
        "${GOWAVE_PLAN_COVER_DOMAIN:-}" "${GOWAVE_PLAN_COVER_WWW:-}" "${GOWAVE_PLAN_EMAIL:-}" \
        "${GOWAVE_PLAN_SHARED_DOMAIN:-}" "${GOWAVE_PLAN_ROUTING_PRESET:-}" \
        "${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-}" \
        "${GOWAVE_PLAN_LOCAL_PACK:-}" \
        "${#node_arguments[@]}" \
        "${node_arguments[@]}" \
        "${cascade_arguments[@]}" <<'PY'
import json
import sys

(kind, topology, language, revision, panel, reality, vision, cover,
 cover_www, email, shared_domain, routing_preset, server_routing_preset,
 local_pack, node_arg_count_s, *rest) = sys.argv[1:]
node_arg_count = int(node_arg_count_s)
nodes = rest[:node_arg_count]
cascade_args = rest[node_arg_count:]

# The wizard names the scheme the operator chose; the schema names the topology
# the installer runs. `all-in-one` and `aio` are the same plan, and a draft that
# spelled the menu word was refused as an invalid topology.
TOPOLOGY = {"all-in-one": "aio", "panel-only": "panel-only", "multi-node": "multi-node"}
topology = TOPOLOGY.get(topology, topology)

# The wizard names the scheme the operator chose; the schema names the topology
# the installer runs. `all-in-one` and `aio` are the same plan, and a draft that
# spelled the menu word was refused as an invalid topology.


def present(value):
    return value if value else None


answers = {}
for key, value in (('primary_domain', panel),
                   ('reality_domain', reality), ('vision_domain', vision),
                   ('cover_domain', cover), ('email', email)):
    if present(value):
        answers[key] = value
if cover_www in ('yes', 'no'):
    answers['cover_www'] = cover_www == 'yes'
# Both are answers the operator gave, so a resume shows them instead of asking
# a second time. `no` and `none` are values, not absences.
if shared_domain in ('yes', 'no'):
    answers['shared_domain'] = shared_domain
if routing_preset:
    answers['routing_preset'] = routing_preset
if server_routing_preset and topology != 'panel-only':
    answers['server_routing_preset'] = server_routing_preset
if local_pack in ('1', '2', '3', '4') and topology != 'panel-only':
    answers['protocol_pack'] = int(local_pack)

collection = {}
for position in range(0, len(nodes), 5):
    name, node_reality, node_vision, node_server_routing, node_pack = nodes[position:position + 5]
    node = {}
    for key, value in (('primary_domain', name),
                       ('reality_domain', node_reality), ('vision_domain', node_vision),
                       ('server_routing_preset', node_server_routing)):
        if present(value):
            node[key] = value
    if node_pack in ('1', '2', '3', '4'):
        node['protocol_pack'] = int(node_pack)
    collection['node-%d' % (position // 5 + 1)] = node

cascades = []
for position in range(0, len(cascade_args), 7):
    cid, entry, exit_node, comp, d_entry, d_exit, access = cascade_args[position:position + 7]
    item = {
        'id': cid,
        'entry': entry,
        'exit': exit_node,
        'composition': comp,
        'direct_entry': d_entry == 'yes',
        'direct_exit': d_exit == 'yes',
    }
    if access != 'protected':
        item['access_mode'] = access
    cascades.append(item)

document = {
    'kind': kind,
    'topology': topology,
    'language': language,
    'installer_revision': revision,
    'answers': answers,
    'nodes': collection,
}
if cascades:
    document['cascades'] = cascades

json.dump(document, sys.stdout)
PY
}

# Record the plan as the draft. `--reviewed` marks the operator's authorization
# of exactly these answers; an edit afterwards is saved without it, which is how
# a corrected plan loses its authorization and has to pass review again.
draft_save_plan() {
    local document
    if [[ -z "${GOWAVE_PLAN_VARIANT:-}" ]]; then
        return 0
    fi
    _draft_available || return 0
    document=$(draft_plan_document) || return 1
    if [[ "${1:-}" == "--reviewed" ]]; then
        printf '%s' "$document" | _draft_cli --plan --reviewed >/dev/null
    else
        printf '%s' "$document" | _draft_cli --plan >/dev/null
    fi
}

# Print the stored draft. 0 and the document, 3 when there is none, 4 when
# another installer holds it, 1 when it cannot be read.
draft_load() {
    _draft_available || return 3
    _draft_cli --load
}

# The installer revision that wrote the draft on stdin.
#
# The store refuses to rewrite a draft that another revision saved, because a
# plan is only meaningful in the vocabulary that collected it. A resume has to
# reach the same verdict before it restores anything, or every answer the
# operator gives would be accepted and then silently lost to that refusal.
draft_document_revision() {
    python3 -c '
import json
import sys

print(json.load(sys.stdin)["installer_revision"])
'
}

draft_discard() {
    _draft_available || return 0
    _draft_cli --discard
}

# Forget the draft. The deployment it described is left exactly as it is: an
# abandoned plan is not an uninstall, a compensation or a rerun.
draft_abandon() {
    draft_discard >/dev/null 2>&1 || true
    return 0
}

# The draft on stdin as the tab-separated lines `draft_restore` reads.
_draft_restore_lines() {
    python3 -c '
import json
import sys

document = json.load(sys.stdin)


def value(text):
    return text if text else "-"


answers = document["answers"]
nodes_document = document["nodes"]
# A draft written before protocol packs has neither answer. Its topology,
# domains and nodes are the saved plan, so it must resume with the
# compatibility composition that plan was built for (packs 3/4) rather than
# silently falling into the new base pack (1/2).
has_pack_field = "protocol_pack" in answers or any(
    isinstance(node, dict) and "protocol_pack" in node for node in nodes_document.values()
)
legacy_plan = (not has_pack_field) and (
    bool(answers.get("primary_domain")) or bool(nodes_document)
)


def legacy_pack(node):
    return 4 if str(node.get("vision_domain") or "") else 3


VARIANT = {"aio": "all-in-one", "panel-only": "panel-only", "multi-node": "multi-node"}
print("variant\t" + VARIANT.get(document["topology"], document["topology"]))
print("language\t" + document["language"])
print("operation\t" + document["operation_id"])
print("reviewed\t" + ("yes" if document["reviewed_digest"] else "no"))
for key in ("primary_domain", "reality_domain", "vision_domain", "cover_domain", "email"):
    if key in answers:
        print("answer\t%s\t%s" % (key, value(answers[key])))
if "cover_www" in answers:
    print("answer\tcover_www\t" + ("yes" if answers["cover_www"] else "no"))
for key in ("shared_domain", "routing_preset", "server_routing_preset"):
    if key in answers:
        print("answer\t%s\t%s" % (key, value(answers[key])))
if "protocol_pack" in answers:
    print("answer\tprotocol_pack\t%s" % answers["protocol_pack"])
elif legacy_plan and document["topology"] != "panel-only" and answers.get("primary_domain"):
    print("answer\tprotocol_pack\t%d" % legacy_pack(answers))
for identity in sorted(nodes_document, key=lambda item: int(item.split("-")[1])):
    node = nodes_document[identity]
    node_pack = node.get("protocol_pack")
    if not node_pack and legacy_plan:
        node_pack = legacy_pack(node)
    print("node\t%s\t%s\t%s\t%s\t%s\t%s" % (
        identity.split("-")[1],
        value(node.get("primary_domain")),
        value(node.get("reality_domain")),
        value(node.get("vision_domain")),
        value(node.get("server_routing_preset")),
        node_pack or "",
    ))
for idx, item in enumerate(document.get("cascades") or []):
    comp = item.get("composition") or "cascade+direct-exit"
    d_entry = item.get("direct_entry", False)
    d_exit = item.get("direct_exit", comp != "cascade-only")
    print("cascade\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s" % (
        idx,
        value(item.get("id") or ("cascade-%d" % (idx + 1))),
        value(item.get("entry")),
        value(item.get("exit")),
        value(comp),
        "yes" if d_entry else "no",
        "yes" if d_exit else "no",
        item.get("access_mode", "protected"),
    ))
'
}

# Restore the plan variables from the draft on stdin.
#
# The store has already validated every value, so these lines carry no tab and
# no newline by construction: an answer the schema would refuse cannot reach
# the shell.
draft_restore() {
    local lines line index
    local -a fields=()
    lines=$(_draft_restore_lines) || return 1
    GOWAVE_PLAN_NODE_COUNT=0
    GOWAVE_PLAN_NODE_NAMES=()
    GOWAVE_PLAN_NODE_REALITY=()
    GOWAVE_PLAN_NODE_VISION=()
    GOWAVE_PLAN_NODE_SERVER_ROUTING=()
    GOWAVE_PLAN_NODE_PACK=()
    GOWAVE_PLAN_NODE_KEYS=()
    GOWAVE_PLAN_LOCAL_PACK=""
    GOWAVE_PLAN_CASCADE_COUNT=0
    GOWAVE_PLAN_CASCADE_IDS=()
    GOWAVE_PLAN_CASCADE_ENTRIES=()
    GOWAVE_PLAN_CASCADE_EXITS=()
    GOWAVE_PLAN_CASCADE_COMPOSITIONS=()
    GOWAVE_PLAN_CASCADE_DIRECT_ENTRY=()
    GOWAVE_PLAN_CASCADE_DIRECT_EXIT=()
    GOWAVE_PLAN_CASCADE_ACCESS=()
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        fields=()
        IFS=$'\t' read -r -a fields <<< "$line"
        case "${fields[0]:-}" in
            variant) GOWAVE_PLAN_VARIANT="${fields[1]}" ;;
            language) GOWAVE_WIZARD_LANG="${fields[1]}" ;;
            operation) GOWAVE_DRAFT_OPERATION="${fields[1]}" ;;
            reviewed) GOWAVE_DRAFT_REVIEWED="${fields[1]}" ;;
            answer)
                case "${fields[1]}" in
                    primary_domain) GOWAVE_PLAN_PANEL_NAME="${fields[2]}" ;;
                    reality_domain) GOWAVE_PLAN_REALITY_NAME="${fields[2]}" ;;
                    vision_domain) GOWAVE_PLAN_VISION_NAME="${fields[2]}" ;;
                    cover_domain) GOWAVE_PLAN_COVER_DOMAIN="${fields[2]}" ;;
                    cover_www) GOWAVE_PLAN_COVER_WWW="${fields[2]}" ;;
                    email) GOWAVE_PLAN_EMAIL="${fields[2]}" ;;
                    shared_domain)
                        GOWAVE_PLAN_SHARED_DOMAIN="${fields[2]}"
                        GOWAVE_PLAN_SHARED_ANSWERED=1
                        ;;
                    routing_preset) GOWAVE_PLAN_ROUTING_PRESET="${fields[2]}" ;;
                    server_routing_preset) GOWAVE_PLAN_SERVER_ROUTING_PRESET="${fields[2]}" ;;
                    protocol_pack) GOWAVE_PLAN_LOCAL_PACK="${fields[2]}" ;;
                esac
                ;;
            node)
                index=$((fields[1] - 1))
                # The draft identity is the index it was stored under; restoring
                # it here keeps a node's checkpoint key attached to that node
                # even when a later resume holds a sibling out of the batch.
                GOWAVE_PLAN_NODE_KEYS[index]="node-${fields[1]}"
                GOWAVE_PLAN_NODE_NAMES[index]=$(_draft_blank "${fields[2]}")
                GOWAVE_PLAN_NODE_REALITY[index]=$(_draft_blank "${fields[3]}")
                GOWAVE_PLAN_NODE_VISION[index]=$(_draft_blank "${fields[4]}")
                GOWAVE_PLAN_NODE_SERVER_ROUTING[index]=$(_draft_blank "${fields[5]:--}")
                if [[ -n "${fields[6]:-}" ]]; then
                    GOWAVE_PLAN_NODE_PACK[index]="${fields[6]}"
                fi
                GOWAVE_PLAN_NODE_COUNT="${fields[1]}"
                ;;
            cascade)
                index="${fields[1]}"
                GOWAVE_PLAN_CASCADE_IDS[index]=$(_draft_blank "${fields[2]}")
                GOWAVE_PLAN_CASCADE_ENTRIES[index]=$(_draft_blank "${fields[3]}")
                GOWAVE_PLAN_CASCADE_EXITS[index]=$(_draft_blank "${fields[4]}")
                GOWAVE_PLAN_CASCADE_COMPOSITIONS[index]=$(_draft_blank "${fields[5]}")
                GOWAVE_PLAN_CASCADE_DIRECT_ENTRY[index]=$(_draft_blank "${fields[6]}")
                GOWAVE_PLAN_CASCADE_DIRECT_EXIT[index]=$(_draft_blank "${fields[7]}")
                GOWAVE_PLAN_CASCADE_ACCESS[index]="${fields[8]}"
                GOWAVE_PLAN_CASCADE_COUNT=$((index + 1))
                ;;
        esac
    done <<< "$lines"
    # The Panel's Vision answer is a property of the vision name, and the
    # summary and review read it as one.
    if [[ -n "${GOWAVE_PLAN_VISION_NAME:-}" ]]; then
        GOWAVE_PLAN_PANEL_VISION="yes"
    fi
    return 0
}

# Load the stored draft and restore it into this shell. The document is read
# into a variable first: a pipe would run `draft_restore` in a subshell and
# every assignment would be forgotten with it.
draft_restore_saved() {
    local document
    document=$(draft_load) || return $?
    draft_restore <<< "$document"
}

# The domains a draft of another schema holds, so a refusal can name what the
# operator would have to re-enter. The document is read as plain JSON and never
# validated: the reason it is being read is that this build refuses it.
draft_legacy_summary() {
    python3 - "$1" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        document = json.load(handle)
except (OSError, ValueError):
    raise SystemExit(0)
answers = document.get("answers") or {}
if not isinstance(answers, dict):
    raise SystemExit(0)
for key in ("primary_domain", "reality_domain", "vision_domain", "cover_domain", "email"):
    if isinstance(answers.get(key), str) and answers[key]:
        print("  %s: %s" % (key, answers[key]))
nodes = document.get("nodes") or {}
if isinstance(nodes, dict):
    for identity in sorted(nodes, key=lambda item: int(item.split("-")[-1])):
        node = nodes[identity]
        if not isinstance(node, dict):
            continue
        domains = [node[key] for key in ("primary_domain", "reality_domain") if isinstance(node.get(key), str) and node[key]]
        if domains:
            print("  %s: %s" % (identity, ", ".join(domains)))
PY
}

# Write one checkpoint. The state, stage and attempt come from the caller and
# are the schema's own vocabulary; the store refuses anything else, so a typo
# here is a rejected write rather than a record that lies.
#
# The name is the one free-text field: the plan no longer holds node names, so
# the checkpoint of the node that was registered is where a resume reads the
# name the Panel issued. It is JSON-encoded here rather than interpolated.
draft_checkpoint() {
    local identity="$1" state_value="$2" stage="$3" attempt="${4:-0}" node_uuid="${5:-}" node_name="${6:-}"
    local payload
    if [[ -z "${GOWAVE_PLAN_VARIANT:-}" ]] || ! _draft_available; then
        return 0
    fi
    payload=$(python3 - "$state_value" "$stage" "$attempt" "$node_uuid" "$node_name" <<'PY'
import json
import sys

state_value, stage, attempt, node_uuid, node_name = sys.argv[1:]
payload = {"state": state_value, "stage": stage, "attempt": int(attempt)}
if node_uuid:
    payload["node_uuid"] = node_uuid
if node_name:
    payload["node_name"] = node_name
print(json.dumps(payload), end="")
PY
    )
    printf '%s' "$payload" | _draft_cli --checkpoint "$identity" >/dev/null
}

# Merge one checkpoint document supplied whole by a caller that knows every
# field. Returns non-zero when a plan exists and the store refused the write, so
# a caller that must not continue on a lost record can stop.
draft_checkpoint_record() {
    local identity="$1" payload="$2"
    [[ -n "${GOWAVE_PLAN_VARIANT:-}" ]] || return 0
    _draft_available || return 0
    printf '%s' "$payload" | _draft_cli --checkpoint "$identity" >/dev/null
}

# The recorded machine-binding digest of one checkpoint, or nothing. A resume
# compares it with the machine answering now; an empty answer is a Node this
# draft never bound, not a match.
draft_checkpoint_binding_digest() {
    local identity="$1" document
    document=$(draft_load 2>/dev/null) || return 1
    printf '%s' "$document" | python3 -c '
import json
import sys

checkpoint = json.load(sys.stdin)["checkpoints"].get(sys.argv[1], {})
print(checkpoint.get("machine_binding", {}).get("digest", ""), end="")
' "$identity"
}

# One component's recorded state, or `missing` when the draft has no such
# checkpoint. The install reads this to decide what is already confirmed, so an
# unreadable draft answers `missing` and the component is worked on again.
draft_checkpoint_state() {
    draft_checkpoint_field "$1" state
}

draft_checkpoint_field() {
    local identity="$1" field="$2" document
    if ! document=$(draft_load 2>/dev/null); then
        printf 'missing'
        return 0
    fi
    python3 -c '
import json
import sys

document = json.load(sys.stdin)
checkpoint = document["checkpoints"].get(sys.argv[1], {})
print(checkpoint.get(sys.argv[2], "missing"), end="")
' "$identity" "$field" <<< "$document"
}
