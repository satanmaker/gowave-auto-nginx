#!/usr/bin/env python3
"""Pure-API CLI parser, lifecycle guards, status reporter, and transactions for `cascade`."""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.parse

from modules.api_client import (
    CASCADE_COMPOSITIONS,
    GEOIP_PRIVATE_RULE,
    GoWaveAPIError,
    GoWaveClient,
    LEGACY_MANDATORY_BLOCK_IPS,
    _API_OUTBOUND_TAGS,
    _domain_key,
    _host_record_fields,
    _write_private_json,
    apply_server_routing_to_config,
    atomic_write_state,
    cascade_routing_digest,
    record_cascade_routing,
    get_cascade_retired_routes_map,
    get_cascades_map,
    get_node_server_routing,
    host_ownership,
    normalize_server_routing_policy,
    profile_geodata_cron,
)
from modules.cascade import (
    CASCADE_PROFILE_KEYS,
    CascadeError,
    CascadeGraphError,
    CascadePrerequisiteError,
    allocate_vless_route_id,
    apply_cascade_hosts_and_squad,
    cascade_squad_name,
    check_entry_standard_policy_ready,
    cleanup_trunk_service_if_unreferenced,
    compile_entry_cascade_profile,
    compute_cascade_disambiguation,
    direct_node_squad_name,
    find_internal_squad_by_name,
    grant_squad_to_user,
    lookup_trunk_service_vless_uuid,
    provision_trunk_service_user,
    remove_cascade_hosts_and_retire_route,
    resolve_composition_flags,
    resolve_exit_reality_inbound,
    revoke_squad_from_user,
    is_trunk_service_squad_name,
    migrate_entry_profile_outbounds,
    trunk_service_squad_name,
    trunk_service_username,
)
from modules import cascade_live_probe
from modules.server_routing_runtime import ServerRoutingRuntimeError, check_profile_shared_with_other_nodes
from modules.recovery import (
    load_journal_file,
    prune_snapshots,
    record_rollback_sides,
    validate_journal,
    write_journal_atomically,
)

DEFAULT_STATE_PATH = Path(os.environ.get("GOWAVE_STATE_FILE", "/var/lib/gowave-auto-nginx/state.json"))
DEFAULT_CREDENTIALS_PATH = Path(os.environ.get("GOWAVE_CREDENTIALS_FILE", "/root/gowave-credentials.txt"))
DEFAULT_RECOVERY_DIR = Path(os.environ.get("GOWAVE_RECOVERY_DIR", "/var/lib/gowave-auto-nginx/recovery"))
DEFAULT_JOURNAL_PATH = Path(os.environ.get("GOWAVE_JOURNAL_FILE", str(DEFAULT_RECOVERY_DIR / "journal.json")))
DEFAULT_GEODATA_DIR = Path(os.environ.get("GOWAVE_NODE_INSTALL_DIR", "/opt/gowave-node"))
DEFAULT_PANEL_URL = os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000")

_CASCADE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SSH_FLAGS = {"--ssh-user", "--ssh-port", "--ssh-key"}
_BYPASS_FLAGS = {"--entry-bypass", "--bypass", "--preset", "--rules-file"}


class CascadeCliUsageError(ValueError):
    """Raised on invalid `cascade` CLI arguments or unsupported flags (exit 2)."""


class CascadeCliRuntimeError(RuntimeError):
    """Raised on unreadable state, graph refusal, or transaction failure (exit 1)."""


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _require_option_value(argv: list[str], idx: int, flag: str) -> str:
    if idx + 1 >= len(argv):
        raise CascadeCliUsageError(f"Option {flag} requires a value")
    return argv[idx + 1]


def parse_cascade_args(argv: list[str]) -> dict:
    """Strictly parse `gowave-auto.sh cascade ...` arguments (pure API, no SSH or per-Cascade bypass)."""
    if not argv:
        raise CascadeCliUsageError(
            "Usage: gowave-auto.sh cascade {add|remove|reapply|status} [options]"
        )
    subcmd = argv[0]
    if subcmd not in ("add", "remove", "reapply", "status"):
        raise CascadeCliUsageError(
            f"Unknown cascade subcommand {subcmd!r}. Expected add, remove, reapply, or status"
        )

    rest = argv[1:]
    opts: dict = {
        "subcommand": subcmd,
        "entry": "",
        "exit": "",
        "cascade_id": "",
        "composition": "cascade+direct-exit",
        "direct_entry": None,
        "direct_exit": None,
        "route_id": None,
        "squad": "",
        "no_recipients": False,
        "yes": False,
        "json": False,
    }
    positionals: list[str] = []

    i = 0
    while i < len(rest):
        tok = rest[i]
        flag_name = tok.split("=", 1)[0]
        if flag_name in _SSH_FLAGS:
            raise CascadeCliUsageError(
                f"Flag {flag_name} is not supported on 'cascade': Cascade operates purely via loopback Panel API without SSH"
            )
        if flag_name in _BYPASS_FLAGS:
            raise CascadeCliUsageError(
                f"Flag {flag_name} is not supported on 'cascade': routing policy is configured per Entry node via 'gowave-auto.sh routing'"
            )

        if tok == "--json":
            if subcmd != "status":
                raise CascadeCliUsageError(f"--json is only supported on 'cascade status', not {subcmd!r}")
            opts["json"] = True
            i += 1
        elif tok in ("--yes", "-y"):
            if subcmd == "status":
                raise CascadeCliUsageError(f"{tok} is not supported on 'cascade status'")
            opts["yes"] = True
            i += 1
        elif tok == "--entry" or tok.startswith("--entry="):
            if subcmd != "add":
                raise CascadeCliUsageError(f"--entry is only supported on 'cascade add'")
            opts["entry"] = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--entry")
            i += 1 if "=" in tok else 2
        elif tok == "--exit" or tok.startswith("--exit="):
            if subcmd != "add":
                raise CascadeCliUsageError(f"--exit is only supported on 'cascade add'")
            opts["exit"] = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--exit")
            i += 1 if "=" in tok else 2
        elif tok == "--id" or tok.startswith("--id="):
            if subcmd != "add":
                raise CascadeCliUsageError(f"--id is only supported on 'cascade add'")
            opts["cascade_id"] = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--id")
            i += 1 if "=" in tok else 2
        elif tok == "--composition" or tok.startswith("--composition="):
            if subcmd != "add":
                raise CascadeCliUsageError("--composition is only supported on 'cascade add'")
            comp = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--composition")
            if comp not in CASCADE_COMPOSITIONS:
                raise CascadeCliUsageError(f"Unsupported --composition {comp!r}; expected {', '.join(CASCADE_COMPOSITIONS)}")
            opts["composition"] = comp
            i += 1 if "=" in tok else 2
        elif tok == "--shared-access":
            if subcmd != "add" or opts.get("shared_access"):
                raise CascadeCliUsageError("--shared-access is only allowed once on 'cascade add'")
            opts["shared_access"] = True
            i += 1
        elif tok == "--direct-entry":
            if subcmd != "add":
                raise CascadeCliUsageError("--direct-entry is only supported on 'cascade add'")
            opts["direct_entry"] = True
            i += 1
        elif tok == "--no-direct-entry":
            if subcmd != "add":
                raise CascadeCliUsageError("--no-direct-entry is only supported on 'cascade add'")
            opts["direct_entry"] = False
            i += 1
        elif tok == "--direct-exit":
            if subcmd != "add":
                raise CascadeCliUsageError("--direct-exit is only supported on 'cascade add'")
            opts["direct_exit"] = True
            i += 1
        elif tok == "--no-direct-exit":
            if subcmd != "add":
                raise CascadeCliUsageError("--no-direct-exit is only supported on 'cascade add'")
            opts["direct_exit"] = False
            i += 1
        elif tok == "--route-id" or tok.startswith("--route-id="):
            if subcmd != "add":
                raise CascadeCliUsageError("--route-id is only supported on 'cascade add'")
            raw_rid = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--route-id")
            try:
                rid = int(raw_rid)
            except ValueError as exc:
                raise CascadeCliUsageError(f"Invalid --route-id value {raw_rid!r}") from exc
            if not (1 <= rid <= 65535):
                raise CascadeCliUsageError(f"--route-id must be between 1 and 65535, got {rid}")
            opts["route_id"] = rid
            i += 1 if "=" in tok else 2
        elif tok == "--default-user-id" or tok.startswith("--default-user-id="):
            if subcmd != "add" or opts.get("default_user_id") is not None or opts["squad"] or opts.get("no_recipients"):
                raise CascadeCliUsageError("--default-user-id is only allowed once on 'cascade add' and cannot be combined with --squad or --no-recipients")
            value = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--default-user-id")
            if not value.isascii() or not value.isdecimal() or value.startswith("0") or len(value) > 19:
                raise CascadeCliUsageError("--default-user-id must be a positive decimal Panel user ID")
            opts["default_user_id"] = int(value)
            i += 1 if "=" in tok else 2
        elif tok == "--squad" or tok.startswith("--squad="):
            if subcmd != "add" or opts.get("default_user_id") is not None or opts.get("no_recipients"):
                raise CascadeCliUsageError("--squad is only supported on 'cascade add' without --default-user-id or --no-recipients")
            squad_value = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--squad")
            if is_trunk_service_squad_name(squad_value):
                raise CascadeCliUsageError(
                    f"Squad {squad_value!r} is a Cascade Trunk service squad and cannot be a recipient"
                )
            opts["squad"] = squad_value
            i += 1 if "=" in tok else 2
        elif tok == "--no-recipients":
            if subcmd != "add" or opts.get("default_user_id") is not None or opts["squad"] or opts.get("no_recipients"):
                raise CascadeCliUsageError("--no-recipients is only supported on 'cascade add' without --default-user-id or --squad")
            opts["no_recipients"] = True
            i += 1
        elif tok.startswith("-"):
            raise CascadeCliUsageError(f"Unknown option for 'cascade {subcmd}': {tok}")
        else:
            positionals.append(tok)
            i += 1

    if subcmd == "add":
        if positionals:
            raise CascadeCliUsageError(f"Unexpected positional arguments for 'cascade add': {' '.join(positionals)}")
        if not opts["entry"].strip() or not opts["exit"].strip():
            raise CascadeCliUsageError("Usage: gowave-auto.sh cascade add --entry <name|uuid> --exit <name|uuid> [options]")
        if opts["cascade_id"] and not _CASCADE_ID_RE.fullmatch(opts["cascade_id"]):
            raise CascadeCliUsageError(f"Invalid --id value: {opts['cascade_id']!r}")
        recipient_flags = sum(1 for present in (
            opts.get("default_user_id") is not None,
            bool(opts.get("squad")),
            bool(opts.get("no_recipients")),
        ) if present)
        if recipient_flags == 0:
            raise CascadeCliUsageError(
                "cascade add requires a recipient decision: --default-user-id <id>, --squad <name|uuid>, or --no-recipients"
            )
        try:
            d_entry, d_exit = resolve_composition_flags(
                opts["composition"],
                direct_entry=opts["direct_entry"],
                direct_exit=opts["direct_exit"],
            )
        except CascadeGraphError as exc:
            raise CascadeCliUsageError(str(exc)) from exc
        opts["direct_entry"] = d_entry
        opts["direct_exit"] = d_exit
    elif subcmd == "remove":
        if len(positionals) != 1:
            raise CascadeCliUsageError("Usage: gowave-auto.sh cascade remove <id> [--yes]")
        opts["cascade_id"] = positionals[0]
    else:
        if len(positionals) > 1:
            raise CascadeCliUsageError(f"Usage: gowave-auto.sh cascade {subcmd} [<id>]")
        opts["cascade_id"] = positionals[0] if positionals else ""

    return opts


def load_state_strict(state_path: Path | str = DEFAULT_STATE_PATH) -> dict:
    """Read and validate JSON object from `state.json` cleanly (refuses unreadable/symlink state)."""
    path = Path(state_path)
    if os.path.islink(path):
        raise CascadeCliRuntimeError(f"Refusing to follow symlinked state file: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except FileNotFoundError as exc:
        raise CascadeCliRuntimeError(f"State file not found at {path}") from exc
    except Exception as exc:
        raise CascadeCliRuntimeError(f"Unable to read state file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CascadeCliRuntimeError(f"State file {path} root is not a JSON object")
    if "cascades" in data or "cascadeRetiredRoutes" in data:
        try:
            get_cascades_map(data)
            get_cascade_retired_routes_map(data)
        except GoWaveAPIError as exc:
            raise CascadeCliRuntimeError(f"Invalid Cascade state in {path}: {exc}") from exc
    return data


def _extract_host_domain_names(node_entry: dict, state_data: dict, is_local: bool) -> tuple[str, str]:
    if is_local:
        return str(state_data.get("panelDomain") or ""), str(state_data.get("realityDomain") or "")
    return str(node_entry.get("nodeDomain") or ""), str(node_entry.get("realityDomain") or "")


def resolve_node_in_state(state_data: dict, identifier: str) -> dict:
    """Resolve a local or remote node by UUID or name from `state.json`."""
    nodes = state_data.get("nodes")
    if not isinstance(nodes, list):
        raise CascadeCliRuntimeError("state.json nodes array is missing or invalid")
    local_uuid = str(state_data.get("localNodeUuid") or "")
    local_prof = str(state_data.get("profileUuid") or "")

    candidates = []
    for item in nodes:
        if not isinstance(item, dict):
            continue
        addr = str(item.get("address") or "")
        uid = str(item.get("uuid") or "")
        is_local = (addr == "127.0.0.1") or (bool(local_uuid) and uid == local_uuid)
        if not uid and is_local:
            uid = local_uuid
        prof_uuid = str(item.get("profileUuid") or (local_prof if is_local else ""))
        p_dom, r_dom = _extract_host_domain_names(item, state_data, is_local)
        candidates.append({
            "uuid": uid,
            "name": str(item.get("name") or ("local-node" if is_local else "")),
            "profile_uuid": prof_uuid,
            "panel_domain": p_dom,
            "reality_domain": r_dom,
            "address": addr,
            "country": str(item.get("countryCode") or item.get("country") or "").strip().upper(),
            "is_local": is_local,
            "host_uuids": [str(h) for h in (item.get("hostUuids") or []) if h],
            "vision_domain": str(item.get("visionDomain") or (state_data.get("visionDomain") if is_local else "") or ""),
        })

    sel = str(identifier or "").strip()
    if sel.lower() == "local" and local_uuid:
        sel = local_uuid

    by_uuid = [n for n in candidates if n["uuid"] and n["uuid"] == sel]
    if len(by_uuid) == 1:
        return by_uuid[0]
    by_name = [n for n in candidates if n["name"] == sel]
    if len(by_name) == 1:
        return by_name[0]
    if len(by_name) > 1:
        raise CascadeCliRuntimeError(f"Node identifier {identifier!r} matches multiple nodes; use UUID")
    raise CascadeCliRuntimeError(f"Node {identifier!r} was not found in state.json")


def resolve_exit_dial_address(exit_meta: dict) -> str:
    """Resolve non-loopback dial target for an Exit node (preferring public address or domain)."""
    for cand in (exit_meta.get("reality_domain"), exit_meta.get("address"), exit_meta.get("panel_domain")):
        val = str(cand or "").strip()
        if not val:
            continue
        low = val.lower().strip("[]").rstrip(".")
        if low in {"127.0.0.1", "localhost", "::1", "0.0.0.0"}:
            continue
        return val
    raise CascadeCliRuntimeError(
        f"Exit node {exit_meta.get('name') or exit_meta.get('uuid')!r} has no public address or domain for Trunk dialing"
    )


def local_entry_warning_text(entry_name: str) -> str:
    return (
        f"Warning: '{entry_name}' is the local node co-located with the Panel server. "
        "Client traffic load, attacks, or node restarts on the Entry node may affect Panel management. "
        "For production deployments, a dedicated Entry server separate from the Panel is recommended."
    )


def _resolve_entry_vision_domain(
    entry_meta: dict,
    entry_inbounds: list[dict],
    all_hosts: list[dict],
) -> str | None:
    """Resolve Entry VLESS Vision domain from state or active direct Vision Host."""
    recorded = str(entry_meta.get("vision_domain") or "").strip()
    if recorded:
        return recorded
    vision_inb_uuids = {
        str(inb.get("uuid") or "")
        for inb in (entry_inbounds or [])
        if isinstance(inb, dict)
        and str(inb.get("tag") or ((inb.get("rawInbound") or {}).get("tag") if isinstance(inb.get("rawInbound"), dict) else "") or "").startswith("vless-vision-")
        and inb.get("uuid")
    }
    if not vision_inb_uuids:
        return None
    entry_uuid = str(entry_meta.get("uuid") or "")
    for host in all_hosts or []:
        if not isinstance(host, dict) or host.get("isDisabled") is True:
            continue
        own = host_ownership(host)
        if own is None:
            continue
        _, h_inb_uuid, h_nodes, h_route = own
        if h_route is not None or entry_uuid not in h_nodes or h_inb_uuid not in vision_inb_uuids:
            continue
        resolved = str(host.get("address") or host.get("sni") or "").strip()
        if resolved:
            return resolved
    return None


def check_node_cascade_dependencies(
    state_path: Path | str,
    ip: str = "",
    node_domain: str = "",
    reality_domain: str = "",
) -> list[str]:
    """Return dependent active Cascade IDs for a target node matched by IP or domains (fail-closed if unreadable)."""
    path = Path(state_path)
    if not path.exists() and not os.path.islink(path):
        return []
    state = load_state_strict(path)
    cascades = get_cascades_map(state)
    if not cascades:
        return []

    ip_s = str(ip or "").strip()
    ndom = _domain_key(node_domain)
    rdom = _domain_key(reality_domain)
    matched_uuids: set[str] = set()
    for item in state.get("nodes") or []:
        if not isinstance(item, dict):
            continue
        uid = str(item.get("uuid") or "")
        if not uid:
            continue
        if ip_s and str(item.get("address") or "").strip() == ip_s:
            matched_uuids.add(uid)
            continue
        if ndom and _domain_key(item.get("nodeDomain")) == ndom:
            matched_uuids.add(uid)
            continue
        if rdom and _domain_key(item.get("realityDomain")) == rdom:
            matched_uuids.add(uid)
            continue
    local_uid = str(state.get("localNodeUuid") or "")
    if local_uid:
        if (ndom and _domain_key(state.get("panelDomain")) == ndom) or (
            rdom and _domain_key(state.get("realityDomain")) == rdom
        ):
            matched_uuids.add(local_uid)

    deps = sorted(
        cid
        for cid, cdata in cascades.items()
        if cdata["entry_node"]["uuid"] in matched_uuids or cdata["exit_node"]["uuid"] in matched_uuids
    )
    return deps


def check_repeat_provisioning_guard(
    state_path: Path | str,
    operation: str,
    *,
    target_name: str = "",
    target_ip: str = "",
    target_domain: str = "",
    target_reality_domain: str = "",
) -> None:
    """Refuse repeated `install` or `node add` when protected Cascade state or retired marks would be overwritten."""
    path = Path(state_path)
    if not path.exists() and not os.path.islink(path):
        return
    state = load_state_strict(path)
    cascades = get_cascades_map(state)
    retired = get_cascade_retired_routes_map(state)
    if not cascades and not retired:
        return

    protected_uuids: set[str] = set(retired.keys())
    deps_by_node: dict[str, list[str]] = {}
    for cid, cdata in cascades.items():
        for role in ("entry_node", "exit_node"):
            uid = cdata[role]["uuid"]
            protected_uuids.add(uid)
            deps_by_node.setdefault(uid, []).append(cid)

    if operation == "install":
        local_uid = str(state.get("localNodeUuid") or "")
        if local_uid and local_uid in protected_uuids:
            dep_ids = sorted(deps_by_node.get(local_uid, []))
            hint = (
                f"gowave-auto.sh cascade remove {dep_ids[0]}"
                if dep_ids
                else f"gowave-auto.sh node reapply local-node"
            )
            raise CascadeCliRuntimeError(
                f"Refusing repeat install: local node {local_uid} has active Cascades ({', '.join(dep_ids) or 'none'}) "
                f"or retired route protection. Manage existing setup with `{hint}` or `gowave-auto.sh cascade reapply`."
            )
        return

    if operation == "node_add":
        ndom = _domain_key(target_domain)
        rdom = _domain_key(target_reality_domain)
        for item in state.get("nodes") or []:
            if not isinstance(item, dict):
                continue
            uid = str(item.get("uuid") or "")
            if not uid or uid not in protected_uuids:
                continue
            matches = (
                (target_name and str(item.get("name") or "") == target_name)
                or (target_ip and str(item.get("address") or "") == target_ip)
                or (ndom and _domain_key(item.get("nodeDomain")) == ndom)
                or (rdom and _domain_key(item.get("realityDomain")) == rdom)
            )
            if matches:
                dep_ids = sorted(deps_by_node.get(uid, []))
                node_label = str(item.get("name") or uid)
                raise CascadeCliRuntimeError(
                    f"Refusing repeat 'node add' for protected node {node_label!r} ({uid}): active Cascades "
                    f"({', '.join(dep_ids) or 'none'}) or retired route protection exist. "
                    f"Use `gowave-auto.sh node reapply {node_label}` or `gowave-auto.sh cascade reapply`."
                )


def _default_cascade_id(entry_name: str, exit_name: str, existing: dict) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{entry_name}-to-{exit_name}").strip("-")[:48] or "cascade"
    if base not in existing:
        return base
    for n in range(2, 1000):
        cand = f"{base[:40]}-{n}"
        if cand not in existing:
            return cand
    raise CascadeCliRuntimeError("Unable to derive unique Cascade identifier")


def _capture_panel_before(client, profile_uuids: list[str], extra_squad_uuids: list[str] = (), extra_host_uuids: list[str] = ()) -> dict:
    profiles_before = {}
    for p_uuid in dict.fromkeys(p for p in profile_uuids if p):
        prof = client.get_config_profile(p_uuid)
        profiles_before[p_uuid] = {"uuid": p_uuid, "name": prof["name"], "config": copy.deepcopy(prof["config"])}
    squads_before = {}
    for sq in client.list_internal_squads():
        if isinstance(sq, dict) and sq.get("uuid") in set(extra_squad_uuids):
            inb_ids = [i["uuid"] if isinstance(i, dict) else i for i in (sq.get("inbounds") or [])]
            squads_before[sq["uuid"]] = {"name": sq["name"], "inbounds": inb_ids}
    hosts_before = {}
    for h in client.list_hosts():
        if isinstance(h, dict) and h.get("uuid") in set(extra_host_uuids):
            fields = _host_record_fields(h)
            if all(k in h for k in fields):
                hosts_before[h["uuid"]] = {k: copy.deepcopy(h[k]) for k in fields}
    return {"profiles": profiles_before, "squads": squads_before, "hosts": hosts_before}


def _restore_transaction_tx_entities(client, before_snap: dict, *, profiles_touched: list[str]) -> bool:
    """Restore recorded Panel entities from `client` journal tracking + captured profile snapshots."""
    ok = True
    tx = getattr(client, "transaction_entities", None)
    if not isinstance(tx, list):
        tx = getattr(client, "_transaction_entities", None)
    if isinstance(tx, list):
        for ent in reversed(tx):
            etype = ent.get("type")
            action = ent.get("action")
            euuid = ent.get("uuid")
            if not euuid:
                continue
            try:
                if action == "created":
                    if etype == "host":
                        client.delete_host(euuid)
                    elif etype == "user":
                        client.delete_user(euuid)
                    elif etype == "squad":
                        client.delete_internal_squad(euuid)
                elif action == "updated":
                    before = ent.get("before") or {}
                    if etype == "host":
                        client.request("PATCH", "/api/hosts", {"uuid": euuid, **before})
                    elif etype == "squad":
                        client.request("PATCH", "/api/internal-squads", {"uuid": euuid, **before})
                    elif etype == "user":
                        client.request("PATCH", f"/api/users/{euuid}", before)
                    elif etype == "profile":
                        cfg_str = json.dumps(before["config"], indent=2) if isinstance(before.get("config"), dict) else str(before.get("config"))
                        client.request("PATCH", f"/api/config-profiles/{euuid}", {"name": before["name"], "config": cfg_str})
            except Exception:
                ok = False
    for p_uuid in profiles_touched:
        snap = (before_snap.get("profiles") or {}).get(p_uuid)
        if snap and (not tx or not any(e.get("type") == "profile" and e.get("uuid") == p_uuid for e in tx)):
            try:
                cfg_str = json.dumps(snap["config"], indent=2) if isinstance(snap.get("config"), dict) else str(snap["config"])
                client.request("PATCH", f"/api/config-profiles/{p_uuid}", {"name": snap["name"], "config": cfg_str})
            except Exception:
                ok = False
    return ok


def _default_convergence_check(client, entry_uuid: str, exit_uuid: str, entry_profile_uuid: str, expected_trunk_tags: list[str], trunk_usernames: list[str], *, expect_protected: bool = True):
    computed = client.get_computed_config(entry_profile_uuid)
    outbounds = computed.get("outbounds") or []
    out_tags = [o.get("tag") for o in outbounds if isinstance(o, dict)]
    if expect_protected:
        if not out_tags or out_tags[0] != "BLOCK":
            raise CascadeCliRuntimeError(f"Step 6 convergence failed: BLOCK is not outbounds[0] ({out_tags})")
        if (computed.get("routing") or {}).get("domainStrategy") != "AsIs":
            raise CascadeCliRuntimeError("Step 6 convergence failed: routing.domainStrategy is not 'AsIs'")
        for tag in expected_trunk_tags:
            if tag not in out_tags:
                raise CascadeCliRuntimeError(f"Step 6 convergence failed: missing trunk outbound {tag!r}")

    nodes = {str(n.get("uuid")): n for n in client.list_nodes() if isinstance(n, dict) and n.get("uuid")}
    for nid in (entry_uuid, exit_uuid):
        if nid not in nodes or nodes[nid].get("isDisabled") is True:
            raise CascadeCliRuntimeError(f"Step 6 convergence failed: node {nid} missing or disabled in Panel")

    for uname in trunk_usernames:
        usr = client.get_user_by_username(uname)
        if not usr or usr.get("status") != "ACTIVE":
            raise CascadeCliRuntimeError(f"Step 6 convergence failed: Trunk user {uname!r} is missing or inactive")


class MembershipUnknown(CascadeCliRuntimeError):
    """Raised when Panel membership cannot be confirmed by a consistent snapshot."""


def _normalize_user_record(user) -> dict:
    if not isinstance(user, dict):
        raise MembershipUnknown("Panel returned a malformed user record")
    uid = user.get("id")
    username = user.get("username")
    status = user.get("status")
    squads = user.get("activeInternalSquads")
    if type(uid) is not int or uid <= 0:
        raise MembershipUnknown("Panel user record has no positive numeric id")
    if not isinstance(username, str) or not username or not isinstance(status, str) or not status:
        raise MembershipUnknown("Panel user record has no username or status")
    if not isinstance(squads, list):
        raise MembershipUnknown(f"Panel user {username!r} has no activeInternalSquads list")
    groups = []
    for item in squads:
        if not isinstance(item, dict) or not isinstance(item.get("uuid"), str) or not item["uuid"]:
            raise MembershipUnknown(f"Panel user {username!r} carries an unidentifiable squad entry")
        groups.append(item["uuid"])
    return {"id": uid, "username": username, "status": status, "groups": sorted(set(groups))}


def _verified_users_snapshot(client) -> list[dict]:
    """Build one normalized user snapshot, requiring list and exact reads to agree."""
    listed = client.list_users()
    if not isinstance(listed, list):
        raise MembershipUnknown("Panel returned no user list")
    verified = []
    seen_ids = set()
    seen_names = set()
    for raw in listed:
        rec = _normalize_user_record(raw)
        if rec["id"] in seen_ids or rec["username"] in seen_names:
            raise MembershipUnknown("Panel user list holds duplicate identities")
        seen_ids.add(rec["id"])
        seen_names.add(rec["username"])
        detail = client.get_user_by_username(rec["username"])
        drec = _normalize_user_record(detail)
        if (drec["id"], drec["username"], drec["status"], drec["groups"]) != (
            rec["id"], rec["username"], rec["status"], rec["groups"]
        ):
            raise MembershipUnknown(f"Panel list and exact read disagree for {rec['username']!r}")
        canonical = dict(detail)
        canonical["activeInternalSquads"] = [{"uuid": group} for group in drec["groups"]]
        canonical["id"] = drec["id"]
        canonical["username"] = drec["username"]
        canonical["status"] = drec["status"]
        canonical["_groups"] = list(drec["groups"])
        verified.append(canonical)
    return verified


def _verified_member_ids(verified_users: list[dict], squad_uuid: str) -> list[str]:
    ids = [
        str(u["id"])
        for u in verified_users
        if u.get("status") == "ACTIVE"
        and squad_uuid in (u.get("_groups") or [])
        and isinstance(u.get("shortUuid"), str)
        and u["shortUuid"].strip()
    ]
    return sorted(set(ids), key=int)


def _assert_isolated_roles(
    verified_users: list[dict],
    cascades: dict,
    *,
    default_user_id: int | None = None,
    extra_client_squads=(),
    extra_trunk_squads=(),
    extra_trunk_users=(),
) -> None:
    """Refuse mixed client/Trunk roles from the verified snapshot."""
    client_squads = {
        str(c["client_squad_uuid"]) for c in cascades.values() if c.get("client_squad_uuid")
    }
    client_squads.update(str(s) for s in extra_client_squads if s)
    trunk_squads = set()
    trunk_owner = {}
    for cdata in cascades.values():
        trunk = cdata.get("trunk") or {}
        sq = str(trunk.get("service_squad_uuid") or "")
        un = str(trunk.get("service_user_name") or "")
        uid = str(trunk.get("service_user_uuid") or "")
        if sq:
            trunk_squads.add(sq)
        if sq and un:
            trunk_owner[("name", un)] = sq
        if sq and uid:
            trunk_owner[("id", uid)] = sq
    trunk_squads.update(str(s) for s in extra_trunk_squads if s)
    for name, sq in extra_trunk_users:
        if name and sq:
            trunk_owner[("name", str(name))] = str(sq)
    for u in verified_users:
        groups = set(u.get("_groups") or [])
        own = trunk_owner.get(("name", u["username"])) or trunk_owner.get(("id", str(u["id"])))
        if own is not None:
            if groups != {own} or groups & client_squads:
                raise MembershipUnknown(
                    f"Trunk service user {u['username']!r} holds conflicting squads {sorted(groups)}"
                )
        elif groups & trunk_squads:
            raise MembershipUnknown(
                f"User {u['username']!r} holds Trunk service squad membership {sorted(groups & trunk_squads)}"
            )
    if default_user_id is not None:
        matches = [u for u in verified_users if u["id"] == default_user_id]
        if len(matches) != 1 or matches[0]["username"] != "default-user" or matches[0]["status"] != "ACTIVE":
            raise MembershipUnknown("Could not verify the active default-user with the expected Panel ID")
        if set(matches[0]["_groups"]) & trunk_squads:
            raise MembershipUnknown("default-user belongs to a Cascade Trunk squad")


def _tx_entities(client) -> list:
    return getattr(client, "transaction_entities", getattr(client, "_transaction_entities", []))


def _existing_group_uuid(client, name: str) -> str | None:
    match = next(
        (s for s in client.list_internal_squads()
         if isinstance(s, dict) and s.get("name") == name and isinstance(s.get("uuid"), str) and s["uuid"]),
        None,
    )
    return str(match["uuid"]) if match else None


def _managed_routing_view(config):
    """Compare legacy managed mandatory ranges as their current `geoip:private` equivalent."""
    legacy_ips = set(LEGACY_MANDATORY_BLOCK_IPS)
    view = copy.deepcopy(config)
    for outbound in view.get("outbounds") or []:
        if not isinstance(outbound, dict) or outbound.get("tag") != "DIRECT":
            continue
        settings = outbound.get("settings")
        if not isinstance(settings, dict) or not isinstance(settings.get("finalRules"), list):
            continue
        cleaned = []
        for rule in settings["finalRules"]:
            if (isinstance(rule, dict) and rule.get("action") == "block"
                    and isinstance(rule.get("ip"), list)):
                remaining = [ip for ip in rule["ip"] if str(ip) not in legacy_ips]
                if remaining:
                    cleaned.append({**rule, "ip": remaining})
            else:
                cleaned.append(rule)
        if cleaned:
            settings["finalRules"] = cleaned
        else:
            settings.pop("finalRules", None)
        if not settings:
            outbound.pop("settings", None)
    routing = view.get("routing")
    if isinstance(routing, dict) and isinstance(routing.get("rules"), list):
        for rule in routing["rules"]:
            if (isinstance(rule, dict) and rule.get("type") == "field"
                    and rule.get("outboundTag") == "BLOCK"
                    and set(rule) == {"type", "outboundTag", "ip"}
                    and isinstance(rule.get("ip"), list)
                    and {str(ip) for ip in rule["ip"]} == legacy_ips):
                rule["ip"] = [GEOIP_PRIVATE_RULE]
    return view


def _check_cascade_ownership(client, state, cascades, node_ids, users, hosts):
    groups = {g["uuid"]: g for g in client.list_internal_squads()}
    identities = {u["username"]: str(u.get("uuid") or u["id"]) for u in users}
    for link in cascades.values():
        if not node_ids.intersection((link["entry_node"]["uuid"], link["exit_node"]["uuid"])):
            continue
        trunk = link["trunk"]
        if (link["client_squad_uuid"] not in groups or trunk["service_squad_uuid"] not in groups
                or identities.get(trunk["service_user_name"]) != trunk["service_user_uuid"]):
            raise CascadeCliRuntimeError("Cannot confirm managed Cascade groups or Trunk identity")
    for uid in node_ids:
        meta = resolve_node_in_state(state, uid)
        profile = meta["profile_uuid"]
        check_profile_shared_with_other_nodes(client, profile, uid)
        links = {cid: c for cid, c in cascades.items() if c["entry_node"]["uuid"] == uid}
        expected = {h: c["vless_route_id"] for c in links.values() for h in c["managed_host_uuids"]}
        if not client.verify_node_associations(uid, profile, meta["host_uuids"], expected):
            raise CascadeCliRuntimeError("Cannot confirm managed Hosts and active inbounds for Cascade node")
        for host in hosts:
            owner = host_ownership(host)
            if not owner:
                if (host.get("inbound") or {}).get("configProfileUuid") == profile:
                    raise CascadeCliRuntimeError("Incomplete Host ownership on managed profile")
                continue
            if owner[0] != profile and uid not in owner[2]:
                continue
            hid = host.get("uuid")
            if owner[0] != profile or owner[2] != (uid,):
                raise CascadeCliRuntimeError("Conflicting Host profile or node assignment")
            if owner[3] is not None and expected.get(hid) != owner[3]:
                raise CascadeCliRuntimeError("Unmanaged Cascade Host on target profile; refusing to change routes")
        from modules.server_dns import get_node_server_dns, is_managed_doh_outbound_tag

        cfg = client.get_config_profile(profile)["config"]
        managed = _managed_routing_view(cfg)
        tags = {"DIRECT", "BLOCK", *(f"cascade-trunk-{cid}" for cid in links)}
        actual = [
            ob.get("tag") for ob in cfg["outbounds"]
            if ob.get("tag") not in _API_OUTBOUND_TAGS and not is_managed_doh_outbound_tag(ob.get("tag"))
        ]
        if set(actual) != tags or len(actual) != len(tags):
            raise CascadeCliRuntimeError("Unmanaged outbound or missing Trunk on target profile")
        if not links and not (state.get("cascadeRetiredRoutes") or {}).get(uid):
            policy = get_node_server_routing(state, uid) or {"preset": "off"}
            baseline = apply_server_routing_to_config(
                cfg,
                policy,
                include_ads_block=True,
                server_dns=get_node_server_dns(state, uid),
            )
            if any(managed.get(key) != baseline[key] for key in ("routing", "outbounds")):
                raise CascadeCliRuntimeError("Routing differs from the managed profile; refusing to overwrite operator rules")
        else:
            baseline = compile_entry_cascade_profile(
                cfg, uid, get_node_server_routing(state, uid) or {"preset": "off"}, state, users, hosts,
                {cid: lookup_trunk_service_vless_uuid(client, c["trunk"]["service_user_name"]) for cid, c in links.items()},
                entry_inbounds=client.list_profile_inbounds(profile),
            )
            trunk_tags = {f"cascade-trunk-{cid}" for cid in links}
            try:
                normalized_managed, _ = migrate_entry_profile_outbounds(
                    managed, cascade_tags=trunk_tags, allow_foreign_legacy=False
                )
            except CascadeGraphError as exc:
                raise CascadeCliRuntimeError(
                    f"Managed outbound cannot be safely migrated to flat VLESS: {exc}"
                ) from exc
            if normalized_managed["outbounds"] != baseline["outbounds"]:
                raise CascadeCliRuntimeError("Outbound changed outside the installer; refusing to overwrite operator settings")
            fingerprints = {c.get("routing_sha256") for c in links.values()}
            if fingerprints and fingerprints != {None}:
                if fingerprints != {cascade_routing_digest(cfg)}:
                    raise CascadeCliRuntimeError("Entry rules changed outside the installer; refusing to overwrite operator rules")
            elif managed["routing"] != baseline["routing"]:
                if any(c.get("access_mode") == "shared" for c in links.values()):
                    raise CascadeCliRuntimeError("Shared routing changed outside the installer; refusing to overwrite operator rules")
                # Membership and direct UUID markers may legitimately drift before protected reapply.
                markers = {str(c["vless_route_id"]): f"cascade-trunk-{cid}" for cid, c in links.items()}
                def fixed_rules(routing):
                    fixed = []
                    for rule in routing["rules"]:
                        if "user" not in rule:
                            fixed.append(rule)
                            continue
                        marker = rule.get("vlessRoute")
                        outbound = rule.get("outboundTag")
                        if (rule.get("type") != "field" or not rule.get("inboundTag") or not rule["user"]
                                or set(rule) - {"type", "inboundTag", "outboundTag", "user", "vlessRoute", "domain", "ip"}
                                or (outbound != "DIRECT" and outbound != markers.get(marker))
                                or (("domain" in rule or "ip" in rule) and marker not in markers)):
                            raise CascadeCliRuntimeError("Unmanaged personal rule on protected profile")
                    return {**routing, "rules": fixed}

                if fixed_rules(cfg["routing"]) != fixed_rules(baseline["routing"]):
                    raise CascadeCliRuntimeError("Unmanaged rules on protected profile; refusing to overwrite operator rules")


def execute_cascade_add(
    opts: dict,
    *,
    state_path: Path | str = DEFAULT_STATE_PATH,
    credentials_path: Path | str = DEFAULT_CREDENTIALS_PATH,
    recovery_dir: Path | str = DEFAULT_RECOVERY_DIR,
    journal_path: Path | str = DEFAULT_JOURNAL_PATH,
    local_geodata_dir: Path | str = DEFAULT_GEODATA_DIR,
    client_factory=None,
    convergence_checker=None,
    live_probe_runner=None,
    stderr=None,
) -> dict:
    """Execute transactional pure-API `cascade add` with Step 6 convergence, Step 7 probes, and reverse compensation."""
    err_io = stderr or sys.stderr
    state = load_state_strict(state_path)
    entry_meta = resolve_node_in_state(state, opts["entry"])
    exit_meta = resolve_node_in_state(state, opts["exit"])

    if entry_meta["uuid"] == exit_meta["uuid"]:
        raise CascadeCliRuntimeError("Entry node and Exit node cannot be the same node")
    cascades = copy.deepcopy(get_cascades_map(state) if "cascades" in state else {})
    shared = opts.get("shared_access") is True
    for cid, existing in cascades.items():
        if (existing["entry_node"]["uuid"] == entry_meta["uuid"]
                and (existing.get("access_mode") == "shared") != shared):
            raise CascadeCliRuntimeError(f"Entry access mode conflicts with Cascade {cid!r}; cannot mix protected and shared routes")
        if existing["entry_node"]["uuid"] == exit_meta["uuid"] or existing["exit_node"]["uuid"] == entry_meta["uuid"]:
            raise CascadeCliRuntimeError(
                f"Cascade graph violates Entry ∩ Exit = ∅ (node conflict with {cid!r})"
            )
        if existing["entry_node"]["uuid"] == entry_meta["uuid"] and existing["exit_node"]["uuid"] == exit_meta["uuid"]:
            raise CascadeCliRuntimeError(
                f"Cascade between {entry_meta['name']!r} and {exit_meta['name']!r} already exists ({cid!r})"
            )

    dial_addr = resolve_exit_dial_address(exit_meta)
    if entry_meta["is_local"]:
        print(local_entry_warning_text(entry_meta["name"]), file=err_io)

    cascade_id = opts.get("cascade_id") or _default_cascade_id(entry_meta["name"], exit_meta["name"], cascades)
    if cascade_id in cascades:
        raise CascadeCliRuntimeError(f"Cascade id {cascade_id!r} already exists")

    client = client_factory() if client_factory is not None else GoWaveClient.management(state_path, DEFAULT_PANEL_URL)

    squad_target = None
    if opts.get("squad"):
        target_sq_sel = str(opts["squad"]).strip()
        if is_trunk_service_squad_name(target_sq_sel):
            raise CascadeCliUsageError(
                f"Squad {target_sq_sel!r} is a Cascade Trunk service squad and cannot be a recipient"
            )
        all_sq = client.list_internal_squads()
        matched_sq = next((s for s in all_sq if s.get("uuid") == target_sq_sel or s.get("name") == target_sq_sel), None)
        if matched_sq is None:
            raise CascadeCliRuntimeError(f"Squad {target_sq_sel!r} was not found on the Panel")
        if is_trunk_service_squad_name(str(matched_sq.get("name") or "")):
            raise CascadeCliUsageError(
                f"Squad {matched_sq.get('name')!r} is a Cascade Trunk service squad and cannot be a recipient"
            )
        squad_target = matched_sq

    # Pre-check Entry readiness and Exit REALITY inbound BEFORE mutating anything.
    entry_prof = client.get_config_profile(entry_meta["profile_uuid"])
    entry_inbounds = client.list_profile_inbounds(entry_meta["profile_uuid"])
    exit_inbounds = client.list_profile_inbounds(exit_meta["profile_uuid"])
    exit_reality_inb = resolve_exit_reality_inbound(exit_inbounds)

    sr_policy = get_node_server_routing(state, entry_meta["uuid"]) or normalize_server_routing_policy({"preset": "off"})
    try:
        geo_cron = check_entry_standard_policy_ready(
            entry_prof["config"],
            sr_policy,
            entry_name=entry_meta["name"],
            local_geodata_dir=local_geodata_dir if entry_meta["is_local"] else None,
        )
    except CascadeError as exc:
        raise CascadeCliRuntimeError(str(exc)) from exc

    all_hosts = client.list_hosts()
    all_users = _verified_users_snapshot(client)
    _check_cascade_ownership(client, state, cascades, {entry_meta["uuid"], exit_meta["uuid"]}, all_users, all_hosts)
    if _existing_group_uuid(client, cascade_squad_name(cascade_id)):
        raise CascadeCliRuntimeError("Cascade group name already in use; refusing to adopt an existing group")
    trunk_group = _existing_group_uuid(client, trunk_service_squad_name(exit_meta["name"]))
    if trunk_group and not any(c["exit_node"]["uuid"] == exit_meta["uuid"] and
                               c["trunk"]["service_squad_uuid"] == trunk_group for c in cascades.values()):
        raise CascadeCliRuntimeError("Unmanaged Trunk service group; refusing to adopt it")
    default_user_id = opts.get("default_user_id")
    default_groups = None
    if default_user_id is not None:
        default_matches = [u for u in all_users if u["id"] == default_user_id]
        if (len(default_matches) != 1 or default_matches[0]["username"] != "default-user"
                or default_matches[0]["status"] != "ACTIVE"):
            raise MembershipUnknown("Could not verify the active default-user with the expected Panel ID")
        default_groups = set(default_matches[0]["_groups"])
    _assert_isolated_roles(
        all_users,
        cascades,
        default_user_id=default_user_id,
        extra_client_squads=[sq for sq in (_existing_group_uuid(client, cascade_squad_name(cascade_id)),) if sq],
        extra_trunk_squads=[sq for sq in (_existing_group_uuid(client, trunk_service_squad_name(exit_meta["name"])),) if sq],
        extra_trunk_users=[(trunk_service_username(exit_meta["uuid"]),
                            _existing_group_uuid(client, trunk_service_squad_name(exit_meta["name"])))],
    )
    probe_config = None
    probe_username = None
    probe_user_id = None
    if default_user_id is not None:
        probe_username = "default-user"
        probe_user_id = default_user_id
    elif squad_target is not None:
        selected_probe_user = cascade_live_probe.select_probe_user(
            all_users, squad_uuid=str(squad_target["uuid"])
        )
        if selected_probe_user is not None:
            probe_username = str(selected_probe_user["username"])
    if probe_username is not None and live_probe_runner is None:
        probe_context = {
            "id": cascade_id,
            "entry_node": {
                "uuid": entry_meta["uuid"],
                "name": entry_meta["name"],
                "address": entry_meta.get("address") or "",
                "nodeDomain": entry_meta.get("panel_domain") or "",
            },
            "exit_node": {
                "uuid": exit_meta["uuid"],
                "name": exit_meta["name"],
                "address": exit_meta.get("address") or "",
                "nodeDomain": exit_meta.get("panel_domain") or "",
            },
            "trunk": {"exit_dial_address": dial_addr},
            "direct_entry": bool(opts.get("direct_entry")),
            "direct_exit": bool(opts.get("direct_exit")),
            "probe_username": probe_username,
            "probe_user_id": probe_user_id,
        }
        try:
            probe_config = cascade_live_probe.preflight_probe(state, probe_context, client)
        except cascade_live_probe.CascadeLiveProbeError as exc:
            raise CascadeCliRuntimeError(f"Cascade probe unavailable before activation: {exc}") from exc
    try:
        route_id = allocate_vless_route_id(
            entry_meta["uuid"],
            state,
            existing_hosts=all_hosts,
            existing_users=all_users,
            requested_id=opts.get("route_id"),
        )
    except CascadeError as exc:
        raise CascadeCliRuntimeError(str(exc)) from exc

    # Prepare journal + snapshot before-images.
    retired_map = get_cascade_retired_routes_map(state) if "cascadeRetiredRoutes" in state else {}
    exit_has_retired = bool(retired_map.get(exit_meta["uuid"]))
    profiles_to_touch = _dedup_preserve_order([entry_meta["profile_uuid"]] + ([exit_meta["profile_uuid"]] if exit_has_retired else []))
    rec_dir = Path(recovery_dir)
    snap_dir = rec_dir / f"cascade-add-{int(time.time())}-{os.getpid()}"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_dir.chmod(0o700)
    before_panel = _capture_panel_before(
        client,
        profiles_to_touch,
        extra_host_uuids=[*entry_meta["host_uuids"], *exit_meta["host_uuids"]],
    )
    _write_private_json(state, snap_dir / "state.json.before")
    _write_private_json(before_panel, snap_dir / "panel.before.json")

    j_base = {
        "op": "cascade_add",
        "state": "CASCADE_ADD_PREPARED",
        "timestamp": _utc_now(),
        "snapshot_dir": str(snap_dir),
        "cascade_id": cascade_id,
        "entry_node_uuid": entry_meta["uuid"],
        "exit_node_uuid": exit_meta["uuid"],
    }
    write_journal_atomically(str(journal_path), j_base)

    def persist_journal():
        j_base["entities"] = _tx_entities(client)
        write_journal_atomically(str(journal_path), j_base)

    hosts_published = False
    try:
        j_base["state"] = "CASCADE_ADD_APPLYING"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)

        trunk_svc = provision_trunk_service_user(
            client,
            exit_meta["uuid"],
            exit_meta["name"],
            str(exit_reality_inb["uuid"]),
            state,
        )

        # Direct Entry / Exit Hosts on Panel belonging to Entry / Exit nodes (`vlessRouteId is None`).
        direct_entry_hosts = [
            str(h["uuid"])
            for h in all_hosts
            if h.get("uuid") in entry_meta["host_uuids"]
            and (own := host_ownership(h)) is not None and own[2] == (entry_meta["uuid"],) and own[3] is None
        ]
        direct_exit_hosts = [
            str(h["uuid"])
            for h in all_hosts
            if h.get("uuid") in exit_meta["host_uuids"]
            and (own := host_ownership(h)) is not None and own[2] == (exit_meta["uuid"],) and own[3] is None
        ]

        disamb_preview = compute_cascade_disambiguation({
            **cascades,
            cascade_id: {"entry_node": {"uuid": entry_meta["uuid"], "country": entry_meta["country"]}, "exit_node": {"uuid": exit_meta["uuid"], "country": exit_meta["country"]}},
        })
        host_apply = apply_cascade_hosts_and_squad(
            client,
            cascade_id=cascade_id,
            entry_node_uuid=entry_meta["uuid"],
            entry_profile_uuid=entry_meta["profile_uuid"],
            entry_inbounds=entry_inbounds,
            entry_panel_domain=entry_meta["panel_domain"] or entry_meta["address"],
            entry_reality_domain=entry_meta["reality_domain"],
            entry_name=entry_meta["name"],
            entry_country=entry_meta["country"],
            exit_node_uuid=exit_meta["uuid"],
            exit_name=exit_meta["name"],
            exit_country=exit_meta["country"],
            vless_route_id=route_id,
            direct_entry=bool(opts["direct_entry"]),
            direct_exit=bool(opts["direct_exit"]),
            direct_entry_host_uuids=direct_entry_hosts,
            direct_exit_host_uuids=direct_exit_hosts,
            entry_vision_domain=_resolve_entry_vision_domain(entry_meta, entry_inbounds, all_hosts),
            disambiguate=bool(disamb_preview.get(cascade_id, False)),
        )
        hosts_published = True

        direct_squad_uuids = set()
        for node_name in (entry_meta["name"], exit_meta["name"]):
            squad = find_internal_squad_by_name(client, direct_node_squad_name(node_name))
            if squad and squad.get("uuid"):
                direct_squad_uuids.add(str(squad["uuid"]))

        if default_user_id is None:
            for direct_squad_uuid in sorted(direct_squad_uuids):
                revoke_squad_from_user(
                    client, "default-user", direct_squad_uuid, record_journal=persist_journal
                )

        if default_user_id is not None:
            pre_grant_users = _verified_users_snapshot(client)
            _assert_isolated_roles(
                pre_grant_users,
                cascades,
                default_user_id=default_user_id,
                extra_client_squads=[host_apply["client_squad_uuid"]],
                extra_trunk_squads=[trunk_svc["service_squad_uuid"]],
                extra_trunk_users=[(trunk_svc["username"], trunk_svc["service_squad_uuid"])],
            )
            pre_default = next(u for u in pre_grant_users if u["id"] == default_user_id)
            if set(pre_default["_groups"]) != default_groups:
                raise MembershipUnknown("default-user memberships changed before Cascade grant")
            if trunk_svc["service_squad_uuid"] in default_groups:
                raise MembershipUnknown("default-user belongs to the Cascade Trunk squad")
            expected_groups = (default_groups - direct_squad_uuids) | {host_apply["client_squad_uuid"]}
            if expected_groups != default_groups:
                user_key = str(default_user_id)
                client._record_transaction_entity("user", user_key, "updated", {"activeInternalSquads": sorted(default_groups)})
                j_base["entities"] = _tx_entities(client)
                write_journal_atomically(str(journal_path), j_base)
                client.request("PATCH", f"/api/users/{user_key}", {"activeInternalSquads": sorted(expected_groups)})
        elif squad_target is not None:
            ref_sq_uuid = str(squad_target["uuid"])
            for usr in _verified_users_snapshot(client):
                if usr.get("status") != "ACTIVE":
                    continue
                if not isinstance(usr.get("shortUuid"), str) or not usr["shortUuid"].strip():
                    continue
                cur_sqs = list(usr.get("_groups") or [])
                if ref_sq_uuid in cur_sqs and host_apply["client_squad_uuid"] not in cur_sqs:
                    u_id = str(usr.get("uuid") or usr.get("id"))
                    client._record_transaction_entity("user", u_id, "updated", {"activeInternalSquads": cur_sqs})
                    j_base["entities"] = _tx_entities(client)
                    write_journal_atomically(str(journal_path), j_base)
                    client.request("PATCH", f"/api/users/{u_id}", {"activeInternalSquads": [*cur_sqs, host_apply["client_squad_uuid"]]})

        raw_inb = exit_reality_inb.get("rawInbound") if isinstance(exit_reality_inb.get("rawInbound"), dict) else exit_reality_inb
        real_set = ((raw_inb.get("streamSettings") or {}).get("realitySettings") or {})
        sni = ((real_set.get("serverNames") or [None])[0]) or exit_meta["reality_domain"]
        pub_key = (real_set.get("settings") or {}).get("publicKey") or ""
        short_id = ((real_set.get("shortIds") or [None])[0]) or ""

        compiled_at = _utc_now()
        live_users = _verified_users_snapshot(client)
        live_hosts = client.list_hosts()
        member_ids = _verified_member_ids(live_users, host_apply["client_squad_uuid"])

        new_entry = {
            "id": cascade_id,
            "entry_node": {
                "uuid": entry_meta["uuid"],
                "name": entry_meta["name"],
                "profile_uuid": entry_meta["profile_uuid"],
                "country": entry_meta["country"],
            },
            "exit_node": {
                "uuid": exit_meta["uuid"],
                "name": exit_meta["name"],
                "profile_uuid": exit_meta["profile_uuid"],
                "country": exit_meta["country"],
            },
            "composition": opts["composition"],
            "direct_entry": bool(opts["direct_entry"]),
            "direct_exit": bool(opts["direct_exit"]),
            "vless_route_id": route_id,
            "trunk": {
                "service_user_uuid": trunk_svc["uuid"],
                "service_user_name": trunk_svc["username"],
                "service_squad_uuid": trunk_svc["service_squad_uuid"],
                "exit_dial_address": dial_addr,
                "exit_reality_inbound_tag": str(exit_reality_inb.get("tag") or raw_inb.get("tag") or ""),
                "exit_reality_inbound_uuid": str(exit_reality_inb["uuid"]),
                "exit_reality_sni": str(sni),
                "exit_reality_public_key": str(pub_key),
                "exit_reality_short_id": str(short_id),
            },
            "client_squad_uuid": host_apply["client_squad_uuid"],
            "managed_host_uuids": host_apply["managed_host_uuids"],
            "direct_host_refs": host_apply["direct_host_refs"],
            "profile_compiled_at": compiled_at,
        }
        if shared:
            new_entry["access_mode"] = "shared"
        else:
            new_entry["compiled_member_ids"] = member_ids

        next_state = copy.deepcopy(state)
        next_cascades = dict(cascades)
        next_cascades[cascade_id] = new_entry
        next_state["cascades"] = next_cascades

        _assert_isolated_roles(live_users, next_cascades, default_user_id=default_user_id)
        if default_user_id is not None:
            final_default = [u for u in live_users if u["id"] == default_user_id]
            if (len(final_default) != 1 or set(final_default[0]["_groups"]) != expected_groups
                    or str(default_user_id) not in member_ids):
                raise MembershipUnknown("Panel did not confirm the exact default-user Cascade grant")
            trunk_id = str(new_entry["trunk"]["service_user_uuid"])
            if trunk_id in member_ids:
                raise MembershipUnknown("Trunk service user resolved inside the client squad")

        trunk_vless_uuids = {
            cid: (
                trunk_svc["vlessUuid"]
                if cid == cascade_id
                else lookup_trunk_service_vless_uuid(client, cdata["trunk"]["service_user_name"])
            )
            for cid, cdata in next_cascades.items()
            if cdata["entry_node"]["uuid"] == entry_meta["uuid"]
        }
        compiled_cfg = compile_entry_cascade_profile(
            entry_prof["config"],
            entry_meta["uuid"],
            sr_policy,
            next_state,
            live_users,
            live_hosts,
            trunk_vless_uuids,
            entry_inbounds=entry_inbounds,
        )
        record_cascade_routing(next_state, entry_meta["uuid"], compiled_cfg)
        client.patch_config_profile(
            entry_meta["profile_uuid"],
            entry_prof["name"],
            compiled_cfg,
            before=before_panel["profiles"][entry_meta["profile_uuid"]],
        )

        if exit_has_retired:
            exit_prof = client.get_config_profile(exit_meta["profile_uuid"])
            exit_sr_policy = get_node_server_routing(next_state, exit_meta["uuid"]) or normalize_server_routing_policy({"preset": "off"})
            compiled_exit_cfg = compile_entry_cascade_profile(
                exit_prof["config"],
                exit_meta["uuid"],
                exit_sr_policy,
                next_state,
                live_users,
                live_hosts,
                {},
                entry_inbounds=exit_inbounds,
            )
            client.patch_config_profile(
                exit_meta["profile_uuid"],
                exit_prof["name"],
                compiled_exit_cfg,
                before=before_panel["profiles"][exit_meta["profile_uuid"]],
            )

        j_base["state"] = "CASCADE_ADD_VERIFYING"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)

        entry_trunk_tags = [
            f"cascade-trunk-{cid}"
            for cid, cdata in next_cascades.items()
            if cdata["entry_node"]["uuid"] == entry_meta["uuid"]
        ]
        trunk_usernames = [new_entry["trunk"]["service_user_name"]]
        if convergence_checker is not None:
            convergence_checker(client, entry_meta["uuid"], exit_meta["uuid"], entry_meta["profile_uuid"], entry_trunk_tags, trunk_usernames)
        else:
            _default_convergence_check(client, entry_meta["uuid"], exit_meta["uuid"], entry_meta["profile_uuid"], entry_trunk_tags, trunk_usernames, expect_protected=True)

        if live_probe_runner is not None:
            try:
                live_probe_runner(client, new_entry, compiled_cfg)
            except cascade_live_probe.ProbeUnavailable as exc:
                raise CascadeCliRuntimeError(f"Cascade probe unavailable: {exc}") from exc
            except cascade_live_probe.ProbeRouteFailure as exc:
                raise CascadeCliRuntimeError(f"Cascade route probe failed: {exc}") from exc
            except Exception as exc:
                msg = str(exc)
                if "geosite" in msg.lower() or "geoip" in msg.lower() or ".dat" in msg.lower():
                    raise CascadePrerequisiteError(
                        f"Live Cascade probe failed on missing geodata asset ({msg}). "
                        f"Run `gowave-auto.sh node reapply {entry_meta['name']}` first."
                    ) from exc
                raise
        elif probe_username is not None:
            try:
                cascade_live_probe.run_probe(client, next_state, new_entry, probe_config)
            except cascade_live_probe.ProbeUnavailable as exc:
                raise CascadeCliRuntimeError(f"Cascade probe unavailable: {exc}") from exc
            except cascade_live_probe.ProbeRouteFailure as exc:
                raise CascadeCliRuntimeError(f"Cascade route probe failed: {exc}") from exc

        atomic_write_state(next_state, state_path=str(state_path))
        j_base["state"] = "CASCADE_ADD_COMMITTED"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)
        prune_snapshots(str(rec_dir), journal_path=str(journal_path))
        return new_entry

    except Exception as exc:
        api_ok = _restore_transaction_tx_entities(client, before_panel, profiles_touched=profiles_to_touch)
        state_ok = True
        try:
            rb_state = copy.deepcopy(state)
            if hosts_published:
                retired = dict(rb_state.get("cascadeRetiredRoutes") or {})
                elist = list(retired.get(entry_meta["uuid"]) or [])
                if route_id not in elist:
                    elist.append(route_id)
                retired[entry_meta["uuid"]] = sorted(set(elist))
                rb_state["cascadeRetiredRoutes"] = retired
            atomic_write_state(rb_state, state_path=str(state_path))
        except Exception:
            state_ok = False
        record_rollback_sides(
            str(journal_path),
            None,
            "ROLLED_BACK" if api_ok else "INCOMPLETE",
            state_status="ROLLED_BACK" if state_ok else "INCOMPLETE",
        )
        raise CascadeCliRuntimeError(f"Cascade add failed and was rolled back: {exc}") from exc


def execute_cascade_remove(
    opts: dict,
    *,
    state_path: Path | str = DEFAULT_STATE_PATH,
    credentials_path: Path | str = DEFAULT_CREDENTIALS_PATH,
    recovery_dir: Path | str = DEFAULT_RECOVERY_DIR,
    journal_path: Path | str = DEFAULT_JOURNAL_PATH,
    client_factory=None,
    convergence_checker=None,
) -> dict:
    """Execute transactional pure-API `cascade remove <id>` preserving Entry/Exit ref-counting and retired marks."""
    state = load_state_strict(state_path)
    cascades = copy.deepcopy(get_cascades_map(state) if "cascades" in state else {})
    cascade_id = opts["cascade_id"]
    if cascade_id not in cascades:
        raise CascadeCliRuntimeError(f"Cascade {cascade_id!r} does not exist in state.json")

    target = cascades[cascade_id]
    entry_uuid = target["entry_node"]["uuid"]
    exit_uuid = target["exit_node"]["uuid"]
    entry_profile_uuid = target["entry_node"]["profile_uuid"]
    exit_profile_uuid = target["exit_node"]["profile_uuid"]
    retired_map = get_cascade_retired_routes_map(state) if "cascadeRetiredRoutes" in state else {}
    exit_has_retired = bool(retired_map.get(exit_uuid))
    profiles_to_touch = _dedup_preserve_order([entry_profile_uuid] + ([exit_profile_uuid] if exit_has_retired else []))

    client = client_factory() if client_factory is not None else GoWaveClient.management(state_path, DEFAULT_PANEL_URL)
    users = _verified_users_snapshot(client)
    _assert_isolated_roles(users, cascades)
    _check_cascade_ownership(client, state, cascades, {entry_uuid, exit_uuid}, users, client.list_hosts())
    entry_prof = client.get_config_profile(entry_profile_uuid)
    entry_inbounds = client.list_profile_inbounds(entry_profile_uuid)

    rec_dir = Path(recovery_dir)
    snap_dir = rec_dir / f"cascade-remove-{int(time.time())}-{os.getpid()}"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_dir.chmod(0o700)
    before_panel = _capture_panel_before(
        client,
        profiles_to_touch,
        extra_squad_uuids=[target["client_squad_uuid"], target["trunk"]["service_squad_uuid"]],
        extra_host_uuids=[*target.get("managed_host_uuids", []), *(target.get("direct_host_refs") or {}).get("entry", []), *(target.get("direct_host_refs") or {}).get("exit", [])],
    )
    _write_private_json(state, snap_dir / "state.json.before")
    _write_private_json(before_panel, snap_dir / "panel.before.json")

    j_base = {
        "op": "cascade_remove",
        "state": "CASCADE_REMOVE_PREPARED",
        "timestamp": _utc_now(),
        "snapshot_dir": str(snap_dir),
        "cascade_id": cascade_id,
        "entry_node_uuid": entry_uuid,
        "exit_node_uuid": exit_uuid,
    }
    write_journal_atomically(str(journal_path), j_base)

    def persist_journal():
        j_base["entities"] = _tx_entities(client)
        write_journal_atomically(str(journal_path), j_base)

    try:
        j_base["state"] = "CASCADE_REMOVE_APPLYING"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)

        next_state = copy.deepcopy(state)
        next_cascades = dict(cascades)
        del next_cascades[cascade_id]
        next_state["cascades"] = next_cascades

        retired_rid = remove_cascade_hosts_and_retire_route(client, target, next_state)
        if not next_cascades:
            pre_restore_users = _verified_users_snapshot(client)
            default_user = next(
                (u for u in pre_restore_users if u.get("username") == "default-user"),
                None,
            )
            mvp_uuid = _existing_group_uuid(client, "Default MVP Squad")
            if default_user is not None:
                groups = set(default_user["_groups"])
                squad_names = {
                    str(squad.get("uuid")): str(squad.get("name") or "")
                    for squad in client.list_internal_squads()
                    if isinstance(squad, dict) and squad.get("uuid")
                }
                has_other_cascade_groups = any(
                    squad_names.get(group, "").startswith("GoWave Cascade Squad (")
                    for group in groups
                )
                if (mvp_uuid is None or mvp_uuid not in groups) and not has_other_cascade_groups:
                    participating = set()
                    for cdata in next_cascades.values():
                        participating.add(cdata["entry_node"]["uuid"])
                        participating.add(cdata["exit_node"]["uuid"])
                    for node in next_state.get("nodes") or []:
                        if not isinstance(node, dict):
                            continue
                        if str(node.get("uuid") or "") in participating:
                            continue
                        node_name = str(node.get("name") or "").strip()
                        if not node_name:
                            continue
                        squad = find_internal_squad_by_name(client, direct_node_squad_name(node_name))
                        if squad and squad.get("uuid"):
                            grant_squad_to_user(
                                client,
                                "default-user",
                                str(squad["uuid"]),
                                record_journal=persist_journal,
                            )
        sr_policy = get_node_server_routing(next_state, entry_uuid) or normalize_server_routing_policy({"preset": "off"})
        geo_cron = check_entry_standard_policy_ready(entry_prof["config"], sr_policy, entry_name=target["entry_node"]["name"])

        live_users = _verified_users_snapshot(client)
        live_hosts = client.list_hosts()
        trunk_vless_uuids = {
            cid: lookup_trunk_service_vless_uuid(client, cdata["trunk"]["service_user_name"])
            for cid, cdata in next_cascades.items()
            if cdata["entry_node"]["uuid"] == entry_uuid
        }
        compiled_cfg = compile_entry_cascade_profile(
            entry_prof["config"],
            entry_uuid,
            sr_policy,
            next_state,
            live_users,
            live_hosts,
            trunk_vless_uuids,
            entry_inbounds=entry_inbounds,
        )
        record_cascade_routing(next_state, entry_uuid, compiled_cfg)
        client.patch_config_profile(
            entry_profile_uuid,
            entry_prof["name"],
            compiled_cfg,
            before=before_panel["profiles"][entry_profile_uuid],
        )

        exit_deleted = cleanup_trunk_service_if_unreferenced(client, exit_uuid, next_cascades, target["trunk"])

        if exit_has_retired:
            exit_prof = client.get_config_profile(exit_profile_uuid)
            exit_inbounds = client.list_profile_inbounds(exit_profile_uuid)
            exit_sr_policy = get_node_server_routing(next_state, exit_uuid) or normalize_server_routing_policy({"preset": "off"})
            live_users_after = _verified_users_snapshot(client)
            compiled_exit_cfg = compile_entry_cascade_profile(
                exit_prof["config"],
                exit_uuid,
                exit_sr_policy,
                next_state,
                live_users_after,
                live_hosts,
                {},
                entry_inbounds=exit_inbounds,
            )
            client.patch_config_profile(
                exit_profile_uuid,
                exit_prof["name"],
                compiled_exit_cfg,
                before=before_panel["profiles"][exit_profile_uuid],
            )

        j_base["state"] = "CASCADE_REMOVE_VERIFYING"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)

        remaining_entry_trunks = [
            f"cascade-trunk-{cid}"
            for cid, cdata in next_cascades.items()
            if cdata["entry_node"]["uuid"] == entry_uuid
        ]
        if convergence_checker is not None:
            convergence_checker(client, entry_uuid, exit_uuid, entry_profile_uuid, remaining_entry_trunks, [])
        else:
            _default_convergence_check(client, entry_uuid, exit_uuid, entry_profile_uuid, remaining_entry_trunks, [], expect_protected=True)

        atomic_write_state(next_state, state_path=str(state_path))
        j_base["state"] = "CASCADE_REMOVE_COMMITTED"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)
        prune_snapshots(str(rec_dir), journal_path=str(journal_path))
        return {"removed": cascade_id, "retired_route_id": retired_rid, "exit_service_deleted": exit_deleted}
    except Exception as exc:
        api_ok = _restore_transaction_tx_entities(client, before_panel, profiles_touched=profiles_to_touch)
        state_ok = True
        try:
            atomic_write_state(state, state_path=str(state_path))
        except Exception:
            state_ok = False
        record_rollback_sides(
            str(journal_path),
            None,
            "ROLLED_BACK" if api_ok else "INCOMPLETE",
            state_status="ROLLED_BACK" if state_ok else "INCOMPLETE",
        )
        raise CascadeCliRuntimeError(f"Cascade remove failed and was rolled back: {exc}") from exc


def execute_cascade_reapply(
    opts: dict,
    *,
    state_path: Path | str = DEFAULT_STATE_PATH,
    credentials_path: Path | str = DEFAULT_CREDENTIALS_PATH,
    recovery_dir: Path | str = DEFAULT_RECOVERY_DIR,
    journal_path: Path | str = DEFAULT_JOURNAL_PATH,
    local_geodata_dir: Path | str = DEFAULT_GEODATA_DIR,
    client_factory=None,
    convergence_checker=None,
) -> dict:
    """Recompile Entry profile(s), refresh Exit Trunk parameters/live `vlessUuid`, and sync `compiled_member_ids`."""
    state = load_state_strict(state_path)
    cascades = copy.deepcopy(get_cascades_map(state) if "cascades" in state else {})
    if not cascades:
        return {"reapplied": []}

    target_id = str(opts.get("cascade_id") or "").strip()
    if target_id:
        if target_id not in cascades:
            raise CascadeCliRuntimeError(f"Cascade {target_id!r} was not found in state.json")
        target_ids = [target_id]
    else:
        target_ids = sorted(cascades)

    entry_uuids = _dedup_preserve_order([cascades[cid]["entry_node"]["uuid"] for cid in target_ids])
    retired_map = get_cascade_retired_routes_map(state) if "cascadeRetiredRoutes" in state else {}
    retired_exit_uuids = _dedup_preserve_order([
        cascades[cid]["exit_node"]["uuid"]
        for cid in target_ids
        if retired_map.get(cascades[cid]["exit_node"]["uuid"])
    ])
    exit_profile_uuids = [
        cascades[cid]["exit_node"]["profile_uuid"]
        for cid in target_ids
        if cascades[cid]["exit_node"]["uuid"] in set(retired_exit_uuids)
    ]
    # Expand to all active Cascades on each touched Entry so multi-Cascade Entry rules compile together.
    profile_uuids = _dedup_preserve_order(
        [cascades[cid]["entry_node"]["profile_uuid"] for cid in cascades if cascades[cid]["entry_node"]["uuid"] in set(entry_uuids)]
        + exit_profile_uuids
    )

    client = client_factory() if client_factory is not None else GoWaveClient.management(state_path, DEFAULT_PANEL_URL)
    live_users = _verified_users_snapshot(client)
    _assert_isolated_roles(live_users, cascades)
    affected = set(entry_uuids) | {c["exit_node"]["uuid"] for c in cascades.values() if c["entry_node"]["uuid"] in entry_uuids}
    _check_cascade_ownership(client, state, cascades, affected, live_users, client.list_hosts())
    rec_dir = Path(recovery_dir)
    snap_dir = rec_dir / f"cascade-reapply-{int(time.time())}-{os.getpid()}"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_dir.chmod(0o700)
    before_panel = _capture_panel_before(client, profile_uuids)
    _write_private_json(state, snap_dir / "state.json.before")
    _write_private_json(before_panel, snap_dir / "panel.before.json")

    first = cascades[target_ids[0]]
    j_base = {
        "op": "cascade_reapply",
        "state": "CASCADE_REAPPLY_PREPARED",
        "timestamp": _utc_now(),
        "snapshot_dir": str(snap_dir),
        "cascade_id": target_ids[0],
        "entry_node_uuid": first["entry_node"]["uuid"],
        "exit_node_uuid": first["exit_node"]["uuid"],
    }
    write_journal_atomically(str(journal_path), j_base)

    try:
        j_base["state"] = "CASCADE_REAPPLY_APPLYING"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)

        next_state = copy.deepcopy(state)
        next_cascades = copy.deepcopy(cascades)
        next_state["cascades"] = next_cascades
        live_hosts = client.list_hosts()
        exit_inb_cache: dict[str, dict] = {}
        entry_meta_cache: dict[str, dict] = {}

        for e_uuid in entry_uuids:
            entry_cas = [(cid, cdata) for cid, cdata in next_cascades.items() if cdata["entry_node"]["uuid"] == e_uuid]
            entry_prof_uuid = entry_cas[0][1]["entry_node"]["profile_uuid"]
            entry_name = entry_cas[0][1]["entry_node"]["name"]
            entry_prof = client.get_config_profile(entry_prof_uuid)
            entry_inbounds = client.list_profile_inbounds(entry_prof_uuid)
            entry_meta = resolve_node_in_state(next_state, e_uuid)
            entry_meta_cache[e_uuid] = entry_meta
            sr_policy = get_node_server_routing(next_state, e_uuid) or normalize_server_routing_policy({"preset": "off"})
            geo_cron = check_entry_standard_policy_ready(
                entry_prof["config"],
                sr_policy,
                entry_name=entry_name,
                local_geodata_dir=local_geodata_dir if entry_meta["is_local"] else None,
            )

            trunk_vless_uuids = {}
            for cid, cdata in entry_cas:
                x_prof_uuid = cdata["exit_node"]["profile_uuid"]
                if x_prof_uuid not in exit_inb_cache:
                    exit_inb_cache[x_prof_uuid] = resolve_exit_reality_inbound(client.list_profile_inbounds(x_prof_uuid))
                ex_inb = exit_inb_cache[x_prof_uuid]
                raw_inb = ex_inb.get("rawInbound") if isinstance(ex_inb.get("rawInbound"), dict) else ex_inb
                real_set = ((raw_inb.get("streamSettings") or {}).get("realitySettings") or {})
                x_meta = resolve_node_in_state(next_state, cdata["exit_node"]["uuid"])
                cdata["trunk"]["exit_dial_address"] = resolve_exit_dial_address(x_meta)
                if real_set.get("serverNames"):
                    cdata["trunk"]["exit_reality_sni"] = str(real_set["serverNames"][0])
                pub = (real_set.get("settings") or {}).get("publicKey")
                if pub:
                    cdata["trunk"]["exit_reality_public_key"] = str(pub)
                if real_set.get("shortIds"):
                    cdata["trunk"]["exit_reality_short_id"] = str(real_set["shortIds"][0])

                trunk_vless_uuids[cid] = lookup_trunk_service_vless_uuid(client, cdata["trunk"]["service_user_name"])
                cdata["profile_compiled_at"] = _utc_now()
                if cdata.get("access_mode") != "shared":
                    cdata["compiled_member_ids"] = _verified_member_ids(live_users, cdata["client_squad_uuid"])

            compiled_cfg = compile_entry_cascade_profile(
                entry_prof["config"],
                e_uuid,
                sr_policy,
                next_state,
                live_users,
                live_hosts,
                trunk_vless_uuids,
                entry_inbounds=entry_inbounds,
            )
            record_cascade_routing(next_state, e_uuid, compiled_cfg)
            client.patch_config_profile(
                entry_prof_uuid,
                entry_prof["name"],
                compiled_cfg,
                before=before_panel["profiles"][entry_prof_uuid],
            )

        next_state["cascades"] = next_cascades

        for x_uuid in retired_exit_uuids:
            x_cas = next(cdata for cdata in next_cascades.values() if cdata["exit_node"]["uuid"] == x_uuid)
            x_prof_uuid = x_cas["exit_node"]["profile_uuid"]
            x_prof = client.get_config_profile(x_prof_uuid)
            x_inbounds = exit_inb_cache.get(x_prof_uuid) or client.list_profile_inbounds(x_prof_uuid)
            x_sr_policy = get_node_server_routing(next_state, x_uuid) or normalize_server_routing_policy({"preset": "off"})
            compiled_x_cfg = compile_entry_cascade_profile(
                x_prof["config"],
                x_uuid,
                x_sr_policy,
                next_state,
                live_users,
                live_hosts,
                {},
                entry_inbounds=x_inbounds,
            )
            client.patch_config_profile(
                x_prof_uuid,
                x_prof["name"],
                compiled_x_cfg,
                before=before_panel["profiles"][x_prof_uuid],
            )

        j_base["state"] = "CASCADE_REAPPLY_VERIFYING"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)

        for e_uuid in entry_uuids:
            entry_cas = [(cid, cdata) for cid, cdata in next_cascades.items() if cdata["entry_node"]["uuid"] == e_uuid]
            entry_prof_uuid = entry_cas[0][1]["entry_node"]["profile_uuid"]
            t_tags = [f"cascade-trunk-{cid}" for cid, _ in entry_cas]
            u_names = [cdata["trunk"]["service_user_name"] for _, cdata in entry_cas]
            for _, cdata in entry_cas:
                if convergence_checker is not None:
                    convergence_checker(client, e_uuid, cdata["exit_node"]["uuid"], entry_prof_uuid, t_tags, u_names)
                else:
                    _default_convergence_check(client, e_uuid, cdata["exit_node"]["uuid"], entry_prof_uuid, t_tags, u_names, expect_protected=True)

        atomic_write_state(next_state, state_path=str(state_path))
        j_base["state"] = "CASCADE_REAPPLY_COMMITTED"
        j_base["timestamp"] = _utc_now()
        write_journal_atomically(str(journal_path), j_base)
        prune_snapshots(str(rec_dir), journal_path=str(journal_path))
        return {"reapplied": target_ids}
    except Exception as exc:
        api_ok = _restore_transaction_tx_entities(client, before_panel, profiles_touched=profile_uuids)
        state_ok = True
        try:
            atomic_write_state(state, state_path=str(state_path))
        except Exception:
            state_ok = False
        record_rollback_sides(
            str(journal_path),
            None,
            "ROLLED_BACK" if api_ok else "INCOMPLETE",
            state_status="ROLLED_BACK" if state_ok else "INCOMPLETE",
        )
        raise CascadeCliRuntimeError(f"Cascade reapply failed and was rolled back: {exc}") from exc


def execute_cascade_status(
    opts: dict,
    *,
    state_path: Path | str = DEFAULT_STATE_PATH,
    credentials_path: Path | str = DEFAULT_CREDENTIALS_PATH,
    client_factory=None,
) -> dict:
    """Read-only Cascade status inspection including Entry shared policy and UI membership drift detection."""
    state = load_state_strict(state_path)
    cascades = get_cascades_map(state) if "cascades" in state else {}
    retired = get_cascade_retired_routes_map(state) if "cascadeRetiredRoutes" in state else {}

    target_id = str(opts.get("cascade_id") or "").strip()
    if target_id and target_id not in cascades:
        raise CascadeCliRuntimeError(f"Cascade {target_id!r} was not found in state.json")

    live_users = None
    live_error = ""
    if cascades:
        try:
            client = client_factory() if client_factory is not None else GoWaveClient.management(state_path, DEFAULT_PANEL_URL)
            live_users = _verified_users_snapshot(client)
            _assert_isolated_roles(live_users, cascades)
        except Exception as exc:
            live_users = None
            live_error = str(exc)

    rows = []
    for cid, cdata in sorted(cascades.items()):
        if target_id and cid != target_id:
            continue
        e_uuid = cdata["entry_node"]["uuid"]
        sr = get_node_server_routing(state, e_uuid) or {"preset": "off"}
        compiled_ids = list(cdata.get("compiled_member_ids") or [])
        compiled_at = str(cdata.get("profile_compiled_at") or "")
        drift = None
        access_mode = cdata.get("access_mode", "protected")
        if access_mode == "shared":
            subscription_members = (len(_verified_member_ids(live_users, cdata["client_squad_uuid"]))
                                    if live_users is not None else None)
        elif live_users is not None:
            current_ids = _verified_member_ids(live_users, cdata["client_squad_uuid"])
            added = sorted(set(current_ids) - set(compiled_ids), key=int)
            removed = sorted(set(compiled_ids) - set(current_ids), key=int)
            in_sync = (not added and not removed)
            access_absent = in_sync and not current_ids
            if not in_sync:
                hint = f"Run `gowave-auto.sh cascade reapply {cid}` to apply Panel membership changes"
            elif access_absent:
                hint = (
                    f"No active client holds Cascade access; assign the client squad of {cid!r} "
                    "to the intended user in Panel, then run `gowave-auto.sh cascade reapply "
                    f"{cid}`"
                )
            else:
                hint = ""
            drift = {
                "known": True,
                "in_sync": in_sync,
                "access_absent": access_absent,
                "live_member_ids": current_ids,
                "pending_added_members": added,
                "pending_removed_members": removed,
                "action_hint": hint,
            }
        elif not live_error:
            live_error = "Panel membership could not be confirmed"
        rows.append({
            "id": cid,
            "entry": f"{cdata['entry_node']['name']} ({e_uuid})",
            "exit": f"{cdata['exit_node']['name']} ({cdata['exit_node']['uuid']})",
            "composition": cdata["composition"],
            "direct_entry": cdata["direct_entry"],
            "direct_exit": cdata["direct_exit"],
            "vless_route_id": cdata["vless_route_id"],
            "shared_server_routing_preset": sr.get("preset", "off"),
            "profile_compiled_at": compiled_at,
            "access_mode": access_mode,
            **({"subscription_members": subscription_members} if access_mode == "shared"
               else {"compiled_member_ids": compiled_ids}),
            "membership_sync": drift,
        })

    return {
        "cascades": rows,
        "retired_routes": retired,
        "panel_check_error": live_error,
    }


def _state_trunk_squad_uuids(state: dict) -> set[str]:
    trunk_uuids: set[str] = set()
    for cdata in (state.get("cascades") or {}).values():
        if not isinstance(cdata, dict):
            continue
        trunk = cdata.get("trunk")
        if isinstance(trunk, dict):
            value = str(trunk.get("service_squad_uuid") or "").strip()
            if value:
                trunk_uuids.add(value)
    return trunk_uuids


def execute_menu_targets(
    *,
    state_path: Path | str = DEFAULT_STATE_PATH,
    credentials_path: Path | str = DEFAULT_CREDENTIALS_PATH,
    client_factory=None,
) -> dict:
    """Read-only Panel targets for the interactive Cascade menu."""
    state = load_state_strict(state_path)
    try:
        client = client_factory() if client_factory is not None else GoWaveClient.management(state_path, DEFAULT_PANEL_URL)
        trunk_uuids = _state_trunk_squad_uuids(state)
        squads = []
        for squad in client.list_internal_squads():
            if not isinstance(squad, dict):
                continue
            uuid_value = str(squad.get("uuid") or "").strip()
            name = str(squad.get("name") or "").strip()
            if not uuid_value or not name:
                continue
            if uuid_value in trunk_uuids or is_trunk_service_squad_name(name):
                continue
            squads.append({"uuid": uuid_value, "name": name})
    except GoWaveAPIError as exc:
        raise CascadeCliRuntimeError(f"Panel API request failed: {exc}") from exc
    squads.sort(key=lambda item: (item["name"].casefold(), item["uuid"]))

    default_user_id = None
    default_user_error = None
    recorded = state.get("defaultUserId")
    try:
        if recorded is not None:
            if type(recorded) is not int or recorded <= 0:
                default_user_error = "state.json defaultUserId is not a positive Panel user ID"
            else:
                user = client.get_user_by_username("default-user")
                if not isinstance(user, dict):
                    default_user_error = "Panel has no default-user account"
                elif user.get("status") != "ACTIVE":
                    default_user_error = "Panel default-user account is not active"
                elif type(user.get("id")) is not int or user.get("id") != recorded:
                    default_user_error = "state.json defaultUserId does not match the active default-user"
                elif not isinstance(user.get("shortUuid"), str) or not user["shortUuid"].strip():
                    default_user_error = "active default-user has no shortUuid"
                else:
                    default_user_id = recorded
        else:
            users = client.list_users()
            active_defaults = [
                user for user in users
                if isinstance(user, dict)
                and user.get("username") == "default-user"
                and user.get("status") == "ACTIVE"
            ]
            if not active_defaults:
                default_user_error = "Panel has no active default-user"
            elif len(active_defaults) > 1:
                default_user_error = "Panel exposes more than one active default-user"
            else:
                candidate = active_defaults[0]
                candidate_id = candidate.get("id")
                if type(candidate_id) is not int or candidate_id <= 0:
                    default_user_error = "active default-user has no valid numeric Panel id"
                elif not isinstance(candidate.get("shortUuid"), str) or not candidate["shortUuid"].strip():
                    default_user_error = "active default-user has no shortUuid"
                else:
                    default_user_id = candidate_id
    except (GoWaveAPIError, MembershipUnknown) as exc:
        default_user_error = f"Panel user lookup failed: {exc}"
    return {
        "defaultUserId": default_user_id,
        "defaultUserError": default_user_error,
        "squads": squads,
    }


def _dedup_preserve_order(items):
    return list(dict.fromkeys(items))


def _format_status_text(report: dict) -> str:
    rows = report.get("cascades") or []
    if not rows:
        retired = report.get("retired_routes") or {}
        if retired:
            return f"Active Cascades: 0 (retired route protection active on {len(retired)} Entry node(s))"
        return "Active Cascades: 0"
    lines = [f"Active Cascades ({len(rows)}):"]
    for row in rows:
        sync = row.get("membership_sync")
        sync_label = "unknown (Panel membership not confirmed)"
        if row["access_mode"] == "shared":
            count = row["subscription_members"]
            sync_label = (f"subscription group: {count if count is not None else 'unknown'}; "
                          "all Entry clients can use all routes, including hidden ones; delivery not tested")
        elif isinstance(sync, dict):
            if not sync.get("known", True):
                sync_label = "unknown (Panel membership not confirmed)"
            elif sync["in_sync"]:
                sync_label = (
                    f"no-access -> {sync['action_hint']}" if sync.get("access_absent") else "in-sync"
                )
            else:
                sync_label = (
                    f"DRIFT (+{sync['pending_added_members']} -{sync['pending_removed_members']}) -> "
                    f"{sync['action_hint']}"
                )
        lines.append(
            f"  - {row['id']}: {row['entry']} -> {row['exit']} "
            f"[{row['composition']}, route={row['vless_route_id']}, entry-policy={row['shared_server_routing_preset']}, "
            f"mode={row['access_mode']}, compiled={row['profile_compiled_at'] or 'unrecorded'}, members={sync_label}]"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        print("Usage: python3 -m modules.cascade_cli {parse|status|add|remove|reapply|guard-node-remove|guard-repeat} ...", file=sys.stderr)
        return 2
    mode = raw_argv[0]
    rest = raw_argv[1:]

    try:
        if mode == "parse":
            opts = parse_cascade_args(rest)
            print(json.dumps(opts))
            return 0
        if mode == "menu-targets":
            parser = argparse.ArgumentParser(prog="cascade_cli menu-targets")
            parser.add_argument("--state", default=str(DEFAULT_STATE_PATH))
            parser.add_argument("--credentials", default=str(DEFAULT_CREDENTIALS_PATH))
            ns = parser.parse_args(rest)
            print(json.dumps(execute_menu_targets(state_path=ns.state, credentials_path=ns.credentials)))
            return 0
        if mode == "guard-node-remove":
            p = argparse.ArgumentParser(prog="cascade_cli guard-node-remove")
            p.add_argument("--state", default=str(DEFAULT_STATE_PATH))
            p.add_argument("ip", nargs="?", default="")
            p.add_argument("node_domain", nargs="?", default="")
            p.add_argument("reality_domain", nargs="?", default="")
            ns = p.parse_args(rest)
            deps = check_node_cascade_dependencies(ns.state, ns.ip, ns.node_domain, ns.reality_domain)
            if deps:
                cmds = ", ".join(f"gowave-auto.sh cascade remove {cid}" for cid in deps)
                print(
                    f"Error: node is actively used by Cascade(s) {', '.join(deps)}. Remove dependent Cascades first: {cmds}",
                    file=sys.stderr,
                )
                return 1
            return 0
        if mode == "guard-repeat":
            p = argparse.ArgumentParser(prog="cascade_cli guard-repeat")
            p.add_argument("--state", default=str(DEFAULT_STATE_PATH))
            p.add_argument("--op", required=True, choices=["install", "node_add"])
            p.add_argument("--name", default="")
            p.add_argument("--ip", default="")
            p.add_argument("--domain", default="")
            p.add_argument("--reality-domain", default="")
            ns = p.parse_args(rest)
            check_repeat_provisioning_guard(
                ns.state,
                ns.op,
                target_name=ns.name,
                target_ip=ns.ip,
                target_domain=ns.domain,
                target_reality_domain=ns.reality_domain,
            )
            return 0
        if mode in ("status", "add", "remove", "reapply"):
            opts = parse_cascade_args([mode, *rest])
            if mode == "status":
                rep = execute_cascade_status(opts)
                if opts["json"]:
                    print(json.dumps(rep, indent=2))
                else:
                    print(_format_status_text(rep))
                return 0
            if mode == "add":
                res = execute_cascade_add(opts)
                print(f"Cascade '{res['id']}' added ({res['entry_node']['name']} -> {res['exit_node']['name']}, route={res['vless_route_id']}).")
                return 0
            if mode == "remove":
                res = execute_cascade_remove(opts)
                print(f"Cascade '{res['removed']}' removed (retired route={res['retired_route_id']}).")
                return 0
            if mode == "reapply":
                res = execute_cascade_reapply(opts)
                print(f"Cascade reapply complete: {', '.join(res['reapplied']) or 'none'}.")
                return 0
        raise CascadeCliUsageError(f"Unknown helper mode {mode!r}")
    except CascadeCliUsageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (CascadeCliRuntimeError, ServerRoutingRuntimeError, CascadeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
