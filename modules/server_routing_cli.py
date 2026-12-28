#!/usr/bin/env python3
"""CLI parser, state/status inspector, and transactional orchestration helpers for `routing`."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from modules.api_client import (
    ADS_BLOCK_DOMAIN_RULE,
    GoWaveAPIError,
    GoWaveClient,
    atomic_write_state,
    build_server_routing_state_entry,
    get_node_server_routing,
    get_server_routing_map,
    load_server_routing_rules_file,
    normalize_server_routing_policy,
    rollback_server_routing,
    server_routing_ads_status,
    server_routing_is_active,
    set_node_server_routing,
    validate_server_routing_preset,
)
from modules.geodata_refresh import DEFAULT_ASSETS_DIR, DEFAULT_RUNTIME_DIR, DEFAULT_STATE_DIR, read_local_status, read_node_internal_config
from modules.recovery import is_journal_incomplete, load_journal_file, prune_snapshots, validate_journal, write_journal_atomically
from modules.server_routing_runtime import check_profile_shared_with_other_nodes, migrate_managed_profile_to_standard

_SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
_SAFE_TX_PART_RE = re.compile(r"[^A-Za-z0-9._-]+")


class RoutingCliUsageError(ValueError):
    """Raised on invalid CLI flags, missing parameters, or invalid `--rules-file` (exit 2)."""


class RoutingCliRuntimeError(RuntimeError):
    """Raised on unreadable state/journal, ambiguous/missing node, or apply failure (exit 1)."""


def _require_option_value(argv: list[str], idx: int, flag: str) -> str:
    if idx + 1 >= len(argv):
        raise RoutingCliUsageError(f"Option {flag} requires a value")
    return argv[idx + 1]


def parse_routing_args(argv: list[str]) -> dict:
    """Parse and strictly validate `gowave-auto.sh routing ...` arguments before root/lock checks."""
    if not argv:
        raise RoutingCliUsageError(
            "Usage: gowave-auto.sh routing {status|set|disable} <node> [options]"
        )
    subcmd = argv[0]
    if subcmd not in ("status", "set", "disable"):
        raise RoutingCliUsageError(
            f"Unknown routing subcommand {subcmd!r}. Expected status, set, or disable"
        )

    rest = argv[1:]
    preset: str | None = None
    rules_file: str | None = None
    ssh_user = "root"
    ssh_port = 22
    ssh_key: str | None = None
    yes = False
    as_json = False
    positionals: list[str] = []

    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--json":
            if subcmd != "status":
                raise RoutingCliUsageError(f"--json is only supported on 'routing status', not {subcmd!r}")
            as_json = True
            i += 1
        elif tok in ("--yes", "-y"):
            if subcmd == "status":
                raise RoutingCliUsageError(f"{tok} is not supported on 'routing status'")
            yes = True
            i += 1
        elif tok == "--preset" or tok.startswith("--preset="):
            if subcmd != "set":
                raise RoutingCliUsageError(f"--preset is only supported on 'routing set', not {subcmd!r}")
            val = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--preset")
            try:
                preset = validate_server_routing_preset(val)
            except (GoWaveAPIError, ValueError) as exc:
                raise RoutingCliUsageError(str(exc)) from exc
            i += 1 if "=" in tok else 2
        elif tok == "--rules-file" or tok.startswith("--rules-file="):
            if subcmd != "set":
                raise RoutingCliUsageError(f"--rules-file is only supported on 'routing set', not {subcmd!r}")
            rules_file = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--rules-file")
            if not rules_file.strip():
                raise RoutingCliUsageError("--rules-file path must not be empty")
            i += 1 if "=" in tok else 2
        elif tok == "--ssh-user" or tok.startswith("--ssh-user="):
            if subcmd == "status":
                raise RoutingCliUsageError("--ssh-user is not supported on 'routing status'")
            ssh_user = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--ssh-user")
            if not ssh_user or ssh_user.startswith("-") or not _SSH_USER_RE.fullmatch(ssh_user):
                raise RoutingCliUsageError(f"Invalid --ssh-user value: {ssh_user!r}")
            i += 1 if "=" in tok else 2
        elif tok == "--ssh-port" or tok.startswith("--ssh-port="):
            if subcmd == "status":
                raise RoutingCliUsageError("--ssh-port is not supported on 'routing status'")
            port_str = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--ssh-port")
            if not port_str.isdigit() or not 1 <= int(port_str) <= 65535:
                raise RoutingCliUsageError(f"Invalid --ssh-port value (must be 1..65535): {port_str!r}")
            ssh_port = int(port_str)
            i += 1 if "=" in tok else 2
        elif tok == "--ssh-key" or tok.startswith("--ssh-key="):
            if subcmd == "status":
                raise RoutingCliUsageError("--ssh-key is not supported on 'routing status'")
            ssh_key = tok.split("=", 1)[1] if "=" in tok else _require_option_value(rest, i, "--ssh-key")
            if not ssh_key or ssh_key.startswith("-"):
                raise RoutingCliUsageError(f"Invalid --ssh-key value: {ssh_key!r}")
            i += 1 if "=" in tok else 2
        elif tok.startswith("-"):
            raise RoutingCliUsageError(f"Unknown or misplaced option: {tok}")
        else:
            positionals.append(tok)
            i += 1

    if len(positionals) != 1 or not positionals[0].strip():
        raise RoutingCliUsageError(f"routing {subcmd} requires exactly one <node> UUID or unique name")

    if subcmd == "set":
        if preset is None:
            raise RoutingCliUsageError("routing set requires --preset {off|RU|CN|IR}")
        if rules_file is not None:
            try:
                load_server_routing_rules_file(rules_file, existing=None)
            except (GoWaveAPIError, ValueError) as exc:
                raise RoutingCliUsageError(str(exc)) from exc

    return {
        "subcommand": subcmd,
        "node": positionals[0],
        "preset": preset,
        "rules_file": rules_file,
        "ssh_user": ssh_user,
        "ssh_port": ssh_port,
        "ssh_key": ssh_key or "",
        "yes": yes,
        "json": as_json,
    }


def _read_regular_json_strict(path: Path) -> dict:
    if not os.path.lexists(path):
        raise RoutingCliRuntimeError(f"Required file does not exist: {path}")
    if os.path.islink(path):
        raise RoutingCliRuntimeError(f"Refusing symlinked file: {path}")
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except PermissionError as exc:
        raise RoutingCliRuntimeError(f"Permission denied reading {path}: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise RoutingCliRuntimeError(f"Cannot read JSON from {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise RoutingCliRuntimeError(f"JSON root in {path} must be an object")
    return data


def _read_journal_status(journal_path: Path) -> tuple[dict | None, str | None]:
    """Return `(journal_dict_or_None, unreadable_error_or_None)` without weakening 0600 permissions."""
    if not os.path.lexists(journal_path):
        return None, None
    if os.path.islink(journal_path):
        return None, f"Journal path is a symlink: {journal_path}"
    try:
        data = load_journal_file(str(journal_path))
        validate_journal(data)
        return data, None
    except PermissionError as exc:
        return None, f"Permission denied reading {journal_path}: {exc}"
    except Exception as exc:
        return None, f"Unreadable or invalid journal at {journal_path}: {exc}"


def resolve_node_in_state(state_data: dict, selector: str) -> dict:
    """Resolve `<node>` by exact UUID or exact unique name (including spaces)."""
    nodes = state_data.get("nodes")
    if not isinstance(nodes, list):
        raise RoutingCliRuntimeError("state.json nodes array is missing or invalid")
    local_node_uuid = str(state_data.get("localNodeUuid") or "")
    local_profile_uuid = str(state_data.get("profileUuid") or "")

    normalized_nodes = []
    for raw in nodes:
        if not isinstance(raw, dict):
            continue
        address = str(raw.get("address") or "")
        is_local = address == "127.0.0.1" or (
            bool(local_node_uuid) and str(raw.get("uuid") or "") == local_node_uuid
        )
        uid = str(raw.get("uuid") or (local_node_uuid if is_local else ""))
        puid = str(raw.get("profileUuid") or (local_profile_uuid if is_local else ""))
        normalized_nodes.append(
            {
                "uuid": uid,
                "name": str(raw.get("name") or ""),
                "address": address,
                "port": int(raw.get("port") or 3002),
                "profileUuid": puid,
                "isLocal": is_local,
            }
        )

    uuid_matches = [n for n in normalized_nodes if n["uuid"] and n["uuid"] == selector]
    if len(uuid_matches) == 1:
        return uuid_matches[0]

    name_matches = [n for n in normalized_nodes if n["name"] == selector]
    if len(name_matches) == 1:
        return name_matches[0]
    if len(name_matches) > 1:
        raise RoutingCliRuntimeError(
            f"Node name {selector!r} is ambiguous ({len(name_matches)} matches); specify node UUID instead"
        )
    raise RoutingCliRuntimeError(f"Node {selector!r} was not found in state.json")


def _build_node_status(
    state_path: Path,
    journal_path: Path,
    selector: str,
    *,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
    runtime_dir: Path = DEFAULT_RUNTIME_DIR,
    geodata_state_dir: Path = DEFAULT_STATE_DIR,
) -> dict:
    state_data = _read_regular_json_strict(state_path)
    journal_data, journal_err = _read_journal_status(journal_path)
    if journal_err is not None:
        raise RoutingCliRuntimeError(journal_err)
    try:
        get_server_routing_map(state_data)
    except GoWaveAPIError as exc:
        raise RoutingCliRuntimeError(f"Invalid serverRouting in {state_path}: {exc}") from exc

    node = resolve_node_in_state(state_data, selector)
    raw_map = state_data.get("serverRouting") if isinstance(state_data.get("serverRouting"), dict) else {}
    stored_entry = raw_map.get(node["uuid"]) if isinstance(raw_map, dict) else None
    policy = get_node_server_routing(state_data, node["uuid"]) or normalize_server_routing_policy({"preset": "off"})
    active = server_routing_is_active(policy)

    geodata_info = {
        "scope": "stored",
        "source": (stored_entry or {}).get("geodataSource") or "",
        "release": (stored_entry or {}).get("geodataRelease") or "",
        "publishedAt": (stored_entry or {}).get("geodataPublishedAt") or "",
        "geositeSha256": (stored_entry or {}).get("geositeSha256") or "",
        "geoipSha256": (stored_entry or {}).get("geoipSha256") or "",
        "providers": {},
        "pendingRollback": False,
    }
    ads_info: dict = {
        "enabled": None,
        "legacy": None,
        "rule": ADS_BLOCK_DOMAIN_RULE,
        "status": "stored-unknown",
    }

    if node["isLocal"]:
        try:
            local_stat = read_local_status(assets_dir=assets_dir, state_dir=geodata_state_dir)
            manifest = local_stat.get("manifest")
            if isinstance(manifest, dict):
                providers = {}
                if isinstance(manifest.get("geoip"), dict) or isinstance(manifest.get("geosite"), dict):
                    for pkey in ("geoip", "geosite"):
                        pentry = manifest.get(pkey) if isinstance(manifest.get(pkey), dict) else {}
                        providers[pkey] = {
                            "source": pentry.get("source") or "",
                            "release": pentry.get("release"),
                            "sha256": pentry.get("sha256") or "",
                        }
                else:
                    for pkey, sha_key in (("geoip", "geoipSha256"), ("geosite", "geositeSha256")):
                        providers[pkey] = {
                            "source": manifest.get("source") or "",
                            "release": manifest.get("release") or "",
                            "sha256": manifest.get(sha_key) or "",
                        }
                geodata_info = {
                    "scope": "live",
                    "source": manifest.get("source") or "",
                    "release": manifest.get("release") or "",
                    "publishedAt": manifest.get("publishedAt") or "",
                    "geositeSha256": manifest.get("geositeSha256") or "",
                    "geoipSha256": manifest.get("geoipSha256") or "",
                    "providers": providers,
                    "pendingRollback": bool(local_stat.get("pendingRollback")),
                }
        except Exception as exc:
            geodata_info["localStatusError"] = str(exc)
            geodata_info["providersError"] = str(exc)

        try:
            live_cfg = read_node_internal_config(runtime_dir)
            ads_state = server_routing_ads_status(live_cfg)
            is_enabled = ads_state == "enabled"
            ads_info = {
                "enabled": is_enabled,
                "legacy": not is_enabled,
                "rule": ADS_BLOCK_DOMAIN_RULE,
                "status": ads_state,
            }
        except Exception:
            if geodata_info.get("release"):
                ads_info["status"] = "managed (live node readback requires root)"

    pending_op = None
    if isinstance(journal_data, dict):
        inc, _, _ = is_journal_incomplete(journal_path)
        if inc and (
            journal_data.get("node_uuid") in (None, node["uuid"])
            or journal_data.get("op") == "server_routing"
        ):
            pending_op = {
                "op": journal_data.get("op"),
                "state": journal_data.get("state"),
                "rollbackSides": journal_data.get("rollback_sides"),
            }

    return {
        "status": "ok",
        "node": node,
        "policy": {
            "version": 1,
            "active": active,
            "preset": policy["preset"],
            "directDomains": list(policy["directDomains"]),
            "directIps": list(policy["directIps"]),
            "blockDomains": list(policy["blockDomains"]),
            "blockIps": list(policy["blockIps"]),
        },
        "adsBlock": ads_info,
        "geodata": geodata_info,
        "pendingOperation": pending_op,
        "cascadeNotice": (
            "No Cascade configured; permitted traffic exits locally from this Node "
            "(policy is saved for future Cascades)."
        ),
    }


def cmd_status_summary(state_path: Path, journal_path: Path) -> int:
    """Render concise server routing section for `gowave-auto.sh status` without masking unreadable state."""
    try:
        state_data = _read_regular_json_strict(state_path)
    except RoutingCliRuntimeError as exc:
        print(f"Server Routing      : unreadable without root ({exc})")
        return 0

    journal_data, journal_err = _read_journal_status(journal_path)
    if journal_err is not None:
        print(f"Pending Journal     : unreadable without root ({journal_err})")
    elif isinstance(journal_data, dict):
        inc, _, reason = is_journal_incomplete(journal_path)
        if inc:
            sides = journal_data.get("rollback_sides")
            sides_txt = f" rollback_sides={json.dumps(sides)}" if sides else ""
            print(f"Pending Journal     : {reason}{sides_txt}")

    try:
        sr_map = get_server_routing_map(state_data)
    except GoWaveAPIError as exc:
        print(f"Server Routing      : invalid state schema ({exc})")
        return 0

    if not sr_map:
        print("Server Routing      : no custom node policies configured (default standard profile)")
        return 0

    by_uuid = {}
    for n in state_data.get("nodes") or []:
        if isinstance(n, dict) and n.get("uuid"):
            by_uuid[str(n["uuid"])] = str(n.get("name") or n["uuid"])
    for uid, entry in sr_map.items():
        label = by_uuid.get(uid, uid)
        rel = entry.get("geodataRelease") or "unrecorded"
        print(
            f"Node {label} ({uid}): preset={entry['preset']} "
            f"directD={len(entry['directDomains'])} directIP={len(entry['directIps'])} "
            f"blockD={len(entry['blockDomains'])} blockIP={len(entry['blockIps'])} "
            f"geodata={rel} (stored)"
        )
    return 0


def cmd_routing_status(
    args: dict,
    *,
    state_path: Path,
    journal_path: Path,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
    runtime_dir: Path = DEFAULT_RUNTIME_DIR,
    geodata_state_dir: Path = DEFAULT_STATE_DIR,
) -> int:
    try:
        payload = _build_node_status(
            state_path,
            journal_path,
            args["node"],
            assets_dir=assets_dir,
            runtime_dir=runtime_dir,
            geodata_state_dir=geodata_state_dir,
        )
    except RoutingCliRuntimeError as exc:
        if args["json"]:
            print(json.dumps({"status": "unreadable", "nodeQuery": args["node"], "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args["json"]:
        print(json.dumps(payload, indent=2))
        return 0

    node = payload["node"]
    pol = payload["policy"]
    geo = payload["geodata"]
    ads = payload["adsBlock"]
    placement = "local (All-in-One)" if node["isLocal"] else f"remote ({node['address']}:{node['port']})"
    print(f"Node:             {node['name']} ({node['uuid']})")
    print(f"Placement:        {placement}")
    print(f"Profile UUID:     {node['profileUuid']}")
    print(f"Preset:           {pol['preset']} (active={pol['active']})")
    print(f"Ads Block:        {ads['status']} [{ads['rule']}]")
    print(f"directDomains:    {len(pol['directDomains'])} {pol['directDomains']}")
    print(f"directIps:        {len(pol['directIps'])} {pol['directIps']}")
    print(f"blockDomains:     {len(pol['blockDomains'])} {pol['blockDomains']}")
    print(f"blockIps:         {len(pol['blockIps'])} {pol['blockIps']}")
    print(
        f"Geodata ({geo['scope']}): source={geo['source'] or 'unknown'} release={geo['release'] or 'unrecorded'} "
        f"publishedAt={geo['publishedAt'] or 'unknown'} pendingRollback={geo['pendingRollback']}"
    )
    if geo.get("geositeSha256") or geo.get("geoipSha256"):
        print(f"Geodata SHA-256:  geosite={geo['geositeSha256']} geoip={geo['geoipSha256']}")
    providers = geo.get("providers") if isinstance(geo.get("providers"), dict) else {}
    for pkey in ("geoip", "geosite"):
        pentry = providers.get(pkey) if isinstance(providers.get(pkey), dict) else None
        if pentry is not None:
            print(
                f"Geodata {pkey}:     source={pentry.get('source') or 'unknown'} "
                f"release={pentry.get('release') or 'unknown'} sha256={pentry.get('sha256') or 'missing'}"
            )
    if geo.get("providersError"):
        print(f"Geodata providers: unreadable ({geo['providersError']})")
    if payload["pendingOperation"]:
        print(f"Pending Journal:  {json.dumps(payload['pendingOperation'])}")
    print(f"Note:             {payload['cascadeNotice']}")
    return 0


def _read_existing_local_manifest(assets_dir: Path) -> dict:
    try:
        local_stat = read_local_status(assets_dir=assets_dir)
        manifest = local_stat.get("manifest")
        if isinstance(manifest, dict):
            return {
                "geodata_source": str(manifest.get("source") or "Loyalsoldier/v2ray-rules-dat"),
                "geodata_release": str(manifest.get("release") or ""),
                "geodata_published_at": str(manifest.get("publishedAt") or ""),
                "geosite_sha256": str(manifest.get("geositeSha256") or ""),
                "geoip_sha256": str(manifest.get("geoipSha256") or ""),
            }
    except Exception:
        pass
    return {}


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        print("Error: missing internal command", file=sys.stderr)
        return 2
    mode = raw_argv[0]
    rest = raw_argv[1:]

    if mode == "parse-args":
        try:
            parsed = parse_routing_args(rest)
        except RoutingCliUsageError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(parsed))
        return 0

    if mode == "status-summary":
        if len(rest) < 2:
            return 2
        return cmd_status_summary(Path(rest[0]), Path(rest[1]))

    if mode == "status":
        state_path = Path(rest[0])
        journal_path = Path(rest[1])
        assets_dir = Path(rest[2])
        runtime_dir = Path(rest[3])
        geodata_state_dir = Path(rest[4])
        try:
            parsed = parse_routing_args(["status", *rest[5:]])
        except RoutingCliUsageError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        return cmd_routing_status(
            parsed,
            state_path=state_path,
            journal_path=journal_path,
            assets_dir=assets_dir,
            runtime_dir=runtime_dir,
            geodata_state_dir=geodata_state_dir,
        )

    if mode == "resolve-node":
        state_path, selector = Path(rest[0]), rest[1]
        try:
            state_data = _read_regular_json_strict(state_path)
            node = resolve_node_in_state(state_data, selector)
            print(json.dumps(node))
            return 0
        except RoutingCliRuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    if mode == "prepare":
        (
            subcmd,
            state_path_s,
            journal_path_s,
            credentials_path_s,
            recovery_dir_s,
            workdir_s,
            node_selector,
            preset_arg,
            rules_file_s,
        ) = rest[:9]
        state_path = Path(state_path_s)
        journal_path = Path(journal_path_s)
        recovery_dir = Path(recovery_dir_s)
        workdir = Path(workdir_s)
        base_url = os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000")

        state_data = _read_regular_json_strict(state_path)
        get_server_routing_map(state_data)
        node = resolve_node_in_state(state_data, node_selector)
        node_uuid = node["uuid"]
        profile_uuid = node["profileUuid"]
        if not node_uuid or not profile_uuid:
            raise RoutingCliRuntimeError(f"Node {node['name']!r} lacks uuid or profileUuid")

        existing_policy = get_node_server_routing(state_data, node_uuid) or normalize_server_routing_policy({"preset": "off"})
        if subcmd == "disable":
            next_policy = normalize_server_routing_policy({"preset": "off"})
        else:
            merged_lists = {
                "directDomains": list(existing_policy["directDomains"]),
                "directIps": list(existing_policy["directIps"]),
                "blockDomains": list(existing_policy["blockDomains"]),
                "blockIps": list(existing_policy["blockIps"]),
            }
            if rules_file_s:
                merged_lists = load_server_routing_rules_file(rules_file_s, existing=merged_lists)
            next_policy = normalize_server_routing_policy({"preset": preset_arg, **merged_lists})

        client = GoWaveClient.management(state_path, base_url)
        check_profile_shared_with_other_nodes(client, profile_uuid, node_uuid)
        profile = client.get_config_profile(profile_uuid)
        has_entry_cascades = any(
            isinstance(c, dict) and (c.get("entry_node") or {}).get("uuid") == node_uuid
            for c in (state_data.get("cascades") or {}).values()
        )
        has_retired_routes = bool((state_data.get("cascadeRetiredRoutes") or {}).get(node_uuid))
        if has_entry_cascades or has_retired_routes:
            from modules.cascade import compile_entry_cascade_profile, lookup_trunk_service_vless_uuid

            from modules.cascade_cli import _assert_isolated_roles, _check_cascade_ownership, _verified_users_snapshot
            from modules.api_client import get_cascades_map

            entry_inbounds = client.list_profile_inbounds(profile_uuid)
            all_users = _verified_users_snapshot(client)
            all_hosts = client.list_hosts()
            cascades = get_cascades_map(state_data)
            _assert_isolated_roles(all_users, cascades)
            _check_cascade_ownership(client, state_data, cascades, {node_uuid}, all_users, all_hosts)
            trunk_vless_uuids = {
                cid: lookup_trunk_service_vless_uuid(client, cdata["trunk"]["service_user_name"])
                for cid, cdata in (state_data.get("cascades") or {}).items()
                if isinstance(cdata, dict) and (cdata.get("entry_node") or {}).get("uuid") == node_uuid
            }
            candidate = compile_entry_cascade_profile(
                profile["config"],
                node_uuid,
                next_policy,
                state_data,
                all_users,
                all_hosts,
                trunk_vless_uuids,
                entry_inbounds=entry_inbounds,
                include_ads_block=True,
            )
        else:
            from modules.server_dns import get_node_server_dns

            candidate = migrate_managed_profile_to_standard(
                profile["config"],
                policy_entry=next_policy,
                node_uuid=node_uuid,
                dns_entry=get_node_server_dns(state_data, node_uuid),
            )

        safe_node = _SAFE_TX_PART_RE.sub("_", node_uuid)[:24]
        tx_id = f"sr_{int(time.time())}_{os.getpid()}_{safe_node}"
        snap_dir = recovery_dir / f"server-routing-{tx_id}"
        recovery_dir.mkdir(parents=True, exist_ok=True)
        snap_dir.mkdir(parents=True, exist_ok=False)
        os.chmod(snap_dir, 0o700)

        (snap_dir / "before-profile.json").write_text(
            json.dumps({"uuid": profile_uuid, "name": profile["name"], "config": profile["config"]}),
            encoding="utf-8",
        )
        os.chmod(snap_dir / "before-profile.json", 0o600)
        (snap_dir / "before-state.json").write_text(json.dumps(state_data, indent=2), encoding="utf-8")
        os.chmod(snap_dir / "before-state.json", 0o600)

        (workdir / "candidate.json").write_text(json.dumps(candidate, indent=2), encoding="utf-8")
        (workdir / "next_policy.json").write_text(json.dumps(next_policy, indent=2), encoding="utf-8")
        (workdir / "meta.json").write_text(
            json.dumps(
                {
                    "transactionId": tx_id,
                    "snapshotDir": str(snap_dir),
                    "nodeUuid": node_uuid,
                    "nodeName": node["name"],
                    "address": node["address"],
                    "isLocal": bool(node["isLocal"]),
                    "profileUuid": profile_uuid,
                    "profileName": profile["name"],
                    "preset": next_policy["preset"],
                }
            ),
            encoding="utf-8",
        )

        write_journal_atomically(
            str(journal_path),
            {
                "transaction_id": tx_id,
                "op": "server_routing",
                "state": "SERVER_ROUTING_PREPARED",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "snapshot_dir": str(snap_dir),
                "node_uuid": node_uuid,
                "profile_uuid": profile_uuid,
                "is_local": bool(node["isLocal"]),
            },
        )
        return 0

    if mode == "set-journal-state":
        journal_path_s, new_state = rest[0], rest[1]
        data = load_journal_file(journal_path_s)
        data["state"] = new_state
        data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(journal_path_s, data)
        return 0

    if mode == "patch-profile":
        meta_path, candidate_path = Path(rest[0]), Path(rest[1])
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
        client = GoWaveClient.management(rest[2])
        client.patch_config_profile(meta["profileUuid"], meta["profileName"], candidate)
        return 0

    if mode == "commit":
        state_path_s, journal_path_s, meta_path_s, policy_path_s, assets_dir_s = rest[:5]
        meta = json.loads(Path(meta_path_s).read_text(encoding="utf-8"))
        next_policy = json.loads(Path(policy_path_s).read_text(encoding="utf-8"))
        state_data = _read_regular_json_strict(Path(state_path_s))
        existing_entry = (state_data.get("serverRouting") or {}).get(meta["nodeUuid"]) or {}
        geo_kwargs = {}
        if meta["isLocal"]:
            geo_kwargs = _read_existing_local_manifest(Path(assets_dir_s))
        elif isinstance(existing_entry, dict):
            geo_kwargs = {
                "geodata_source": str(existing_entry.get("geodataSource") or "Loyalsoldier/v2ray-rules-dat"),
                "geodata_release": str(existing_entry.get("geodataRelease") or ""),
                "geodata_published_at": str(existing_entry.get("geodataPublishedAt") or ""),
                "geosite_sha256": str(existing_entry.get("geositeSha256") or ""),
                "geoip_sha256": str(existing_entry.get("geoipSha256") or ""),
            }
        entry = build_server_routing_state_entry(next_policy, meta["profileUuid"], **geo_kwargs)
        set_node_server_routing(state_data, meta["nodeUuid"], entry)
        if state_data.get("cascades"):
            from modules.api_client import record_cascade_routing

            candidate = _read_regular_json_strict(Path(meta_path_s).with_name("candidate.json"))
            record_cascade_routing(state_data, meta["nodeUuid"], candidate)
        atomic_write_state(state_data, state_path_s)
        jdata = load_journal_file(journal_path_s)
        jdata["state"] = "SERVER_ROUTING_COMMITTED"
        jdata["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(journal_path_s, jdata)
        prune_snapshots(str(Path(journal_path_s).resolve().parent), journal_path=journal_path_s)
        return 0

    if mode == "abort-prepared":
        journal_path_s = rest[0]
        jdata = load_journal_file(journal_path_s)
        jdata["state"] = "SERVER_ROUTING_ROLLED_BACK"
        jdata["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(journal_path_s, jdata)
        return 0

    if mode == "rollback":
        journal_path_s, state_path_s, creds_path_s = rest[:3]
        node_auto_sh = rest[3] if len(rest) > 3 else ""
        ssh_host = rest[4] if len(rest) > 4 else ""
        ssh_port = rest[5] if len(rest) > 5 else "22"
        ssh_user = rest[6] if len(rest) > 6 else "root"
        known_hosts = rest[7] if len(rest) > 7 else "/root/.ssh/known_hosts"
        ssh_key = rest[8] if len(rest) > 8 else ""
        local_runtime_dir = Path(rest[9]) if len(rest) > 9 else DEFAULT_RUNTIME_DIR
        local_node_dir = rest[10] if len(rest) > 10 else str(DEFAULT_ASSETS_DIR)

        remote_verifier = None
        if node_auto_sh and ssh_host:
            def _verify_remote(expected_doc: dict) -> None:
                proc = subprocess.run(
                    ["bash", node_auto_sh, "remote_readback_config", ssh_host, str(ssh_port), ssh_user, "240"],
                    input=json.dumps(expected_doc),
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "SSH_KNOWN_HOSTS": known_hosts,
                        "GOWAVE_SSH_KEY": ssh_key,
                    },
                    check=False,
                )
                if proc.returncode != 0:
                    raise RoutingCliRuntimeError(proc.stderr.strip() or "remote readback verification failed")

            remote_verifier = _verify_remote

        from modules.server_routing_runtime import verify_runtime_readback_local
        ok = rollback_server_routing(
            journal_path_s,
            state_path_s,
            creds_path_s,
            base_url=os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000"),
            remote_verifier=remote_verifier,
            local_verifier=lambda doc: verify_runtime_readback_local(doc, runtime_dir=local_runtime_dir, rollback=True),
            local_node_dir=local_node_dir,
        )
        return 0 if ok else 1

    print(f"Error: unsupported internal mode {mode!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RoutingCliUsageError, GoWaveAPIError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2 if isinstance(exc, RoutingCliUsageError) else 1)
    except (RoutingCliRuntimeError, Exception) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)
