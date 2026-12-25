"""Fail-closed Cascade SQLite & state.json preflight for Format v1 Panel restore."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sqlite3

from modules.api_client import (
    GoWaveAPIError,
    get_cascade_retired_routes_map,
    get_cascades_map,
    validate_cascades_state,
    validate_compiled_protected_routing,
)


class CascadeBackupPreflightError(ValueError):
    """Raised when archived Panel SQLite and effective state.json fail Cascade preflight."""


_CASCADE_TRUNK_PREFIX = "cascade-trunk-"


def _parse_config_json(raw_cfg) -> dict:
    if isinstance(raw_cfg, dict):
        return raw_cfg
    if isinstance(raw_cfg, str):
        try:
            obj = json.loads(raw_cfg)
            if isinstance(obj, dict):
                return obj
        except ValueError as exc:
            raise CascadeBackupPreflightError(f"Malformed profile config JSON in archived DB: {exc}") from exc
    raise CascadeBackupPreflightError("Archived DB config_profiles row contains non-object JSON config")


def _route_spec_matches(spec, route_id: int) -> bool:
    if isinstance(spec, bool) or not isinstance(spec, str):
        return False
    for token in spec.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            if lo_s.strip().isdigit() and hi_s.strip().isdigit():
                lo, hi = int(lo_s.strip()), int(hi_s.strip())
                if lo <= route_id <= hi:
                    return True
        elif part.isdigit() and int(part) == route_id:
            return True
    return False


def _detect_db_cascade_artifacts(conn: sqlite3.Connection, tables: set[str]) -> bool:
    if "config_profiles" in tables:
        cp_cols = {row[1] for row in conn.execute("PRAGMA table_info(config_profiles);").fetchall()}
        if "config" in cp_cols:
            for (raw_cfg,) in conn.execute("SELECT config FROM config_profiles;").fetchall():
                try:
                    cfg = _parse_config_json(raw_cfg)
                except CascadeBackupPreflightError:
                    continue
                for ob in cfg.get("outbounds") or []:
                    if isinstance(ob, dict) and str(ob.get("tag") or "").startswith(_CASCADE_TRUNK_PREFIX):
                        return True
    if "hosts" in tables:
        host_cols = {row[1] for row in conn.execute("PRAGMA table_info(hosts);").fetchall()}
        if "vless_route_id" in host_cols:
            row = conn.execute("SELECT 1 FROM hosts WHERE vless_route_id IS NOT NULL LIMIT 1;").fetchone()
            if row is not None:
                return True
    return False


def _require_cascade_schema(conn: sqlite3.Connection, tables: set[str]) -> dict[str, set[str]]:
    required_tables = {
        "users",
        "internal_squads",
        "internal_squad_members",
        "hosts",
        "hosts_to_nodes",
        "nodes",
        "config_profiles",
        "config_profile_inbounds",
        "config_profile_inbounds_to_nodes",
    }
    missing_tables = sorted(required_tables - tables)
    if missing_tables:
        raise CascadeBackupPreflightError(
            "Archived SQLite schema is incompatible with Cascade restore; missing required table(s): "
            + ", ".join(missing_tables)
        )

    cols: dict[str, set[str]] = {}
    for tbl in sorted(required_tables):
        cols[tbl] = {row[1] for row in conn.execute(f"PRAGMA table_info({tbl});").fetchall()}

    if not {"id", "username"} <= cols["users"] or not (cols["users"] & {"uuid", "vless_uuid"}):
        raise CascadeBackupPreflightError(
            f"SQLite table 'users' lacks required columns (id, username, uuid/vless_uuid); found {sorted(cols['users'])}"
        )
    if not {"uuid", "name"} <= cols["internal_squads"]:
        raise CascadeBackupPreflightError(
            f"SQLite table 'internal_squads' lacks required columns (uuid, name); found {sorted(cols['internal_squads'])}"
        )
    if not (cols["internal_squad_members"] & {"internal_squad_uuid", "squad_uuid"}) or not (
        cols["internal_squad_members"] & {"user_id", "user_uuid"}
    ):
        raise CascadeBackupPreflightError(
            f"SQLite table 'internal_squad_members' lacks required columns; found {sorted(cols['internal_squad_members'])}"
        )
    if not {"uuid", "vless_route_id"} <= cols["hosts"] or not (
        cols["hosts"] & {"inbound_uuid", "config_profile_inbound_uuid"}
    ):
        raise CascadeBackupPreflightError(
            f"SQLite table 'hosts' lacks required columns (uuid, vless_route_id, inbound_uuid); found {sorted(cols['hosts'])}"
        )
    if not {"host_uuid", "node_uuid"} <= cols["hosts_to_nodes"]:
        raise CascadeBackupPreflightError(
            f"SQLite table 'hosts_to_nodes' lacks required columns (host_uuid, node_uuid); found {sorted(cols['hosts_to_nodes'])}"
        )
    if not {"uuid", "name", "active_config_profile_uuid"} <= cols["nodes"]:
        raise CascadeBackupPreflightError(
            f"SQLite table 'nodes' lacks required columns; found {sorted(cols['nodes'])}"
        )
    if not {"uuid", "name", "config"} <= cols["config_profiles"]:
        raise CascadeBackupPreflightError(
            f"SQLite table 'config_profiles' lacks required columns; found {sorted(cols['config_profiles'])}"
        )
    if not {"uuid", "profile_uuid", "tag"} <= cols["config_profile_inbounds"]:
        raise CascadeBackupPreflightError(
            f"SQLite table 'config_profile_inbounds' lacks required columns (uuid, profile_uuid, tag); found {sorted(cols['config_profile_inbounds'])}"
        )
    if not (cols["config_profile_inbounds_to_nodes"] & {"config_profile_inbound_uuid", "inbound_uuid"}) or "node_uuid" not in cols["config_profile_inbounds_to_nodes"]:
        raise CascadeBackupPreflightError(
            f"SQLite table 'config_profile_inbounds_to_nodes' lacks required columns; found {sorted(cols['config_profile_inbounds_to_nodes'])}"
        )
    return cols


def _entry_profile_allows_route(cfg: dict, route_id: int) -> str | None:
    """Return offending outboundTag if `route_id` can reach a non-BLOCK outbound, else None."""
    outbounds = cfg.get("outbounds") or []
    first_ob = outbounds[0] if outbounds and isinstance(outbounds[0], dict) else {}
    default_is_block = first_ob.get("tag") == "BLOCK" and first_ob.get("protocol") == "blackhole"

    rules = (cfg.get("routing") or {}).get("rules") or []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        otag = str(rule.get("outboundTag") or "")
        inb_tags = rule.get("inboundTag") or []
        if otag == "api" or (inb_tags and all(t == "api" for t in inb_tags)):
            continue
        if inb_tags and all(isinstance(t, str) and "trojan" in t.lower() for t in inb_tags):
            continue
        if "vlessRoute" in rule and rule.get("vlessRoute") is not None:
            if not _route_spec_matches(rule.get("vlessRoute"), route_id):
                continue
        # At this point the rule can match `route_id`!
        if otag == "BLOCK":
            return None
        return otag or "DIRECT"

    if not default_is_block:
        return str(first_ob.get("tag") or "DIRECT")
    return None


def preflight_panel_cascade_restore(
    db_path: Path | str,
    archived_state: dict | None,
    live_state: dict | None,
) -> dict:
    """Validate Cascade SQLite schema, graph consistency, and retired-route preservation before Panel restore.

    Returns ``{"checked": bool, "merged_state": dict | None, "state_modified": bool}``.
    """
    state_source = "archived" if archived_state is not None else ("preserved" if live_state is not None else "none")
    effective_state = archived_state if archived_state is not None else live_state

    try:
        conn = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise CascadeBackupPreflightError(f"Could not open archived SQLite DB: {exc}") from exc

    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
        }
        has_db_artifacts = _detect_db_cascade_artifacts(conn, tables)

        active_cascades = {}
        archived_retired = {}
        live_retired = {}
        live_cascades = {}
        try:
            if effective_state is not None:
                validate_cascades_state(effective_state)
                active_cascades = get_cascades_map(effective_state)
            if archived_state is not None:
                archived_retired = get_cascade_retired_routes_map(archived_state)
            if live_state is not None:
                validate_cascades_state(live_state)
                live_retired = get_cascade_retired_routes_map(live_state)
                live_cascades = get_cascades_map(live_state)
        except GoWaveAPIError as exc:
            raise CascadeBackupPreflightError(f"Invalid Cascade state.json metadata: {exc}") from exc

        # Gather all route IDs exposed after/outside the restored state:
        # 1) retired routes in both archived and live state
        # 2) active routes in live_state that are NOT identically active in effective_state
        all_retired: dict[str, set[int]] = {}
        for src_map in (archived_retired, live_retired):
            for entry_uuid, ids in src_map.items():
                all_retired.setdefault(entry_uuid, set()).update(ids)
        restored_modes = {c["entry_node"]["uuid"]: c.get("access_mode", "protected")
                          for c in active_cascades.values()}
        for live_cid, live_c in live_cascades.items():
            mode = restored_modes.get(live_c["entry_node"]["uuid"])
            if mode and mode != live_c.get("access_mode", "protected"):
                raise CascadeBackupPreflightError("Restore would change the access mode of an existing Entry")
            ent_u = live_c["entry_node"]["uuid"]
            exit_u = live_c["exit_node"]["uuid"]
            rid = int(live_c["vless_route_id"])
            eff_c = active_cascades.get(live_cid)
            same_active = (
                eff_c is not None
                and eff_c["entry_node"]["uuid"] == ent_u
                and eff_c["exit_node"]["uuid"] == exit_u
                and int(eff_c["vless_route_id"]) == rid
            )
            if not same_active:
                all_retired.setdefault(ent_u, set()).add(rid)

        if effective_state is None:
            if has_db_artifacts:
                raise CascadeBackupPreflightError(
                    "Archived DB contains Cascade trunk outbounds or Host route markers, "
                    "but neither archived nor live state.json is present"
                )
            return {"checked": False, "merged_state": None, "state_modified": False}

        if not active_cascades and not all_retired and not has_db_artifacts:
            return {"checked": False, "merged_state": effective_state, "state_modified": False}

        cols = _require_cascade_schema(conn, tables)

        # Load DB entities needed for fail-closed graph verification.
        db_nodes: dict[str, dict] = {}
        for row in conn.execute("SELECT uuid, name, active_config_profile_uuid FROM nodes;").fetchall():
            db_nodes[str(row[0])] = {
                "name": str(row[1] or ""),
                "active_profile_uuid": str(row[2] or ""),
            }

        db_profiles: dict[str, dict] = {}
        for row in conn.execute("SELECT uuid, name, config FROM config_profiles;").fetchall():
            db_profiles[str(row[0])] = {
                "name": str(row[1] or ""),
                "config": _parse_config_json(row[2]),
            }

        db_inbounds: dict[str, dict] = {}
        for row in conn.execute("SELECT uuid, profile_uuid, tag FROM config_profile_inbounds;").fetchall():
            db_inbounds[str(row[0])] = {
                "profile_uuid": str(row[1] or ""),
                "tag": str(row[2] or ""),
            }

        ib_node_col = "config_profile_inbound_uuid" if "config_profile_inbound_uuid" in cols["config_profile_inbounds_to_nodes"] else "inbound_uuid"
        inbound_nodes: dict[str, set[str]] = {}
        for ib_u, n_u in conn.execute(
            f"SELECT {ib_node_col}, node_uuid FROM config_profile_inbounds_to_nodes;"
        ).fetchall():
            inbound_nodes.setdefault(str(ib_u), set()).add(str(n_u))

        db_squads: dict[str, str] = {}
        for sq_u, sq_name in conn.execute("SELECT uuid, name FROM internal_squads;").fetchall():
            db_squads[str(sq_u)] = str(sq_name or "")

        user_uuid_col = "uuid" if "uuid" in cols["users"] else "vless_uuid"
        db_users_by_name: dict[str, dict] = {}
        db_users_by_id: dict[str, dict] = {}
        db_users_by_uuid: dict[str, dict] = {}
        for u_id, u_name, u_uuid in conn.execute(
            f"SELECT id, username, {user_uuid_col} FROM users;"
        ).fetchall():
            rec = {"id": str(u_id), "username": str(u_name or ""), "uuid": str(u_uuid or "")}
            db_users_by_name[rec["username"]] = rec
            db_users_by_id[rec["id"]] = rec
            if rec["uuid"]:
                db_users_by_uuid[rec["uuid"]] = rec

        ism_sq_col = "internal_squad_uuid" if "internal_squad_uuid" in cols["internal_squad_members"] else "squad_uuid"
        ism_user_col = "user_id" if "user_id" in cols["internal_squad_members"] else "user_uuid"
        squad_members: dict[str, set[str]] = {}
        for sq_u, u_ref in conn.execute(
            f"SELECT {ism_sq_col}, {ism_user_col} FROM internal_squad_members;"
        ).fetchall():
            u_str = str(u_ref)
            if ism_user_col == "user_uuid" and u_str in db_users_by_uuid:
                u_str = db_users_by_uuid[u_str]["id"]
            squad_members.setdefault(str(sq_u), set()).add(u_str)

        host_inb_col = "inbound_uuid" if "inbound_uuid" in cols["hosts"] else "config_profile_inbound_uuid"
        db_hosts: dict[str, dict] = {}
        for h_u, h_rid, h_inb in conn.execute(
            f"SELECT uuid, vless_route_id, {host_inb_col} FROM hosts;"
        ).fetchall():
            db_hosts[str(h_u)] = {
                "vless_route_id": int(h_rid) if h_rid is not None else None,
                "inbound_uuid": str(h_inb or ""),
                "nodes": set(),
            }
        for h_u, n_u in conn.execute("SELECT host_uuid, node_uuid FROM hosts_to_nodes;").fetchall():
            if str(h_u) in db_hosts:
                db_hosts[str(h_u)]["nodes"].add(str(n_u))
    finally:
        conn.close()

    # Verify active cascades against archived SQLite entities.
    for cid, cdata in active_cascades.items():
        ent = cdata["entry_node"]
        ext = cdata["exit_node"]
        ent_uuid = ent["uuid"]
        ext_uuid = ext["uuid"]
        rid = int(cdata["vless_route_id"])

        if rid in all_retired.get(ent_uuid, set()):
            raise CascadeBackupPreflightError(
                f"Restore would revive retired or post-archive Cascade route_id={rid} on Entry {ent_uuid}"
            )
        if ent_uuid not in db_nodes:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Entry node {ent_uuid} does not exist in archived SQLite DB"
            )
        if ext_uuid not in db_nodes:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Exit node {ext_uuid} does not exist in archived SQLite DB"
            )

        ent_profile_uuid = db_nodes[ent_uuid]["active_profile_uuid"]
        ext_profile_uuid = db_nodes[ext_uuid]["active_profile_uuid"]
        if not ent_profile_uuid or ent_profile_uuid not in db_profiles:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Entry node {ent_uuid} lacks active profile {ent_profile_uuid!r} in archived DB"
            )
        if not ext_profile_uuid or ext_profile_uuid not in db_profiles:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Exit node {ext_uuid} lacks active profile {ext_profile_uuid!r} in archived DB"
            )

        trunk = cdata["trunk"]
        ext_inb_uuid = trunk["exit_reality_inbound_uuid"]
        ext_inb_tag = trunk["exit_reality_inbound_tag"]
        ext_inb = db_inbounds.get(ext_inb_uuid)
        if ext_inb is None or ext_inb["profile_uuid"] != ext_profile_uuid or ext_inb["tag"] != ext_inb_tag:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Exit REALITY inbound {ext_inb_uuid!r} ({ext_inb_tag!r}) is missing or mismatched in archived DB"
            )
        if ext_uuid not in inbound_nodes.get(ext_inb_uuid, set()):
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Exit REALITY inbound {ext_inb_uuid!r} is not linked to Exit node {ext_uuid}"
            )

        svc_sq_uuid = trunk["service_squad_uuid"]
        client_sq_uuid = cdata["client_squad_uuid"]
        if svc_sq_uuid not in db_squads:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Trunk service squad {svc_sq_uuid!r} missing in archived DB"
            )
        if client_sq_uuid not in db_squads:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} client squad {client_sq_uuid!r} missing in archived DB"
            )

        svc_uname = trunk["service_user_name"]
        svc_user = db_users_by_name.get(svc_uname)
        if svc_user is None:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Trunk service user {svc_uname!r} missing in archived DB"
            )
        if svc_user["id"] not in squad_members.get(svc_sq_uuid, set()):
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Trunk service user {svc_uname!r} is not a member of squad {svc_sq_uuid!r} in archived DB"
            )

        for h_uuid in cdata["managed_host_uuids"]:
            host_row = db_hosts.get(h_uuid)
            if host_row is None:
                raise CascadeBackupPreflightError(
                    f"Cascade {cid!r} managed Host {h_uuid!r} missing in archived DB"
                )
            if host_row["vless_route_id"] != rid:
                raise CascadeBackupPreflightError(
                    f"Cascade {cid!r} Host {h_uuid!r} has vless_route_id={host_row['vless_route_id']!r}, expected {rid}"
                )
            if ent_uuid not in host_row["nodes"]:
                raise CascadeBackupPreflightError(
                    f"Cascade {cid!r} Host {h_uuid!r} is not linked to Entry node {ent_uuid} in archived DB"
                )
            h_inb = db_inbounds.get(host_row["inbound_uuid"])
            if h_inb is None or h_inb["profile_uuid"] != ent_profile_uuid or ent_uuid not in inbound_nodes.get(host_row["inbound_uuid"], set()):
                raise CascadeBackupPreflightError(
                    f"Cascade {cid!r} Host {h_uuid!r} inbound {host_row['inbound_uuid']!r} is not active on Entry {ent_uuid}"
                )

        ent_cfg = db_profiles[ent_profile_uuid]["config"]
        shared = cdata.get("access_mode") == "shared"
        try:
            if "routing_sha256" in cdata:
                from modules.api_client import cascade_routing_digest

                if cdata["routing_sha256"] != cascade_routing_digest(ent_cfg):
                    raise ValueError("Entry routing differs from the archived installer state")
            validate_compiled_protected_routing(ent_cfg, require_user_allow_lists=not shared)
            if shared:
                from modules.api_client import get_node_server_routing
                from modules.cascade import compile_entry_cascade_profile

                service_ids = {
                    key: db_users_by_name[link["trunk"]["service_user_name"]]["uuid"]
                    for key, link in active_cascades.items() if link["entry_node"]["uuid"] == ent_uuid
                    and link["trunk"]["service_user_name"] in db_users_by_name
                }
                expected = compile_entry_cascade_profile(
                    ent_cfg, ent_uuid, get_node_server_routing(effective_state, ent_uuid) or {"preset": "off"},
                    effective_state, [], [], service_ids, include_ads_block=True,
                )
                if ent_cfg["routing"] != expected["routing"]:
                    raise ValueError("Shared Entry rules do not match archived routes")
        except ValueError as exc:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Entry profile {ent_profile_uuid!r} in archived DB failed protected routing check: {exc}"
            ) from exc

        trunk_tag = f"cascade-trunk-{cid}"
        ob_tags = {str(ob.get("tag") or "") for ob in (ent_cfg.get("outbounds") or []) if isinstance(ob, dict)}
        if trunk_tag not in ob_tags:
            raise CascadeBackupPreflightError(
                f"Cascade {cid!r} Entry profile {ent_profile_uuid!r} lacks outbound {trunk_tag!r} in archived DB"
            )

        members = squad_members.get(client_sq_uuid, set())
        if members:
            has_route_rule = any(
                isinstance(rule, dict)
                and rule.get("outboundTag") == trunk_tag
                and _route_spec_matches(rule.get("vlessRoute"), rid)
                for rule in ((ent_cfg.get("routing") or {}).get("rules") or [])
            )
            if not has_route_rule:
                raise CascadeBackupPreflightError(
                    f"Cascade {cid!r} client squad has member(s) but Entry profile lacks rule for vlessRoute={rid} -> {trunk_tag}"
                )

    # Verify every retired or post-archive exposed route marker remains fail-closed in archived DB.
    for ent_uuid, rids in sorted(all_retired.items()):
        if not rids:
            continue
        if ent_uuid not in db_nodes:
            raise CascadeBackupPreflightError(
                f"Archived DB lacks Entry node {ent_uuid} required to enforce retired route protection"
            )
        ent_profile_uuid = db_nodes[ent_uuid]["active_profile_uuid"]
        if not ent_profile_uuid or ent_profile_uuid not in db_profiles:
            raise CascadeBackupPreflightError(
                f"Entry node {ent_uuid} lacks active profile {ent_profile_uuid!r} to enforce retired route protection"
            )
        ent_cfg = db_profiles[ent_profile_uuid]["config"]
        for rid in sorted(rids):
            leaked_tag = _entry_profile_allows_route(ent_cfg, rid)
            if leaked_tag is not None:
                raise CascadeBackupPreflightError(
                    f"Archived Entry {ent_uuid} profile {ent_profile_uuid!r} would allow retired route_id={rid} to reach {leaked_tag!r}"
                )
            for h_uuid, h_row in db_hosts.items():
                if ent_uuid in h_row["nodes"] and h_row["vless_route_id"] == rid:
                    raise CascadeBackupPreflightError(
                        f"Archived Host {h_uuid!r} on Entry {ent_uuid} recycles retired route_id={rid}"
                    )

    merged_state = copy.deepcopy(effective_state)
    state_modified = False
    if state_source == "archived" and all_retired:
        existing_retired = get_cascade_retired_routes_map(merged_state)
        merged_retired = {}
        for e_uuid, rids in all_retired.items():
            combined = set(existing_retired.get(e_uuid, ())) | set(rids)
            if combined:
                merged_retired[e_uuid] = sorted(combined)
        for e_uuid, rids in existing_retired.items():
            if e_uuid not in merged_retired and rids:
                merged_retired[e_uuid] = sorted(set(rids))
        if merged_retired != merged_state.get("cascadeRetiredRoutes"):
            merged_state["cascadeRetiredRoutes"] = merged_retired
            try:
                validate_cascades_state(merged_state)
            except GoWaveAPIError as exc:
                raise CascadeBackupPreflightError(
                    f"Merged retired routes produced invalid state.json: {exc}"
                ) from exc
            state_modified = True

    return {
        "checked": True,
        "merged_state": merged_state,
        "state_modified": state_modified,
    }
