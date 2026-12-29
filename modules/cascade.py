#!/usr/bin/env python3
"""Cascade routing state helpers, Panel API orchestration, and Entry profile compiler."""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import uuid
from pathlib import Path

from modules.api_client import (
    ADS_BLOCK_DOMAIN_RULE,
    CASCADE_COMPOSITIONS,
    GEODATA_ASSETS,
    GoWaveAPIError,
    PROFILE_LABELS,
    UUIDV4_ROUTE_MAX,
    UUIDV4_ROUTE_MIN,
    _dedup_preserve_order,
    _host_record_fields,
    _is_api_inbound,
    apply_server_routing_to_config,
    confirmed_country,
    country_flag,
    get_cascade_retired_routes_map,
    get_cascades_map,
    host_ownership,
    host_projection,
    normalize_server_routing_policy,
    profile_geodata_cron,
    profile_has_ads_block,
    profile_has_external_geodata_assets,
    server_routing_is_active,
)
from modules.server_routing_runtime import is_managed_standard_profile

CASCADE_PROFILE_KEYS = (
    "vless-reality",
    "vless-vision",
    "vless-xhttp",
    "vless-ws",
    "hysteria2",
)
CASCADE_ARROW = "→"
_DEFAULT_ALLOC_START = 1002
_TRUNK_USER_PREFIX = "gw-cascade-trunk-"


class CascadeError(GoWaveAPIError):
    """Base error for Cascade validation, provisioning, and compilation."""


class CascadePrerequisiteError(CascadeError):
    """Raised when an Entry or Exit node is missing required standard profile or .dat assets."""


class CascadeRouteCollisionError(CascadeError):
    """Raised when a requested or existing vlessRouteId collides with reserved or active routes."""


class CascadeRouteExhaustedError(CascadeError):
    """Raised when no valid vlessRouteId remains available for an Entry node."""


class CascadeTrunkCollisionError(CascadeError):
    """Raised when a managed Trunk service user name is held by an incompatible or unmanaged account."""


class CascadeGraphError(CascadeError):
    """Raised when Cascade graph topology or composition arguments are invalid."""


def _node_ref_id(entry):
    if isinstance(entry, dict):
        return str(entry.get("uuid") or entry.get("id") or "")
    return str(entry or "")


def is_loopback_address(address: str) -> bool:
    """Return True for empty, localhost, loopback, or unspecified addresses."""
    raw = str(address or "").strip().lower().strip("[]").rstrip(".")
    if not raw or raw in {"localhost", "::1", "::", "0.0.0.0"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(raw)
        return ip_obj.is_loopback or ip_obj.is_unspecified
    except ValueError:
        return False


def check_entry_standard_policy_ready(
    entry_raw_config,
    server_routing_entry=None,
    *,
    entry_name: str = "<entry>",
    local_geodata_dir: str | Path | None = None,
) -> str:
    """Verify Entry profile reuses pinned server-routing assets cleanly and return its geodata.cron.

    Never downloads geodata assets or lowers the active geodata release; fails with a clear
    ``gowave-auto.sh node reapply <entry>`` instruction when legacy assets are missing.
    """
    hint = f"Run `gowave-auto.sh node reapply {entry_name}` first to install the standard profile and pinned geodata."
    if not is_managed_standard_profile(entry_raw_config):
        raise CascadePrerequisiteError(
            f"Entry node {entry_name!r} does not hold a standard managed profile. {hint}"
        )
    if profile_has_external_geodata_assets(entry_raw_config):
        raise CascadePrerequisiteError(
            f"Entry node {entry_name!r} uses unsupported external geodata.assets. {hint}"
        )
    if not profile_has_ads_block(entry_raw_config):
        raise CascadePrerequisiteError(
            f"Entry node {entry_name!r} is missing mandatory {ADS_BLOCK_DOMAIN_RULE} ads block before allow rules. {hint}"
        )
    norm_policy = normalize_server_routing_policy(server_routing_entry)
    if local_geodata_dir is not None and server_routing_is_active(norm_policy):
        geo_dir = Path(local_geodata_dir)
        for fname in ("geosite.dat", "geoip.dat"):
            fpath = geo_dir / fname
            if not fpath.is_file() or fpath.stat().st_size == 0:
                raise CascadePrerequisiteError(
                    f"Entry node {entry_name!r} lacks active geodata file {fpath} required by shared policy "
                    f"{norm_policy['preset']!r}. {hint}"
                )
    return profile_geodata_cron(entry_raw_config)


def resolve_exit_reality_inbound(inbounds):
    """Locate the unique Exit REALITY inbound dynamically (port 8443, protocol vless, security reality)."""
    matches = []
    for entry in inbounds or []:
        if not isinstance(entry, dict) or _is_api_inbound(entry):
            continue
        raw = entry.get("rawInbound") if isinstance(entry.get("rawInbound"), dict) else entry
        proto = str(entry.get("type") or raw.get("protocol") or "").strip().lower()
        port = entry.get("port") if entry.get("port") is not None else raw.get("port")
        stream = raw.get("streamSettings") if isinstance(raw.get("streamSettings"), dict) else {}
        security = str(entry.get("security") or stream.get("security") or "").strip().lower()
        if proto == "vless" and security == "reality" and port == 8443:
            matches.append(entry)
    if len(matches) != 1:
        raise CascadeGraphError(
            f"Expected exactly 1 Exit REALITY inbound (port 8443, vless/reality), found {len(matches)}"
        )
    return matches[0]


def resolve_inbound_by_exact_tag(inbounds, exact_tag: str):
    """Find an inbound whose ``tag`` matches ``exact_tag`` verbatim (``==``)."""
    if not isinstance(exact_tag, str) or not exact_tag:
        return None
    for entry in inbounds or []:
        if not isinstance(entry, dict):
            continue
        raw = entry.get("rawInbound") if isinstance(entry.get("rawInbound"), dict) else entry
        tag = entry.get("tag") if entry.get("tag") is not None else raw.get("tag")
        if tag == exact_tag:
            return entry
    return None


def _classify_inbound_key(entry) -> str | None:
    if not isinstance(entry, dict) or _is_api_inbound(entry):
        return None
    raw = entry.get("rawInbound") if isinstance(entry.get("rawInbound"), dict) else entry
    proto = str(entry.get("type") or raw.get("protocol") or "").strip().lower()
    stream = raw.get("streamSettings") if isinstance(raw.get("streamSettings"), dict) else {}
    network = str(entry.get("network") or stream.get("network") or "").strip().lower()
    security = str(entry.get("security") or stream.get("security") or "").strip().lower()
    port = entry.get("port") if entry.get("port") is not None else raw.get("port")

    if proto == "trojan":
        return None
    if proto in {"hysteria", "hysteria2"} or network == "hysteria":
        return "hysteria2"
    if proto == "vless":
        if network == "xhttp":
            return "vless-xhttp"
        if network == "ws":
            return "vless-ws"
        if network in {"", "tcp", "raw"}:
            if security == "reality" or port == 8443:
                return "vless-reality"
            return "vless-vision"
    return None


def classify_entry_cascade_inbounds(inbounds) -> dict[str, dict]:
    """Return mapping of Cascade transport key -> inbound object, excluding Trojan and API listeners."""
    found = {}
    for entry in inbounds or []:
        key = _classify_inbound_key(entry)
        if key is None or key not in CASCADE_PROFILE_KEYS:
            continue
        if key in found:
            raise CascadeGraphError(f"Duplicate Entry inbound classification for transport {key!r}")
        found[key] = entry
    return found


def find_entry_trojan_inbounds(inbounds) -> list[dict]:
    """Return non-API Trojan inbound objects on an Entry node."""
    result = []
    for entry in inbounds or []:
        if not isinstance(entry, dict) or _is_api_inbound(entry):
            continue
        raw = entry.get("rawInbound") if isinstance(entry.get("rawInbound"), dict) else entry
        proto = str(entry.get("type") or raw.get("protocol") or "").strip().lower()
        if proto == "trojan":
            result.append(entry)
    return result


def extract_uuid_vless_route_id(vless_uuid: str) -> int:
    """Return unsigned 16-bit integer from UUID bytes 6–7 (UUIDv4 produces 16384..20479)."""
    try:
        parsed = uuid.UUID(str(vless_uuid).strip())
    except (ValueError, TypeError, AttributeError):
        raise CascadeRouteCollisionError("Invalid vlessUuid in Panel user record") from None
    return int.from_bytes(parsed.bytes[6:8], "big")


def discover_direct_uuid_marks(users) -> set[int]:
    """Collect bytes 6–7 integer route marks from all user `vlessUuid` credentials."""
    marks = set()
    for user in users or []:
        if not isinstance(user, dict):
            continue
        v_uuid = user.get("vlessUuid")
        if isinstance(v_uuid, str) and v_uuid.strip():
            marks.add(extract_uuid_vless_route_id(v_uuid))
    return marks


def allocate_vless_route_id(
    entry_node_uuid: str,
    state_data: dict | None,
    existing_hosts=(),
    existing_users=(),
    *,
    requested_id: int | None = None,
) -> int:
    """Allocate a non-colliding `vlessRouteId` in 1..65535 excluding 16384..20479 and used/retired marks."""
    entry_uuid = str(entry_node_uuid or "").strip()
    if not entry_uuid:
        raise CascadeGraphError("Entry node UUID is required for route allocation")

    cascades = get_cascades_map(state_data) if isinstance(state_data, dict) and "cascades" in state_data else {}
    retired_map = (
        get_cascade_retired_routes_map(state_data)
        if isinstance(state_data, dict) and "cascadeRetiredRoutes" in state_data
        else {}
    )

    active_marks = {
        c["vless_route_id"]
        for c in cascades.values()
        if c["entry_node"]["uuid"] == entry_uuid
    }
    retired_marks = set(retired_map.get(entry_uuid, ()))
    direct_uuid_marks = discover_direct_uuid_marks(existing_users)

    host_marks = set()
    for host in existing_hosts or []:
        if not isinstance(host, dict):
            continue
        ownership = host_ownership(host)
        if ownership is None:
            continue
        _, _, node_ids, h_route = ownership
        if entry_uuid in node_ids and isinstance(h_route, int):
            host_marks.add(h_route)

    forbidden = (
        set(range(UUIDV4_ROUTE_MIN, UUIDV4_ROUTE_MAX + 1))
        | active_marks
        | retired_marks
        | direct_uuid_marks
        | host_marks
    )

    if requested_id is not None:
        if isinstance(requested_id, bool) or not isinstance(requested_id, int):
            raise CascadeRouteCollisionError(f"vlessRouteId must be an integer, got {requested_id!r}")
        if not (1 <= requested_id <= 65535):
            raise CascadeRouteCollisionError(f"vlessRouteId {requested_id} out of valid range 1..65535")
        if UUIDV4_ROUTE_MIN <= requested_id <= UUIDV4_ROUTE_MAX:
            raise CascadeRouteCollisionError(
                f"vlessRouteId {requested_id} is inside reserved UUIDv4 direct range "
                f"{UUIDV4_ROUTE_MIN}..{UUIDV4_ROUTE_MAX}"
            )
        if requested_id in active_marks or requested_id in retired_marks or requested_id in host_marks or requested_id in direct_uuid_marks:
            raise CascadeRouteCollisionError(
                f"Requested vlessRouteId {requested_id} on Entry {entry_uuid} collides with existing or retired routes"
            )
        return requested_id

    for candidate in range(_DEFAULT_ALLOC_START, UUIDV4_ROUTE_MIN):
        if candidate not in forbidden:
            return candidate
    for candidate in range(1, _DEFAULT_ALLOC_START):
        if candidate not in forbidden:
            return candidate
    for candidate in range(UUIDV4_ROUTE_MAX + 1, 65536):
        if candidate not in forbidden:
            return candidate
    raise CascadeRouteExhaustedError(f"No free vlessRouteId remains for Entry {entry_uuid}")


TRUNK_SERVICE_SQUAD_PREFIX = "GoWave Cascade Trunk Squad ("


def trunk_service_username(exit_node_uuid: str) -> str:
    clean = str(exit_node_uuid or "").strip()
    if len(clean) < 8:
        raise CascadeGraphError(f"Invalid Exit node UUID for Trunk user: {exit_node_uuid!r}")
    return f"{_TRUNK_USER_PREFIX}{clean[:8]}"


def trunk_service_squad_name(exit_node_name: str) -> str:
    clean = str(exit_node_name or "").strip()
    if not clean:
        raise CascadeGraphError("Exit node name is required for Trunk squad name")
    return f"{TRUNK_SERVICE_SQUAD_PREFIX}{clean})"


def is_trunk_service_squad_name(name: str) -> bool:
    """True when a squad name carries the Trunk service template for some Exit."""
    text = str(name or "").strip()
    return (
        text.startswith(TRUNK_SERVICE_SQUAD_PREFIX)
        and text.endswith(")")
        and len(text) > len(TRUNK_SERVICE_SQUAD_PREFIX) + 1
    )


def cascade_squad_name(cascade_id: str) -> str:
    return f"GoWave Cascade Squad ({cascade_id})"


DIRECT_NODE_SQUAD_PREFIX = "Direct: "


def direct_node_squad_name(node_name: str) -> str:
    clean = str(node_name or "").strip()
    if not clean:
        raise CascadeGraphError("Node name is required for Direct access squad name")
    return f"{DIRECT_NODE_SQUAD_PREFIX}{clean}"


def is_direct_node_squad_name(name: str) -> bool:
    text = str(name or "").strip()
    return text.startswith(DIRECT_NODE_SQUAD_PREFIX) and len(text) > len(DIRECT_NODE_SQUAD_PREFIX)


def cascade_plan_participant_keys(env=None) -> set[str]:
    environ = os.environ if env is None else env
    raw = str(environ.get("GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS") or "").strip()
    return {part for part in raw.replace(",", " ").split() if part}


def plan_node_is_cascade_participant(plan_key: str, env=None) -> bool:
    key = str(plan_key or "").strip()
    return bool(key) and key in cascade_plan_participant_keys(env)


def user_squad_uuids(user: dict | None) -> list[str]:
    if not isinstance(user, dict):
        return []
    groups = []
    for item in user.get("activeInternalSquads") or []:
        uid = item.get("uuid") if isinstance(item, dict) else item
        if uid:
            groups.append(str(uid))
    return _dedup_preserve_order(groups)


def default_user_uses_cascade_groups(default_user: dict | None, cascades: dict | None) -> bool:
    groups = set(user_squad_uuids(default_user))
    cascade_squads = {
        str(cdata.get("client_squad_uuid"))
        for cdata in (cascades or {}).values()
        if isinstance(cdata, dict) and cdata.get("client_squad_uuid")
    }
    return bool(groups & cascade_squads)


def find_internal_squad_by_name(client, squad_name: str) -> dict | None:
    for squad in client.list_internal_squads():
        if isinstance(squad, dict) and squad.get("name") == squad_name:
            return squad
    return None


def grant_squad_to_user(client, username: str, squad_uuid: str, *, record_journal=None) -> bool:
    """Add one squad to a user's memberships without dropping the others."""
    user = client.get_user_by_username(username)
    if not isinstance(user, dict):
        return False
    current = user_squad_uuids(user)
    if str(squad_uuid) in current:
        return False
    user_key = user.get("uuid") or user.get("id")
    if user_key is None:
        raise GoWaveAPIError(f"The Panel returned user {username} without an identifier")
    client._record_transaction_entity(
        "user", user_key, "updated", {"activeInternalSquads": list(current)}
    )
    if record_journal is not None:
        record_journal()
    client.request("PATCH", f"/api/users/{user_key}", {
        "activeInternalSquads": [*current, str(squad_uuid)],
    })
    return True


def revoke_squad_from_user(client, username: str, squad_uuid: str, *, record_journal=None) -> bool:
    """Remove one squad from a user's memberships, leaving every other group intact."""
    user = client.get_user_by_username(username)
    if not isinstance(user, dict):
        return False
    current = user_squad_uuids(user)
    if str(squad_uuid) not in current:
        return False
    user_key = user.get("uuid") or user.get("id")
    if user_key is None:
        raise GoWaveAPIError(f"The Panel returned user {username} without an identifier")
    client._record_transaction_entity(
        "user", user_key, "updated", {"activeInternalSquads": list(current)}
    )
    if record_journal is not None:
        record_journal()
    client.request("PATCH", f"/api/users/{user_key}", {
        "activeInternalSquads": [item for item in current if item != str(squad_uuid)],
    })
    return True


def provision_node_direct_access(client, node_name: str, inbound_uuids, *, record_journal=None) -> str:
    """Create/update `Direct: <node>` with the node's inbounds and grant it to default-user."""
    squad_uuid = client.provision_internal_squad(direct_node_squad_name(node_name), list(inbound_uuids))
    if record_journal is not None:
        record_journal()
    grant_squad_to_user(client, "default-user", squad_uuid, record_journal=record_journal)
    return squad_uuid


def remove_node_direct_access(client, node_name: str, *, record_journal=None) -> dict:
    """Detach default-user from `Direct: <node>` and delete that squad."""
    squad = find_internal_squad_by_name(client, direct_node_squad_name(node_name))
    if squad is None:
        return {"squad_uuid": None, "detached": False, "deleted": False}
    squad_uuid = str(squad.get("uuid") or "")
    detached = revoke_squad_from_user(client, "default-user", squad_uuid, record_journal=record_journal)
    if record_journal is not None:
        record_journal()
    client.delete_internal_squad(squad_uuid)
    return {"squad_uuid": squad_uuid, "detached": detached, "deleted": True}


def provision_trunk_service_user(
    client,
    exit_node_uuid: str,
    exit_node_name: str,
    exit_reality_inbound_uuid: str,
    state_data: dict | None = None,
) -> dict:
    """Create or verify the ref-counted Exit Trunk service user and isolated squad."""
    username = trunk_service_username(exit_node_uuid)
    squad_name = trunk_service_squad_name(exit_node_name)

    cascades = get_cascades_map(state_data) if isinstance(state_data, dict) and "cascades" in state_data else {}
    recorded_trunk_users = [
        c["trunk"]
        for c in cascades.values()
        if c["exit_node"]["uuid"] == exit_node_uuid
    ]

    existing_user = client.get_user_by_username(username)
    existing_squad = next(
        (s for s in client.list_internal_squads() if isinstance(s, dict) and s.get("name") == squad_name),
        None,
    )

    if existing_user is not None:
        if not recorded_trunk_users or not any(
            t.get("service_user_name") == username for t in recorded_trunk_users
        ):
            raise CascadeTrunkCollisionError(
                f"User {username!r} already exists on the Panel without recorded Cascade ownership; "
                "refusing to adopt or alter an unmanaged account"
            )
        if existing_user.get("status") != "ACTIVE" or not str(existing_user.get("expireAt") or "").startswith("2099-"):
            raise CascadeTrunkCollisionError(
                f"Existing Trunk service user {username!r} has unexpected status/expiry; refusing reuse"
            )
        if existing_squad is None:
            raise CascadeTrunkCollisionError(
                f"Recorded Trunk service squad {squad_name!r} is missing on the Panel"
            )
        squad_uuid = str(existing_squad.get("uuid") or "")
        user_squads = {
            _node_ref_id(s) for s in (existing_user.get("activeInternalSquads") or []) if _node_ref_id(s)
        }
        if user_squads != {squad_uuid}:
            raise CascadeTrunkCollisionError(
                f"Existing Trunk service user {username!r} holds unexpected squads {sorted(user_squads)}; "
                f"expected strictly [{squad_uuid}]"
            )
        user_id = str(existing_user.get("uuid") or existing_user.get("id") or "")
        if any(t["service_squad_uuid"] != squad_uuid or t["service_user_uuid"] != user_id
               for t in recorded_trunk_users):
            raise CascadeTrunkCollisionError("Trunk service identity differs from recorded ownership")
        if {_node_ref_id(i) for i in existing_squad.get("inbounds") or []} != {exit_reality_inbound_uuid}:
            raise CascadeTrunkCollisionError("Trunk squad must grant only the recorded Exit REALITY inbound")
        vless_uuid = str(existing_user.get("vlessUuid") or "").strip()
        if not vless_uuid:
            raise CascadeTrunkCollisionError(f"Trunk service user {username!r} is missing vlessUuid")
        return {
            "uuid": str(existing_user.get("uuid") or existing_user.get("id") or ""),
            "username": username,
            "vlessUuid": vless_uuid,
            "shortUuid": str(existing_user.get("shortUuid") or ""),
            "service_squad_uuid": squad_uuid,
        }

    if recorded_trunk_users:
        raise CascadeTrunkCollisionError("Recorded Trunk service user is missing; refusing replacement")
    squad_uuid = client.provision_internal_squad(squad_name, [exit_reality_inbound_uuid], create_only=True)
    pending = client._record_pending_create("user")
    res = client.request("POST", "/api/users", {
        "username": username,
        "status": "ACTIVE",
        "trafficLimitStrategy": "NO_RESET",
        "expireAt": "2099-01-01T00:00:00.000Z",
        "activeInternalSquads": [squad_uuid],
    })
    data = res.get("response", res) if isinstance(res, dict) else res
    if not isinstance(data, dict):
        raise CascadeError(f"Unexpected response when creating Trunk service user {username!r}")
    user_id = str(data.get("uuid") or data.get("id") or "")
    vless_uuid = str(data.get("vlessUuid") or "").strip()
    if not user_id or not vless_uuid:
        raise CascadeError(f"Created Trunk service user {username!r} without identifier or vlessUuid")
    client._complete_pending_create(pending, user_id)
    return {
        "uuid": user_id,
        "username": username,
        "vlessUuid": vless_uuid,
        "shortUuid": str(data.get("shortUuid") or ""),
        "service_squad_uuid": squad_uuid,
    }


def lookup_trunk_service_vless_uuid(client, service_username: str) -> str:
    """Fetch live `vlessUuid` from the Panel at profile compile time (never read from `state.json`)."""
    user = client.get_user_by_username(service_username)
    if not isinstance(user, dict):
        raise CascadeError(f"Trunk service user {service_username!r} was not found on the Panel")
    vless_uuid = str(user.get("vlessUuid") or "").strip()
    if not vless_uuid:
        raise CascadeError(f"Trunk service user {service_username!r} has no vlessUuid on the Panel")
    return vless_uuid


def cleanup_trunk_service_if_unreferenced(
    client,
    exit_node_uuid: str,
    remaining_cascades: dict,
    trunk_info: dict,
) -> bool:
    """Delete Exit service user and squad iff zero active Cascades still reference `exit_node_uuid`."""
    for cdata in (remaining_cascades or {}).values():
        if isinstance(cdata, dict) and (cdata.get("exit_node") or {}).get("uuid") == exit_node_uuid:
            return False
    svc_user = str((trunk_info or {}).get("service_user_uuid") or "").strip()
    svc_squad = str((trunk_info or {}).get("service_squad_uuid") or "").strip()
    if svc_user:
        client.delete_user(svc_user)
    if svc_squad:
        client.delete_internal_squad(svc_squad)
    return True


def resolve_composition_flags(
    composition: str,
    *,
    direct_entry: bool | None = None,
    direct_exit: bool | None = None,
) -> tuple[bool, bool]:
    """Resolve and validate `(direct_entry, direct_exit)` booleans for a composition mode."""
    if composition not in CASCADE_COMPOSITIONS:
        raise CascadeGraphError(f"Unsupported Cascade composition {composition!r}")
    if composition == "cascade-only":
        if direct_entry is True or direct_exit is True:
            raise CascadeGraphError("cascade-only cannot enable direct_entry or direct_exit")
        return False, False
    if composition == "cascade+direct-exit":
        if direct_entry is True or direct_exit is False:
            raise CascadeGraphError("cascade+direct-exit requires direct_entry=False and direct_exit=True")
        return False, True
    return bool(direct_entry), bool(direct_exit)


def compute_cascade_disambiguation(active_cascades: dict, node_countries: dict | None = None) -> dict[str, bool]:
    """Determine which active Cascades require explicit node names in subscription labels."""
    countries = node_countries or {}
    cc_pairs = {}
    resolved = {}
    for cid, cdata in (active_cascades or {}).items():
        if not isinstance(cdata, dict):
            continue
        e_ref = cdata.get("entry_node") or {}
        x_ref = cdata.get("exit_node") or {}
        e_cc = confirmed_country(e_ref.get("country") or countries.get(e_ref.get("uuid"), ""))
        x_cc = confirmed_country(x_ref.get("country") or countries.get(x_ref.get("uuid"), ""))
        resolved[cid] = (e_cc, x_cc)
        if e_cc and x_cc and e_cc != x_cc:
            cc_pairs[(e_cc, x_cc)] = cc_pairs.get((e_cc, x_cc), 0) + 1

    flags = {}
    for cid, (e_cc, x_cc) in resolved.items():
        if not e_cc or not x_cc or e_cc == x_cc or cc_pairs.get((e_cc, x_cc), 0) > 1:
            flags[cid] = True
        else:
            flags[cid] = False
    return flags


def _label_side(node_name: str, country_code: str, *, disambiguate: bool) -> str:
    cc = confirmed_country(country_code)
    flag = country_flag(cc)
    if disambiguate or not cc:
        return f"{flag} {node_name}" if flag else node_name
    return f"{flag} {cc}"


def cascade_host_label(
    profile_key: str,
    entry_name: str,
    entry_country: str,
    exit_name: str,
    exit_country: str,
    *,
    disambiguate: bool = False,
) -> str:
    """Format canonical Cascade Host label without dot separators."""
    if profile_key not in CASCADE_PROFILE_KEYS:
        raise CascadeGraphError(f"Transport {profile_key!r} is not eligible for Cascade Hosts")
    e_cc = confirmed_country(entry_country)
    x_cc = confirmed_country(exit_country)
    use_names = disambiguate or not e_cc or not x_cc or e_cc == x_cc
    left = _label_side(entry_name, e_cc, disambiguate=use_names)
    right = _label_side(exit_name, x_cc, disambiguate=use_names)
    return f"{left} {CASCADE_ARROW} {right} {PROFILE_LABELS[profile_key]}"


def cascade_host_projection(
    entry_panel_domain: str,
    entry_reality_domain: str,
    entry_name: str,
    entry_country: str,
    exit_name: str,
    exit_country: str,
    vless_route_id: int,
    *,
    entry_vision_domain: str | None = None,
    disambiguate: bool = False,
) -> dict[str, dict]:
    """Build Panel Host payloads for the 5 Cascade transports (cloning REALITY `mihomoX25519` etc.)."""
    if isinstance(vless_route_id, bool) or not isinstance(vless_route_id, int) or not (1 <= vless_route_id <= 65535):
        raise CascadeRouteCollisionError(f"Invalid Cascade vlessRouteId {vless_route_id!r}")
    base = host_projection(
        entry_panel_domain,
        entry_reality_domain,
        node_name=entry_name,
        vision_domain=entry_vision_domain,
        country=entry_country,
    )
    projected = {}
    for key in CASCADE_PROFILE_KEYS:
        cfg = copy.deepcopy(base[key])
        cfg["remark"] = cascade_host_label(
            key,
            entry_name,
            entry_country,
            exit_name,
            exit_country,
            disambiguate=disambiguate,
        )
        cfg["vlessRouteId"] = vless_route_id
        projected[key] = cfg
    return projected


_FLAT_VLESS_KEYS = ("address", "port", "id", "encryption", "flow", "level", "testpre", "testseed")


def extract_vless_outbound_endpoint(outbound: dict) -> dict:
    """Read a VLESS outbound endpoint from flat `settings` or legacy `settings.vnext[0]`.

    Refuses ambiguous multi-element `vnext`/`users` lists and mixed flat+legacy schemas.
    """
    if not isinstance(outbound, dict) or outbound.get("protocol") != "vless":
        raise CascadeGraphError("Expected a VLESS outbound object")
    tag = str(outbound.get("tag") or "<unnamed>")
    settings = outbound.get("settings")
    if not isinstance(settings, dict):
        raise CascadeGraphError(f"VLESS outbound {tag!r} has missing or non-object settings")
    has_vnext = "vnext" in settings
    has_flat = any(key in settings for key in _FLAT_VLESS_KEYS)
    if has_vnext and has_flat:
        raise CascadeGraphError(
            f"VLESS outbound {tag!r} mixes legacy 'vnext' and flat settings fields"
        )
    if has_vnext:
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or len(vnext) != 1 or not isinstance(vnext[0], dict):
            raise CascadeGraphError(
                f"VLESS outbound {tag!r} must contain exactly one vnext entry for safe conversion"
            )
        entry = vnext[0]
        users = entry.get("users")
        if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict):
            raise CascadeGraphError(
                f"VLESS outbound {tag!r} must contain exactly one vnext[0].users entry for safe conversion"
            )
        return {
            "legacy": True,
            "address": entry.get("address"),
            "port": entry.get("port"),
            "user": copy.deepcopy(users[0]),
            "extra_vnext": {k: copy.deepcopy(v) for k, v in entry.items() if k not in ("address", "port", "users")},
        }
    return {
        "legacy": False,
        "address": settings.get("address"),
        "port": settings.get("port"),
        "user": {k: copy.deepcopy(settings[k]) for k in ("id", "encryption", "flow", "level", "testpre", "testseed") if k in settings},
        "extra_vnext": {},
    }


def flatten_vless_outbound(outbound: dict) -> tuple[dict, bool]:
    """Convert a single-entry legacy `vnext` VLESS outbound to flat `settings`.

    Returns `(outbound_copy, changed)`. Unknown fields are preserved; conflicting
    or multi-entry layouts raise `CascadeGraphError` without losing data.
    """
    tag = str((outbound or {}).get("tag") or "<unnamed>")
    if not isinstance(outbound, dict) or outbound.get("protocol") != "vless":
        return copy.deepcopy(outbound), False
    settings = outbound.get("settings")
    if not isinstance(settings, dict) or "vnext" not in settings:
        return copy.deepcopy(outbound), False

    endpoint = extract_vless_outbound_endpoint(outbound)
    updated = copy.deepcopy(outbound)
    old_settings = updated["settings"]
    extra_settings = {k: v for k, v in old_settings.items() if k != "vnext"}
    flat_settings: dict = {}
    if endpoint["extra_vnext"]:
        raise CascadeGraphError(
            f"VLESS outbound {tag!r} carries unsupported vnext fields: {sorted(endpoint['extra_vnext'])}"
        )
    if endpoint.get("address") is not None:
        flat_settings["address"] = endpoint["address"]
    if endpoint.get("port") is not None:
        flat_settings["port"] = endpoint["port"]
    for key, val in endpoint["user"].items():
        if key in flat_settings and flat_settings[key] != val:
            raise CascadeGraphError(
                f"VLESS outbound {tag!r} has conflicting field {key!r} during flattening"
            )
        flat_settings[key] = val
    for key, val in extra_settings.items():
        if key in flat_settings and flat_settings[key] != val:
            raise CascadeGraphError(
                f"VLESS outbound {tag!r} has conflicting setting {key!r} during flattening"
            )
        flat_settings[key] = val
    updated["settings"] = flat_settings
    return updated, True


def migrate_entry_profile_outbounds(
    document: dict,
    *,
    cascade_tags: set[str] | None = None,
    allow_foreign_legacy: bool = False,
) -> tuple[dict, list[str]]:
    """Flatten managed `cascade-trunk-*` VLESS outbounds and audit the whole profile.

    Foreign outbounds are never rewritten. If a foreign outbound remains legacy
    `vnext`/`servers` (unless `allow_foreign_legacy=True`), raises `CascadeGraphError`
    naming its tag without revealing credentials.
    """
    if not isinstance(document, dict):
        raise CascadeGraphError("Profile configuration must be a JSON object")
    outbounds = document.get("outbounds")
    if outbounds is None:
        return copy.deepcopy(document), []
    if not isinstance(outbounds, list):
        raise CascadeGraphError("Profile outbounds must be a list")

    updated = copy.deepcopy(document)
    migrated: list[str] = []
    for idx, ob in enumerate(updated["outbounds"]):
        if not isinstance(ob, dict):
            continue
        tag = str(ob.get("tag") or f"index:{idx}")
        protocol = str(ob.get("protocol") or "")
        settings = ob.get("settings") if isinstance(ob.get("settings"), dict) else {}
        is_managed = (
            tag in cascade_tags if cascade_tags is not None else tag.startswith("cascade-trunk-")
        )
        if is_managed and protocol == "vless":
            if "vnext" in settings:
                new_ob, changed = flatten_vless_outbound(ob)
                if changed:
                    updated["outbounds"][idx] = new_ob
                    migrated.append(tag)
            else:
                extract_vless_outbound_endpoint(ob)
        elif not allow_foreign_legacy:
            if protocol == "vless" and "vnext" in settings:
                raise CascadeGraphError(
                    f"Foreign VLESS outbound {tag!r} still uses legacy 'vnext' incompatible with Xray 26.12.22"
                )
            if protocol == "trojan" and "servers" in settings:
                raise CascadeGraphError(
                    f"Foreign Trojan outbound {tag!r} still uses legacy 'servers' incompatible with Xray 26.12.22"
                )
    return updated, migrated


def build_trunk_outbound(cascade_id: str, trunk_info: dict, vless_uuid: str) -> dict:
    """Construct the Entry-side flat `VLESS + REALITY + xtls-rprx-vision-udp443` Trunk outbound."""
    dial_addr = str(trunk_info.get("exit_dial_address") or "").strip()
    if is_loopback_address(dial_addr):
        raise CascadeGraphError(f"Trunk exit_dial_address cannot be loopback: {dial_addr!r}")
    sni = str(trunk_info.get("exit_reality_sni") or "").strip()
    pub = str(trunk_info.get("exit_reality_public_key") or "").strip()
    sid = str(trunk_info.get("exit_reality_short_id") or "").strip()
    if not (sni and pub and sid and isinstance(vless_uuid, str) and vless_uuid.strip()):
        raise CascadeGraphError(f"Trunk configuration for {cascade_id!r} is incomplete")
    return {
        "tag": f"cascade-trunk-{cascade_id}",
        "protocol": "vless",
        "settings": {
            "address": dial_addr,
            "port": 443,
            "id": vless_uuid.strip(),
            "encryption": "none",
            "flow": "xtls-rprx-vision-udp443",
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": sni,
                "publicKey": pub,
                "shortId": sid,
                "fingerprint": "firefox",
            },
        },
    }


def _host_allowed_squads(host: dict) -> set[str] | None:
    """Return allowed squad UUIDs for a Host (`None` means unrestricted / ALL)."""
    sq = host.get("internalSquads")
    if isinstance(sq, dict):
        mode = str(sq.get("mode") or "").strip().upper()
        ids = {_node_ref_id(item) for item in (sq.get("squads") or []) if _node_ref_id(item)}
        if mode == "ALLOW_ONLY":
            return ids
        if mode == "ALL":
            return None
        return ids if ids else None
    if isinstance(sq, list):
        return {_node_ref_id(item) for item in sq if _node_ref_id(item)}
    return None


def _inbound_tag_from_entry(entry: dict) -> str:
    raw = entry.get("rawInbound") if isinstance(entry.get("rawInbound"), dict) else entry
    return str(entry.get("tag") or raw.get("tag") or "")


def compile_entry_cascade_profile(
    entry_raw_config,
    entry_node_uuid: str,
    server_routing_policy,
    state_data: dict,
    panel_users,
    panel_hosts,
    trunk_vless_uuids: dict[str, str],
    *,
    entry_inbounds=None,
    include_ads_block: bool | None = None,
    geodata_cron: str | None = None,
):
    """Compile a fail-closed multi-Cascade Config Profile for one Entry node."""
    config_obj = (
        json.loads(entry_raw_config)
        if isinstance(entry_raw_config, str)
        else copy.deepcopy(entry_raw_config)
    ) if entry_raw_config is not None else {}
    cascades = get_cascades_map(state_data) if "cascades" in (state_data or {}) else {}
    retired_map = get_cascade_retired_routes_map(state_data) if "cascadeRetiredRoutes" in (state_data or {}) else {}
    retired_marks = set(retired_map.get(entry_node_uuid, ()))

    entry_cascades = [
        (cid, cdata)
        for cid, cdata in sorted(cascades.items(), key=lambda kv: (kv[1]["vless_route_id"], kv[0]))
        if cdata["entry_node"]["uuid"] == entry_node_uuid
    ]

    shared = bool(entry_cascades and entry_cascades[0][1].get("access_mode") == "shared")
    inb_source = entry_inbounds if entry_inbounds is not None else (config_obj.get("inbounds") or [])
    classified = classify_entry_cascade_inbounds(inb_source)
    non_trojan_tags = [_inbound_tag_from_entry(classified[k]) for k in CASCADE_PROFILE_KEYS if k in classified]
    trojan_inbounds = find_entry_trojan_inbounds(inb_source)
    trojan_tags = _dedup_preserve_order([_inbound_tag_from_entry(inb) for inb in trojan_inbounds if _inbound_tag_from_entry(inb)])

    compiled_cascades = []
    trunk_outbounds = []
    for cid, cdata in entry_cascades:
        v_uuid = str(trunk_vless_uuids.get(cid) or "").strip()
        trunk_outbounds.append(build_trunk_outbound(cid, cdata["trunk"], v_uuid))
        compiled_cascades.append({
            "inbound_tags": list(non_trojan_tags),
            "vless_route": str(cdata["vless_route_id"]),
            "trunk_tag": f"cascade-trunk-{cid}",
        })

    cascade_state = {
        "protected_mode": bool(entry_cascades or retired_marks),
        "retained_derived_marks": bool(retired_marks),
        "retired_routes": sorted(retired_marks),
        "trunk_outbounds": trunk_outbounds,
        "cascades": compiled_cascades,
        "trojan_inbound_tags": list(trojan_tags),
        "non_trojan_inbound_tags": list(non_trojan_tags),
    }
    if shared:
        cascade_state["access_mode"] = "shared"
    else:
        _add_personal_permissions(cascade_state, entry_cascades, cascades, entry_node_uuid,
                                  inb_source, panel_users, panel_hosts)

    from modules.server_dns import get_node_server_dns

    ads_flag = profile_has_ads_block(config_obj) if include_ads_block is None else bool(include_ads_block)
    geodata = {"assets": [dict(item) for item in GEODATA_ASSETS]}
    if isinstance(geodata_cron, str) and geodata_cron.strip():
        geodata["cron"] = geodata_cron
    return apply_server_routing_to_config(
        entry_raw_config,
        server_routing_policy,
        include_ads_block=ads_flag,
        geodata=geodata,
        cascade_state=cascade_state,
        node_uuid=entry_node_uuid,
        server_dns=get_node_server_dns(state_data, entry_node_uuid),
    )


def _add_personal_permissions(cascade_state, entry_cascades, cascades, entry_node_uuid,
                              inb_source, panel_users, panel_hosts):
    non_trojan_tags = cascade_state["non_trojan_inbound_tags"]
    trojan_tags = cascade_state["trojan_inbound_tags"]
    inbound_uuid_to_tag = {}
    inbound_uuid_to_squads = {}
    for item in inb_source:
        if not isinstance(item, dict) or _is_api_inbound(item):
            continue
        i_uuid = str(item.get("uuid") or "")
        i_tag = _inbound_tag_from_entry(item)
        if i_uuid and i_tag:
            inbound_uuid_to_tag[i_uuid] = i_tag
            active_sq = {_node_ref_id(s) for s in (item.get("activeSquads") or []) if _node_ref_id(s)}
            inbound_uuid_to_squads[i_uuid] = active_sq

    active_users = [
        u for u in (panel_users or [])
        if isinstance(u, dict) and u.get("status") == "ACTIVE" and u.get("id") is not None
    ]

    # Map direct Hosts on this Entry node (`vlessRouteId is None`) to allowed squads per inbound tag.
    direct_host_squads_by_tag: dict[str, set[str] | None] = {}
    for host in panel_hosts or []:
        if not isinstance(host, dict) or host.get("isDisabled") is True:
            continue
        ownership = host_ownership(host)
        if ownership is None:
            continue
        _, h_inb_uuid, h_nodes, h_route = ownership
        if entry_node_uuid not in h_nodes or h_route is not None:
            continue
        h_tag = inbound_uuid_to_tag.get(h_inb_uuid, "")
        if not h_tag:
            continue
        allowed = _host_allowed_squads(host)
        if allowed is None:
            fallback_sq = inbound_uuid_to_squads.get(h_inb_uuid, set())
            allowed = fallback_sq if fallback_sq else None
        existing = direct_host_squads_by_tag.get(h_tag)
        if existing is None and h_tag in direct_host_squads_by_tag:
            continue
        if allowed is None:
            direct_host_squads_by_tag[h_tag] = None
        else:
            direct_host_squads_by_tag.setdefault(h_tag, set()).update(allowed)

    for route, (_, cdata) in zip(cascade_state["cascades"], entry_cascades, strict=True):
        c_squad = cdata["client_squad_uuid"]
        route["users"] = sorted(
            {
                str(int(u["id"]))
                for u in active_users
                if c_squad in {_node_ref_id(s) for s in (u.get("activeInternalSquads") or [])}
            },
            key=int,
        )

    exit_trunk_allow: dict[str, set[str]] = {}
    for cdata in cascades.values():
        if cdata["exit_node"]["uuid"] != entry_node_uuid:
            continue
        tinfo = cdata.get("trunk") or {}
        svc_uname = str(tinfo.get("service_user_name") or "").strip()
        ex_tag = str(tinfo.get("exit_reality_inbound_tag") or "").strip()
        if svc_uname and ex_tag:
            exit_trunk_allow.setdefault(svc_uname, set()).add(ex_tag)

    direct_vless_pairs = []
    exit_trunk_pairs = []
    direct_trojan_users = []
    for u in sorted(active_users, key=lambda item: int(item["id"])):
        uid_str = str(int(u["id"]))
        u_squads = {_node_ref_id(s) for s in (u.get("activeInternalSquads") or []) if _node_ref_id(s)}
        if not u_squads:
            continue
        allowed_non_trojan = [
            tag for tag in non_trojan_tags
            if tag in direct_host_squads_by_tag
            and (direct_host_squads_by_tag[tag] is None or bool(u_squads & direct_host_squads_by_tag[tag]))
        ]
        extra_trunk_tags = sorted(exit_trunk_allow.get(str(u.get("username") or "").strip(), ()))
        if extra_trunk_tags:
            allowed_non_trojan = _dedup_preserve_order([*allowed_non_trojan, *extra_trunk_tags])
        if (allowed_non_trojan or extra_trunk_tags) and isinstance(u.get("vlessUuid"), str) and u["vlessUuid"].strip():
            orig_route = str(extract_uuid_vless_route_id(u["vlessUuid"]))
            if allowed_non_trojan:
                direct_vless_pairs.append((allowed_non_trojan, uid_str, orig_route))
            if extra_trunk_tags:
                exit_trunk_pairs.append((extra_trunk_tags, uid_str, orig_route))
        allowed_trojan = any(
            tag in direct_host_squads_by_tag
            and (direct_host_squads_by_tag[tag] is None or bool(u_squads & direct_host_squads_by_tag[tag]))
            for tag in trojan_tags
        )
        if allowed_trojan and u.get("trojanPassword"):
            direct_trojan_users.append(uid_str)

    cascade_state.update(
        direct_trojan_users=direct_trojan_users,
        direct_vless_pairs=direct_vless_pairs,
        exit_trunk_pairs=exit_trunk_pairs,
    )


def apply_cascade_hosts_and_squad(
    client,
    *,
    cascade_id: str,
    entry_node_uuid: str,
    entry_profile_uuid: str,
    entry_inbounds,
    entry_panel_domain: str,
    entry_reality_domain: str,
    entry_name: str,
    entry_country: str,
    exit_node_uuid: str,
    exit_name: str,
    exit_country: str,
    vless_route_id: int,
    direct_entry: bool,
    direct_exit: bool,
    direct_entry_host_uuids=(),
    direct_exit_host_uuids=(),
    entry_vision_domain: str | None = None,
    disambiguate: bool = False,
) -> dict:
    """Provision Cascade client squad, 5 Cascade Hosts, and additive direct-host permissions."""
    classified = classify_entry_cascade_inbounds(entry_inbounds)
    squad_inbounds = []
    if classified:
        squad_inbounds.extend(
            str(classified[k].get("uuid")) for k in CASCADE_PROFILE_KEYS if k in classified and classified[k].get("uuid")
        )

    all_hosts = client.list_hosts()
    direct_host_refs = {"entry": [], "exit": []}
    for side, host_ids in (("entry", direct_entry_host_uuids), ("exit", direct_exit_host_uuids)):
        allowed = (side == "entry" and direct_entry) or (side == "exit" and direct_exit)
        if not allowed:
            continue
        by_uuid = {str(h.get("uuid")): h for h in all_hosts if isinstance(h, dict) and h.get("uuid")}
        for huuid in host_ids:
            rec = by_uuid.get(str(huuid))
            if rec is None:
                raise CascadeError(f"Direct Host {huuid} for {side} node was not found on the Panel")
            ownership = host_ownership(rec)
            if ownership is None or ownership[3] is not None:
                raise CascadeGraphError(f"Host {huuid} is not a valid direct Host for {side}")
            inb_uuid = ownership[1]
            if inb_uuid not in squad_inbounds:
                squad_inbounds.append(inb_uuid)
            direct_host_refs[side].append(str(huuid))

    for rec in all_hosts:
        own = host_ownership(rec)
        if own is not None and entry_node_uuid in own[2] and own[3] == vless_route_id:
            raise CascadeRouteCollisionError(f"Entry already has a Host with route {vless_route_id}; refusing adoption")
    squad_inbounds = _dedup_preserve_order(squad_inbounds)
    squad_uuid = client.provision_internal_squad(cascade_squad_name(cascade_id), squad_inbounds, create_only=True)

    projected = cascade_host_projection(
        entry_panel_domain,
        entry_reality_domain,
        entry_name,
        entry_country,
        exit_name,
        exit_country,
        vless_route_id,
        entry_vision_domain=entry_vision_domain,
        disambiguate=disambiguate,
    )
    managed_host_uuids = []
    for key in CASCADE_PROFILE_KEYS:
        if key not in classified:
            continue
        inb_uuid = str(classified[key].get("uuid") or "")
        cfg = projected[key]
        payload = {
            "inbound": {
                "configProfileUuid": entry_profile_uuid,
                "configProfileInboundUuid": inb_uuid,
            },
            "nodes": [entry_node_uuid],
            "remark": cfg["remark"],
            "address": cfg["address"],
            "port": cfg["port"],
            "sni": cfg["sni"],
            "path": cfg["path"],
            "host": None,
            "alpn": cfg["alpn"],
            "fingerprint": cfg["fingerprint"],
            "securityLayer": cfg["securityLayer"],
            "internalSquads": {
                "mode": "ALLOW_ONLY",
                "squads": [squad_uuid],
            },
            "vlessRouteId": vless_route_id,
            "isDisabled": False,
        }
        if "mihomoX25519" in cfg:
            payload["mihomoX25519"] = cfg["mihomoX25519"]

        pending = client._record_pending_create("host")
        res = client.request("POST", "/api/hosts", payload)
        data = res.get("response", res) if isinstance(res, dict) else res
        h_uuid = str(data.get("uuid") or "")
        if not h_uuid:
            raise CascadeError(f"Panel created Cascade Host for {key} without UUID")
        client._complete_pending_create(pending, h_uuid)
        managed_host_uuids.append(h_uuid)

    # Additively grant `squad_uuid` onto selected direct Hosts without altering their other squads or identity.
    by_uuid = {str(h.get("uuid")): h for h in client.list_hosts() if isinstance(h, dict) and h.get("uuid")}
    for side in ("entry", "exit"):
        for huuid in direct_host_refs[side]:
            rec = by_uuid[huuid]
            fields = _host_record_fields(rec)
            if not all(k in rec for k in fields):
                raise CascadeError(f"Cannot safely update direct Host {huuid}: snapshot incomplete")
            client._record_transaction_entity("host", huuid, "updated", {k: rec[k] for k in fields})
            cur_sq = rec.get("internalSquads") if isinstance(rec.get("internalSquads"), dict) else {}
            cur_ids = [_node_ref_id(s) for s in (cur_sq.get("squads") or []) if _node_ref_id(s)]
            updated_ids = _dedup_preserve_order([*cur_ids, squad_uuid])
            patch_payload = {k: copy.deepcopy(rec[k]) for k in fields}
            patch_payload["uuid"] = huuid
            patch_payload["internalSquads"] = {
                "mode": cur_sq.get("mode") or "ALLOW_ONLY",
                "squads": updated_ids,
            }
            client.request("PATCH", "/api/hosts", patch_payload)

    return {
        "client_squad_uuid": squad_uuid,
        "managed_host_uuids": managed_host_uuids,
        "direct_host_refs": direct_host_refs,
    }


def remove_cascade_hosts_and_retire_route(client, cascade_entry: dict, state_data: dict) -> int:
    """Remove Cascade Hosts and client squad grants, and retire `vless_route_id` on Entry."""
    squad_uuid = str(cascade_entry["client_squad_uuid"])
    entry_uuid = str(cascade_entry["entry_node"]["uuid"])
    route_id = int(cascade_entry["vless_route_id"])

    by_uuid = {str(h.get("uuid")): h for h in client.list_hosts() if isinstance(h, dict) and h.get("uuid")}
    refs = cascade_entry.get("direct_host_refs") or {}
    for side in ("entry", "exit"):
        for huuid in refs.get(side) or []:
            rec = by_uuid.get(str(huuid))
            if rec is None:
                continue
            fields = _host_record_fields(rec)
            cur_sq = rec.get("internalSquads") if isinstance(rec.get("internalSquads"), dict) else {}
            cur_ids = [_node_ref_id(s) for s in (cur_sq.get("squads") or []) if _node_ref_id(s)]
            if squad_uuid in cur_ids:
                if not all(k in rec for k in fields):
                    raise CascadeError(f"Cannot safely restore direct Host {huuid}: snapshot incomplete")
                client._record_transaction_entity("host", str(huuid), "updated", {k: rec[k] for k in fields})
                patch_payload = {k: copy.deepcopy(rec[k]) for k in fields}
                patch_payload["uuid"] = str(huuid)
                patch_payload["internalSquads"] = {
                    "mode": cur_sq.get("mode") or "ALLOW_ONLY",
                    "squads": [s for s in cur_ids if s != squad_uuid],
                }
                client.request("PATCH", "/api/hosts", patch_payload)

    for huuid in cascade_entry.get("managed_host_uuids") or []:
        client.delete_host(huuid)
    if squad_uuid:
        client.delete_internal_squad(squad_uuid)

    retired_map = state_data.setdefault("cascadeRetiredRoutes", {})
    retired_list = list(retired_map.get(entry_uuid) or [])
    if route_id not in retired_list:
        retired_list.append(route_id)
    retired_map[entry_uuid] = sorted(set(retired_list))
    return route_id

