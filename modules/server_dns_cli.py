#!/usr/bin/env python3
"""Panel-side CLI orchestration, live verification, and transactional rollback for node server DNS."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import Any

from modules.api_client import (
    GoWaveAPIError,
    GoWaveClient,
    atomic_write_state,
    get_cascades_map,
    get_node_server_routing,
    normalize_server_routing_policy,
    record_cascade_routing,
)
from modules.geodata_refresh import DEFAULT_RUNTIME_DIR
from modules.recovery import (
    is_journal_incomplete,
    load_journal_file,
    prune_snapshots,
    record_rollback_sides,
    write_journal_atomically,
)
from modules.server_dns import (
    SERVER_DNS_MODES,
    SERVER_DNS_REGIONS,
    ServerDnsError,
    ServerDnsUnavailableError,
    ServerDnsValidationError,
    build_server_dns_state_entry,
    get_node_server_dns,
    get_server_dns_map,
    is_managed_dns_active,
    load_server_dns_catalog,
    normalize_country_code,
    plan_auto_server_dns,
    plan_operator_server_dns,
    probe_server_dns_groups,
    set_node_server_dns,
)
from modules.server_routing_cli import (
    RoutingCliUsageError,
    resolve_node_in_state,
)
from modules.server_routing_runtime import (
    ServerRoutingRuntimeError,
    check_profile_shared_with_other_nodes,
    migrate_managed_profile_to_standard,
    read_core_instance,
    verify_runtime_readback_local,
)

DEFAULT_STATE_FILE = Path("/var/lib/gowave-auto-nginx/state.json")
DEFAULT_JOURNAL_FILE = Path("/var/lib/gowave-auto-nginx/recovery/journal.json")
DEFAULT_RECOVERY_DIR = Path("/var/lib/gowave-auto-nginx/recovery")
_SAFE_TX_PART_RE = re.compile(r"[^A-Za-z0-9._-]+")


class DnsCliUsageError(ValueError):
    """Raised on invalid `gowave-auto.sh dns ...` CLI arguments."""


class DnsCliRuntimeError(RuntimeError):
    """Raised on server DNS apply, verification, or rollback failures."""


def _read_regular_json_strict(path: Path) -> dict[str, Any]:
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise DnsCliRuntimeError(f"Cannot open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DnsCliRuntimeError(f"{path} is not a regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            data = json.load(handle)
    except ValueError as exc:
        raise DnsCliRuntimeError(f"Invalid JSON in {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(data, dict):
        raise DnsCliRuntimeError(f"Expected JSON object in {path}")
    return data


def _resolve_node_country_from_panel(client: GoWaveClient | None, node_uuid: str, state_data: dict[str, Any]) -> str:
    """Read confirmed/stored `countryCode` for `node_uuid` from Panel (or state fallback) without GeoIP."""
    if client is not None:
        try:
            for item in client.list_nodes():
                if isinstance(item, dict) and str(item.get("uuid") or "") == str(node_uuid):
                    cc = normalize_country_code(item.get("countryCode"))
                    if cc:
                        return cc
        except Exception:
            pass
    for item in state_data.get("nodes") or []:
        if isinstance(item, dict) and str(item.get("uuid") or "") == str(node_uuid):
            cc = normalize_country_code(item.get("countryCode"))
            if cc:
                return cc
    existing = get_node_server_dns(state_data, node_uuid)
    if isinstance(existing, dict):
        return normalize_country_code(existing.get("confirmedCountry"))
    return ""


def _node_dns_query_strategy(state_data: dict[str, Any], node_uuid: str) -> str:
    """Select Xray DNS queryStrategy from the node's recorded IPv6 capability."""
    for item in state_data.get("nodes") or []:
        if not isinstance(item, dict) or str(item.get("uuid") or "") != str(node_uuid):
            continue
        if isinstance(item.get("ipv6"), bool):
            return "UseIP" if item["ipv6"] else "UseIPv4"
        hysteria = item.get("hysteria2") if isinstance(item.get("hysteria2"), dict) else {}
        if isinstance(hysteria.get("ipv6"), bool):
            return "UseIP" if hysteria["ipv6"] else "UseIPv4"
    return "UseIPv4"


def _compile_node_candidate_with_dns(
    client: GoWaveClient,
    state_data: dict[str, Any],
    node_uuid: str,
    profile_uuid: str,
    dns_entry: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compile candidate Xray config for `node_uuid` preserving cascades and server routing."""
    os.environ["GOWAVE_DNS_QUERY_STRATEGY"] = _node_dns_query_strategy(state_data, node_uuid)
    check_profile_shared_with_other_nodes(client, profile_uuid, node_uuid)
    profile = client.get_config_profile(profile_uuid)
    policy = get_node_server_routing(state_data, node_uuid) or normalize_server_routing_policy({"preset": "off"})

    has_entry_cascades = any(
        isinstance(c, dict) and (c.get("entry_node") or {}).get("uuid") == node_uuid
        for c in (state_data.get("cascades") or {}).values()
    )
    has_retired_routes = bool((state_data.get("cascadeRetiredRoutes") or {}).get(node_uuid))

    if has_entry_cascades or has_retired_routes:
        from modules.cascade import compile_entry_cascade_profile, lookup_trunk_service_vless_uuid
        from modules.cascade_cli import _assert_isolated_roles, _check_cascade_ownership, _verified_users_snapshot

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
        next_state = copy.deepcopy(state_data)
        if dns_entry is not None:
            set_node_server_dns(next_state, node_uuid, dns_entry)
        candidate = compile_entry_cascade_profile(
            profile["config"],
            node_uuid,
            policy,
            next_state,
            all_users,
            all_hosts,
            trunk_vless_uuids,
            entry_inbounds=entry_inbounds,
            include_ads_block=True,
        )
    else:
        candidate = migrate_managed_profile_to_standard(
            profile["config"],
            policy_entry=policy,
            node_uuid=node_uuid,
            dns_entry=dns_entry,
        )

    return profile, candidate


def _probe_domains_for_entry(dns_entry: dict[str, Any] | None, catalog: dict[str, Any]) -> tuple[dict[str, str], str]:
    if not is_managed_dns_active(dns_entry):
        return {}, ""
    assert dns_entry is not None
    intl_cat = catalog.get("international") or {}
    probe_domains: dict[str, str] = {
        "international": str(intl_cat.get("probeDomain") or "example.com"),
    }
    ca_file = str(intl_cat.get("caFile") or "")
    reg = str(dns_entry.get("region") or "")
    if dns_entry.get("profileKind") in ("combined", "custom-split") and reg:
        reg_cat = catalog.get(reg) or {}
        probe_domains["local"] = str(reg_cat.get("probeDomain") or "example.com")
        if reg_cat.get("caFile"):
            ca_file = str(reg_cat["caFile"])
    return probe_domains, ca_file


def _run_remote_doh_probe(
    node_auto_sh: str,
    ssh_host: str,
    ssh_port: str,
    ssh_user: str,
    known_hosts: str,
    ssh_key: str,
    probe_payload: dict[str, Any],
) -> dict[str, Any]:
    proc = subprocess.run(
        ["bash", node_auto_sh, "remote_probe_doh", ssh_host, str(ssh_port), ssh_user, "5"],
        input=json.dumps(probe_payload),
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
        raise DnsCliRuntimeError(proc.stderr.strip() or proc.stdout.strip() or "remote DoH probe failed")
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise DnsCliRuntimeError(f"Unparseable remote DoH probe output: {proc.stdout[:200]}") from exc


def parse_dns_cli_args(argv: list[str]) -> dict[str, Any]:
    """Parse `gowave-auto.sh dns <status|check|set> ...` CLI arguments."""
    if not argv:
        raise DnsCliUsageError(
            "Usage: gowave-auto.sh dns {status [node] [--json] | check [node] [--json] | "
            "set <node> <auto|regional <RU|CN|IR>|international|custom --servers <urls> [--region <RU|CN|IR> --local-servers <urls>]|system>}"
        )
    subcmd = argv[0]
    rest = list(argv[1:])

    if subcmd in ("status", "check"):
        selector = ""
        as_json = False
        ssh_port = "22"
        ssh_user = "root"
        ssh_key = ""
        known_hosts = "/root/.ssh/known_hosts"
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            if tok == "--json":
                as_json = True
                idx += 1
            elif tok == "--ssh-port":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--ssh-port requires a value")
                ssh_port = rest[idx]
                idx += 1
            elif tok == "--ssh-user":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--ssh-user requires a value")
                ssh_user = rest[idx]
                idx += 1
            elif tok == "--ssh-key":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--ssh-key requires a value")
                ssh_key = rest[idx]
                idx += 1
            elif tok == "--known-hosts":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--known-hosts requires a value")
                known_hosts = rest[idx]
                idx += 1
            elif tok.startswith("-"):
                raise DnsCliUsageError(f"Unknown option for 'dns {subcmd}': {tok}")
            elif not selector:
                selector = tok
                idx += 1
            else:
                raise DnsCliUsageError(f"Unexpected positional argument: {tok}")
        return {
            "subcommand": subcmd,
            "node": selector,
            "json": as_json,
            "sshPort": ssh_port,
            "sshUser": ssh_user,
            "sshKey": ssh_key,
            "knownHosts": known_hosts,
        }

    if subcmd == "set":
        if len(rest) < 2:
            raise DnsCliUsageError(
                "Usage: gowave-auto.sh dns set <node> <auto|regional <RU|CN|IR>|international|custom|system> [options]"
            )
        selector = rest[0]
        mode = rest[1].strip().lower()
        if mode not in SERVER_DNS_MODES:
            raise DnsCliUsageError(
                f"Unsupported DNS mode {rest[1]!r}; expected one of: auto, regional, international, custom, system"
            )
        region = ""
        servers_raw: list[str] = []
        local_servers_raw: list[str] = []
        ssh_port = "22"
        ssh_user = "root"
        ssh_key = ""
        known_hosts = "/root/.ssh/known_hosts"
        assume_yes = False
        idx = 2
        if mode == "regional" and idx < len(rest) and not rest[idx].startswith("-"):
            region = rest[idx].strip().upper()
            idx += 1
        while idx < len(rest):
            tok = rest[idx]
            if tok == "--region":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--region requires RU, CN, or IR")
                region = rest[idx].strip().upper()
                idx += 1
            elif tok == "--servers":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--servers requires one or more comma-separated https:// URLs")
                servers_raw.extend(part.strip() for part in rest[idx].split(",") if part.strip())
                idx += 1
            elif tok == "--local-servers":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--local-servers requires one or more comma-separated https:// URLs")
                local_servers_raw.extend(part.strip() for part in rest[idx].split(",") if part.strip())
                idx += 1
            elif tok == "--ssh-port":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--ssh-port requires a value")
                ssh_port = rest[idx]
                idx += 1
            elif tok == "--ssh-user":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--ssh-user requires a value")
                ssh_user = rest[idx]
                idx += 1
            elif tok == "--ssh-key":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--ssh-key requires a value")
                ssh_key = rest[idx]
                idx += 1
            elif tok == "--known-hosts":
                idx += 1
                if idx >= len(rest):
                    raise DnsCliUsageError("--known-hosts requires a value")
                known_hosts = rest[idx]
                idx += 1
            elif tok in ("--yes", "-y"):
                assume_yes = True
                idx += 1
            else:
                raise DnsCliUsageError(f"Unknown argument for 'dns set': {tok}")
        if mode == "regional" and region not in SERVER_DNS_REGIONS:
            raise DnsCliUsageError("Regional mode requires region RU, CN, or IR")
        if mode == "custom" and not servers_raw:
            raise DnsCliUsageError("Custom mode requires --servers <https-url>[,<https-url>...]")
        return {
            "subcommand": "set",
            "node": selector,
            "mode": mode,
            "region": region,
            "servers": servers_raw,
            "localServers": local_servers_raw,
            "sshPort": ssh_port,
            "sshUser": ssh_user,
            "sshKey": ssh_key,
            "knownHosts": known_hosts,
            "yes": assume_yes,
        }

    raise DnsCliUsageError(f"Unknown dns subcommand {subcmd!r}; expected status, check, or set")


def list_nodes_from_state(state_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Return normalized traffic node entries from state.json (same schema as resolve_node_in_state)."""
    nodes = state_data.get("nodes")
    if not isinstance(nodes, list):
        return []
    local_node_uuid = str(state_data.get("localNodeUuid") or "")
    local_profile_uuid = str(state_data.get("profileUuid") or "")
    normalized: list[dict[str, Any]] = []
    for raw in nodes:
        if not isinstance(raw, dict):
            continue
        address = str(raw.get("address") or "")
        is_local = address == "127.0.0.1" or (
            bool(local_node_uuid) and str(raw.get("uuid") or "") == local_node_uuid
        )
        uid = str(raw.get("uuid") or (local_node_uuid if is_local else ""))
        puid = str(raw.get("profileUuid") or (local_profile_uuid if is_local else ""))
        normalized.append(
            {
                "uuid": uid,
                "name": str(raw.get("name") or ""),
                "address": address,
                "port": int(raw.get("port") or 3002),
                "profileUuid": puid,
                "isLocal": is_local,
            }
        )
    return normalized


def build_dns_status_report(
    state_data: dict[str, Any],
    *,
    selector: str = "",
    client: GoWaveClient | None = None,
) -> dict[str, Any]:
    """Build a structured read-only DNS status report for one or all nodes."""
    if selector:
        nodes = [resolve_node_in_state(state_data, selector)]
    else:
        nodes = list_nodes_from_state(state_data)

    dns_map = get_server_dns_map(state_data)
    panel_countries: dict[str, str] = {}
    if client is not None:
        try:
            for pnode in client.list_nodes():
                if isinstance(pnode, dict) and pnode.get("uuid"):
                    panel_countries[str(pnode["uuid"])] = normalize_country_code(pnode.get("countryCode"))
        except Exception:
            pass

    rows: list[dict[str, Any]] = []
    for node in nodes:
        uid = node["uuid"]
        entry = dns_map.get(uid)
        stored_cc = panel_countries.get(uid) or _resolve_node_country_from_panel(None, uid, state_data)
        row: dict[str, Any] = {
            "nodeUuid": uid,
            "nodeName": node["name"],
            "address": node["address"],
            "isLocal": bool(node["isLocal"]),
            "profileUuid": node["profileUuid"],
            "countryCode": stored_cc,
            "managed": entry is not None,
            "mode": entry["mode"] if entry else "legacy-unmanaged",
            "status": entry["status"] if entry else "inactive",
            "source": entry["source"] if entry else "unconfirmed",
            "confirmedCountry": entry["confirmedCountry"] if entry else stored_cc,
            "region": entry["region"] if entry else "",
            "profileKind": entry["profileKind"] if entry else "system",
            "reason": entry["reason"] if entry else "",
            "localServers": [s["url"] for s in entry["localServers"]] if entry else [],
            "internationalServers": [s["url"] for s in entry["internationalServers"]] if entry else [],
            "entry": entry,
        }
        rows.append(row)
    return {"nodes": rows}


def format_dns_status_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    nodes = report.get("nodes") or []
    if not nodes:
        return "No traffic nodes are registered in state.json."
    for row in nodes:
        kind = row["profileKind"]
        mode = row["mode"]
        status = row["status"]
        region = row["region"] or "-"
        cc = row["confirmedCountry"] or row["countryCode"] or "unconfirmed"
        lines.append(
            f"Node: {row['nodeName']} ({row['nodeUuid']}, {row['address']})"
        )
        lines.append(
            f"  Mode: {mode} | Status: {status} | Profile: {kind} | Source: {row['source']}"
        )
        lines.append(
            f"  Node country: {cc} | DNS split region: {region}"
        )
        if row["localServers"]:
            lines.append(f"  Local DoH group: {', '.join(row['localServers'])}")
        if row["internationalServers"]:
            lines.append(f"  International/general DoH group: {', '.join(row['internationalServers'])}")
        if mode == "system":
            lines.append("  Note: System OS DNS mode is active (no Xray DoH split).")
        elif row["reason"]:
            lines.append(f"  Reason: {row['reason']}")
        elif not row["managed"]:
            lines.append("  Note: Legacy node without managed serverDns record; existing resolution preserved.")
    return "\n".join(lines)


def rollback_server_dns(
    journal_path: str | Path,
    state_path: str | Path,
    *,
    base_url: str = "http://127.0.0.1:3000",
    remote_readback=None,
    remote_probe=None,
    remote_core_identity=None,
    local_runtime_dir: Path = DEFAULT_RUNTIME_DIR,
    catalog: dict[str, Any] | None = None,
) -> bool:
    """Restore snapshot profile and state, then synchronously confirm live node config and groups.

    Marks the journal `SERVER_DNS_ROLLED_BACK` only when both Panel API restoration
    and live node verification (runtime readback + pre-change DoH group probe if
    active in snapshot) succeed. Otherwise leaves `SERVER_DNS_ROLLBACK_REQUIRED`
    (`INCOMPLETE`) so the operator sees an explicit unfinished transaction.
    """
    jpath = Path(journal_path)
    jdata = load_journal_file(str(jpath))
    if jdata.get("op") != "server_dns":
        raise DnsCliRuntimeError(f"Journal at {jpath} is not a server_dns transaction")
    snap_dir = Path(str(jdata.get("snapshot_dir") or ""))
    before_profile_path = snap_dir / "before-profile.json"
    before_state_path = snap_dir / "before-state.json"
    if not before_profile_path.is_file() or not before_state_path.is_file():
        record_rollback_sides(str(jpath), "INCOMPLETE", "INCOMPLETE")
        print(
            "INCOMPLETE: server_dns rollback snapshot files are missing; manual verification required.",
            file=sys.stderr,
        )
        return False

    before_profile = _read_regular_json_strict(before_profile_path)
    before_state = _read_regular_json_strict(before_state_path)
    before_config = (
        json.loads(before_profile["config"])
        if isinstance(before_profile["config"], str)
        else before_profile["config"]
    )
    is_local = bool(jdata.get("is_local", True))
    node_uuid = str(jdata.get("node_uuid") or "")
    before_dns = get_node_server_dns(before_state, node_uuid)
    cat = catalog if catalog is not None else load_server_dns_catalog()

    api_status = "INCOMPLETE"
    node_status = "INCOMPLETE"
    errors: list[str] = []
    previous_core = ""
    try:
        if is_local:
            pid, starttime = read_core_instance()
            previous_core = f"{pid}:{starttime}"
        elif remote_core_identity is not None:
            previous_core = str(remote_core_identity() or "").strip()
    except Exception:
        previous_core = ""

    profile_changed = True
    try:
        client = GoWaveClient.management(str(state_path), base_url)
        # An interrupted apply can already have restored the exact snapshot, so
        # the restoring PATCH changes nothing and the core is never restarted;
        # waiting for a new core identity would never finish. Only a PATCH that
        # actually edits the profile owes the restarted core.
        current_profile = client.get_config_profile(before_profile["uuid"])
        current_config = current_profile.get("config")
        if isinstance(current_config, str):
            current_config = json.loads(current_config)
        profile_changed = current_config != before_config
        client.patch_config_profile(
            before_profile["uuid"],
            before_profile["name"],
            before_profile["config"],
        )
        atomic_write_state(before_state, str(state_path))
        api_status = "ROLLED_BACK"
    except Exception as exc:
        errors.append(f"Panel/state restore failed: {exc}")

    if api_status == "ROLLED_BACK":
        expected_doc = before_config
        waited_previous_core = previous_core if profile_changed else ""
        try:
            if is_local:
                verify_runtime_readback_local(
                    expected_doc,
                    runtime_dir=local_runtime_dir,
                    timeout_s=120.0,
                    rollback=True,
                    previous_core=waited_previous_core,
                )
            elif remote_readback is not None:
                remote_readback(expected_doc, waited_previous_core)
            else:
                raise DnsCliRuntimeError("Remote node rollback readback verifier unavailable")

            # A restored DNS block can be live while the Panel is still replacing users.
            client.wait_for_user_resync_window((node_uuid,))
            if is_managed_dns_active(before_dns):
                probe_domains, ca_file = _probe_domains_for_entry(before_dns, cat)
                if is_local:
                    probe_res = probe_server_dns_groups(
                        before_dns,
                        probe_domains=probe_domains,
                        timeout_s=5.0,
                        ca_file=ca_file or None,
                    )
                elif remote_probe is not None:
                    probe_res = remote_probe({
                        "dnsEntry": before_dns,
                        "probeDomains": probe_domains,
                        "timeout": 5.0,
                        "caFile": ca_file,
                    })
                else:
                    raise DnsCliRuntimeError("Remote node DoH probe verifier unavailable")
                if not probe_res.get("ok"):
                    raise DnsCliRuntimeError(f"Restored DoH groups failed live check: {json.dumps(probe_res)}")
            node_status = "ROLLED_BACK"
        except Exception as exc:
            errors.append(f"Live node rollback verification failed: {exc}")
            node_status = "INCOMPLETE"

    verified = record_rollback_sides(str(jpath), node_status, api_status)
    if not verified:
        jdata_after = load_journal_file(str(jpath))
        jdata_after["rollback_errors"] = errors
        write_journal_atomically(str(jpath), jdata_after)
        print(
            "INCOMPLETE: server_dns rollback could not be confirmed on all sides "
            f"(api={api_status}, node={node_status}): {'; '.join(errors)}",
            file=sys.stderr,
        )
    return verified


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("Error: internal server_dns_cli mode is required", file=sys.stderr)
        return 2
    mode = args[0]
    rest = args[1:]

    if mode == "parse-args":
        parsed = parse_dns_cli_args(rest)
        print(json.dumps(parsed))
        return 0

    if mode == "status":
        state_path = Path(rest[0]) if rest else DEFAULT_STATE_FILE
        selector = rest[1] if len(rest) > 1 else ""
        as_json = (rest[2] == "1") if len(rest) > 2 else False
        state_data = _read_regular_json_strict(state_path)
        client = None
        try:
            client = GoWaveClient.management(str(state_path), os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000"))
        except Exception:
            pass
        report = build_dns_status_report(state_data, selector=selector, client=client)
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            print(format_dns_status_text(report))
        return 0

    if mode == "check":
        state_path = Path(rest[0])
        selector = rest[1] if len(rest) > 1 else ""
        as_json = (rest[2] == "1") if len(rest) > 2 else False
        node_auto_sh = rest[3] if len(rest) > 3 else ""
        ssh_port = rest[4] if len(rest) > 4 else "22"
        ssh_user = rest[5] if len(rest) > 5 else "root"
        known_hosts = rest[6] if len(rest) > 6 else "/root/.ssh/known_hosts"
        ssh_key = rest[7] if len(rest) > 7 else ""
        state_data = _read_regular_json_strict(state_path)
        client = None
        try:
            client = GoWaveClient.management(str(state_path), os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000"))
        except Exception:
            pass
        report = build_dns_status_report(state_data, selector=selector, client=client)
        catalog = load_server_dns_catalog()
        overall_ok = True
        for row in report["nodes"]:
            entry = row["entry"]
            if not is_managed_dns_active(entry):
                row["probe"] = {"active": False, "ok": True, "groups": {}}
                continue
            probe_domains, ca_file = _probe_domains_for_entry(entry, catalog)
            if row["isLocal"]:
                probe_res = probe_server_dns_groups(
                    entry, probe_domains=probe_domains, timeout_s=5.0, ca_file=ca_file or None
                )
            else:
                if not node_auto_sh:
                    raise DnsCliRuntimeError("Remote node check requires gowave-node-auto.sh path")
                probe_res = _run_remote_doh_probe(
                    node_auto_sh,
                    row["address"],
                    ssh_port,
                    ssh_user,
                    known_hosts,
                    ssh_key,
                    {
                        "dnsEntry": entry,
                        "probeDomains": probe_domains,
                        "timeout": 5.0,
                        "caFile": ca_file,
                    },
                )
            row["probe"] = probe_res
            if not probe_res.get("ok"):
                overall_ok = False
        report["ok"] = overall_ok
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            for row in report["nodes"]:
                print(format_dns_status_text({"nodes": [row]}))
                probe = row.get("probe") or {}
                if not probe.get("active"):
                    print("  Check: no active managed DoH groups.")
                else:
                    for gname, gres in (probe.get("groups") or {}).items():
                        verdict = "OK" if gres.get("ok") else "FAIL"
                        print(f"  Group {gname} ({gres.get('domain')}): {verdict}")
                        for srv in gres.get("servers") or []:
                            s_state = f"OK (rcode={srv.get('rcode')}, ancount={srv.get('ancount')})" if srv.get("ok") else f"FAIL ({srv.get('error')})"
                            print(f"    - {srv.get('url')} [{srv.get('ip')}]: {s_state}")
        return 0 if overall_ok else 1

    if mode == "plan-auto-install":
        # Compute automatic DNS entry for a newly installed/added node without calling GeoIP.
        state_path = Path(rest[0])
        node_uuid = rest[1]
        explicit_country = rest[2] if len(rest) > 2 else ""
        workdir = Path(rest[3])
        state_data = _read_regular_json_strict(state_path)
        base_url = os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000")
        client = GoWaveClient.management(str(state_path), base_url)

        node_meta = resolve_node_in_state(state_data, node_uuid)
        profile_uuid = node_meta["profileUuid"]

        # Preserve any already-saved decision for this UUID (re-run/upgrade safety).
        existing = get_node_server_dns(state_data, node_uuid)
        if existing is not None:
            (workdir / "plan.json").write_text(
                json.dumps({"action": "preserve", "entry": existing}, indent=2),
                encoding="utf-8",
            )
            return 0

        # Also preserve any pre-existing unmanaged `dns` block on legacy profiles.
        profile = client.get_config_profile(profile_uuid)
        raw_cfg = json.loads(profile["config"]) if isinstance(profile["config"], str) else profile["config"]
        if isinstance(raw_cfg, dict) and raw_cfg.get("dns"):
            (workdir / "plan.json").write_text(
                json.dumps({"action": "preserve-unmanaged", "entry": None}, indent=2),
                encoding="utf-8",
            )
            return 0

        cc_explicit = normalize_country_code(explicit_country)
        if cc_explicit:
            cc = cc_explicit
            source = "install-confirmed"
        else:
            cc = _resolve_node_country_from_panel(client, node_uuid, state_data)
            source = "stored-country" if cc else "unconfirmed"

        catalog = load_server_dns_catalog()
        entry, meta = plan_auto_server_dns(cc, source=source, profile_uuid=profile_uuid, catalog=catalog)
        if entry["status"] != "active":
            set_node_server_dns(state_data, node_uuid, entry)
            atomic_write_state(state_data, str(state_path))
            (workdir / "plan.json").write_text(
                json.dumps({"action": "recorded-inactive", "entry": entry}, indent=2),
                encoding="utf-8",
            )
            return 0

        _, candidate = _compile_node_candidate_with_dns(client, state_data, node_uuid, profile_uuid, entry)
        probe_domains, ca_file = _probe_domains_for_entry(entry, catalog)
        (workdir / "before-profile.json").write_text(
            json.dumps({"uuid": profile_uuid, "name": profile["name"], "config": profile["config"]}),
            encoding="utf-8",
        )
        (workdir / "candidate.json").write_text(json.dumps(candidate, indent=2), encoding="utf-8")
        (workdir / "next_entry.json").write_text(json.dumps(entry, indent=2), encoding="utf-8")
        (workdir / "probe_payload.json").write_text(
            json.dumps({
                "dnsEntry": entry,
                "probeDomains": probe_domains,
                "timeout": 5.0,
                "caFile": ca_file,
            }),
            encoding="utf-8",
        )
        (workdir / "meta.json").write_text(
            json.dumps({
                "nodeUuid": node_uuid,
                "nodeName": node_meta["name"],
                "address": node_meta["address"],
                "isLocal": bool(node_meta["isLocal"]),
                "profileUuid": profile_uuid,
                "profileName": profile["name"],
                "region": entry["region"],
            }),
            encoding="utf-8",
        )
        (workdir / "plan.json").write_text(
            json.dumps({"action": "apply", "entry": entry, "requiresGeosite": meta.get("requiresGeosite") or []}, indent=2),
            encoding="utf-8",
        )
        return 0

    if mode == "record-install-result":
        # Record either active or rejected auto DNS decision after initial install/node add.
        state_path = Path(rest[0])
        node_uuid = rest[1]
        outcome = rest[2]  # "active" or "rejected"
        entry_path = Path(rest[3])
        reason = rest[4] if len(rest) > 4 else ""
        before_profile_path = Path(rest[5]) if len(rest) > 5 and rest[5] else None
        state_data = _read_regular_json_strict(state_path)
        entry = _read_regular_json_strict(entry_path)

        if outcome == "active":
            set_node_server_dns(state_data, node_uuid, entry)
            atomic_write_state(state_data, str(state_path))
            return 0

        if before_profile_path is not None and before_profile_path.is_file():
            before_profile = _read_regular_json_strict(before_profile_path)
            client = GoWaveClient.management(
                str(state_path), os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000")
            )
            client.patch_config_profile(
                before_profile["uuid"],
                before_profile["name"],
                before_profile["config"],
            )

        rejected = build_server_dns_state_entry(
            mode="auto",
            status="rejected",
            source=entry["source"],
            confirmed_country=entry["confirmedCountry"],
            region=entry["region"],
            profile_kind="system",
            local_servers=[],
            international_servers=[],
            reason=reason or "probe_failed: required DoH group verification failed during installation",
            profile_uuid=entry["profileUuid"],
        )
        set_node_server_dns(state_data, node_uuid, rejected)
        atomic_write_state(state_data, str(state_path))
        return 0

    if mode == "prepare":
        state_path = Path(rest[0])
        journal_path = Path(rest[1])
        recovery_dir = Path(rest[2])
        workdir = Path(rest[3])
        parsed_json_path = Path(rest[4])

        incomplete, _jdata, reason = is_journal_incomplete(journal_path)
        if incomplete:
            raise DnsCliRuntimeError(f"Cannot modify server DNS while recovery journal is incomplete: {reason}")

        parsed = _read_regular_json_strict(parsed_json_path)
        state_data = _read_regular_json_strict(state_path)
        node = resolve_node_in_state(state_data, parsed["node"])
        node_uuid = node["uuid"]
        profile_uuid = node["profileUuid"]

        base_url = os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000")
        client = GoWaveClient.management(str(state_path), base_url)
        stored_cc = _resolve_node_country_from_panel(client, node_uuid, state_data)
        catalog = load_server_dns_catalog()

        # Validate operator choice and custom URLs BEFORE any DoH probe or profile mutation.
        next_entry, plan_meta = plan_operator_server_dns(
            parsed["mode"],
            confirmed_country=stored_cc,
            region=parsed.get("region") or "",
            servers=parsed.get("servers") or [],
            local_servers=parsed.get("localServers") or [],
            profile_uuid=profile_uuid,
            catalog=catalog,
        )

        profile, candidate = _compile_node_candidate_with_dns(
            client, state_data, node_uuid, profile_uuid, next_entry
        )
        probe_domains, ca_file = _probe_domains_for_entry(next_entry, catalog)

        safe_node = _SAFE_TX_PART_RE.sub("_", node_uuid)[:24]
        tx_id = f"sdns_{int(time.time())}_{os.getpid()}_{safe_node}"
        snap_dir = recovery_dir / f"server-dns-{tx_id}"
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
        (workdir / "next_entry.json").write_text(json.dumps(next_entry, indent=2), encoding="utf-8")
        (workdir / "probe_payload.json").write_text(
            json.dumps({
                "dnsEntry": next_entry,
                "probeDomains": probe_domains,
                "timeout": 5.0,
                "caFile": ca_file,
            }),
            encoding="utf-8",
        )
        (workdir / "meta.json").write_text(
            json.dumps({
                "transactionId": tx_id,
                "snapshotDir": str(snap_dir),
                "nodeUuid": node_uuid,
                "nodeName": node["name"],
                "address": node["address"],
                "isLocal": bool(node["isLocal"]),
                "profileUuid": profile_uuid,
                "profileName": profile["name"],
                "mode": next_entry["mode"],
                "region": next_entry["region"],
                "profileKind": next_entry["profileKind"],
                "requiresGeosite": plan_meta.get("requiresGeosite") or [],
            }),
            encoding="utf-8",
        )

        write_journal_atomically(
            str(journal_path),
            {
                "transaction_id": tx_id,
                "op": "server_dns",
                "state": "SERVER_DNS_PREPARED",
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
        meta_path, candidate_path, state_path_s = Path(rest[0]), Path(rest[1]), rest[2]
        meta = _read_regular_json_strict(meta_path)
        candidate = _read_regular_json_strict(candidate_path)
        client = GoWaveClient.management(
            state_path_s, os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000")
        )
        client.patch_config_profile(meta["profileUuid"], meta["profileName"], candidate)
        return 0

    if mode == "commit":
        state_path_s, journal_path_s, meta_path_s, entry_path_s = rest[:4]
        meta = _read_regular_json_strict(Path(meta_path_s))
        next_entry = _read_regular_json_strict(Path(entry_path_s))
        state_data = _read_regular_json_strict(Path(state_path_s))
        set_node_server_dns(state_data, meta["nodeUuid"], next_entry)
        if state_data.get("cascades"):
            candidate = _read_regular_json_strict(Path(meta_path_s).with_name("candidate.json"))
            record_cascade_routing(state_data, meta["nodeUuid"], candidate)
        atomic_write_state(state_data, state_path_s)
        jdata = load_journal_file(journal_path_s)
        jdata["state"] = "SERVER_DNS_COMMITTED"
        jdata["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(journal_path_s, jdata)
        prune_snapshots(str(Path(journal_path_s).resolve().parent), journal_path=journal_path_s)
        return 0

    if mode == "abort-prepared":
        journal_path_s = rest[0]
        jdata = load_journal_file(journal_path_s)
        jdata["state"] = "SERVER_DNS_ROLLED_BACK"
        jdata["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(journal_path_s, jdata)
        return 0

    if mode == "rollback":
        journal_path_s, state_path_s = rest[0], rest[1]
        node_auto_sh = rest[2] if len(rest) > 2 else ""
        ssh_host = rest[3] if len(rest) > 3 else ""
        ssh_port = rest[4] if len(rest) > 4 else "22"
        ssh_user = rest[5] if len(rest) > 5 else "root"
        known_hosts = rest[6] if len(rest) > 6 else "/root/.ssh/known_hosts"
        ssh_key = rest[7] if len(rest) > 7 else ""
        local_runtime_dir = Path(rest[8]) if len(rest) > 8 else DEFAULT_RUNTIME_DIR

        remote_rb = None
        remote_pr = None
        remote_ci = None
        remote_env = {
            **os.environ,
            "SSH_KNOWN_HOSTS": known_hosts,
            "GOWAVE_SSH_KEY": ssh_key,
        }
        if node_auto_sh and ssh_host:
            def _rb(expected_doc: dict[str, Any], previous_core: str = "") -> None:
                proc = subprocess.run(
                    ["bash", node_auto_sh, "remote_readback_config", ssh_host, str(ssh_port), ssh_user, "120", "1"],
                    input=json.dumps(expected_doc),
                    capture_output=True,
                    text=True,
                    env={**remote_env, "GOWAVE_REMOTE_PREVIOUS_CORE": previous_core},
                    check=False,
                )
                if proc.returncode != 0:
                    raise DnsCliRuntimeError(proc.stderr.strip() or "remote rollback readback failed")

            def _pr(payload: dict[str, Any]) -> dict[str, Any]:
                return _run_remote_doh_probe(
                    node_auto_sh, ssh_host, ssh_port, ssh_user, known_hosts, ssh_key, payload
                )

            def _ci() -> str:
                proc = subprocess.run(
                    ["bash", node_auto_sh, "remote_core_identity", ssh_host, str(ssh_port), ssh_user],
                    capture_output=True,
                    text=True,
                    env=remote_env,
                    check=False,
                )
                if proc.returncode != 0:
                    return ""
                lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
                return lines[-1] if lines else ""

            remote_rb = _rb
            remote_pr = _pr
            remote_ci = _ci

        ok = rollback_server_dns(
            journal_path_s,
            state_path_s,
            base_url=os.environ.get("GOWAVE_PANEL_BASE_URL", "http://127.0.0.1:3000"),
            remote_readback=remote_rb,
            remote_probe=remote_pr,
            remote_core_identity=remote_ci,
            local_runtime_dir=local_runtime_dir,
        )
        return 0 if ok else 1

    print(f"Error: unsupported internal server_dns_cli mode {mode!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (DnsCliUsageError, RoutingCliUsageError, ServerDnsValidationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except (DnsCliRuntimeError, ServerDnsUnavailableError, ServerDnsError, ServerRoutingRuntimeError, GoWaveAPIError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)
