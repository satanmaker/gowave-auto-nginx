#!/usr/bin/env python3
"""Target-node verification, runtime readback, and safe profile migration helpers.

Provides shared validation logic for `modules/node.sh`, `gowave-node-auto.sh`,
and `gowave-auto.sh` without exposing tokens or secrets on command-line argv.
"""
from __future__ import annotations

import argparse
import copy
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from modules.api_client import (
    GEODATA_ASSETS,
    LEGACY_MANDATORY_BLOCK_IPS,
    STANDARD_SNIFFING,
    _API_OUTBOUND_TAGS,
    _is_api_inbound,
    _is_api_rule,
    _apply_inbound_transport_hygiene,
    _managed_inbound_uses_nonstandard_fakedns,
    apply_server_routing_to_config,
    build_direct_outbound,
    extract_managed_inbound_tags,
    normalize_server_routing_policy,
    profile_geodata,
    profile_geodata_assets,
    profile_geodata_outbound,
    profile_has_external_geodata_assets,
    select_geodata_outbound,
    server_routing_is_active,
)
from modules.geodata_refresh import (
    DEFAULT_NODE_BIN,
    DEFAULT_RUNTIME_DIR,
    GeodataRefreshError,
    _parse_xray_timestamp,
    read_core_instance,
    read_node_internal_config,
)

PINNED_XRAY_CORE_VERSION = "26.11.9"
_XRAY_VER_RE = re.compile(r"\bXray\s+v?([0-9]+(?:\.[0-9]+)+)\b")
_SEMVER_RE = re.compile(r"\bv?([0-9]+(?:\.[0-9]+){1,})\b")
_RUNTIME_ERROR_MARKERS = (
    "[Error] common/geodata:",
    "[Error] app/geodata:",
    "Failed to start",
    "failed to load config",
)


class ServerRoutingRuntimeError(RuntimeError):
    """Raised on incompatible core/profile state or runtime readback mismatch."""


def parse_xray_core_version(core_version_output: str) -> str:
    """Extract normalized numeric version string from `rw-core version` output."""
    text = str(core_version_output or "").strip()
    if not text:
        return ""
    match = _XRAY_VER_RE.search(text)
    if match:
        return match.group(1)
    first_line = text.splitlines()[0]
    match = _SEMVER_RE.search(first_line)
    return match.group(1) if match else ""


def verify_core_policy_compatibility(
    core_version_output: str,
    preset: str = "off",
    *,
    pinned_version: str = PINNED_XRAY_CORE_VERSION,
) -> dict:
    """Validate installed Xray core version compatibility with requested routing preset.

    Geographic presets (`RU`, `CN`, `IR`) strictly require the pinned Xray core version;
    `off` accepts unpinned/`latest` builds provided `rw-core run -test` validates the
    standard profile (including `geosite:category-ads-all`).
    """
    norm_preset = str(preset or "off").strip()
    upper_preset = norm_preset.upper()
    if upper_preset not in ("OFF", "RU", "CN", "IR"):
        raise ServerRoutingRuntimeError(f"Unsupported server routing preset: {preset!r}")

    installed = parse_xray_core_version(core_version_output)
    expected = str(pinned_version or PINNED_XRAY_CORE_VERSION).lstrip("v")

    if upper_preset in ("RU", "CN", "IR"):
        if installed != expected:
            raise ServerRoutingRuntimeError(
                f"Geographic preset {upper_preset} requires pinned Xray core v{expected}, "
                f"but target node reports {installed or 'unknown'}"
            )
    elif not installed:
        raise ServerRoutingRuntimeError(
            "Unable to determine installed rw-core version on target node"
        )

    return {
        "preset": "off" if upper_preset == "OFF" else upper_preset,
        "coreVersion": installed,
        "pinned": installed == expected,
    }


def _norm_rule(rule: dict) -> dict | None:
    if not isinstance(rule, dict):
        return None
    if _is_api_rule(rule):
        return None
    cleaned = {}
    for key in (
        "type",
        "inboundTag",
        "outboundTag",
        "domain",
        "ip",
        "protocol",
        "port",
        "network",
        "source",
        "user",
        "vlessRoute",
        "ruleTag",
    ):
        if key not in rule or rule[key] in (None, [], ""):
            continue
        val = rule[key]
        if isinstance(val, list):
            cleaned[key] = [str(item) for item in val]
        else:
            cleaned[key] = str(val)
    return cleaned


def _norm_outbound(outbound: dict) -> dict | None:
    if not isinstance(outbound, dict):
        return None
    tag = str(outbound.get("tag") or "")
    if tag in _API_OUTBOUND_TAGS:
        return None
    entry: dict = {
        "tag": tag,
        "protocol": str(outbound.get("protocol") or ""),
    }
    if tag == "DIRECT":
        settings = outbound.get("settings")
        final_rules = settings.get("finalRules") if isinstance(settings, dict) else None
        if isinstance(final_rules, list):
            norm_finals = []
            for fr in final_rules:
                if not isinstance(fr, dict):
                    continue
                item = {"action": str(fr.get("action") or "")}
                if isinstance(fr.get("ip"), list):
                    item["ip"] = [str(x) for x in fr["ip"]]
                if isinstance(fr.get("domain"), list):
                    item["domain"] = [str(x) for x in fr["domain"]]
                norm_finals.append(item)
            entry["finalRules"] = norm_finals
    return entry


def normalize_runtime_config(config: dict) -> dict:
    """Normalize Xray configuration to non-secret structural routing/outbound/sniffing state."""
    if not isinstance(config, dict):
        return {}
    routing = config.get("routing") if isinstance(config.get("routing"), dict) else {}
    rules = []
    for raw_rule in routing.get("rules") or []:
        norm = _norm_rule(raw_rule)
        if norm is not None:
            rules.append(norm)

    outbounds = []
    for raw_out in config.get("outbounds") or []:
        norm = _norm_outbound(raw_out)
        if norm is not None:
            outbounds.append(norm)

    sniffing = {}
    for inb in config.get("inbounds") or []:
        if not isinstance(inb, dict) or _is_api_inbound(inb):
            continue
        tag = str(inb.get("tag") or "")
        if not tag:
            continue
        sniff = inb.get("sniffing") if isinstance(inb.get("sniffing"), dict) else {}
        sniffing[tag] = {
            "enabled": bool(sniff.get("enabled", False)),
            "routeOnly": bool(sniff.get("routeOnly", False)),
        }

    geodata = config.get("geodata") if isinstance(config.get("geodata"), dict) else {}
    log_cfg = config.get("log") if isinstance(config.get("log"), dict) else {}
    geodata_assets = []
    for item in geodata.get("assets") or []:
        if isinstance(item, dict):
            geodata_assets.append({
                "file": str(item.get("file") or ""),
                "url": str(item.get("url") or ""),
            })
    return {
        "domainStrategy": str(routing.get("domainStrategy") or ""),
        "rules": rules,
        "outbounds": outbounds,
        "sniffing": sniffing,
        "geodataCron": str(geodata.get("cron") or ""),
        "geodataOutbound": str(geodata.get("outbound") or ""),
        "geodataAssets": geodata_assets,
        "loglevel": str(log_cfg.get("loglevel") or ""),
    }


def configs_match_runtime(expected_config: dict, actual_config: dict) -> tuple[bool, list[str]]:
    """Compare expected compiled profile against runtime `/internal/get-config` without secrets."""
    exp = normalize_runtime_config(expected_config)
    act = normalize_runtime_config(actual_config)
    diffs: list[str] = []

    if exp["domainStrategy"] != act["domainStrategy"]:
        diffs.append(
            f"routing.domainStrategy mismatch: expected {exp['domainStrategy']!r}, got {act['domainStrategy']!r}"
        )
    if exp["rules"] != act["rules"]:
        diffs.append(
            f"routing.rules mismatch (expected {len(exp['rules'])} rules, got {len(act['rules'])})"
        )
    if exp["outbounds"] != act["outbounds"]:
        diffs.append(
            f"outbounds/finalRules mismatch (expected {[o['tag'] for o in exp['outbounds']]}, got {[o['tag'] for o in act['outbounds']]})"
        )
    for tag, exp_sniff in exp["sniffing"].items():
        act_sniff = act["sniffing"].get(tag)
        if act_sniff != exp_sniff:
            diffs.append(
                f"inbound {tag!r} sniffing mismatch: expected {exp_sniff}, got {act_sniff}"
            )
    if exp["geodataCron"] and exp["geodataCron"] != act["geodataCron"]:
        diffs.append(
            f"geodata.cron mismatch: expected {exp['geodataCron']!r}, got {act['geodataCron']!r}"
        )
    if exp["geodataOutbound"] != act["geodataOutbound"]:
        diffs.append(
            f"geodata.outbound mismatch: expected {exp['geodataOutbound']!r}, got {act['geodataOutbound']!r}"
        )
    if exp["geodataAssets"] != act["geodataAssets"]:
        diffs.append(
            f"geodata.assets mismatch: expected {exp['geodataAssets']!r}, got {act['geodataAssets']!r}"
        )
    if exp["loglevel"] and act["loglevel"] != exp["loglevel"]:
        diffs.append(
            f"log.loglevel mismatch: expected {exp['loglevel']!r}, got {act['loglevel']!r}"
        )
    return (not diffs, diffs)


def _default_service_active() -> bool:
    proc = subprocess.run(
        ["systemctl", "is-active", "--quiet", "gowave-node.service"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return proc.returncode == 0


def _default_error_checker(
    node_bin: Path = DEFAULT_NODE_BIN,
    since_ts: datetime | None = None,
) -> list[str]:
    if not Path(node_bin).is_file():
        return []
    try:
        proc = subprocess.run(
            [str(node_bin), "xlogs"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    lines = (proc.stdout or "").splitlines()[-100:]
    found = []
    for line in lines:
        if not any(marker in line for marker in _RUNTIME_ERROR_MARKERS):
            continue
        ts = _parse_xray_timestamp(line)
        if since_ts is not None and ts is not None and ts < since_ts:
            continue
        found.append(line)
    return found


def verify_runtime_readback_local(
    expected_config: dict,
    *,
    runtime_dir: Path = DEFAULT_RUNTIME_DIR,
    node_bin: Path = DEFAULT_NODE_BIN,
    core_reader=read_core_instance,
    service_checker=None,
    error_checker=None,
    since_ts: datetime | None = None,
    timeout_s: float = 240.0,
    poll_interval: float = 1.0,
    rollback: bool = False,
) -> dict:
    """Verify live `rw-core` on the target node matches `expected_config` via `/internal/get-config`."""
    check_service = service_checker or _default_service_active
    check_errors = error_checker or (lambda: _default_error_checker(node_bin=node_bin, since_ts=since_ts))
    deadline = time.monotonic() + float(timeout_s)
    last_reason = "runtime readback did not complete"
    previous_match = None

    while True:
        try:
            if not check_service():
                raise ServerRoutingRuntimeError("gowave-node.service is not active")
            pid, starttime = core_reader(require_settled=True) if rollback else core_reader()
            actual_config = read_node_internal_config(runtime_dir)
            matched, diffs = configs_match_runtime(expected_config, actual_config)
            if not matched:
                previous_match = None
                last_reason = "; ".join(diffs)
            elif rollback and previous_match != (pid, starttime):
                # The old profile may still be visible while the interrupted PATCH is in flight.
                previous_match = (pid, starttime)
                last_reason = "Restored profile not yet confirmed on a stable core"
            else:
                errors = check_errors()
                if errors:
                    raise ServerRoutingRuntimeError(
                        f"Runtime Xray log reported geodata/config errors: {errors[0]}"
                    )
                return {
                    "verified": True,
                    "pid": pid,
                    "starttime": starttime,
                    "matched": True,
                }
        except (GeodataRefreshError, ServerRoutingRuntimeError) as exc:
            previous_match = None
            last_reason = str(exc)

        if time.monotonic() >= deadline:
            raise ServerRoutingRuntimeError(
                f"Runtime readback failed after {float(timeout_s):.0f}s: {last_reason}"
            )
        time.sleep(min(float(poll_interval), max(0.05, deadline - time.monotonic())))


def check_profile_shared_with_other_nodes(client, profile_uuid: str, target_node_uuid: str) -> None:
    """Refuse migrating a config profile that is also active on another Panel node."""
    other_nodes = []
    target_found = False
    for node in client.list_nodes():
        if not isinstance(node, dict) or not node.get("uuid"):
            raise ServerRoutingRuntimeError("Cannot verify node identity for profile ownership")
        node_uuid = str(node["uuid"])
        config = node.get("configProfile") or {}
        active_profile = config.get("activeConfigProfileUuid") or node.get("profileUuid")
        inbounds = config.get("activeInbounds")
        if not isinstance(inbounds, list) or any(not isinstance(i, dict) or not i.get("profileUuid") for i in inbounds):
            raise ServerRoutingRuntimeError(f"Cannot verify inbound profile links for node {node_uuid}")
        if node_uuid == str(target_node_uuid):
            if target_found or active_profile != profile_uuid or not inbounds or any(i["profileUuid"] != profile_uuid for i in inbounds):
                raise ServerRoutingRuntimeError(f"Ambiguous active profile for node {node_uuid}")
            target_found = True
        elif active_profile == profile_uuid or any(i["profileUuid"] == profile_uuid for i in inbounds):
            other_nodes.append(str(node.get("name") or node_uuid))
    if not target_found:
        raise ServerRoutingRuntimeError("Target node missing while checking profile ownership")
    if other_nodes:
        raise ServerRoutingRuntimeError(
            f"Config profile {profile_uuid} is shared with other nodes ({', '.join(other_nodes)}); "
            "refusing migration that would affect unrelated nodes"
        )


def verify_compiled_profile_with_core(profile_config, core_bin, assets_dir) -> dict:
    """Run the pinned rw-core ``run -test`` on a compiled profile before activation."""
    core_path = Path(core_bin)
    assets_path = Path(assets_dir)
    if not core_path.is_file() or core_path.is_symlink() or not os.access(core_path, os.X_OK):
        raise ServerRoutingRuntimeError(f"rw-core binary is missing or not executable: {core_path}")
    for fname in ("geosite.dat", "geoip.dat"):
        asset = assets_path / fname
        if asset.is_symlink() or not asset.is_file():
            raise ServerRoutingRuntimeError(f"Required geodata file is missing or unsafe: {asset}")
    try:
        doc = json.loads(profile_config) if isinstance(profile_config, str) else profile_config
    except ValueError as exc:
        raise ServerRoutingRuntimeError(f"Compiled profile is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ServerRoutingRuntimeError("Compiled profile root must be an object")
    fd, path = tempfile.mkstemp(prefix="gowave-profile-check-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, ensure_ascii=False)
        os.chmod(path, 0o600)
        env = dict(os.environ)
        env["XRAY_LOCATION_ASSET"] = str(assets_path)
        try:
            proc = subprocess.run(
                [str(core_path), "run", "-test", "-config", path],
                env=env, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, timeout=30,
            )
        except subprocess.TimeoutExpired as exc:
            raise ServerRoutingRuntimeError("rw-core run -test timed out for compiled profile") from exc
        if proc.returncode != 0:
            detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
            raise ServerRoutingRuntimeError(
                f"rw-core run -test failed for compiled profile: {detail[-1000:]}"
            )
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return {"verified": True}


def is_managed_standard_profile(raw_config: dict | str) -> bool:
    """Return True if `raw_config` matches GoWave Auto NGINX's managed baseline shape."""
    if isinstance(raw_config, str):
        try:
            doc = json.loads(raw_config)
        except ValueError:
            return False
    else:
        doc = raw_config
    if not isinstance(doc, dict):
        return False
    out_tags = {str(o.get("tag") or "") for o in (doc.get("outbounds") or []) if isinstance(o, dict)}
    if "DIRECT" not in out_tags or "BLOCK" not in out_tags:
        return False
    rules = ((doc.get("routing") or {}).get("rules") or [])
    legacy_ips = set(LEGACY_MANDATORY_BLOCK_IPS)
    has_private_block = any(
        isinstance(r, dict)
        and r.get("outboundTag") == "BLOCK"
        and (
            "geoip:private" in (r.get("ip") or [])
            or legacy_ips == {str(ip) for ip in (r.get("ip") or [])}
        )
        for r in rules
    )
    has_bt_block = any(
        isinstance(r, dict)
        and r.get("outboundTag") == "BLOCK"
        and "bittorrent" in (r.get("protocol") or [])
        for r in rules
    )
    return has_private_block and has_bt_block


def _attach_protected_geodata(doc, node_uuid, geodata_cron):
    """Write the daily geodata schedule onto a protected Cascade profile."""
    if geodata_cron == "":
        doc.pop("geodata", None)
        return doc
    from modules.api_client import geodata_cron_for_node

    prior = profile_geodata(doc)
    configured_trunks = [
        str(ob.get("tag") or "")
        for ob in (doc.get("outbounds") or [])
        if isinstance(ob, dict) and str(ob.get("tag") or "")
        and str(ob.get("tag")) not in {"DIRECT", "BLOCK", *_API_OUTBOUND_TAGS}
    ]
    outbound = select_geodata_outbound(
        doc.get("outbounds"), prior.get("outbound"), trunk_tags=configured_trunks
    )
    if isinstance(geodata_cron, str) and geodata_cron.strip():
        cron = geodata_cron
    elif node_uuid:
        cron = geodata_cron_for_node(node_uuid, depends_on_trunk=outbound != "DIRECT")
    else:
        raise ServerRoutingRuntimeError("A node UUID is required to schedule daily geodata")
    doc["geodata"] = {
        "cron": cron,
        "assets": [dict(item) for item in GEODATA_ASSETS],
        "outbound": outbound,
    }
    return doc


def migrate_managed_profile_to_standard(
    existing_raw_config: dict | str,
    policy_entry: dict | None = None,
    *,
    geodata_cron: str | None = None,
    trunk_inbound_tags: list[str] | tuple[str, ...] = (),
    node_uuid: str | None = None,
) -> dict:
    """Upgrade a legacy managed node profile to the current standard.

    Preserves existing inbounds (tags, ports, REALITY keys/shortIds, TLS certs,
    clients), existing cascade outbounds/rules, and any previously configured
    server routing policy. `geodata_cron=""` preserves an explicit operator
    opt-out by omitting the `geodata` schedule block.
    """
    doc = (
        json.loads(existing_raw_config)
        if isinstance(existing_raw_config, str)
        else copy.deepcopy(existing_raw_config)
    )
    if not is_managed_standard_profile(doc):
        raise ServerRoutingRuntimeError(
            "Target config profile is not a managed standard profile; refusing automatic rewrite"
        )
    if profile_has_external_geodata_assets(doc):
        raise ServerRoutingRuntimeError(
            "Target config profile defines external geodata.assets; refusing automatic rewrite"
        )

    managed_inbounds = extract_managed_inbound_tags(doc, trunk_inbound_tags=trunk_inbound_tags)
    managed_tag_set = set(managed_inbounds[1])
    if not managed_tag_set:
        raise ServerRoutingRuntimeError("Target config profile has no managed client inbound tags")
    has_fakedns_pool = bool(doc.get("fakedns"))
    for inbound in doc.get("inbounds") or []:
        if not isinstance(inbound, dict) or _is_api_inbound(inbound):
            continue
        if inbound.get("tag") not in managed_tag_set:
            continue
        if _managed_inbound_uses_nonstandard_fakedns(inbound, has_fakedns_pool=has_fakedns_pool):
            raise ServerRoutingRuntimeError(
                f"Target config profile managed inbound {inbound.get('tag')!r} uses non-standard "
                "server FakeDNS; refusing automatic rewrite"
            )

    norm_policy = normalize_server_routing_policy(policy_entry)
    active = server_routing_is_active(norm_policy)

    # Preserve Cascade protected mode (`BLOCK` [0], `cascade-trunk-*` outbounds, scoped routing rules)
    # when `node reapply` refreshes standard metadata/geodata on an Entry node.
    outbounds = doc.get("outbounds") or []
    is_cascade_protected = (
        bool(outbounds) and isinstance(outbounds[0], dict) and outbounds[0].get("tag") == "BLOCK"
    ) or any(
        isinstance(ob, dict) and str(ob.get("tag") or "").startswith("cascade-trunk-")
        for ob in outbounds
    )
    if is_cascade_protected:
        for inbound in doc.get("inbounds") or []:
            if isinstance(inbound, dict) and not _is_api_inbound(inbound) and inbound.get("tag") in managed_tag_set:
                inbound["sniffing"] = copy.deepcopy(STANDARD_SNIFFING)
                _apply_inbound_transport_hygiene(inbound)
        for rule in (doc.get("routing") or {}).get("rules") or []:
            if (
                isinstance(rule, dict)
                and rule.get("outboundTag") == "BLOCK"
                and isinstance(rule.get("ip"), list)
                and {str(ip) for ip in rule["ip"]} == set(LEGACY_MANDATORY_BLOCK_IPS)
            ):
                rule["ip"] = ["geoip:private"]
        fresh_direct = build_direct_outbound(norm_policy["blockIps"] if active else ())
        replaced = False
        new_outbounds = []
        for ob in outbounds:
            if isinstance(ob, dict) and ob.get("tag") == "DIRECT":
                new_outbounds.append(fresh_direct)
                replaced = True
            else:
                new_outbounds.append(ob)
        if not replaced:
            insert_at = 1 if new_outbounds and isinstance(new_outbounds[0], dict) and new_outbounds[0].get("tag") == "BLOCK" else 0
            new_outbounds.insert(insert_at, fresh_direct)
        doc["outbounds"] = new_outbounds
        routing = dict(doc.get("routing") or {})
        routing["domainStrategy"] = "AsIs"
        doc["routing"] = routing
        _attach_protected_geodata(doc, node_uuid, geodata_cron)
        log_cfg = dict(doc.get("log") or {})
        log_cfg["access"] = "none"
        if str(log_cfg.get("loglevel") or "").lower() != "debug":
            log_cfg["loglevel"] = "info"
        doc["log"] = log_cfg
        return doc

    geodata = None
    if geodata_cron != "":
        geodata = {"assets": [dict(item) for item in GEODATA_ASSETS]}
        if isinstance(geodata_cron, str) and geodata_cron.strip():
            geodata["cron"] = geodata_cron
    result = apply_server_routing_to_config(
        doc,
        policy=policy_entry,
        include_ads_block=True,
        geodata=geodata,
        trunk_inbound_tags=trunk_inbound_tags,
        node_uuid=node_uuid,
    )
    if geodata_cron == "":
        result.pop("geodata", None)
    return result


def _read_stdin_json() -> dict:
    raw = sys.stdin.read()
    if not raw.strip():
        raise ServerRoutingRuntimeError("Expected JSON input on stdin")
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise ServerRoutingRuntimeError(f"Invalid JSON on stdin: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ServerRoutingRuntimeError("Stdin JSON root must be an object")
    return parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Server routing runtime verification helpers")
    sub = parser.add_subparsers(dest="command", required=True)

    p_compat = sub.add_parser("check-core")
    p_compat.add_argument("--preset", default="off")
    p_compat.add_argument("--core-version-output", required=True)

    p_readback = sub.add_parser("readback")
    p_readback.add_argument("--runtime-dir", type=Path, default=DEFAULT_RUNTIME_DIR)
    p_readback.add_argument("--timeout", type=float, default=240.0)
    p_readback.add_argument("--poll-interval", type=float, default=1.0)

    p_migrate = sub.add_parser("migrate-profile")
    p_migrate.add_argument("--cron", default=None)
    p_migrate.add_argument("--node-uuid", default="")

    args = parser.parse_args(argv)
    try:
        if args.command == "check-core":
            res = verify_core_policy_compatibility(args.core_version_output, args.preset)
        elif args.command == "readback":
            expected = _read_stdin_json()
            res = verify_runtime_readback_local(
                expected,
                runtime_dir=args.runtime_dir,
                timeout_s=args.timeout,
                poll_interval=args.poll_interval,
            )
        else:
            payload = _read_stdin_json()
            existing = payload.get("config")
            policy = payload.get("policy")
            res = migrate_managed_profile_to_standard(
                existing, policy, geodata_cron=args.cron,
                node_uuid=args.node_uuid or payload.get("nodeUuid"),
            )
    except (ServerRoutingRuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
