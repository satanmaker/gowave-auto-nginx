import copy
import hashlib
import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock
import uuid
from pathlib import Path

from modules import api_client, cascade, cascade_cli, cascade_live_probe, recovery, server_routing_runtime

REPO_ROOT = Path(__file__).resolve().parent.parent
GOWAVE_AUTO = REPO_ROOT / "gowave-auto.sh"


def _make_node_inbounds(prefix, reality_pub="pub-key-1", reality_sni="reality.example.com", short_id="abcd1234"):
    return [
        {
            "uuid": f"inb-{prefix}-reality",
            "tag": f"vless-reality-GoWave Node {prefix} Profile",
            "type": "vless",
            "port": 8443,
            "network": "tcp",
            "security": "reality",
            "rawInbound": {
                "tag": f"vless-reality-GoWave Node {prefix} Profile",
                "port": 8443,
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverNames": [reality_sni],
                        "shortIds": [short_id],
                        "settings": {"publicKey": reality_pub},
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"], "routeOnly": False},
            },
        },
        {
            "uuid": f"inb-{prefix}-vision",
            "tag": f"vless-vision-GoWave Node {prefix} Profile",
            "type": "vless",
            "port": 8444,
            "network": "tcp",
            "security": "tls",
            "rawInbound": {
                "tag": f"vless-vision-GoWave Node {prefix} Profile",
                "port": 8444,
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "tls"},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
            },
        },
        {
            "uuid": f"inb-{prefix}-xhttp",
            "tag": f"vless-xhttp-GoWave Node {prefix} Profile",
            "type": "vless",
            "port": 10001,
            "network": "xhttp",
            "security": "none",
            "rawInbound": {
                "tag": f"vless-xhttp-GoWave Node {prefix} Profile",
                "port": 10001,
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "streamSettings": {"network": "xhttp", "security": "none"},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
            },
        },
        {
            "uuid": f"inb-{prefix}-ws",
            "tag": f"vless-ws-GoWave Node {prefix} Profile",
            "type": "vless",
            "port": 10002,
            "network": "ws",
            "security": "none",
            "rawInbound": {
                "tag": f"vless-ws-GoWave Node {prefix} Profile",
                "port": 10002,
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "streamSettings": {"network": "ws", "security": "none"},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
            },
        },
        {
            "uuid": f"inb-{prefix}-hy2",
            "tag": f"hysteria2-GoWave Node {prefix} Profile",
            "type": "hysteria",
            "port": 443,
            "network": "hysteria",
            "security": "tls",
            "rawInbound": {
                "tag": f"hysteria2-GoWave Node {prefix} Profile",
                "port": 443,
                "protocol": "hysteria",
                "settings": {"version": 2, "clients": []},
                "streamSettings": {"network": "hysteria", "security": "tls"},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False},
            },
        },
    ]


def _baseline_profile_cfg(inbounds):
    return {
        "log": {"access": "none", "loglevel": "info"},
        "geodata": {"cron": "@every 15m"},
        "inbounds": [copy.deepcopy(i["rawInbound"]) for i in inbounds],
        "outbounds": [api_client.build_direct_outbound(), {"tag": "BLOCK", "protocol": "blackhole"}],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "outboundTag": "BLOCK", "ip": list(api_client.MANDATORY_BLOCK_IPS)},
                {"type": "field", "outboundTag": "BLOCK", "protocol": ["bittorrent"]},
                {
                    "type": "field",
                    "inboundTag": [i["tag"] for i in inbounds],
                    "domain": [api_client.ADS_BLOCK_DOMAIN_RULE],
                    "outboundTag": "BLOCK",
                },
            ],
        },
    }


class _FullPanelFake:
    """In-memory Panel API double supporting profiles, inbounds, hosts, squads, users, nodes."""

    def __init__(self):
        self.nodes = []
        self.profiles = {}
        self.inbounds = {}
        self.hosts = []
        self.squads = []
        self.users = []
        self._transaction_entities = []
        self.transaction_entities = self._transaction_entities
        self._seq = 0

    def _next_id(self, prefix):
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def _record_pending_create(self, kind):
        self._transaction_entities.append({"type": kind, "action": "pending_create", "uuid": None})
        return len(self._transaction_entities) - 1

    def _complete_pending_create(self, idx, euuid):
        self._transaction_entities[idx] = {"type": self._transaction_entities[idx]["type"], "action": "created", "uuid": euuid}

    def _record_transaction_entity(self, kind, euuid, action, before=None):
        entry = {"type": kind, "uuid": euuid, "action": action}
        if before is not None:
            entry["before"] = copy.deepcopy(before)
        self._transaction_entities.append(entry)

    def add_node_fixture(self, *, node_uuid, name, prof_uuid, address, sni, direct_user_squad=None):
        inbs = _make_node_inbounds(name, reality_pub=f"pub-{name}", reality_sni=sni)
        cfg = _baseline_profile_cfg(inbs)
        self.profiles[prof_uuid] = {"uuid": prof_uuid, "name": f"GoWave Node {name} Profile", "config": copy.deepcopy(cfg)}
        self.inbounds[prof_uuid] = inbs
        self.nodes.append({
            "uuid": node_uuid,
            "name": name,
            "address": address,
            "port": 3002,
            "isDisabled": False,
            "configProfile": {"activeConfigProfileUuid": prof_uuid, "activeInbounds": [i["uuid"] for i in inbs]},
        })
        if direct_user_squad:
            for i in inbs:
                self.hosts.append({
                    "uuid": self._next_id("dirhost"),
                    "inbound": {"configProfileUuid": prof_uuid, "configProfileInboundUuid": i["uuid"]},
                    "nodes": [node_uuid],
                    "remark": f"{name} {i['type']}",
                    "address": sni,
                    "port": 443,
                    "sni": sni,
                    "path": None,
                    "host": None,
                    "alpn": "h2",
                    "fingerprint": "firefox",
                    "securityLayer": "DEFAULT",
                    "internalSquads": {"mode": "ALLOW_ONLY", "squads": [direct_user_squad]},
                    "isDisabled": False,
                })

    def list_nodes(self):
        return copy.deepcopy(self.nodes)

    def list_config_profiles(self):
        return copy.deepcopy(list(self.profiles.values()))

    def get_config_profile(self, prof_uuid):
        return copy.deepcopy(self.profiles[prof_uuid])

    def get_computed_config(self, prof_uuid):
        cfg = self.profiles[prof_uuid]["config"]
        return json.loads(cfg) if isinstance(cfg, str) else copy.deepcopy(cfg)

    def list_profile_inbounds(self, prof_uuid):
        return copy.deepcopy(self.inbounds[prof_uuid])

    def patch_config_profile(self, prof_uuid, name, raw_config, *, before=None):
        if before is not None:
            self._record_transaction_entity("profile", prof_uuid, "updated", before)
        cfg_obj = json.loads(raw_config) if isinstance(raw_config, str) else copy.deepcopy(raw_config)
        self.profiles[prof_uuid] = {"uuid": prof_uuid, "name": name, "config": cfg_obj}
        return copy.deepcopy(cfg_obj)

    def list_hosts(self):
        return copy.deepcopy(self.hosts)

    def list_internal_squads(self):
        return copy.deepcopy(self.squads)

    def list_users(self):
        return copy.deepcopy(self.users)

    def get_user_by_username(self, username):
        for u in self.users:
            if u.get("username") == username:
                return copy.deepcopy(u)
        return None

    def provision_internal_squad(self, squad_name, inbound_uuids):
        for s in self.squads:
            if s["name"] == squad_name:
                existing = [i["uuid"] if isinstance(i, dict) else i for i in s.get("inbounds", [])]
                merged = list(dict.fromkeys([*existing, *inbound_uuids]))
                s["inbounds"] = [{"uuid": x} for x in merged]
                return s["uuid"]
        suuid = self._next_id("squad")
        pending = self._record_pending_create("squad")
        self.squads.append({"uuid": suuid, "name": squad_name, "inbounds": [{"uuid": x} for x in inbound_uuids]})
        self._complete_pending_create(pending, suuid)
        return suuid

    def delete_user(self, uid):
        self.users = [u for u in self.users if u.get("uuid") != uid and str(u.get("id")) != str(uid)]

    def delete_host(self, hid):
        self.hosts = [h for h in self.hosts if h.get("uuid") != hid]

    def delete_internal_squad(self, sid):
        self.squads = [s for s in self.squads if s.get("uuid") != sid]

    def request(self, method, path, payload=None):
        if method == "GET" and path == "/api/hosts":
            return {"response": {"hosts": self.list_hosts()}}
        if method == "GET" and path == "/api/config-profiles":
            return {"response": {"configProfiles": self.list_config_profiles()}}
        if method == "GET" and path.startswith("/api/config-profiles/") and path.endswith("/computed-config"):
            puuid = path.split("/")[3]
            return {"response": {"config": self.get_computed_config(puuid)}}
        if method == "PATCH" and path.startswith("/api/config-profiles/"):
            puuid = path.split("/")[3]
            return {"response": self.patch_config_profile(puuid, payload["name"], payload["config"])}
        if method == "POST" and path == "/api/users":
            uid_num = len(self.users) + 10
            created = {
                "id": uid_num,
                "uuid": self._next_id("user"),
                "username": payload["username"],
                "status": payload["status"],
                "expireAt": payload["expireAt"],
                "vlessUuid": str(uuid.uuid4()),
                "shortUuid": f"s-{uid_num}",
                "activeInternalSquads": [{"uuid": s} for s in payload.get("activeInternalSquads", [])],
            }
            self.users.append(created)
            return {"response": copy.deepcopy(created)}
        if method == "PATCH" and path.startswith("/api/users/"):
            uid = path.split("/")[3]
            for u in self.users:
                if u.get("uuid") == uid or str(u.get("id")) == uid:
                    u["activeInternalSquads"] = [{"uuid": s} for s in payload.get("activeInternalSquads", [])]
                    return {"response": copy.deepcopy(u)}
            raise api_client.GoWaveAPIError(f"User {uid} not found", 404)
        if method == "POST" and path == "/api/hosts":
            huuid = self._next_id("host")
            created = {"uuid": huuid, **copy.deepcopy(payload)}
            self.hosts.append(created)
            return {"response": copy.deepcopy(created)}
        if method == "PATCH" and path == "/api/hosts":
            huuid = payload["uuid"]
            for idx, h in enumerate(self.hosts):
                if h["uuid"] == huuid:
                    self.hosts[idx] = {**h, **copy.deepcopy(payload)}
                    return {"response": copy.deepcopy(self.hosts[idx])}
            raise api_client.GoWaveAPIError(f"Host {huuid} not found", 404)
        if method == "PATCH" and path == "/api/internal-squads":
            suuid = payload["uuid"]
            for s in self.squads:
                if s["uuid"] == suuid:
                    s["name"] = payload.get("name", s["name"])
                    s["inbounds"] = [{"uuid": i} for i in payload.get("inbounds", [])]
                    return {"response": copy.deepcopy(s)}
        raise AssertionError(f"Unhandled API call: {method} {path}")


class TestCascadeRecovery(unittest.TestCase):
    def test_cascade_journal_ops_validation_and_multiside_rollback(self):
        for op in ("cascade_add", "cascade_remove", "cascade_reapply"):
            self.assertIn(op, recovery.VALID_OPS)
            prefix = op.upper()
            self.assertEqual(len(recovery.OP_ALLOWED_STATES[op]), 6)
            self.assertIn(f"{prefix}_COMMITTED", recovery.TERMINAL_STATES)
            self.assertIn(f"{prefix}_ROLLED_BACK", recovery.TERMINAL_STATES)

        with tempfile.TemporaryDirectory() as td:
            jpath = Path(td) / "journal.json"
            snap = Path(td) / "cascade-add-1"
            snap.mkdir()
            jdoc = {
                "op": "cascade_add",
                "state": "CASCADE_ADD_APPLYING",
                "timestamp": "2026-12-16T00:00:00Z",
                "snapshot_dir": str(snap),
                "cascade_id": "ru-nl",
                "entry_node_uuid": "e-1",
                "exit_node_uuid": "x-1",
            }
            recovery.write_journal_atomically(str(jpath), jdoc)
            self.assertTrue(recovery.is_journal_incomplete(str(jpath))[0])

            # Partial rollback stays ROLLBACK_REQUIRED
            verified = recovery.record_rollback_sides(str(jpath), None, "ROLLED_BACK", state_status="INCOMPLETE")
            self.assertFalse(verified)
            self.assertEqual(recovery.load_journal_file(str(jpath))["state"], "CASCADE_ADD_ROLLBACK_REQUIRED")

            # Complete multi-side rollback transitions to CASCADE_ADD_ROLLED_BACK
            verified2 = recovery.record_rollback_sides(str(jpath), None, "ROLLED_BACK", state_status="ROLLED_BACK")
            self.assertTrue(verified2)
            self.assertEqual(recovery.load_journal_file(str(jpath))["state"], "CASCADE_ADD_ROLLED_BACK")

            # Committed transaction refuses rollback rewrite
            jdoc_c = {**jdoc, "state": "CASCADE_ADD_COMMITTED"}
            recovery.write_journal_atomically(str(jpath), jdoc_c)
            with self.assertRaises(recovery.JournalValidationError):
                recovery.record_rollback_sides(str(jpath), None, "ROLLED_BACK", state_status="ROLLED_BACK")


class TestCascadeCLI(unittest.TestCase):
    def test_parser_rejects_ssh_and_bypass_flags_and_accepts_independent_custom(self):
        # SSH flags refused with exit 2
        for bad in (
            ["add", "--entry", "a", "--exit", "b", "--ssh-user", "root"],
            ["reapply", "--ssh-port", "2222"],
            ["remove", "ru-nl", "--ssh-key", "/tmp/k"],
            ["add", "--entry", "a", "--exit", "b", "--entry-bypass", "RU"],
            ["add", "--entry", "a", "--exit", "b", "--preset", "RU"],
        ):
            with self.assertRaises(cascade_cli.CascadeCliUsageError):
                cascade_cli.parse_cascade_args(bad)

        # `custom` chooses direct-entry and direct-exit independently
        c_both = cascade_cli.parse_cascade_args(["add", "--entry", "ru", "--exit", "nl", "--composition", "custom", "--direct-entry", "--no-direct-exit", "--no-recipients"])
        self.assertTrue(c_both["direct_entry"])
        self.assertFalse(c_both["direct_exit"])
        c_only_def = cascade_cli.parse_cascade_args(["add", "--entry", "ru", "--exit", "nl", "--yes", "--no-recipients"])
        self.assertEqual(c_only_def["composition"], "cascade+direct-exit")
        self.assertFalse(c_only_def["direct_entry"])
        self.assertTrue(c_only_def["direct_exit"])

        # A bare cascade add without a recipient decision is refused with exit 2.
        with self.assertRaises(cascade_cli.CascadeCliUsageError):
            cascade_cli.parse_cascade_args(["add", "--entry", "ru", "--exit", "nl", "--yes"])
        for mixed in (
            ["add", "--entry", "a", "--exit", "b", "--no-recipients", "--default-user-id", "7"],
            ["add", "--entry", "a", "--exit", "b", "--no-recipients", "--squad", "s"],
            ["add", "--entry", "a", "--exit", "b", "--no-recipients", "--no-recipients"],
            ["reapply", "--no-recipients"],
        ):
            with self.assertRaises(cascade_cli.CascadeCliUsageError, msg=mixed):
                cascade_cli.parse_cascade_args(mixed)

        # Contradictory flags on non-custom rejected
        with self.assertRaises(cascade_cli.CascadeCliUsageError):
            cascade_cli.parse_cascade_args(["add", "--entry", "ru", "--exit", "nl", "--composition", "cascade-only", "--direct-exit", "--no-recipients"])

        # Bash entrypoint rejects bad usage before root/lock (exit 2)
        proc = subprocess.run(["bash", str(GOWAVE_AUTO), "cascade", "add", "--entry", "a", "--exit", "b", "--ssh-user", "root"], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 2)
        sh_src = GOWAVE_AUTO.read_text(encoding="utf-8")
        self.assertIn("cascade)", sh_src)
        self.assertIn("menu_cascade_action", sh_src)
        self.assertIn("Cascade Routing", sh_src)

    def test_parser_default_user_id_is_strict_positive_decimal_and_exclusive_with_squad(self):
        parsed = cascade_cli.parse_cascade_args(["add", "--entry", "a", "--exit", "b", "--default-user-id", "42"])
        self.assertEqual(parsed["default_user_id"], 42)
        parsed_eq = cascade_cli.parse_cascade_args(["add", "--entry", "a", "--exit", "b", "--default-user-id=7"])
        self.assertEqual(parsed_eq["default_user_id"], 7)
        for bad in ("0", "01", "-1", "+1", "abc", "1.0", " 7", "7 "):
            with self.assertRaises(cascade_cli.CascadeCliUsageError, msg=bad):
                cascade_cli.parse_cascade_args(["add", "--entry", "a", "--exit", "b", "--default-user-id", bad])
        with self.assertRaises(cascade_cli.CascadeCliUsageError):
            cascade_cli.parse_cascade_args(["add", "--entry", "a", "--exit", "b", "--default-user-id", "1" * 20])
        for mixed in (
            ["add", "--entry", "a", "--exit", "b", "--default-user-id", "7", "--squad", "s"],
            ["add", "--entry", "a", "--exit", "b", "--squad", "s", "--default-user-id", "7"],
            ["add", "--entry", "a", "--exit", "b", "--default-user-id", "7", "--default-user-id", "8"],
            ["reapply", "--default-user-id", "7"],
        ):
            with self.assertRaises(cascade_cli.CascadeCliUsageError, msg=mixed):
                cascade_cli.parse_cascade_args(mixed)


class TestCascadeTransactions(unittest.TestCase):
    def _seed_state(self, entry_is_local=False):
        return {
            "schemaVersion": 2,
            "panelDomain": "panel.example.com",
            "realityDomain": "reality.example.com",
            "localNodeUuid": "entry-uuid-11111111" if entry_is_local else "other-local-00000000",
            "profileUuid": "prof-entry-1" if entry_is_local else "prof-local",
            "nodes": [
                {
                    "uuid": "entry-uuid-11111111",
                    "name": "ru-1",
                    "address": "127.0.0.1" if entry_is_local else "198.51.100.10",
                    "port": 3002,
                    "nodeDomain": "ru.example.com",
                    "realityDomain": "ru-r.example.com",
                    "profileUuid": "prof-entry-1",
                    "countryCode": "RU",
                },
                {
                    "uuid": "exit-uuid-22222222",
                    "name": "nl-1",
                    "address": "198.51.100.20",
                    "port": 3002,
                    "nodeDomain": "nl.example.com",
                    "realityDomain": "nl-r.example.com",
                    "profileUuid": "prof-exit-1",
                    "countryCode": "NL",
                },
                {
                    "uuid": "entry2-uuid-33333333",
                    "name": "kz-1",
                    "address": "198.51.100.30",
                    "port": 3002,
                    "nodeDomain": "kz.example.com",
                    "realityDomain": "kz-r.example.com",
                    "profileUuid": "prof-entry-2",
                    "countryCode": "KZ",
                },
            ],
            "serverRouting": {
                "entry-uuid-11111111": {
                    "version": 1, "preset": "RU", "directDomains": [], "directIps": [],
                    "blockDomains": [], "blockIps": [], "profileUuid": "prof-entry-1",
                    "geodataSource": "Loyalsoldier/v2ray-rules-dat", "geodataRelease": "202612142204",
                    "geodataPublishedAt": "",
                    "geositeSha256": api_client.PINNED_GEOSITE_SHA256,
                    "geoipSha256": api_client.PINNED_GEOIP_SHA256,
                },
                "entry2-uuid-33333333": {
                    "version": 1, "preset": "off", "directDomains": [], "directIps": [],
                    "blockDomains": [], "blockIps": [], "profileUuid": "prof-entry-2",
                    "geodataSource": "", "geodataRelease": "",
                    "geodataPublishedAt": "", "geositeSha256": "", "geoipSha256": "",
                },
            },
        }

    def test_add_reapply_status_drift_revocation_and_refcounted_remove_plus_fault_rollback(self):
        fake = _FullPanelFake()
        fake.squads.append({"uuid": "sq-mvp", "name": "Default MVP Squad", "inbounds": []})
        fake.add_node_fixture(node_uuid="entry-uuid-11111111", name="ru-1", prof_uuid="prof-entry-1", address="127.0.0.1", sni="reality.example.com", direct_user_squad="sq-mvp")
        fake.add_node_fixture(node_uuid="exit-uuid-22222222", name="nl-1", prof_uuid="prof-exit-1", address="198.51.100.20", sni="nl-r.example.com", direct_user_squad="sq-mvp")
        fake.add_node_fixture(node_uuid="entry2-uuid-33333333", name="kz-1", prof_uuid="prof-entry-2", address="198.51.100.30", sni="kz-r.example.com", direct_user_squad="sq-mvp")

        # Existing direct user in sq-mvp with known unmodified UUID bytes 6-7 = 0x4598 = 17816
        fake.users.append({
            "id": 1,
            "uuid": "u-direct-1",
            "username": "direct-alice",
            "status": "ACTIVE",
            "expireAt": "2099-01-01T00:00:00.000Z",
            "vlessUuid": "a67c7160-88a1-4598-bb37-c79f9b7be712",
            "trojanPassword": "tpw",
            "shortUuid": "s1",
            "activeInternalSquads": [{"uuid": "sq-mvp"}],
        })

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            state_path = td_p / "state.json"
            geo_dir = td_p / "geo"
            geo_dir.mkdir()
            (geo_dir / "geosite.dat").write_bytes(b"gs")
            (geo_dir / "geoip.dat").write_bytes(b"gi")
            rec_dir = td_p / "recovery"
            jpath = rec_dir / "journal.json"
            state_path.write_text(json.dumps(self._seed_state(entry_is_local=True), indent=2), encoding="utf-8")

            # Fault injection: Step 7 live probe fails on missing .dat -> rolls back cleanly and hints node reapply.
            def failing_probe(client, entry, cfg):
                raise RuntimeError("geosite.dat missing on node")

            err_buf = io.StringIO()
            with self.assertRaises(cascade_cli.CascadeCliRuntimeError) as fctx:
                cascade_cli.execute_cascade_add(
                    cascade_cli.parse_cascade_args(["add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl", "--no-recipients", "--yes"]),
                    state_path=state_path,
                    recovery_dir=rec_dir,
                    journal_path=jpath,
                    local_geodata_dir=geo_dir,
                    client_factory=lambda: fake,
                    live_probe_runner=failing_probe,
                    stderr=err_buf,
                )
            self.assertIn("node reapply ru-1", str(fctx.exception))
            self.assertIn("local node co-located with the Panel", err_buf.getvalue())
            # Hosts were published before Step 7 failure, so vless_route_id=1002 is retired on rollback!
            rb_state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(rb_state.get("cascadeRetiredRoutes", {}).get("entry-uuid-11111111"), [1002])
            self.assertEqual(rb_state.get("cascades", {}), {})
            self.assertEqual(recovery.load_journal_file(str(jpath))["state"], "CASCADE_ADD_ROLLED_BACK")

            # Clean second add: allocates 1003 (skipping retired 1002!), attaches `--squad sq-mvp`.
            err_buf2 = io.StringIO()
            added = cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args(["add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl", "--composition", "cascade-only", "--squad", "Default MVP Squad", "--yes"]),
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                local_geodata_dir=geo_dir,
                client_factory=lambda: fake,
                live_probe_runner=lambda c, e, cfg: True,
                stderr=err_buf2,
            )
            self.assertEqual(added["vless_route_id"], 1003)
            self.assertEqual(added["compiled_member_ids"], ["1"])
            self.assertEqual(recovery.load_journal_file(str(jpath))["state"], "CASCADE_ADD_COMMITTED")

            # Add second Entry kz-1 -> same Exit nl-1 (2 -> 1 topology shares Exit service user/squad!)
            added2 = cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args(["add", "--entry", "kz-1", "--exit", "nl-1", "--id", "kz-nl", "--no-recipients", "--yes"]),
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                local_geodata_dir=geo_dir,
                client_factory=lambda: fake,
                live_probe_runner=lambda c, e, cfg: True,
                stderr=io.StringIO(),
            )
            self.assertEqual(added2["trunk"]["service_user_name"], added["trunk"]["service_user_name"])

            # Simulate Web UI removal of user 1 from Cascade squad -> status detects drift -> cascade reapply revokes cached rule!
            fake.users[0]["activeInternalSquads"] = [{"uuid": "sq-mvp"}]
            status_drift = cascade_cli.execute_cascade_status({"cascade_id": "ru-nl"}, state_path=state_path, client_factory=lambda: fake)
            self.assertFalse(status_drift["cascades"][0]["membership_sync"]["in_sync"])
            self.assertEqual(status_drift["cascades"][0]["membership_sync"]["pending_removed_members"], ["1"])

            cascade_cli.execute_cascade_reapply(
                {"cascade_id": "ru-nl"},
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                local_geodata_dir=geo_dir,
                client_factory=lambda: fake,
            )
            status_synced = cascade_cli.execute_cascade_status({"cascade_id": "ru-nl"}, state_path=state_path, client_factory=lambda: fake)
            self.assertTrue(status_synced["cascades"][0]["membership_sync"]["in_sync"])
            # Cached cascade 1003 allow rule is removed while direct rule 17816 survives!
            entry_rules = fake.get_computed_config("prof-entry-1")["routing"]["rules"]
            self.assertFalse(any(r.get("outboundTag") == "cascade-trunk-ru-nl" for r in entry_rules))
            self.assertTrue(any(r.get("outboundTag") == "DIRECT" and r.get("vlessRoute") == "17816" and r.get("user") == ["1"] for r in entry_rules))

            # Ref-counted removal: removing ru-nl keeps Exit service user because kz-nl still references Exit; removing kz-nl deletes it.
            rem1 = cascade_cli.execute_cascade_remove(
                {"cascade_id": "ru-nl"},
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                client_factory=lambda: fake,
            )
            self.assertFalse(rem1["exit_service_deleted"])
            self.assertIsNotNone(fake.get_user_by_username(added["trunk"]["service_user_name"]))
            rem2 = cascade_cli.execute_cascade_remove(
                {"cascade_id": "kz-nl"},
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                client_factory=lambda: fake,
            )
            self.assertTrue(rem2["exit_service_deleted"])
            self.assertIsNone(fake.get_user_by_username(added["trunk"]["service_user_name"]))

    def _direct_panel(self, *, with_mvp=False):
        default_squads = ["sq-direct-ru", "sq-direct-nl"]
        if with_mvp:
            default_squads.append("sq-mvp")
        fake = self._fresh_add_panel(
            default_squads=tuple(default_squads),
            extra_squads=[
                {"uuid": "sq-direct-ru", "name": "Direct: ru-1", "inbounds": []},
                {"uuid": "sq-direct-nl", "name": "Direct: nl-1", "inbounds": []},
            ],
        )
        return fake

    def test_cascade_add_removes_direct_membership_and_journals_it(self):
        fake = self._direct_panel()
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
            added = cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args([
                    "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                    "--composition", "cascade-only", "--default-user-id", "1", "--yes",
                ]),
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                local_geodata_dir=geo_dir,
                client_factory=lambda: fake,
                live_probe_runner=lambda c, e, cfg: True,
                convergence_checker=lambda *args: None,
                stderr=io.StringIO(),
            )
            groups = {
                g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]
            }
            self.assertEqual(groups, {added["client_squad_uuid"]})
            journal = recovery.load_journal_file(str(jpath))
            user_entities = [
                e for e in journal["entities"]
                if e.get("type") == "user" and e.get("action") == "updated"
            ]
            self.assertTrue(user_entities)
            self.assertIn(
                "sq-direct-ru",
                user_entities[0]["before"]["activeInternalSquads"],
            )

    def test_cascade_add_rollback_restores_direct_membership(self):
        fake = self._direct_panel()
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)

            def failing(*args):
                raise RuntimeError("step 6 failed")

            with self.assertRaises(cascade_cli.CascadeCliRuntimeError):
                cascade_cli.execute_cascade_add(
                    cascade_cli.parse_cascade_args([
                        "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                        "--composition", "cascade-only", "--default-user-id", "1", "--yes",
                    ]),
                    state_path=state_path,
                    recovery_dir=rec_dir,
                    journal_path=jpath,
                    local_geodata_dir=geo_dir,
                    client_factory=lambda: fake,
                    live_probe_runner=lambda c, e, cfg: True,
                    convergence_checker=failing,
                    stderr=io.StringIO(),
                )
            groups = {
                g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]
            }
            self.assertEqual(groups, {"sq-direct-ru", "sq-direct-nl"})

    def test_cascade_remove_last_restores_direct_memberships_and_rollback_keeps_them(self):
        fake = self._direct_panel()
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
            added = cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args([
                    "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                    "--composition", "cascade-only", "--default-user-id", "1", "--yes",
                ]),
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                local_geodata_dir=geo_dir,
                client_factory=lambda: fake,
                live_probe_runner=lambda c, e, cfg: True,
                convergence_checker=lambda *args: None,
                stderr=io.StringIO(),
            )
            before = {
                g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]
            }
            self.assertEqual(before, {added["client_squad_uuid"]})

            fake._transaction_entities.clear()

            def failing(*args):
                raise RuntimeError("remove convergence failed")

            with self.assertRaises(cascade_cli.CascadeCliRuntimeError):
                cascade_cli.execute_cascade_remove(
                    {"cascade_id": "ru-nl"},
                    state_path=state_path,
                    recovery_dir=rec_dir,
                    journal_path=jpath,
                    client_factory=lambda: fake,
                    convergence_checker=failing,
                )
            restored_after_rollback = {
                g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]
            }
            self.assertNotIn("sq-direct-ru", restored_after_rollback)
            self.assertNotIn("sq-direct-nl", restored_after_rollback)

            fake._transaction_entities.clear()
            cascade_cli.execute_cascade_remove(
                {"cascade_id": "ru-nl"},
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                client_factory=lambda: fake,
                convergence_checker=lambda *args: None,
            )
            after = {
                g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]
            }
            self.assertTrue({"sq-direct-ru", "sq-direct-nl"} <= after)

    def test_cascade_remove_last_does_not_grant_direct_when_mvp_membership_remains(self):
        fake = self._direct_panel(with_mvp=True)
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
            cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args([
                    "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                    "--composition", "cascade-only", "--default-user-id", "1", "--yes",
                ]),
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                local_geodata_dir=geo_dir,
                client_factory=lambda: fake,
                live_probe_runner=lambda c, e, cfg: True,
                convergence_checker=lambda *args: None,
                stderr=io.StringIO(),
            )
            cascade_cli.execute_cascade_remove(
                {"cascade_id": "ru-nl"},
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                client_factory=lambda: fake,
                convergence_checker=lambda *args: None,
            )
            after = {
                g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]
            }
            self.assertNotIn("sq-direct-ru", after)
            self.assertNotIn("sq-direct-nl", after)

    def test_remove_node_direct_access_detaches_user_and_deletes_squad(self):
        fake = self._fresh_add_panel(
            default_squads=("sq-direct-x", "sq-mvp"),
            extra_squads=[{"uuid": "sq-direct-x", "name": "Direct: node-x", "inbounds": []}],
        )
        outcome = cascade.remove_node_direct_access(fake, "node-x")
        self.assertTrue(outcome["detached"])
        self.assertTrue(outcome["deleted"])
        remaining = {
            g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]
        }
        self.assertEqual(remaining, {"sq-mvp"})
        self.assertFalse(any(s.get("name") == "Direct: node-x" for s in fake.squads))

    def _fresh_add_panel(self, *, default_id=1, default_status="ACTIVE", default_squads=("sq-mvp",), extra_users=(), extra_squads=()):
        fake = _FullPanelFake()
        fake.squads.append({"uuid": "sq-mvp", "name": "Default MVP Squad", "inbounds": []})
        for squad in extra_squads:
            fake.squads.append(copy.deepcopy(squad))
        fake.add_node_fixture(node_uuid="entry-uuid-11111111", name="ru-1", prof_uuid="prof-entry-1", address="127.0.0.1", sni="reality.example.com", direct_user_squad="sq-mvp")
        fake.add_node_fixture(node_uuid="exit-uuid-22222222", name="nl-1", prof_uuid="prof-exit-1", address="198.51.100.20", sni="nl-r.example.com", direct_user_squad="sq-mvp")
        fake.users.append({
            "id": default_id,
            "uuid": "u-default-1",
            "username": "default-user",
            "status": default_status,
            "expireAt": "2099-01-01T00:00:00.000Z",
            "vlessUuid": "a67c7160-88a1-4598-bb37-c79f9b7be712",
            "trojanPassword": "tpw",
            "shortUuid": "s1",
            "activeInternalSquads": [{"uuid": s} for s in default_squads],
        })
        for extra in extra_users:
            fake.users.append(copy.deepcopy(extra))
        return fake

    def _add_env(self, td, fake):
        td_p = Path(td)
        state_path = td_p / "state.json"
        geo_dir = td_p / "geo"
        geo_dir.mkdir()
        (geo_dir / "geosite.dat").write_bytes(b"gs")
        (geo_dir / "geoip.dat").write_bytes(b"gi")
        rec_dir = td_p / "recovery"
        jpath = rec_dir / "journal.json"
        state_path.write_text(json.dumps(self._seed_state(entry_is_local=False), indent=2), encoding="utf-8")
        return state_path, geo_dir, rec_dir, jpath

    def test_default_user_grant_preserves_direct_paths_and_keeps_trunk_out_of_client_rules(self):
        fake = self._fresh_add_panel()
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
            added = cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args([
                    "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                    "--composition", "cascade+direct-exit", "--default-user-id", "1", "--yes",
                ]),
                state_path=state_path,
                recovery_dir=rec_dir,
                journal_path=jpath,
                local_geodata_dir=geo_dir,
                client_factory=lambda: fake,
                live_probe_runner=lambda c, e, cfg: True,
                stderr=io.StringIO(),
            )
            self.assertEqual(added["compiled_member_ids"], ["1"])
            default_groups = {g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]}
            self.assertIn("sq-mvp", default_groups)
            self.assertIn(added["client_squad_uuid"], default_groups)
            self.assertNotIn(added["trunk"]["service_squad_uuid"], default_groups)
            trunk = fake.get_user_by_username(added["trunk"]["service_user_name"])
            self.assertEqual({g["uuid"] for g in trunk["activeInternalSquads"]}, {added["trunk"]["service_squad_uuid"]})
            rules = fake.get_computed_config("prof-entry-1")["routing"]["rules"]
            trunk_rule = next(r for r in rules if r.get("outboundTag") == "cascade-trunk-ru-nl")
            self.assertEqual(trunk_rule["user"], ["1"])
            self.assertEqual(trunk_rule["vlessRoute"], str(added["vless_route_id"]))
            self.assertTrue(any(
                r.get("outboundTag") == "DIRECT" and r.get("user") == ["1"] and r.get("vlessRoute") == "17816"
                for r in rules
            ))
            trunk_id = str(trunk["id"])
            self.assertFalse(any(
                trunk_id in [u for u in r.get("user", []) if isinstance(u, str)]
                for r in rules if isinstance(r.get("user"), list)
            ))

    def test_default_user_invalid_or_ambiguous_id_refuses_before_mutation(self):
        cases = [
            ("missing", self._fresh_add_panel(), 99),
            ("inactive", self._fresh_add_panel(default_status="DISABLED"), 1),
            ("mismatch", self._fresh_add_panel(extra_users=[{
                "id": 2, "uuid": "u-other", "username": "other-user", "status": "ACTIVE",
                "vlessUuid": "b67c7160-88a1-4598-bb37-c79f9b7be712", "shortUuid": "s2",
                "activeInternalSquads": [{"uuid": "sq-mvp"}],
            }]), 2),
            ("duplicate", self._fresh_add_panel(extra_users=[{
                "id": 1, "uuid": "u-default-2", "username": "default-user", "status": "ACTIVE",
                "vlessUuid": "c67c7160-88a1-4598-bb37-c79f9b7be712", "shortUuid": "s3",
                "activeInternalSquads": [{"uuid": "sq-mvp"}],
            }]), 1),
        ]
        for label, fake, requested_id in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as td:
                state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
                before_state = state_path.read_text(encoding="utf-8")
                before_users = copy.deepcopy(fake.users)
                before_hosts = len(fake.hosts)
                with self.assertRaises(cascade_cli.MembershipUnknown, msg=label):
                    cascade_cli.execute_cascade_add(
                        cascade_cli.parse_cascade_args([
                            "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                            "--default-user-id", str(requested_id), "--yes",
                        ]),
                        state_path=state_path,
                        recovery_dir=rec_dir,
                        journal_path=jpath,
                        local_geodata_dir=geo_dir,
                        client_factory=lambda: fake,
                        live_probe_runner=lambda c, e, cfg: True,
                        stderr=io.StringIO(),
                    )
                self.assertEqual(fake.users, before_users, label)
                self.assertEqual(len(fake.hosts), before_hosts, label)
                self.assertEqual(state_path.read_text(encoding="utf-8"), before_state, label)

    def test_mixed_trunk_and_client_roles_refuse_before_mutation(self):
        trunk_name = "GoWave Cascade Trunk Squad (nl-1)"
        client_name = "GoWave Cascade Squad (ru-nl)"
        squads = [
            {"uuid": "sq-trunk-x", "name": trunk_name, "inbounds": []},
            {"uuid": "sq-client-x", "name": client_name, "inbounds": []},
        ]
        for label, fake in (
            ("trunk_in_client", self._fresh_add_panel(extra_squads=squads, extra_users=[{
                "id": 9, "uuid": "u-trunk-x", "username": "gw-cascade-trunk-exit-uui",
                "status": "ACTIVE", "vlessUuid": "d67c7160-88a1-4598-bb37-c79f9b7be712",
                "shortUuid": "s9", "activeInternalSquads": [{"uuid": "sq-trunk-x"}, {"uuid": "sq-client-x"}],
            }])),
            ("default_in_trunk", self._fresh_add_panel(extra_squads=squads, default_squads=("sq-mvp", "sq-trunk-x"))),
        ):
            with self.subTest(label), tempfile.TemporaryDirectory() as td:
                state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
                before_users = copy.deepcopy(fake.users)
                before_hosts = len(fake.hosts)
                with self.assertRaises(cascade_cli.MembershipUnknown, msg=label):
                    cascade_cli.execute_cascade_add(
                        cascade_cli.parse_cascade_args([
                            "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                            "--default-user-id", "1", "--yes",
                        ]),
                        state_path=state_path,
                        recovery_dir=rec_dir,
                        journal_path=jpath,
                        local_geodata_dir=geo_dir,
                        client_factory=lambda: fake,
                        live_probe_runner=lambda c, e, cfg: True,
                        stderr=io.StringIO(),
                    )
                self.assertEqual(fake.users, before_users, label)
                self.assertEqual(len(fake.hosts), before_hosts, label)

    def test_post_grant_role_conflict_compensates_operation(self):
        class _CorruptingFake(_FullPanelFake):
            injected = False

            def request(self, method, path, payload=None):
                response = super().request(method, path, payload)
                if method == "PATCH" and path == "/api/users/1" and not self.injected:
                    self.injected = True
                    for user in self.users:
                        if user["username"] == "default-user":
                            user["activeInternalSquads"].append({"uuid": "sq-trunk-forced"})
                return response

        fake = _CorruptingFake()
        fake.squads.append({"uuid": "sq-mvp", "name": "Default MVP Squad", "inbounds": []})
        fake.squads.append({"uuid": "sq-trunk-forced", "name": "GoWave Cascade Trunk Squad (forced)", "inbounds": []})
        fake.add_node_fixture(node_uuid="entry-uuid-11111111", name="ru-1", prof_uuid="prof-entry-1", address="127.0.0.1", sni="reality.example.com", direct_user_squad="sq-mvp")
        fake.add_node_fixture(node_uuid="exit-uuid-22222222", name="nl-1", prof_uuid="prof-exit-1", address="198.51.100.20", sni="nl-r.example.com", direct_user_squad="sq-mvp")
        fake.users.append({
            "id": 1, "uuid": "u-default-1", "username": "default-user", "status": "ACTIVE",
            "vlessUuid": "a67c7160-88a1-4598-bb37-c79f9b7be712", "shortName": "", "shortUuid": "s1",
            "trojanPassword": "tpw", "activeInternalSquads": [{"uuid": "sq-mvp"}],
        })
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
            before_hosts = len(fake.hosts)
            with self.assertRaises(cascade_cli.CascadeCliRuntimeError):
                cascade_cli.execute_cascade_add(
                    cascade_cli.parse_cascade_args([
                        "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                        "--default-user-id", "1", "--yes",
                    ]),
                    state_path=state_path,
                    recovery_dir=rec_dir,
                    journal_path=jpath,
                    local_geodata_dir=geo_dir,
                    client_factory=lambda: fake,
                    live_probe_runner=lambda c, e, cfg: True,
                    stderr=io.StringIO(),
                )
            self.assertEqual({g["uuid"] for g in fake.get_user_by_username("default-user")["activeInternalSquads"]}, {"sq-mvp"})
            self.assertEqual(len(fake.hosts), before_hosts)
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8")).get("cascades", {}), {})
            self.assertEqual(recovery.load_journal_file(str(jpath))["state"], "CASCADE_ADD_ROLLED_BACK")

    def test_membership_fixture_confirmed_contradictory_and_mixed(self):
        fixture = json.loads((REPO_ROOT / "tests" / "fixtures" / "cascade-membership.json").read_text(encoding="utf-8"))

        class _FixturePanel:
            def __init__(self, payload):
                self.payload = payload

            def list_users(self):
                return copy.deepcopy(self.payload["list"]["users"])

            def get_user_by_username(self, username):
                return copy.deepcopy(self.payload["detail"].get(username))

        confirmed = cascade_cli._verified_users_snapshot(_FixturePanel(fixture["confirmed"]))
        self.assertEqual([u["id"] for u in confirmed], [1, 3])
        self.assertEqual(set(confirmed[0]["_groups"]), {"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"})
        with self.assertRaises(cascade_cli.MembershipUnknown):
            cascade_cli._verified_users_snapshot(_FixturePanel(fixture["contradictory"]))
        mixed = cascade_cli._verified_users_snapshot(_FixturePanel(fixture["mixed"]))
        with self.assertRaises(cascade_cli.MembershipUnknown):
            cascade_cli._assert_isolated_roles(mixed, {
                "c1": {
                    "client_squad_uuid": "22222222-2222-4222-8222-222222222222",
                    "trunk": {
                        "service_squad_uuid": "33333333-3333-4333-8333-333333333333",
                        "service_user_name": "trunk-user",
                        "service_user_uuid": "3",
                    },
                }
            })

    def test_status_separates_empty_membership_drift_and_unknown(self):
        state = {
            "schemaVersion": 2,
            "nodes": [
                {"uuid": "entry-uuid-11111111", "name": "ru-1", "address": "198.51.100.10"},
                {"uuid": "exit-uuid-22222222", "name": "nl-1", "address": "198.51.100.20"},
            ],
            "cascades": {
                "ru-nl": {
                    "id": "ru-nl",
                    "entry_node": {"uuid": "entry-uuid-11111111", "name": "ru-1", "profile_uuid": "prof-entry-1", "country": "RU"},
                    "exit_node": {"uuid": "exit-uuid-22222222", "name": "nl-1", "profile_uuid": "prof-exit-1", "country": "NL"},
                    "composition": "cascade+direct-exit", "direct_entry": False, "direct_exit": True,
                    "vless_route_id": 1002, "client_squad_uuid": "sq-client",
                    "trunk": {
                        "service_user_uuid": "u-trunk", "service_user_name": "gw-cascade-trunk-exit-uui",
                        "service_squad_uuid": "sq-trunk", "exit_dial_address": "nl-r.example.com",
                        "exit_reality_inbound_tag": "vless-reality-nl-1",
                        "exit_reality_inbound_uuid": "inb-exit-r", "exit_reality_sni": "nl-r.example.com",
                        "exit_reality_public_key": "pub-exit", "exit_reality_short_id": "abcd1234",
                    },
                    "managed_host_uuids": ["h-cas-1"],
                    "compiled_member_ids": [],
                }
            },
        }
        class _StatusFake:
            def __init__(self, users):
                self.users = users

            def list_users(self):
                return copy.deepcopy(self.users)

            def get_user_by_username(self, username):
                return copy.deepcopy(next((u for u in self.users if u["username"] == username), None))

        empty_user = {"id": 1, "username": "default-user", "status": "ACTIVE", "activeInternalSquads": [{"uuid": "sq-mvp"}]}
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state.json"
            sp.write_text(json.dumps(state), encoding="utf-8")
            empty_rep = cascade_cli.execute_cascade_status({"cascade_id": "ru-nl"}, state_path=sp, client_factory=lambda: _StatusFake([empty_user]))
            sync = empty_rep["cascades"][0]["membership_sync"]
            self.assertTrue(sync["known"])
            self.assertTrue(sync["in_sync"])
            self.assertTrue(sync["access_absent"])
            self.assertIn("No active client", sync["action_hint"])
            self.assertIn("no-access", cascade_cli._format_status_text(empty_rep))

            class _ContradictoryStatus(_StatusFake):
                def get_user_by_username(self, username):
                    user = super().get_user_by_username(username)
                    if user:
                        user["activeInternalSquads"] = [{"uuid": "sq-client"}]
                    return user

            unknown_rep = cascade_cli.execute_cascade_status({"cascade_id": "ru-nl"}, state_path=sp, client_factory=lambda: _ContradictoryStatus([empty_user]))
            self.assertIsNone(unknown_rep["cascades"][0]["membership_sync"])
            self.assertTrue(unknown_rep["panel_check_error"])
            self.assertIn("unknown", cascade_cli._format_status_text(unknown_rep))

    def test_mandatory_probe_failure_compensates_and_distinguishes_route_from_unavailable(self):
        for probe_error, needle in (
            (cascade_live_probe.ProbeRouteFailure("record delivered no response"), "route probe failed"),
            (cascade_live_probe.ProbeUnavailable("controlled receiver is unreachable"), "probe unavailable"),
        ):
            with self.subTest(needle), tempfile.TemporaryDirectory() as td:
                fake = self._fresh_add_panel()
                state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
                before_hosts = len(fake.hosts)
                before_users = copy.deepcopy(fake.users)
                with self.assertRaises(cascade_cli.CascadeCliRuntimeError) as raised:
                    cascade_cli.execute_cascade_add(
                        cascade_cli.parse_cascade_args([
                            "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                            "--default-user-id", "1", "--yes",
                        ]),
                        state_path=state_path,
                        recovery_dir=rec_dir,
                        journal_path=jpath,
                        local_geodata_dir=geo_dir,
                        client_factory=lambda: fake,
                        live_probe_runner=lambda c, e, cfg: (_ for _ in ()).throw(probe_error),
                        stderr=io.StringIO(),
                    )
                self.assertIn(needle, str(raised.exception))
                self.assertEqual(len(fake.hosts), before_hosts)
                self.assertEqual(fake.users, before_users)
                self.assertEqual(json.loads(state_path.read_text(encoding="utf-8")).get("cascades", {}), {})
                self.assertEqual(recovery.load_journal_file(str(jpath))["state"], "CASCADE_ADD_ROLLED_BACK")

    def _probe_fixture(self):
        def route_uuid(base: str, route: int) -> str:
            raw = bytearray(uuid.UUID(base).bytes)
            raw[6:8] = route.to_bytes(2, "big")
            return str(uuid.UUID(bytes=bytes(raw)))

        exits = {"userTraffic": {"usedTrafficBytes": 10}}
        default = {"shortUuid": "short-default", "status": "ACTIVE", "activeInternalSquads": [{"uuid": "sq-client"}], "userTraffic": {"usedTrafficBytes": 1}}
        hosts = [
            {"uuid": "h-cas", "remark": "E → X VLESS-REALITY", "address": "entry.example.com", "port": 443, "vlessRouteId": 1002},
            {"uuid": "h-direct-entry", "remark": "E VLESS-REALITY", "address": "entry.example.com", "port": 443, "vlessRouteId": None},
            {"uuid": "h-direct-exit", "remark": "X VLESS-REALITY", "address": "exit.example.com", "port": 443, "vlessRouteId": None},
        ]
        subscription = [
            {"remarks": "E → X VLESS-REALITY", "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "entry.example.com", "port": 443, "users": [{"id": route_uuid("a67c7160-88a1-4598-bb37-c79f9b7be712", 1002)}]}]}}]},
            {"remarks": "E VLESS-REALITY", "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "entry.example.com", "port": 443, "users": [{"id": route_uuid("a67c7160-88a1-4598-bb37-c79f9b7be712", 19135)}]}]}}]},
            {"remarks": "X VLESS-REALITY", "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "exit.example.com", "port": 443, "users": [{"id": route_uuid("a67c7160-88a1-4598-bb37-c79f9b7be712", 19135)}]}]}}]},
        ]
        state = {
            "cascades": {
                "c1": {
                    "id": "c1", "vless_route_id": 1002, "client_squad_uuid": "sq-client",
                    "entry_node": {"uuid": "entry-1"}, "trunk": {"service_user_name": "gw-cascade-trunk-exit"},
                }
            },
            "cascadeRetiredRoutes": {},
        }
        entry = {
            "id": "c1", "vless_route_id": 1002, "client_squad_uuid": "sq-client",
            "entry_node": {"uuid": "entry-1"}, "trunk": {"service_user_name": "gw-cascade-trunk-exit"},
            "direct_entry": True, "direct_exit": True,
            "managed_host_uuids": ["h-cas"],
            "direct_host_refs": {"entry": ["h-direct-entry"], "exit": ["h-direct-exit"]},
        }
        config = {
            "xray_bin": "xray", "mihomo_bin": "mihomo", "receiver_host": "receiver.example.com",
            "receiver_ip": "203.0.113.50", "tcp_port": 443, "udp_port": 443,
            "entry_egress": "203.0.113.11", "exit_egress": "203.0.113.10",
            "expected_egress": "203.0.113.10",
            "ca_file": None, "panel_url": "https://panel.example.com",
        }

        class _ProbePanel:
            def list_hosts(self):
                return copy.deepcopy(hosts)

            def get_user_by_username(self, username):
                if username == "default-user":
                    return copy.deepcopy(default)
                if username == "gw-cascade-trunk-exit":
                    return copy.deepcopy(exits)
                return None

        return _ProbePanel(), state, entry, config, subscription, exits

    def test_expected_egress_accepts_scalar_and_exit_only_without_direct_entry(self):
        base = {
            "entry_node": {"uuid": "entry-1", "name": "ru-1", "address": "127.0.0.1", "nodeDomain": "panel.example.com"},
            "exit_node": {"uuid": "exit-1", "name": "nl-1", "address": "198.51.100.20", "nodeDomain": "nl.example.com"},
            "trunk": {"exit_dial_address": "nl-r.example.com"},
        }
        for composition, extra in (
            ("cascade-only", []),
            ("cascade+direct-exit", []),
            ("custom", ["--no-direct-entry", "--no-direct-exit"]),
        ):
            with self.subTest(composition=composition):
                opts = cascade_cli.parse_cascade_args([
                    "add", "--entry", "ru-1", "--exit", "nl-1",
                    "--composition", composition, *extra, "--no-recipients", "--yes",
                ])
                self.assertFalse(opts["direct_entry"])
                context = {**base, "direct_entry": opts["direct_entry"]}
                self.assertEqual(
                    cascade_live_probe._expected_egress("203.0.113.10", context),
                    (None, "203.0.113.10"),
                )
                self.assertEqual(
                    cascade_live_probe._expected_egress(json.dumps({"nl-1": "203.0.113.10"}), context),
                    (None, "203.0.113.10"),
                )

        with_direct_entry = {**base, "direct_entry": True}
        with self.assertRaises(cascade_live_probe.ProbeUnavailable) as scalar_error:
            cascade_live_probe._expected_egress("203.0.113.10", with_direct_entry)
        self.assertIn("entry", str(scalar_error.exception))

        with self.assertRaises(cascade_live_probe.ProbeUnavailable) as exit_only_error:
            cascade_live_probe._expected_egress(
                json.dumps({"nl-1": "203.0.113.10"}), with_direct_entry,
            )
        self.assertIn("entry", str(exit_only_error.exception))

    def test_expected_egress_json_resolves_both_nodes_and_domains(self):
        context = {
            "entry_node": {
                "uuid": "entry-uuid-11111111", "name": "ru-1",
                "address": "127.0.0.1", "nodeDomain": "panel.example.com",
            },
            "exit_node": {
                "uuid": "exit-uuid-22222222", "name": "nl-1",
                "address": "198.51.100.20", "nodeDomain": "nl.example.com",
            },
            "trunk": {"exit_dial_address": "nl-r.example.com"},
            "direct_entry": True,
        }
        for payload, expected in (
            ({"entry-uuid-11111111": "203.0.113.11", "exit-uuid-22222222": "203.0.113.10"},
             ("203.0.113.11", "203.0.113.10")),
            ({"ru-1": "203.0.113.11", "nl-1": "203.0.113.10"},
             ("203.0.113.11", "203.0.113.10")),
            ({"127.0.0.1": "203.0.113.11", "198.51.100.20": "203.0.113.10"},
             ("203.0.113.11", "203.0.113.10")),
            ({"panel.example.com": "203.0.113.11", "nl.example.com": "203.0.113.10"},
             ("203.0.113.11", "203.0.113.10")),
        ):
            with self.subTest(payload=payload):
                self.assertEqual(
                    cascade_live_probe._expected_egress(json.dumps(payload), context),
                    expected,
                )
        panel_domain_context = {
            "entry_node": {"uuid": "entry-1", "panelDomain": "panel-alias.example.com"},
            "exit_node": {"uuid": "exit-1", "panelDomain": "nl-alias.example.com"},
            "direct_entry": True,
        }
        self.assertEqual(
            cascade_live_probe._expected_egress(
                json.dumps({
                    "panel-alias.example.com": "203.0.113.11",
                    "nl-alias.example.com": "203.0.113.10",
                }),
                panel_domain_context,
            ),
            ("203.0.113.11", "203.0.113.10"),
        )

    def test_expected_egress_rejects_empty_or_whitespace_values_naming_the_side(self):
        context = {
            "entry_node": {"uuid": "entry-1", "name": "ru-1", "nodeDomain": "panel.example.com"},
            "exit_node": {"uuid": "exit-1", "name": "nl-1", "nodeDomain": "nl.example.com"},
            "direct_entry": True,
        }
        for payload, side in (
            ({"ru-1": "   ", "nl-1": "203.0.113.10"}, "entry"),
            ({"ru-1": "203.0.113.11", "nl-1": "  "}, "exit"),
        ):
            with self.subTest(side=side):
                with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                    cascade_live_probe._expected_egress(json.dumps(payload), context)
                self.assertIn(side, str(raised.exception))

    def test_production_probe_checks_each_side_against_its_own_egress(self):
        panel, state, entry, config, subscription, exits = self._probe_fixture()

        def successful_probe(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            if "negative" in path:
                return True, {"ok": False, "delivered": False, "error": "blocked"}
            observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
            if expected_egress != observed:
                return True, {
                    "ok": False, "delivered": True, "retryable": False,
                    "error": f"wrong expected egress {expected_egress!r} for {side}",
                    "source_ip": observed,
                }
            if "→" in selected["remarks"]:
                exits["userTraffic"]["usedTrafficBytes"] += 100
            return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=successful_probe):
            result = cascade_live_probe.run_probe(panel, state, entry, config)
        self.assertEqual(len(result["transports"]), 1)
        self.assertEqual(result["transports"][0]["source_ip"], "203.0.113.10")
        self.assertEqual(len(result["direct"]), 2)
        self.assertEqual(
            {item["side"]: item["source_ip"] for item in result["direct"]},
            {"entry": "203.0.113.11", "exit": "203.0.113.10"},
        )
        self.assertFalse(result["negative"]["delivered"])
        self.assertGreater(result["trunk_usage_after"], result["trunk_usage_before"])

    def test_production_probe_rejects_empty_selected_direct_side(self):
        for side in ("entry", "exit"):
            with self.subTest(side=side):
                panel, state, entry, config, subscription, exits = self._probe_fixture()
                entry["direct_host_refs"][side] = []

                def probe(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline, _exits=exits):
                    if "negative" in path:
                        return True, {"ok": False, "delivered": False, "error": "blocked"}
                    if "→" in selected["remarks"]:
                        _exits["userTraffic"]["usedTrafficBytes"] += 100
                    observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
                    return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

                with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                        mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=probe):
                    with self.assertRaises(cascade_live_probe.ProbeRouteFailure) as raised:
                        cascade_live_probe.run_probe(panel, state, entry, config)
                self.assertIn(side, str(raised.exception))

    def test_negative_label_delivery_is_route_failure_at_foreign_source(self):
        panel, state, entry, config, subscription, exits = self._probe_fixture()

        def foreign_delivery(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            if "negative" in path:
                return True, {
                    "ok": False, "delivered": True, "retryable": False,
                    "error": "observed exit egress '198.51.100.99' does not match expected '203.0.113.10'",
                    "source_ip": "198.51.100.99",
                }
            observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
            if "→" in selected["remarks"]:
                exits["userTraffic"]["usedTrafficBytes"] += 100
            return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=foreign_delivery):
            with self.assertRaises(cascade_live_probe.ProbeRouteFailure) as raised:
                cascade_live_probe.run_probe(panel, state, entry, config)
        self.assertIn("without entitlement", str(raised.exception))

    def test_production_probe_requires_positive_delivery_trunk_growth_and_rejects_negative_delivery(self):
        panel, state, entry, config, subscription, exits = self._probe_fixture()

        def successful_probe(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            if "negative" in path:
                return True, {"ok": False, "delivered": False, "error": "blocked"}
            observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
            if "→" in selected["remarks"]:
                exits["userTraffic"]["usedTrafficBytes"] += 100
            return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=successful_probe):
            result = cascade_live_probe.run_probe(panel, state, entry, config)
        self.assertEqual(len(result["transports"]), 1)
        self.assertTrue(result["transports"][0]["source_ip"] == "203.0.113.10")
        self.assertEqual(len(result["direct"]), 2)
        self.assertFalse(result["negative"]["delivered"])
        self.assertGreater(result["trunk_usage_after"], result["trunk_usage_before"])

        def wrong_path_probe(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            return True, {"ok": False, "delivered": False, "error": "no delivery"}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=wrong_path_probe):
            with self.assertRaises(cascade_live_probe.ProbeRouteFailure):
                cascade_live_probe.run_probe(panel, state, entry, config)

        def no_trunk_growth(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            if "negative" in path:
                return True, {"ok": False, "delivered": False, "error": "blocked"}
            observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
            return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=no_trunk_growth), \
                mock.patch.object(cascade_live_probe, "DEFAULT_OVERALL_BUDGET", 0.05), \
                mock.patch.object(cascade_live_probe.time, "sleep", lambda seconds: None):
            with self.assertRaises(cascade_live_probe.ProbeUnavailable):
                cascade_live_probe.run_probe(panel, state, entry, config)

        def negative_delivered(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            if "negative" in path:
                return True, {
                    "ok": False, "delivered": True, "retryable": False,
                    "error": "observed exit egress '198.51.100.99' does not match expected '203.0.113.10'",
                    "source_ip": "198.51.100.99",
                }
            observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
            if "→" in selected["remarks"]:
                exits["userTraffic"]["usedTrafficBytes"] += 100
            return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=negative_delivered):
            with self.assertRaises(cascade_live_probe.ProbeRouteFailure):
                cascade_live_probe.run_probe(panel, state, entry, config)

        def client_cannot_start(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            return False, {"ok": False, "delivered": False, "error": "process exited"}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=client_cannot_start):
            with self.assertRaises(cascade_live_probe.ProbeUnavailable):
                cascade_live_probe.run_probe(panel, state, entry, config)

        def direct_ok_cascade_broken(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            if "→" in selected["remarks"]:
                return True, {"ok": False, "delivered": False, "retryable": False, "error": "cascade down"}
            observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
            return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=direct_ok_cascade_broken):
            with self.assertRaises(cascade_live_probe.ProbeRouteFailure):
                cascade_live_probe.run_probe(panel, state, entry, config)

    def test_production_probe_uses_foreign_cascade_label_when_user_lacks_its_group(self):
        panel, state, entry, config, subscription, exits = self._probe_fixture()
        state["cascades"]["c2"] = {
            "id": "c2", "vless_route_id": 1003, "client_squad_uuid": "sq-other",
            "entry_node": {"uuid": "entry-1"}, "trunk": {"service_user_name": "gw-cascade-trunk-exit"},
        }
        seen_negative_route = []

        def fake_probe(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            if "negative" in path:
                for outbound in selected.get("outbounds") or []:
                    if isinstance(outbound, dict) and outbound.get("protocol") == "vless":
                        vnext = (outbound.get("settings") or {}).get("vnext") or []
                        users = vnext[0].get("users") or [] if vnext else []
                        raw = uuid.UUID(users[0]["id"]).bytes if users else b""
                        seen_negative_route.append(int.from_bytes(raw[6:8], "big") if raw else None)
                return True, {"ok": False, "delivered": False, "retryable": False, "error": "blocked"}
            observed = "203.0.113.11" if side == "entry" else "203.0.113.10"
            if "→" in selected["remarks"]:
                exits["userTraffic"]["usedTrafficBytes"] += 100
            return True, {"ok": True, "delivered": True, "source_ip": observed, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=fake_probe):
            result = cascade_live_probe.run_probe(panel, state, entry, config)
        self.assertEqual(result["negative"], {"kind": "foreign", "label": 1003, "delivered": False})
        self.assertEqual(seen_negative_route, [1003])

    def test_production_probe_hy2_needs_marked_udp_payload_not_just_quic(self):
        default = {"shortUuid": "short-default", "status": "ACTIVE", "activeInternalSquads": [], "userTraffic": {"usedTrafficBytes": 1}}
        trunk = {"userTraffic": {"usedTrafficBytes": 10}}
        hosts = [{"uuid": "h-hy2", "remark": "E → X HYSTERIA2", "address": "entry.example.com", "port": 443, "vlessRouteId": 1002}]
        subscription = [{
            "remarks": "E → X HYSTERIA2",
            "outbounds": [{"tag": "proxy", "protocol": "hysteria", "settings": {"address": "entry.example.com", "port": 443}}],
        }]
        state = {"cascades": {"c1": {"id": "c1", "vless_route_id": 1002, "client_squad_uuid": "sq-client", "entry_node": {"uuid": "entry-1"}, "trunk": {"service_user_name": "trunk"}}}, "cascadeRetiredRoutes": {}}
        entry = {"id": "c1", "vless_route_id": 1002, "client_squad_uuid": "sq-client", "entry_node": {"uuid": "entry-1"}, "trunk": {"service_user_name": "trunk"}, "managed_host_uuids": ["h-hy2"], "direct_host_refs": {}}
        config = {"xray_bin": "xray", "mihomo_bin": "mihomo", "receiver_host": "receiver.example.com", "receiver_ip": "203.0.113.50", "tcp_port": 443, "udp_port": 443, "exit_egress": "203.0.113.10", "expected_egress": "203.0.113.10", "ca_file": None, "panel_url": "https://panel.example.com"}

        class _Panel:
            def list_hosts(self):
                return copy.deepcopy(hosts)

            def get_user_by_username(self, username):
                if username == "default-user":
                    return copy.deepcopy(default)
                if username == "trunk":
                    return copy.deepcopy(trunk)
                return None

        def quic_only(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline):
            return True, {"ok": True, "delivered": True, "source_ip": expected_egress, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=quic_only):
            with self.assertRaises(cascade_live_probe.ProbeRouteFailure):
                cascade_live_probe.run_probe(_Panel(), state, entry, config)

    def test_run_xray_probe_compares_tcp_and_udp_with_the_side_address(self):
        selected = {
            "outbounds": [{
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "entry.example.com", "port": 443,
                    "users": [{"id": "a67c7160-88a1-4598-bb37-c79f9b7be712"}],
                }]},
            }],
        }
        config = {
            "xray_bin": "xray", "receiver_ip": "203.0.113.50",
            "tcp_port": 18080, "udp_port": 443, "ca_file": None,
        }

        class _FakeProc:
            def __init__(self, *args, **kwargs):
                pass

            def poll(self):
                return None

        def run_case(expected, side, *, http_source, udp_source=None, marker_path="/gowave-probe/marker"):
            def fake_http(_socks_port, _dst_ip, _dst_port, path, _timeout):
                return {"path": marker_path, "source_ip": http_source}

            def fake_udp(_socks_port, _dst_ip, _dst_port, _payload, _timeout):
                return json.dumps({"marker": "marker-1", "source_ip": udp_source}).encode("utf-8")

            with mock.patch.object(cascade_live_probe.subprocess, "Popen", _FakeProc), \
                    mock.patch.object(cascade_live_probe, "_wait_port"), \
                    mock.patch.object(cascade_live_probe, "_stop"), \
                    mock.patch.object(cascade_live_probe, "_http_via_socks", side_effect=fake_http), \
                    mock.patch.object(cascade_live_probe, "_udp_via_socks", side_effect=fake_udp), \
                    mock.patch.object(cascade_live_probe.time, "sleep"):
                return cascade_live_probe._run_xray_probe(
                    config,
                    selected,
                    path=marker_path,
                    udp_marker="marker-1" if udp_source is not None else None,
                    expected_egress=expected,
                    side=side,
                    timeout=0.2,
                    deadline=time.monotonic() + 1.0,
                )

        started, tcp_result = run_case(
            "203.0.113.11", "entry", http_source="203.0.113.10",
        )
        self.assertTrue(started)
        self.assertFalse(tcp_result["ok"])
        self.assertTrue(tcp_result["delivered"])
        self.assertIn("entry", tcp_result["error"])
        self.assertIn("203.0.113.11", tcp_result["error"])

        started, udp_fail = run_case(
            "203.0.113.10", "exit",
            http_source="203.0.113.10", udp_source="203.0.113.11",
        )
        self.assertTrue(started)
        self.assertFalse(udp_fail["ok"])
        self.assertTrue(udp_fail["delivered"])
        self.assertIn("exit", udp_fail["error"])
        self.assertIn("203.0.113.10", udp_fail["error"])

        started, udp_ok = run_case(
            "203.0.113.11", "entry",
            http_source="203.0.113.11", udp_source="203.0.113.11",
        )
        self.assertTrue(started)
        self.assertTrue(udp_ok["ok"])
        self.assertTrue(udp_ok["delivered"])

    def test_default_user_add_refuses_before_mutation_when_probe_preflight_is_unavailable(self):
        fake = self._fresh_add_panel()
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
            before_users = copy.deepcopy(fake.users)
            before_hosts = len(fake.hosts)
            with mock.patch.dict(os.environ, {"GOWAVE_PROBE_XRAY_BIN": "/nonexistent/xray-probe", "GOWAVE_PROBE_MIHOMO_BIN": "/nonexistent/mihomo-probe"}):
                with self.assertRaises(cascade_cli.CascadeCliRuntimeError) as raised:
                    cascade_cli.execute_cascade_add(
                        cascade_cli.parse_cascade_args([
                            "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                            "--default-user-id", "1", "--yes",
                        ]),
                        state_path=state_path,
                        recovery_dir=rec_dir,
                        journal_path=jpath,
                        local_geodata_dir=geo_dir,
                        client_factory=lambda: fake,
                        stderr=io.StringIO(),
                    )
            self.assertIn("probe unavailable before activation", str(raised.exception))
            self.assertEqual(fake.users, before_users)
            self.assertEqual(len(fake.hosts), before_hosts)
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8")).get("cascades", {}), {})

    def test_explicit_wrong_xray_bin_refuses_before_mutation(self):
        fake = self._fresh_add_panel()
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
            before_state = state_path.read_text(encoding="utf-8")
            before_users = copy.deepcopy(fake.users)
            before_hosts = copy.deepcopy(fake.hosts)
            with mock.patch.dict(os.environ, {"GOWAVE_PROBE_XRAY_BIN": "/nonexistent/xray-probe"}, clear=False):
                os.environ.pop("GOWAVE_PROBE_MIHOMO_BIN", None)
                with self.assertRaises(cascade_cli.CascadeCliRuntimeError) as raised:
                    cascade_cli.execute_cascade_add(
                        cascade_cli.parse_cascade_args([
                            "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                            "--default-user-id", "1", "--yes",
                        ]),
                        state_path=state_path,
                        recovery_dir=rec_dir,
                        journal_path=jpath,
                        local_geodata_dir=geo_dir,
                        client_factory=lambda: fake,
                        stderr=io.StringIO(),
                    )
            self.assertIn("probe unavailable before activation", str(raised.exception))
            self.assertIn("Xray client binary", str(raised.exception))
            self.assertEqual(fake.users, before_users)
            self.assertEqual(fake.hosts, before_hosts)
            self.assertEqual(state_path.read_text(encoding="utf-8"), before_state)
            self.assertFalse(rec_dir.exists())

    def test_probe_context_carries_both_sides_for_local_and_remote_entry(self):
        for label, entry_is_local, expected_entry_address, expected_entry_domain in (
            ("local", True, "127.0.0.1", "panel.example.com"),
            ("remote", False, "198.51.100.10", "ru.example.com"),
        ):
            with self.subTest(label), tempfile.TemporaryDirectory() as td:
                fake = self._fresh_add_panel()
                state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
                state_path.write_text(
                    json.dumps(self._seed_state(entry_is_local=entry_is_local), indent=2),
                    encoding="utf-8",
                )
                before_state = state_path.read_text(encoding="utf-8")
                before_users = copy.deepcopy(fake.users)
                before_hosts = copy.deepcopy(fake.hosts)
                before_squads = copy.deepcopy(fake.squads)
                before_profiles = copy.deepcopy(fake.profiles)
                captured = {}

                def failing_preflight(_state, context, _client):
                    captured["context"] = copy.deepcopy(context)
                    raise cascade_live_probe.ProbeUnavailable("context captured")

                with mock.patch.object(
                    cascade_live_probe, "preflight_probe", side_effect=failing_preflight,
                ):
                    with self.assertRaises(cascade_cli.CascadeCliRuntimeError) as raised:
                        cascade_cli.execute_cascade_add(
                            cascade_cli.parse_cascade_args([
                                "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                                "--composition", "custom", "--direct-entry", "--direct-exit",
                                "--default-user-id", "1", "--yes",
                            ]),
                            state_path=state_path,
                            recovery_dir=rec_dir,
                            journal_path=jpath,
                            local_geodata_dir=geo_dir,
                            client_factory=lambda: fake,
                            stderr=io.StringIO(),
                        )
                self.assertIn("probe unavailable before activation: context captured", str(raised.exception))
                context = captured["context"]
                self.assertEqual(context["entry_node"], {
                    "uuid": "entry-uuid-11111111",
                    "name": "ru-1",
                    "address": expected_entry_address,
                    "nodeDomain": expected_entry_domain,
                })
                self.assertEqual(context["exit_node"], {
                    "uuid": "exit-uuid-22222222",
                    "name": "nl-1",
                    "address": "198.51.100.20",
                    "nodeDomain": "nl.example.com",
                })
                self.assertEqual(context["trunk"], {"exit_dial_address": "nl-r.example.com"})
                self.assertTrue(context["direct_entry"])
                self.assertEqual(
                    cascade_live_probe._expected_egress(
                        json.dumps({
                            expected_entry_domain: "203.0.113.11",
                            "nl.example.com": "203.0.113.10",
                        }),
                        context,
                    ),
                    ("203.0.113.11", "203.0.113.10"),
                )
                self.assertEqual(fake.users, before_users)
                self.assertEqual(fake.hosts, before_hosts)
                self.assertEqual(fake.squads, before_squads)
                self.assertEqual(fake.profiles, before_profiles)
                self.assertEqual(fake._transaction_entities, [])
                self.assertEqual(state_path.read_text(encoding="utf-8"), before_state)

    def test_missing_entry_egress_refuses_before_mutation_with_real_preflight(self):
        raw_cases = (
            ("exit_only_json", json.dumps({"nl-1": "203.0.113.10"})),
            ("scalar", "203.0.113.10"),
            ("whitespace_entry", json.dumps({"ru-1": "   ", "nl-1": "203.0.113.10"})),
        )
        for label, raw in raw_cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as td:
                fake = self._fresh_add_panel()
                state_path, geo_dir, rec_dir, jpath = self._add_env(td, fake)
                before_state = state_path.read_text(encoding="utf-8")
                before_users = copy.deepcopy(fake.users)
                before_hosts = copy.deepcopy(fake.hosts)
                before_squads = copy.deepcopy(fake.squads)
                before_profiles = copy.deepcopy(fake.profiles)
                with mock.patch.object(cascade_live_probe, "_verify_binary"), \
                        mock.patch.object(cascade_live_probe, "_receiver_precheck"), \
                        mock.patch.dict(os.environ, {
                            "GOWAVE_PROBE_EXPECTED_EGRESS": raw,
                            "GOWAVE_PROBE_RECEIVER_HOST": "203.0.113.50",
                            "GOWAVE_PROBE_RECEIVER_TCP_PORT": "18080",
                            "GOWAVE_PROBE_XRAY_BIN": "/usr/bin/xray",
                        }):
                    with self.assertRaises(cascade_cli.CascadeCliRuntimeError) as raised:
                        cascade_cli.execute_cascade_add(
                            cascade_cli.parse_cascade_args([
                                "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                                "--composition", "custom", "--direct-entry", "--direct-exit",
                                "--default-user-id", "1", "--yes",
                            ]),
                            state_path=state_path,
                            recovery_dir=rec_dir,
                            journal_path=jpath,
                            local_geodata_dir=geo_dir,
                            client_factory=lambda: fake,
                            stderr=io.StringIO(),
                        )
                message = str(raised.exception)
                self.assertIn("probe unavailable before activation", message)
                self.assertIn("entry", message)
                self.assertEqual(fake.users, before_users)
                self.assertEqual(fake.hosts, before_hosts)
                self.assertEqual(fake.squads, before_squads)
                self.assertEqual(fake.profiles, before_profiles)
                self.assertEqual(fake._transaction_entities, [])
                self.assertEqual(state_path.read_text(encoding="utf-8"), before_state)
                self.assertFalse(rec_dir.exists())

    def test_list_users_walks_pages_and_refuses_incomplete_or_duplicate(self):
        client = object.__new__(api_client.GoWaveClient)
        pages = iter([
            {"response": {"users": [{"id": 1}], "total": 2}},
            {"response": {"users": [{"id": 2}], "total": 2}},
        ])
        calls = []
        client.request = lambda method, path: (calls.append(path) or next(pages))
        self.assertEqual([u["id"] for u in client.list_users()], [1, 2])
        self.assertEqual(calls, ["/api/users?start=0&size=1000", "/api/users?start=1&size=1000"])
        client.request = lambda method, path: {"response": {"users": [{"id": 1}], "total": 2}}
        with self.assertRaises(api_client.GoWaveAPIError):
            client.list_users()
        client.request = lambda method, path: {"response": {"users": [{"id": 1}, {"id": 1}], "total": 2}}
        with self.assertRaises(api_client.GoWaveAPIError):
            client.list_users()

    def test_rules_without_string_user_list_are_never_emitted(self):
        base = _baseline_profile_cfg(_make_node_inbounds("x"))
        for bad_users in (None, [1], [True], ["1", ""]):
            cstate = {
                "protected_mode": True,
                "trunk_outbounds": [{"tag": "cascade-trunk-x", "protocol": "vless"}],
                "cascades": [{
                    "inbound_tags": ["vless-reality-GoWave Node x Profile"],
                    "users": bad_users,
                    "vless_route": "1002",
                    "trunk_tag": "cascade-trunk-x",
                }],
            }
            with self.subTest(bad_users), self.assertRaises(ValueError):
                api_client.apply_server_routing_to_config(base, {"preset": "off"}, cascade_state=cstate)
        cstate = {
            "protected_mode": True,
            "retired_routes": [1002],
            "trunk_outbounds": [{"tag": "cascade-trunk-x", "protocol": "vless"}],
            "cascades": [{
                "inbound_tags": ["vless-reality-GoWave Node x Profile"],
                "users": [],
                "vless_route": "1002",
                "trunk_tag": "cascade-trunk-x",
            }],
        }
        compiled = api_client.apply_server_routing_to_config(base, {"preset": "off"}, cascade_state=cstate)
        self.assertFalse(any(r.get("outboundTag") == "cascade-trunk-x" for r in compiled["routing"]["rules"]))


class TestCascadeLifecycleGuards(unittest.TestCase):
    def test_node_remove_repeat_install_node_add_guards_reapply_and_domain_change_propagation(self):
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state.json"
            state = {
                "schemaVersion": 2,
                "panelDomain": "panel.example.com",
                "realityDomain": "nl-old.example.com",
                "localNodeUuid": "exit-local-11111111",
                "profileUuid": "prof-exit-local",
                "nodes": [
                    {
                        "uuid": "exit-local-11111111",
                        "name": "local-node",
                        "address": "127.0.0.1",
                        "port": 3002,
                        "profileUuid": "prof-exit-local",
                        "hostUuids": ["h-local-r"],
                    },
                    {
                        "uuid": "entry-remote-22222222",
                        "name": "ru-remote",
                        "address": "198.51.100.10",
                        "port": 3002,
                        "nodeDomain": "ru.example.com",
                        "realityDomain": "ru-r.example.com",
                        "profileUuid": "prof-entry-remote",
                        "hostUuids": ["h-entry-r"],
                    },
                ],
                "cascades": {
                    "ru-local": {
                        "id": "ru-local",
                        "entry_node": {"uuid": "entry-remote-22222222", "name": "ru-remote", "profile_uuid": "prof-entry-remote", "country": "RU"},
                        "exit_node": {"uuid": "exit-local-11111111", "name": "local-node", "profile_uuid": "prof-exit-local", "country": "NL"},
                        "composition": "cascade+direct-exit",
                        "direct_entry": False,
                        "direct_exit": True,
                        "vless_route_id": 1002,
                        "trunk": {
                            "service_user_uuid": "svc-u",
                            "service_user_name": "gw-cascade-trunk-exit-loc",
                            "service_squad_uuid": "svc-sq",
                            "exit_dial_address": "nl-old.example.com",
                            "exit_reality_inbound_tag": "vless-reality-local-node",
                            "exit_reality_inbound_uuid": "inb-exit-local-reality",
                            "exit_reality_sni": "nl-old.example.com",
                            "exit_reality_public_key": "pub-local",
                            "exit_reality_short_id": "abcd1234",
                        },
                        "client_squad_uuid": "sq-cas-1",
                        "managed_host_uuids": ["h-cas-1"],
                    }
                },
            }
            sp.write_text(json.dumps(state, indent=2), encoding="utf-8")

            # 1. node remove/rollback fail-safe refusal by IP/domains
            self.assertEqual(
                cascade_cli.check_node_cascade_dependencies(sp, "198.51.100.10", "ru.example.com", "ru-r.example.com"),
                ["ru-local"],
            )
            self.assertEqual(
                cascade_cli.check_node_cascade_dependencies(sp, "127.0.0.1", "panel.example.com", "nl-old.example.com"),
                ["ru-local"],
            )
            proc_rm = subprocess.run(
                [sys.executable, "-m", "modules.cascade_cli", "guard-node-remove", "--state", str(sp), "198.51.100.10", "ru.example.com", "ru-r.example.com"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_rm.returncode, 1)
            self.assertIn("gowave-auto.sh cascade remove ru-local", proc_rm.stderr)

            # Fail closed on unreadable/corrupt state.json
            bad_sp = Path(td) / "corrupt.json"
            bad_sp.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(cascade_cli.CascadeCliRuntimeError):
                cascade_cli.check_node_cascade_dependencies(bad_sp, "198.51.100.10", "ru.example.com", "ru-r.example.com")

            # 2. Repeat install & repeat node add refused for protected nodes; new independent node allowed
            with self.assertRaises(cascade_cli.CascadeCliRuntimeError):
                cascade_cli.check_repeat_provisioning_guard(sp, "install")
            with self.assertRaises(cascade_cli.CascadeCliRuntimeError):
                cascade_cli.check_repeat_provisioning_guard(
                    sp, "node_add", target_name="ru-remote", target_ip="198.51.100.10", target_domain="ru.example.com", target_reality_domain="ru-r.example.com"
                )
            cascade_cli.check_repeat_provisioning_guard(
                sp, "node_add", target_name="de-new", target_ip="198.51.100.99", target_domain="de.example.com", target_reality_domain="de-r.example.com"
            )

            # 3. Local-Exit domain-change propagation + joint rollback
            fake = _FullPanelFake()
            fake.profiles["prof-exit-local"] = {
                "uuid": "prof-exit-local",
                "name": "local-prof",
                "config": {
                    "inbounds": [
                        {"tag": "vless-reality-local-node", "protocol": "vless", "streamSettings": {"security": "reality", "realitySettings": {"serverNames": ["nl-old.example.com"]}}}
                    ],
                    "outbounds": [api_client.build_direct_outbound()],
                },
            }
            fake.profiles["prof-entry-remote"] = {
                "uuid": "prof-entry-remote",
                "name": "entry-prof",
                "config": {
                    "inbounds": [{"tag": "vless-reality-ru-remote", "sniffing": {"routeOnly": True}}],
                    "outbounds": [
                        {"tag": "BLOCK", "protocol": "blackhole"},
                        {
                            "tag": "cascade-trunk-ru-local",
                            "protocol": "vless",
                            "settings": {"vnext": [{"address": "nl-old.example.com", "port": 443, "users": [{"id": "svc-uuid", "flow": "xtls-rprx-vision-udp443"}]}]},
                            "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "nl-old.example.com", "publicKey": "pub-local", "shortId": "abcd1234"}},
                        },
                        api_client.build_direct_outbound(),
                    ],
                    "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "inboundTag": ["vless-reality-ru-remote"], "user": ["1"], "vlessRoute": "1002", "outboundTag": "cascade-trunk-ru-local"}]},
                },
            }
            fake.hosts.append({
                "uuid": "h-local-r",
                "inbound": {"configProfileUuid": "prof-exit-local", "configProfileInboundUuid": "i-loc"},
                "nodes": ["exit-local-11111111"],
                "remark": "local VLESS-REALITY",
                "address": "panel.example.com",
                "port": 443,
                "sni": "nl-old.example.com",
                "path": None,
                "host": None,
                "alpn": "h2",
                "fingerprint": "firefox",
                "securityLayer": "DEFAULT",
                "internalSquads": {"mode": "ALLOW_ONLY", "squads": ["sq-mvp"]},
                "isDisabled": False,
            })

            identity = api_client.domain_change_identity(state)
            self.assertEqual(identity["dependentEntryProfileUuids"], ["prof-entry-remote"])
            self.assertEqual(identity["hostUuids"], ["h-local-r"])
            snap_file = Path(td) / "dc-records.json"
            id_file = Path(td) / "dc-identity.json"
            api_client._write_private_json(identity, id_file)
            captured = api_client.capture_domain_change_records(fake, identity, str(snap_file))
            self.assertEqual(captured["profiles"], 2)

            api_client.rename_host_domains(fake, identity, "panel.example.com", "nl-old.example.com", "panel-new.example.com", "nl-new.example.com")
            api_client.rename_profile_domains(fake, identity, "nl-old.example.com", "nl-new.example.com", "panel.example.com", "panel-new.example.com")
            state_copy = copy.deepcopy(state)
            api_client.rewrite_state_identity(state_copy, "panel.example.com", "nl-old.example.com", "panel-new.example.com", "nl-new.example.com")
            self.assertEqual(state_copy["cascades"]["ru-local"]["trunk"]["exit_dial_address"], "nl-new.example.com")
            self.assertEqual(state_copy["cascades"]["ru-local"]["trunk"]["exit_reality_sni"], "nl-new.example.com")
            api_client.verify_domain_change(fake, identity, state_copy, "panel-new.example.com", "nl-new.example.com")

            # Verify node reapply preserves protected Cascade outbounds and routing
            reapplied = server_routing_runtime.migrate_managed_profile_to_standard(
                {**fake.profiles["prof-entry-remote"]["config"], "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "outboundTag": "BLOCK", "ip": list(api_client.MANDATORY_BLOCK_IPS)}, {"type": "field", "outboundTag": "BLOCK", "protocol": ["bittorrent"]}, *fake.profiles["prof-entry-remote"]["config"]["routing"]["rules"]]}},
                geodata_cron="@every 15m",
            )
            self.assertEqual(reapplied["outbounds"][0]["tag"], "BLOCK")
            self.assertEqual(reapplied["outbounds"][1]["tag"], "cascade-trunk-ru-local")

            # Rollback identity restores dependentCascades cleanly
            sp.write_text(json.dumps(state_copy, indent=2), encoding="utf-8")
            api_client.restore_domain_change_identity(str(id_file), str(sp))
            restored_st = json.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(restored_st["cascades"]["ru-local"]["trunk"]["exit_reality_sni"], "nl-old.example.com")

    def test_exit_node_with_retired_routes_allows_live_trunk_and_cleans_on_remove(self):
        from modules import cascade as cascade_mod

        fake = _FullPanelFake()
        fake.squads.append({"uuid": "sq-mvp", "name": "Default MVP Squad", "inbounds": []})
        fake.add_node_fixture(node_uuid="entry-uuid-11111111", name="ru-1", prof_uuid="prof-entry-1", address="127.0.0.1", sni="reality.example.com", direct_user_squad="sq-mvp")
        fake.add_node_fixture(node_uuid="exit-uuid-22222222", name="nl-1", prof_uuid="prof-exit-1", address="198.51.100.20", sni="nl-r.example.com", direct_user_squad="sq-mvp")
        seed = {
            "schemaVersion": 2,
            "panelDomain": "panel.example.com",
            "realityDomain": "reality.example.com",
            "localNodeUuid": "entry-uuid-11111111",
            "profileUuid": "prof-entry-1",
            "nodes": [
                {
                    "uuid": "entry-uuid-11111111", "name": "ru-1", "address": "127.0.0.1", "port": 3002,
                    "panelDomain": "panel.example.com", "realityDomain": "reality.example.com", "profileUuid": "prof-entry-1", "countryCode": "RU",
                },
                {
                    "uuid": "exit-uuid-22222222", "name": "nl-1", "address": "198.51.100.20", "port": 3002,
                    "nodeDomain": "nl.example.com", "realityDomain": "nl-r.example.com", "profileUuid": "prof-exit-1", "countryCode": "NL",
                },
            ],
            "serverRouting": {
                "entry-uuid-11111111": {
                    "version": 1, "preset": "RU", "directDomains": [], "directIps": [],
                    "blockDomains": [], "blockIps": [], "profileUuid": "prof-entry-1",
                    "geodataSource": "Loyalsoldier/v2ray-rules-dat", "geodataRelease": "202612142204",
                    "geodataPublishedAt": "", "geositeSha256": api_client.PINNED_GEOSITE_SHA256, "geoipSha256": api_client.PINNED_GEOIP_SHA256,
                },
                "exit-uuid-22222222": {
                    "version": 1, "preset": "off", "directDomains": [], "directIps": [],
                    "blockDomains": [], "blockIps": [], "profileUuid": "prof-exit-1",
                    "geodataSource": "Loyalsoldier/v2ray-rules-dat", "geodataRelease": "202612142204",
                    "geodataPublishedAt": "", "geositeSha256": api_client.PINNED_GEOSITE_SHA256, "geoipSha256": api_client.PINNED_GEOIP_SHA256,
                },
            },
        }
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            state_path = td_p / "state.json"
            geo_dir = td_p / "geo"
            geo_dir.mkdir()
            (geo_dir / "geosite.dat").write_bytes(b"gs")
            (geo_dir / "geoip.dat").write_bytes(b"gi")
            rec_dir = td_p / "recovery"
            jpath = rec_dir / "journal.json"
            state_path.write_text(json.dumps(seed, indent=2), encoding="utf-8")

            # A -> B add + remove leaves cascadeRetiredRoutes[ru-1] = [1002]
            cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args(["add", "--entry", "ru-1", "--exit", "nl-1", "--id", "a-b", "--no-recipients", "--yes"]),
                state_path=state_path, recovery_dir=rec_dir, journal_path=jpath, local_geodata_dir=geo_dir,
                client_factory=lambda: fake, live_probe_runner=lambda c, e, cfg: True, stderr=io.StringIO(),
            )
            cascade_cli.execute_cascade_remove(
                {"cascade_id": "a-b"},
                state_path=state_path, recovery_dir=rec_dir, journal_path=jpath, client_factory=lambda: fake,
            )
            entry_after_remove = fake.get_computed_config("prof-entry-1")
            self.assertEqual(entry_after_remove["outbounds"][0]["tag"], "BLOCK")
            erules = entry_after_remove["routing"]["rules"]
            ret_block = next(r for r in erules if r.get("outboundTag") == "BLOCK" and r.get("vlessRoute") == "1002")
            dir_v4 = next(r for r in erules if r.get("outboundTag") == "DIRECT" and r.get("vlessRoute") == "16384-20479")
            self.assertLess(erules.index(ret_block), erules.index(dir_v4))
            self.assertNotIn("user", dir_v4)

            # Reverse B -> A: Exit ru-1 stays in protected_mode (BLOCK first) and allows live Trunk user onto DIRECT
            rev = cascade_cli.execute_cascade_add(
                cascade_cli.parse_cascade_args(["add", "--entry", "nl-1", "--exit", "ru-1", "--id", "b-a", "--no-recipients", "--yes"]),
                state_path=state_path, recovery_dir=rec_dir, journal_path=jpath, local_geodata_dir=geo_dir,
                client_factory=lambda: fake, live_probe_runner=lambda c, e, cfg: True, stderr=io.StringIO(),
            )
            trunk_user = fake.get_user_by_username(rev["trunk"]["service_user_name"])
            trunk_uid_str = str(int(trunk_user["id"]))
            trunk_route = str(cascade_mod.extract_uuid_vless_route_id(trunk_user["vlessUuid"]))
            exit_cfg = fake.get_computed_config("prof-entry-1")
            self.assertEqual(exit_cfg["outbounds"][0]["tag"], "BLOCK")
            self.assertTrue(
                any(
                    r.get("outboundTag") == "DIRECT"
                    and rev["trunk"]["exit_reality_inbound_tag"] in (r.get("inboundTag") or [])
                    and r.get("user") == [trunk_uid_str]
                    and r.get("vlessRoute") == trunk_route
                    for r in exit_cfg["routing"]["rules"]
                )
            )

            # Removing B -> A scrubs the deleted Trunk user's allow rule while preserving BLOCK first
            cascade_cli.execute_cascade_remove(
                {"cascade_id": "b-a"},
                state_path=state_path, recovery_dir=rec_dir, journal_path=jpath, client_factory=lambda: fake,
            )
            exit_cfg_after = fake.get_computed_config("prof-entry-1")
            self.assertEqual(exit_cfg_after["outbounds"][0]["tag"], "BLOCK")
            self.assertFalse(
                any(trunk_uid_str in (r.get("user") or []) for r in exit_cfg_after["routing"]["rules"])
            )

    def test_verify_domain_change_allows_single_domain_rename_when_panel_unchanged(self):
        fake = _FullPanelFake()
        fake.profiles["prof-exit-local"] = {
            "uuid": "prof-exit-local",
            "name": "local-prof",
            "config": {
                "inbounds": [
                    {"tag": "vless-reality-local", "protocol": "vless", "streamSettings": {"security": "reality", "realitySettings": {"serverNames": ["nl-old.example.com"]}}}
                ],
                "outbounds": [api_client.build_direct_outbound()],
            },
        }
        fake.hosts.append({
            "uuid": "h-local-r",
            "inbound": {"configProfileUuid": "prof-exit-local", "configProfileInboundUuid": "i-loc"},
            "nodes": ["exit-local-11111111"],
            "remark": "local VLESS-REALITY",
            "address": "panel.example.com",
            "port": 443,
            "sni": "nl-old.example.com",
            "path": None,
            "host": None,
            "alpn": "h2",
            "fingerprint": "firefox",
            "securityLayer": "DEFAULT",
            "internalSquads": {"mode": "ALLOW_ONLY", "squads": ["sq-mvp"]},
            "isDisabled": False,
        })
        state = {
            "schemaVersion": 2,
            "panelDomain": "panel.example.com",
            "realityDomain": "nl-old.example.com",
            "localNodeUuid": "exit-local-11111111",
            "profileUuid": "prof-exit-local",
            "nodes": [
                {
                    "uuid": "exit-local-11111111",
                    "name": "local-node",
                    "address": "127.0.0.1",
                    "port": 3002,
                    "panelDomain": "panel.example.com",
                    "realityDomain": "nl-old.example.com",
                    "profileUuid": "prof-exit-local",
                    "hostUuids": ["h-local-r"],
                }
            ],
        }
        identity = api_client.domain_change_identity(state)
        api_client.rename_host_domains(fake, identity, "panel.example.com", "nl-old.example.com", "panel.example.com", "nl-new.example.com")
        api_client.rename_profile_domains(fake, identity, "nl-old.example.com", "nl-new.example.com", "panel.example.com", "panel.example.com")
        state_copy = copy.deepcopy(state)
        api_client.rewrite_state_identity(state_copy, "panel.example.com", "nl-old.example.com", "panel.example.com", "nl-new.example.com")
        report = api_client.verify_domain_change(fake, identity, state_copy, "panel.example.com", "nl-new.example.com")
        self.assertEqual(report["realityDomain"], "nl-new.example.com")

        # Stale reality SNI on Host still raises even when panelDomain stayed identical
        fake.hosts[0]["sni"] = "nl-old.example.com"
        with self.assertRaises(api_client.GoWaveAPIError):
            api_client.verify_domain_change(fake, identity, state_copy, "panel.example.com", "nl-new.example.com")

    def test_resolve_entry_vision_domain_prefers_recorded_and_falls_back_to_host(self):
        entry_inbounds = [
            {"uuid": "inb-vis", "tag": "vless-vision-local-node"},
            {"uuid": "inb-real", "tag": "vless-reality-local-node"},
        ]
        hosts = [
            {
                "uuid": "h-vis",
                "tag": "vless-vision-local-node",
                "inbound": {"configProfileInboundUuid": "inb-vis", "configProfileUuid": "prof-1"},
                "nodes": ["entry-1"],
                "vlessRouteId": None,
                "address": "xtls.example.com",
                "sni": "xtls.example.com",
                "isDisabled": False,
            }
        ]
        # 1. Recorded vision_domain takes precedence
        self.assertEqual(
            cascade_cli._resolve_entry_vision_domain(
                {"uuid": "entry-1", "vision_domain": "custom-vision.example.com"},
                entry_inbounds,
                hosts,
            ),
            "custom-vision.example.com",
        )
        # 2. Falls back to live direct vless-vision Host when state omitted visionDomain
        self.assertEqual(
            cascade_cli._resolve_entry_vision_domain(
                {"uuid": "entry-1", "vision_domain": ""},
                entry_inbounds,
                hosts,
            ),
            "xtls.example.com",
        )
        # 3. Returns None when neither recorded vision_domain nor direct Vision Host exists
        self.assertIsNone(
            cascade_cli._resolve_entry_vision_domain(
                {"uuid": "entry-1", "vision_domain": ""},
                entry_inbounds,
                [],
            )
        )
        # Installer stores local-node visionDomain when provided
        gowave_auto_src = (Path(__file__).resolve().parent.parent / "gowave-auto.sh").read_text(encoding="utf-8")
        self.assertIn('local_node_entry["visionDomain"] = vision_domain', gowave_auto_src)


class TestCascadeProbeStaging(unittest.TestCase):
    """Pinned client binary staging, checksum refusal, and no-DIRECT config."""

    def _fake_xray(self, directory: Path, version="Xray 26.11.9 (Xray, Penetrates Everything.) Custom"):
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "xray"
        path.write_text(f"#!/bin/sh\necho '{version}'\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def _zip_with(self, directory: Path, source: Path) -> Path:
        archive = directory / "Xray-linux-64.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
            handle.write(source, arcname="xray")
        return archive

    def test_missing_pinned_binary_is_staged_from_mirror(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = self._fake_xray(root / "src")
            archive = self._zip_with(root, source)
            binary_sha = hashlib.sha256(source.read_bytes()).hexdigest()
            archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
            target_dir = root / "client"
            calls = []

            def fake_download(url, destination, ca_file, timeout):
                calls.append(url)
                destination.write_bytes(archive.read_bytes())

            with mock.patch.object(cascade_live_probe, "DEFAULT_CLIENT_DIR", str(target_dir)), \
                    mock.patch.dict(cascade_live_probe.PINNED_CLIENT_SHA256["x86_64"], {"xray": binary_sha}), \
                    mock.patch.dict(cascade_live_probe.PINNED_XRAY_ARCHIVE, {"x86_64": ("Xray-linux-64.zip", archive_sha)}), \
                    mock.patch.object(cascade_live_probe, "_download_file", side_effect=fake_download):
                result = cascade_live_probe._ensure_xray_binary(
                    {"GOWAVE_PROBE_RELEASE_MIRROR": "https://mirror.test/releases"}, "x86_64", None,
                )
            self.assertEqual(result, target_dir / "xray")
            self.assertTrue(result.is_file())
            self.assertEqual(hashlib.sha256(result.read_bytes()).hexdigest(), binary_sha)
            self.assertEqual(calls, ["https://mirror.test/releases/Xray-linux-64.zip"])

    def test_local_core_with_matching_checksum_is_copied_without_download(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = self._fake_xray(root / "core")
            binary_sha = hashlib.sha256(source.read_bytes()).hexdigest()
            target_dir = root / "client"
            with mock.patch.object(cascade_live_probe, "DEFAULT_CLIENT_DIR", str(target_dir)), \
                    mock.patch.object(cascade_live_probe, "LOCAL_XRAY_CORE_CANDIDATES", (str(source),)), \
                    mock.patch.dict(cascade_live_probe.PINNED_CLIENT_SHA256["x86_64"], {"xray": binary_sha}), \
                    mock.patch.object(cascade_live_probe, "_download_file", side_effect=AssertionError("must not download")):
                result = cascade_live_probe._ensure_xray_binary({}, "x86_64", None)
            self.assertEqual(result, target_dir / "xray")
            self.assertEqual(hashlib.sha256(result.read_bytes()).hexdigest(), binary_sha)

    def test_archive_checksum_mismatch_is_refused_without_installing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = self._fake_xray(root / "src")
            archive = self._zip_with(root, source)
            target_dir = root / "client"

            def fake_download(url, destination, ca_file, timeout):
                destination.write_bytes(archive.read_bytes())

            with mock.patch.object(cascade_live_probe, "DEFAULT_CLIENT_DIR", str(target_dir)), \
                    mock.patch.dict(cascade_live_probe.PINNED_XRAY_ARCHIVE, {"x86_64": ("Xray-linux-64.zip", "0" * 64)}), \
                    mock.patch.object(cascade_live_probe, "_download_file", side_effect=fake_download):
                with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                    cascade_live_probe._ensure_xray_binary({}, "x86_64", None)
            self.assertIn("checksum mismatch", str(raised.exception))
            self.assertFalse((target_dir / "xray").exists())

    def test_explicit_wrong_xray_bin_is_refused_without_download(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = self._fake_xray(root, version="Xray 0.0.0")
            with mock.patch.object(cascade_live_probe, "_download_file", side_effect=AssertionError("must not download")):
                with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                    cascade_live_probe._ensure_xray_binary(
                        {"GOWAVE_PROBE_XRAY_BIN": str(bad)}, "x86_64", None,
                    )
            self.assertIn("Xray", str(raised.exception))

    def test_generated_probe_config_has_no_direct_or_freedom_outbound(self):
        selected = {
            "outbounds": [{
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "entry.example.com", "port": 443,
                    "users": [{"id": "a67c7160-88a1-4598-bb37-c79f9b7be712"}],
                }]},
            }],
        }
        config = {
            "xray_bin": "xray", "receiver_ip": "203.0.113.50",
            "tcp_port": 18080, "udp_port": 443, "ca_file": None,
        }
        captured = []

        class _CaptureProc:
            def __init__(self, args, **kwargs):
                captured.append(json.loads(Path(args[3]).read_text(encoding="utf-8")))

            def poll(self):
                return None

        with mock.patch.object(cascade_live_probe.subprocess, "Popen", _CaptureProc), \
                mock.patch.object(cascade_live_probe, "_wait_port"), \
                mock.patch.object(cascade_live_probe, "_stop"), \
                mock.patch.object(cascade_live_probe, "_free_port", return_value=1080), \
                mock.patch.object(cascade_live_probe, "_http_via_socks", return_value={
                    "path": "/gowave-probe/m", "source_ip": "203.0.113.10",
                }), \
                mock.patch.object(cascade_live_probe.time, "sleep"):
            started, result = cascade_live_probe._run_xray_probe(
                config, selected, path="/gowave-probe/m", udp_marker=None,
                expected_egress="203.0.113.10", side="exit", timeout=0.2,
                deadline=time.monotonic() + 1.0,
            )
        self.assertTrue(started)
        self.assertTrue(result["ok"])
        self.assertEqual(len(captured), 1)
        self.assertEqual([item["tag"] for item in captured[0]["outbounds"]], ["proxy"])
        self.assertNotIn('"DIRECT"', json.dumps(captured[0]))
        self.assertNotIn("freedom", json.dumps(captured[0]))


class _AutoProbePanel:
    def __init__(self, user=None):
        self.user = user or {
            "id": 1, "username": "default-user", "status": "ACTIVE",
            "shortUuid": "s1", "userTraffic": {"usedTrafficBytes": 1},
            "activeInternalSquads": [{"uuid": "sq-client"}],
        }

    def get_user_by_username(self, username):
        return copy.deepcopy(self.user) if username == self.user.get("username") else None


def _auto_route_uuid(base: str, route: int) -> str:
    raw = bytearray(uuid.UUID(base).bytes)
    raw[6:8] = route.to_bytes(2, "big")
    return str(uuid.UUID(bytes=bytes(raw)))


class TestCascadeProbeAutomatic(unittest.TestCase):
    """Automatic expected-egress resolution, echo pinning, STUN, and mode table."""

    AUTO_ENV = {
        "GOWAVE_PROBE_XRAY_BIN": "/usr/bin/xray",
        "GOWAVE_IP_ECHO_URLS": "https://203.0.114.50:18443/",
        "GOWAVE_UDP_PROBE_ENDPOINTS": "203.0.114.50:443",
    }

    def _state(self, *, entry_egress=None, exit_egress="1.1.1.1", exit_address="10.0.0.5"):
        nodes = [
            {
                "uuid": "entry-uuid", "name": "ru-1", "address": "127.0.0.1",
                "nodeDomain": "panel.example.com",
            },
            {
                "uuid": "exit-uuid", "name": "nl-1", "address": exit_address,
                "nodeDomain": "10.0.0.6",
            },
        ]
        state = {
            "schemaVersion": 2,
            "panelDomain": "panel.example.com",
            "localNodeUuid": "entry-uuid",
            "nodes": nodes,
        }
        if entry_egress:
            state["localEgressIp"] = entry_egress
            nodes[0]["egressIp"] = entry_egress
        if exit_egress:
            nodes[1]["egressIp"] = exit_egress
        return state

    def _context(self, *, direct_entry=True):
        return {
            "id": "c1",
            "entry_node": {
                "uuid": "entry-uuid", "name": "ru-1",
                "address": "127.0.0.1", "nodeDomain": "panel.example.com",
            },
            "exit_node": {
                "uuid": "exit-uuid", "name": "nl-1",
                "address": "10.0.0.5", "nodeDomain": "10.0.0.6",
            },
            "trunk": {"exit_dial_address": "10.0.0.7"},
            "direct_entry": direct_entry,
            "probe_username": "default-user",
            "probe_user_id": 1,
        }

    def test_auto_preflight_rejects_private_and_documentation_fallbacks(self):
        with mock.patch.object(cascade_live_probe, "_verify_binary"):
            with mock.patch.dict(os.environ, self.AUTO_ENV, clear=False):
                with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                    cascade_live_probe.preflight_probe(
                        self._state(exit_egress=None), self._context(direct_entry=False),
                        _AutoProbePanel(),
                    )
            self.assertIn("exit", str(raised.exception))

            with mock.patch.object(cascade_live_probe, "_verify_binary"), \
                    mock.patch.object(cascade_live_probe._egress, "measure_egress_ipv4", return_value="203.0.113.10"), \
                    mock.patch.dict(os.environ, self.AUTO_ENV, clear=False):
                with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                    cascade_live_probe.preflight_probe(
                        self._state(entry_egress="203.0.113.11"), self._context(direct_entry=True),
                        _AutoProbePanel(),
                    )
            self.assertIn("entry", str(raised.exception))

    def test_auto_preflight_resolves_state_egress_and_echo_udp_endpoints(self):
        env = {**self.AUTO_ENV, "GOWAVE_PROBE_PANEL_URL": "https://panel.example.com"}
        with mock.patch.object(cascade_live_probe, "_verify_binary") as verify:
            config = cascade_live_probe.preflight_probe(
                self._state(entry_egress="8.8.8.8", exit_egress="1.1.1.1"),
                self._context(direct_entry=True), _AutoProbePanel(), env=env,
            )
        self.assertEqual(config["mode"], "automatic")
        self.assertEqual(config["entry_egress"], "8.8.8.8")
        self.assertEqual(config["exit_egress"], "1.1.1.1")
        self.assertEqual(config["expected_egress"], "1.1.1.1")
        self.assertEqual(config["echo_services"][0]["host"], "203.0.114.50")
        self.assertEqual(config["echo_services"][0]["port"], 18443)
        self.assertEqual(config["udp_endpoints"][0]["ip"], "203.0.114.50")
        self.assertEqual(config["udp_endpoints"][0]["port"], 443)
        self.assertIsNone(config["mihomo_bin"])
        self.assertEqual(verify.call_count, 1)

    def test_mode_table_refuses_incomplete_pairs_and_keeps_explicit_override_orthogonal(self):
        state = self._state(entry_egress="8.8.8.8", exit_egress="1.1.1.1")
        context = self._context(direct_entry=False)
        with mock.patch.object(cascade_live_probe, "_verify_binary"):
            with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                cascade_live_probe.preflight_probe(
                    state, context, _AutoProbePanel(),
                    env={"GOWAVE_PROBE_XRAY_BIN": "/usr/bin/xray", "GOWAVE_PROBE_RECEIVER_HOST": "203.0.114.50"},
                )
            self.assertIn("GOWAVE_PROBE_EXPECTED_EGRESS is required", str(raised.exception))
            with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                cascade_live_probe.preflight_probe(
                    state, context, _AutoProbePanel(),
                    env={"GOWAVE_PROBE_XRAY_BIN": "/usr/bin/xray", "GOWAVE_PROBE_EXPECTED_EGRESS": "203.0.113.10"},
                )
            self.assertIn("requires GOWAVE_PROBE_RECEIVER_HOST", str(raised.exception))

            with mock.patch.object(cascade_live_probe, "_receiver_precheck") as precheck, \
                    mock.patch.object(cascade_live_probe, "_verify_binary") as verify:
                controlled = cascade_live_probe.preflight_probe(
                    state, context, _AutoProbePanel(),
                    env={
                        "GOWAVE_PROBE_XRAY_BIN": "/usr/bin/xray",
                        "GOWAVE_PROBE_MIHOMO_BIN": "/usr/bin/mihomo",
                        "GOWAVE_PROBE_RECEIVER_HOST": "203.0.114.50",
                        "GOWAVE_PROBE_EXPECTED_EGRESS": "203.0.113.10",
                        "GOWAVE_PROBE_RECEIVER_TCP_PORT": "18080",
                    },
                )
            self.assertEqual(controlled["mode"], "controlled")
            self.assertEqual(controlled["exit_egress"], "203.0.113.10")
            self.assertIsNone(controlled["entry_egress"])
            self.assertEqual(controlled["mihomo_bin"], "/usr/bin/mihomo")
            self.assertEqual(precheck.call_count, 1)
            self.assertEqual(verify.call_count, 2)

    def _auto_fixture(self, *, remarks=("E → X VLESS-REALITY",)):
        subscription = []
        hosts = []
        for index, remark in enumerate(remarks):
            hosts.append({
                "uuid": f"h-cas-{index}", "remark": remark,
                "address": "entry.example.com", "port": 443, "vlessRouteId": 1002,
            })
            subscription.append({
                "remarks": remark,
                "outbounds": [{
                    "tag": "proxy", "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "entry.example.com", "port": 443,
                        "users": [{"id": _auto_route_uuid("a67c7160-88a1-4598-bb37-c79f9b7be712", 1002)}],
                    }]},
                }],
            })
        state = {
            "cascades": {"c1": {
                "id": "c1", "vless_route_id": 1002, "client_squad_uuid": "sq-client",
                "entry_node": {"uuid": "entry-uuid"}, "trunk": {"service_user_name": "trunk"},
            }},
            "cascadeRetiredRoutes": {},
        }
        entry = {
            "id": "c1", "vless_route_id": 1002, "client_squad_uuid": "sq-client",
            "entry_node": {"uuid": "entry-uuid"}, "trunk": {"service_user_name": "trunk"},
            "direct_entry": False, "direct_exit": False,
            "managed_host_uuids": [host["uuid"] for host in hosts],
            "direct_host_refs": {"entry": [], "exit": []},
        }
        config = {
            "mode": "automatic", "xray_bin": "/usr/bin/xray", "mihomo_bin": None,
            "receiver_host": None, "receiver_ip": None, "tcp_port": None, "udp_port": None,
            "entry_egress": None, "exit_egress": "1.1.1.1", "expected_egress": "1.1.1.1",
            "ca_file": None, "panel_url": "https://panel.example.com",
            "echo_services": [
                {"url": "https://a.test/", "host": "a.test", "ip": "203.0.114.51", "port": 443, "path": "/"},
                {"url": "https://b.test/", "host": "b.test", "ip": "203.0.114.52", "port": 443, "path": "/"},
            ],
            "udp_endpoints": [],
            "probe_username": "default-user",
        }
        return state, entry, config, subscription, hosts

    def test_auto_probe_pins_first_working_echo_service_for_later_records(self):
        state, entry, config, subscription, hosts = self._auto_fixture(
            remarks=("E → X VLESS-REALITY", "E2 → X VLESS-REALITY"),
        )
        trunk = {"userTraffic": {"usedTrafficBytes": 10}}
        panel = _AutoProbePanel()

        class _Client(_AutoProbePanel):
            def list_hosts(self):
                return copy.deepcopy(hosts)

            def get_user_by_username(self, username):
                if username == "trunk":
                    return copy.deepcopy(trunk)
                return super().get_user_by_username(username)

        calls = []

        def fake_probe(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline, target=None):
            host = (target or {}).get("host")
            calls.append(host)
            if host == "a.test":
                return True, {"ok": False, "delivered": False, "retryable": True, "service_unavailable": True, "error": "unreachable"}
            route = _auto_route_uuid("a67c7160-88a1-4598-bb37-c79f9b7be712", 1002)
            raw_id = ((selected.get("outbounds") or [{}])[0].get("settings") or {}).get("vnext", [{}])[0].get("users", [{}])[0].get("id")
            if raw_id != route:
                return True, {"ok": False, "delivered": False, "retryable": False, "error": "blocked"}
            if "→" in str(selected.get("remarks") or ""):
                trunk["userTraffic"]["usedTrafficBytes"] += 100
            return True, {"ok": True, "delivered": True, "source_ip": expected_egress, "udp": None}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=fake_probe):
            result = cascade_live_probe.run_probe(_Client(), state, entry, config)
        self.assertEqual(len(result["transports"]), 2)
        self.assertEqual(calls, ["a.test", "b.test", "b.test", "b.test"])
        self.assertGreater(result["trunk_usage_after"], result["trunk_usage_before"])

    def test_auto_probe_mismatch_is_route_failure_after_readiness_window(self):
        state, entry, config, subscription, hosts = self._auto_fixture()

        class _Client(_AutoProbePanel):
            def list_hosts(self):
                return copy.deepcopy(hosts)

            def get_user_by_username(self, username):
                if username == "trunk":
                    return {"userTraffic": {"usedTrafficBytes": 10}}
                return super().get_user_by_username(username)

        def mismatch(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline, target=None):
            return True, {
                "ok": False, "delivered": True, "retryable": True,
                "source_ip": "2.2.2.2",
                "error": f"observed {side} egress '2.2.2.2' does not match expected '1.1.1.1'",
            }

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=mismatch), \
                mock.patch.object(cascade_live_probe, "DEFAULT_READY_WAIT", 0.05), \
                mock.patch.object(cascade_live_probe.time, "sleep"):
            with self.assertRaises(cascade_live_probe.ProbeRouteFailure) as raised:
                cascade_live_probe.run_probe(_Client(), state, entry, config)
        self.assertIn("2.2.2.2", str(raised.exception))
        self.assertIn("1.1.1.1", str(raised.exception))

    def test_auto_probe_without_any_echo_service_is_unavailable(self):
        state, entry, config, subscription, hosts = self._auto_fixture()

        class _Client(_AutoProbePanel):
            def list_hosts(self):
                return copy.deepcopy(hosts)

            def get_user_by_username(self, username):
                if username == "trunk":
                    return {"userTraffic": {"usedTrafficBytes": 10}}
                return super().get_user_by_username(username)

        def unavailable(config, selected, *, path, udp_marker, expected_egress, side, timeout, deadline, target=None):
            return True, {"ok": False, "delivered": False, "retryable": True, "service_unavailable": True, "error": "HTTP 503"}

        with mock.patch.object(cascade_live_probe, "_fetch_subscription", return_value=subscription), \
                mock.patch.object(cascade_live_probe, "_run_xray_probe", side_effect=unavailable), \
                mock.patch.object(cascade_live_probe, "DEFAULT_READY_WAIT", 0.05), \
                mock.patch.object(cascade_live_probe.time, "sleep"):
            with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
                cascade_live_probe.run_probe(_Client(), state, entry, config)
        self.assertIn("no IP echo service answered", str(raised.exception))

    def _run_auto_attempt(self, *, stun_effect, direct_reachable):
        selected = {
            "outbounds": [{"tag": "proxy", "protocol": "hysteria", "settings": {"address": "entry.example.com", "port": 443}}],
        }
        config = {
            "xray_bin": "xray", "ca_file": None,
            "udp_endpoints": [{"host": "stun.test", "ip": "203.0.114.50", "port": 443}],
        }
        target = {"kind": "echo", "url": "https://echo.test:18443/", "host": "echo.test", "ip": "203.0.114.51", "port": 18443, "path": "/"}

        class _FakeProc:
            def poll(self):
                return None

        with mock.patch.object(cascade_live_probe.subprocess, "Popen", lambda *a, **k: _FakeProc()), \
                mock.patch.object(cascade_live_probe, "_wait_port"), \
                mock.patch.object(cascade_live_probe, "_stop"), \
                mock.patch.object(cascade_live_probe, "_free_port", return_value=1080), \
                mock.patch.object(cascade_live_probe, "_https_echo_via_socks", return_value=(200, "ip=1.1.1.1\n")), \
                mock.patch.object(cascade_live_probe, "_stun_via_socks", side_effect=stun_effect), \
                mock.patch.object(cascade_live_probe, "_stun_direct_reachable", return_value=direct_reachable):
            return cascade_live_probe._run_xray_probe(
                config, selected, path="/", udp_marker="marker", expected_egress="1.1.1.1",
                side="exit", timeout=0.2, deadline=time.monotonic() + 1.0, target=target,
            )

    def test_auto_hy2_tcp_without_udp_marker_is_route_failure(self):
        started, result = self._run_auto_attempt(
            stun_effect=OSError("UDP timeout"), direct_reachable=True,
        )
        self.assertTrue(started)
        self.assertFalse(result["ok"])
        self.assertTrue(result["retryable"])
        self.assertIn("UDP/443", result["error"])

    def test_auto_hy2_with_unreachable_udp_infrastructure_is_unavailable(self):
        with self.assertRaises(cascade_live_probe.ProbeUnavailable) as raised:
            self._run_auto_attempt(stun_effect=OSError("UDP timeout"), direct_reachable=False)
        self.assertIn("STUN probe endpoint is reachable as infrastructure", str(raised.exception))

    def test_auto_hy2_accepts_stun_xor_mapped_address_from_expected_egress(self):
        started, result = self._run_auto_attempt(stun_effect=["1.1.1.1"], direct_reachable=False)
        self.assertTrue(started)
        self.assertTrue(result["ok"])
        self.assertTrue(result["udp"]["ok"])
        self.assertEqual(result["udp"]["source_ip"], "1.1.1.1")

    def test_stun_response_parser_matches_echo_fixture(self):
        spec = importlib.util.spec_from_file_location(
            "_gowave_echo_fixture", REPO_ROOT / "tests" / "fixtures" / "echo_server.py",
        )
        echo_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(echo_module)
        txid = os.urandom(12)
        request = struct.pack("!HHI", 1, 0, 0x2112A442) + txid
        response = echo_module.stun_binding_response(request, ("1.1.1.1", 54321))
        self.assertIsNotNone(response)
        self.assertEqual(cascade_live_probe._parse_stun_response(response, txid), "1.1.1.1")
        self.assertIsNone(cascade_live_probe._parse_stun_response(response, os.urandom(12)))
        self.assertIsNone(cascade_live_probe._parse_stun_response(b"not a stun packet", txid))


class TestCascadeProbeSelection(unittest.TestCase):
    """Recipient flags, deterministic --squad selection, and empty recipients."""

    def test_select_probe_user_picks_lowest_numeric_id_with_short_uuid(self):
        users = [
            {"id": 9, "username": "u9", "status": "ACTIVE", "shortUuid": "s9", "_groups": ["sq-team"]},
            {"id": 2, "username": "u2", "status": "ACTIVE", "shortUuid": "s2", "_groups": ["sq-team"]},
            {"id": 1, "username": "u1", "status": "DISABLED", "shortUuid": "s1", "_groups": ["sq-team"]},
            {"id": 3, "username": "u3", "status": "ACTIVE", "shortUuid": "", "_groups": ["sq-team"]},
            {"id": 4, "username": "u4", "status": "ACTIVE", "shortUuid": "s4", "_groups": ["sq-other"]},
        ]
        selected = cascade_live_probe.select_probe_user(users, squad_uuid="sq-team")
        self.assertEqual(selected["username"], "u2")
        self.assertIsNone(cascade_live_probe.select_probe_user(
            [{"id": 3, "username": "u3", "status": "ACTIVE", "shortUuid": "", "_groups": ["sq-team"]}],
            squad_uuid="sq-team",
        ))
        with self.assertRaises(cascade_live_probe.ProbeUnavailable):
            cascade_live_probe.select_probe_user(users, default_user_id=2)


class TestCascadeRecipientDecision(unittest.TestCase):
    """CLI-level recipient refusal, trunk-squad refusal, and skipped probe."""

    def _fixture(self, *, extra_users=(), extra_squads=()):
        base = TestCascadeTransactions()
        fake = base._fresh_add_panel(extra_users=extra_users, extra_squads=extra_squads)
        return base, fake

    def test_bare_cascade_add_returns_exit_code_two_before_panel(self):
        rc = cascade_cli.main(["add", "--entry", "a", "--exit", "b"])
        self.assertEqual(rc, 2)
        proc = subprocess.run(
            ["bash", str(GOWAVE_AUTO), "cascade", "add", "--entry", "a", "--exit", "b"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--default-user-id", proc.stderr)

    def test_squad_pointing_at_trunk_service_squad_is_refused_before_mutation(self):
        with self.assertRaises(cascade_cli.CascadeCliUsageError):
            cascade_cli.parse_cascade_args([
                "add", "--entry", "a", "--exit", "b", "--squad", "GoWave Cascade Trunk Squad (nl-1)",
            ])
        base, fake = self._fixture(extra_squads=[{
            "uuid": "sq-trunk-x", "name": "GoWave Cascade Trunk Squad (nl-1)", "inbounds": [],
        }])
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = base._add_env(td, fake)
            before_state = state_path.read_text(encoding="utf-8")
            before_users = copy.deepcopy(fake.users)
            before_hosts = len(fake.hosts)
            with self.assertRaises(cascade_cli.CascadeCliUsageError) as raised:
                cascade_cli.execute_cascade_add(
                    cascade_cli.parse_cascade_args([
                        "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                        "--squad", "sq-trunk-x", "--yes",
                    ]),
                    state_path=state_path, recovery_dir=rec_dir, journal_path=jpath,
                    local_geodata_dir=geo_dir, client_factory=lambda: fake,
                    stderr=io.StringIO(),
                )
            self.assertIn("Trunk service squad", str(raised.exception))
            self.assertEqual(state_path.read_text(encoding="utf-8"), before_state)
            self.assertEqual(fake.users, before_users)
            self.assertEqual(len(fake.hosts), before_hosts)
            self.assertEqual(fake._transaction_entities, [])

    def test_squad_probe_uses_same_deterministic_participant_in_preflight_and_run(self):
        base, fake = self._fixture(
            extra_squads=[{"uuid": "sq-team", "name": "Team Squad", "inbounds": []}],
            extra_users=[
                {"id": 5, "uuid": "u5", "username": "team5", "status": "ACTIVE",
                 "vlessUuid": "e67c7160-88a1-4598-bb37-c79f9b7be712", "shortUuid": "s5",
                 "activeInternalSquads": [{"uuid": "sq-team"}]},
                {"id": 2, "uuid": "u2", "username": "team2", "status": "ACTIVE",
                 "vlessUuid": "f67c7160-88a1-4598-bb37-c79f9b7be712", "shortUuid": "s2",
                 "activeInternalSquads": [{"uuid": "sq-team"}]},
                {"id": 3, "uuid": "u3", "username": "team3", "status": "ACTIVE",
                 "vlessUuid": "167c7160-88a1-4598-bb37-c79f9b7be712", "shortUuid": "",
                 "activeInternalSquads": [{"uuid": "sq-team"}]},
            ],
        )
        with tempfile.TemporaryDirectory() as td:
            state_path, geo_dir, rec_dir, jpath = base._add_env(td, fake)
            captured = {}

            def fake_preflight(state, context, client):
                captured["preflight_user"] = context.get("probe_username")
                return {"mode": "controlled", "probe_username": context.get("probe_username")}

            def fake_run(client, state, entry, config):
                captured["run_user"] = config.get("probe_username")
                return {"transports": []}

            with mock.patch.object(cascade_live_probe, "preflight_probe", side_effect=fake_preflight), \
                    mock.patch.object(cascade_live_probe, "run_probe", side_effect=fake_run):
                added = cascade_cli.execute_cascade_add(
                    cascade_cli.parse_cascade_args([
                        "add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl",
                        "--squad", "Team Squad", "--yes",
                    ]),
                    state_path=state_path, recovery_dir=rec_dir, journal_path=jpath,
                    local_geodata_dir=geo_dir, client_factory=lambda: fake,
                    stderr=io.StringIO(),
                )
        self.assertEqual(captured["preflight_user"], "team2")
        self.assertEqual(captured["run_user"], "team2")
        self.assertEqual(added["compiled_member_ids"], ["2", "5"])

    def test_empty_recipients_skip_probe_but_keep_convergence_check(self):
        for label, extra in (("no-recipients", ["--no-recipients"]), ("empty-squad", ["--squad", "Empty Squad"])):
            base, fake = self._fixture(
                extra_squads=[{"uuid": "sq-empty", "name": "Empty Squad", "inbounds": []}],
                extra_users=[{
                    "id": 4, "uuid": "u4", "username": "team4", "status": "ACTIVE",
                    "vlessUuid": "267c7160-88a1-4598-bb37-c79f9b7be712", "shortUuid": "",
                    "activeInternalSquads": [{"uuid": "sq-empty"}],
                }],
            )
            with self.subTest(label), tempfile.TemporaryDirectory() as td:
                state_path, geo_dir, rec_dir, jpath = base._add_env(td, fake)
                convergence = []
                with mock.patch.object(cascade_live_probe, "preflight_probe", side_effect=AssertionError("preflight must be skipped")), \
                        mock.patch.object(cascade_live_probe, "run_probe", side_effect=AssertionError("probe must be skipped")):
                    added = cascade_cli.execute_cascade_add(
                        cascade_cli.parse_cascade_args([
                            "add", "--entry", "ru-1", "--exit", "nl-1", "--id", f"c-{label}", *extra, "--yes",
                        ]),
                        state_path=state_path, recovery_dir=rec_dir, journal_path=jpath,
                        local_geodata_dir=geo_dir, client_factory=lambda: fake,
                        convergence_checker=lambda *args: convergence.append(args),
                        stderr=io.StringIO(),
                    )
                self.assertEqual(added["compiled_member_ids"], [])
                self.assertEqual(len(convergence), 1)
