import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from modules import api_client, cascade_cli, recovery, server_routing_runtime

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
        self.squads.append({"uuid": suuid, "name": squad_name, "inbounds": [{"uuid": x} for x in inbound_uuids]})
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
        c_both = cascade_cli.parse_cascade_args(["add", "--entry", "ru", "--exit", "nl", "--composition", "custom", "--direct-entry", "--no-direct-exit"])
        self.assertTrue(c_both["direct_entry"])
        self.assertFalse(c_both["direct_exit"])
        c_only_def = cascade_cli.parse_cascade_args(["add", "--entry", "ru", "--exit", "nl", "--yes"])
        self.assertEqual(c_only_def["composition"], "cascade+direct-exit")
        self.assertFalse(c_only_def["direct_entry"])
        self.assertTrue(c_only_def["direct_exit"])

        # Contradictory flags on non-custom rejected
        with self.assertRaises(cascade_cli.CascadeCliUsageError):
            cascade_cli.parse_cascade_args(["add", "--entry", "ru", "--exit", "nl", "--composition", "cascade-only", "--direct-exit"])

        # Bash entrypoint rejects bad usage before root/lock (exit 2)
        proc = subprocess.run(["bash", str(GOWAVE_AUTO), "cascade", "add", "--entry", "a", "--exit", "b", "--ssh-user", "root"], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 2)
        sh_src = GOWAVE_AUTO.read_text(encoding="utf-8")
        self.assertIn("cascade)", sh_src)
        self.assertIn("menu_cascade_action", sh_src)
        self.assertIn("Cascade Routing", sh_src)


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
                    cascade_cli.parse_cascade_args(["add", "--entry", "ru-1", "--exit", "nl-1", "--id", "ru-nl", "--yes"]),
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
                cascade_cli.parse_cascade_args(["add", "--entry", "kz-1", "--exit", "nl-1", "--id", "kz-nl", "--yes"]),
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
                cascade_cli.parse_cascade_args(["add", "--entry", "ru-1", "--exit", "nl-1", "--id", "a-b", "--yes"]),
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
                cascade_cli.parse_cascade_args(["add", "--entry", "nl-1", "--exit", "ru-1", "--id", "b-a", "--yes"]),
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
