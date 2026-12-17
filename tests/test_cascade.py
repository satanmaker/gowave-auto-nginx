import copy
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from modules import api_client, cascade, resume_reconcile
from tools.podman_e2e import server_routing

REPO_ROOT = Path(__file__).resolve().parent.parent
XRAY_ASSETS_DIR = REPO_ROOT / "assets" / "xray"
# Public X25519 test vector from RFC 7748, section 6.1.
REALITY_TEST_PRIVATE_KEY = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo"


def _sample_cascade_entry(
    cid="ru-nl",
    *,
    entry_uuid="entry-uuid-11111111",
    entry_name="ru-1",
    entry_profile="prof-entry-1",
    entry_country="RU",
    exit_uuid="exit-uuid-22222222",
    exit_name="nl-1",
    exit_profile="prof-exit-1",
    exit_country="NL",
    composition="cascade+direct-exit",
    direct_entry=False,
    direct_exit=True,
    vless_route_id=1002,
    dial_addr="nl-reality.example.com",
):
    return {
        "id": cid,
        "entry_node": {
            "uuid": entry_uuid,
            "name": entry_name,
            "profile_uuid": entry_profile,
            "country": entry_country,
        },
        "exit_node": {
            "uuid": exit_uuid,
            "name": exit_name,
            "profile_uuid": exit_profile,
            "country": exit_country,
        },
        "composition": composition,
        "direct_entry": direct_entry,
        "direct_exit": direct_exit,
        "vless_route_id": vless_route_id,
        "trunk": {
            "service_user_uuid": f"svc-user-{exit_uuid[:8]}",
            "service_user_name": f"gw-cascade-trunk-{exit_uuid[:8]}",
            "service_squad_uuid": f"svc-sq-{exit_uuid[:8]}",
            "exit_dial_address": dial_addr,
            "exit_reality_inbound_tag": f"vless-reality-GoWave Node {exit_name} Profile",
            "exit_reality_inbound_uuid": f"inb-exit-reality-{exit_uuid[:8]}",
            "exit_reality_sni": "nl-reality.example.com",
            "exit_reality_public_key": "pub-key-exit-1",
            "exit_reality_short_id": "abcd1234",
        },
        "client_squad_uuid": f"sq-cascade-{cid}",
        "managed_host_uuids": [f"host-{cid}-1", f"host-{cid}-2"],
        "direct_host_refs": {"entry": [], "exit": ["host-exit-direct-1"] if direct_exit else []},
    }


def _build_entry_inbounds(prefix="entry-1"):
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
                "streamSettings": {"network": "tcp", "security": "reality"},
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
                "streamSettings": {"network": "xhttp", "security": "none", "xhttpSettings": {"path": "/xhttp-down/"}},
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
                "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": "/ws"}},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
            },
        },
        {
            "uuid": f"inb-{prefix}-trojan",
            "tag": f"trojan-grpc-GoWave Node {prefix} Profile",
            "type": "trojan",
            "port": 10003,
            "network": "grpc",
            "security": "none",
            "rawInbound": {
                "tag": f"trojan-grpc-GoWave Node {prefix} Profile",
                "port": 10003,
                "protocol": "trojan",
                "settings": {"clients": []},
                "streamSettings": {"network": "grpc", "security": "none", "grpcSettings": {"serviceName": "trojan-grpc"}},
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


def _make_baseline_entry_profile(inbounds):
    return {
        "log": {"access": "none", "loglevel": "info"},
        "geodata": {"cron": "@every 15m"},
        "inbounds": [
            {"tag": "GOWAVE_NODE_API_INBOUND", "port": 61000, "protocol": "dokodemo-door"},
            *[copy.deepcopy(i["rawInbound"]) for i in inbounds],
        ],
        "outbounds": [
            api_client.build_direct_outbound(),
            {"tag": "BLOCK", "protocol": "blackhole"},
            {"tag": "GOWAVE_NODE_API", "protocol": "freedom"},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"inboundTag": ["GOWAVE_NODE_API_INBOUND"], "outboundTag": "GOWAVE_NODE_API"},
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


class _FakePanelClient:
    """Minimal in-memory Panel API fake for Cascade unit tests."""

    def __init__(self, *, squads=None, users=None, hosts=None):
        self.squads = copy.deepcopy(squads or [])
        self.users = copy.deepcopy(users or [])
        self.hosts = copy.deepcopy(hosts or [])
        self.requests = []
        self.tx_created = []
        self.tx_updated = []
        self._seq = 0

    def _next_id(self, prefix):
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def _record_pending_create(self, kind):
        token = (kind, len(self.tx_created))
        self.tx_created.append({"kind": kind, "uuid": None})
        return token

    def _complete_pending_create(self, pending, entity_uuid):
        _, idx = pending
        self.tx_created[idx]["uuid"] = entity_uuid

    def _record_transaction_entity(self, kind, entity_uuid, op, before=None):
        self.tx_updated.append((kind, entity_uuid, op, copy.deepcopy(before)))

    def list_internal_squads(self):
        return copy.deepcopy(self.squads)

    def list_hosts(self):
        return copy.deepcopy(self.hosts)

    def list_users(self):
        return copy.deepcopy(self.users)

    def get_user_by_username(self, username):
        for user in self.users:
            if user.get("username") == username:
                return copy.deepcopy(user)
        return None

    def provision_internal_squad(self, squad_name, inbound_uuids):
        if not isinstance(inbound_uuids, (list, tuple)) or any(not isinstance(x, str) or not x for x in inbound_uuids):
            raise api_client.GoWaveAPIError("provision_internal_squad requires UUID strings")
        for s in self.squads:
            if s.get("name") == squad_name:
                existing = [i["uuid"] if isinstance(i, dict) else i for i in s.get("inbounds", [])]
                merged = list(dict.fromkeys([*existing, *inbound_uuids]))
                s["inbounds"] = [{"uuid": u} for u in merged]
                return s["uuid"]
        suuid = self._next_id("squad")
        self.squads.append({"uuid": suuid, "name": squad_name, "inbounds": [{"uuid": u} for u in inbound_uuids]})
        return suuid

    def delete_user(self, user_uuid):
        self.users = [u for u in self.users if u.get("uuid") != user_uuid and str(u.get("id")) != str(user_uuid)]

    def delete_host(self, host_uuid):
        self.hosts = [h for h in self.hosts if h.get("uuid") != host_uuid]

    def delete_internal_squad(self, squad_uuid):
        self.squads = [s for s in self.squads if s.get("uuid") != squad_uuid]

    def request(self, method, path, payload=None):
        self.requests.append((method, path, copy.deepcopy(payload)))
        if method == "POST" and path == "/api/users":
            num_id = 100 + len(self.users) + 1
            created = {
                "id": num_id,
                "uuid": self._next_id("user"),
                "username": payload["username"],
                "status": payload["status"],
                "expireAt": payload["expireAt"],
                "vlessUuid": str(uuid.uuid4()),
                "shortUuid": f"short-{num_id}",
                "activeInternalSquads": [{"uuid": s} for s in payload.get("activeInternalSquads", [])],
            }
            self.users.append(created)
            return {"response": copy.deepcopy(created)}
        if method == "POST" and path == "/api/hosts":
            huuid = self._next_id("host")
            created = {"uuid": huuid, **copy.deepcopy(payload)}
            self.hosts.append(created)
            return {"response": copy.deepcopy(created)}
        if method == "PATCH" and path == "/api/hosts":
            huuid = payload["uuid"]
            for idx, h in enumerate(self.hosts):
                if h.get("uuid") == huuid:
                    self.hosts[idx] = {**h, **copy.deepcopy(payload)}
                    return {"response": copy.deepcopy(self.hosts[idx])}
            raise AssertionError(f"Host {huuid} not found for PATCH")
        raise AssertionError(f"Unhandled request: {method} {path}")


class TestCascadeStateSchema(unittest.TestCase):
    def test_valid_mxn_state_and_atomic_write_roundtrip(self):
        state = {
            "schemaVersion": 2,
            "localNodeUuid": "entry-uuid-11111111",
            "cascades": {
                "ru-nl": _sample_cascade_entry("ru-nl", entry_uuid="entry-uuid-11111111", exit_uuid="exit-uuid-22222222", vless_route_id=1002),
                "ru-de": _sample_cascade_entry("ru-de", entry_uuid="entry-uuid-11111111", exit_uuid="exit-uuid-33333333", exit_name="de-1", exit_country="DE", vless_route_id=1003, dial_addr="de.example.com"),
                "kz-nl": _sample_cascade_entry("kz-nl", entry_uuid="entry-uuid-44444444", entry_name="kz-1", entry_country="KZ", exit_uuid="exit-uuid-22222222", vless_route_id=1002),
            },
            "cascadeRetiredRoutes": {"entry-uuid-11111111": [999]},
        }
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state.json"
            api_client.atomic_write_state(state, state_path=str(sp))
            loaded = json.loads(sp.read_text(encoding="utf-8"))
        cascades = api_client.get_cascades_map(loaded)
        self.assertEqual(set(cascades), {"ru-nl", "ru-de", "kz-nl"})
        self.assertEqual(api_client.get_cascade_retired_routes_map(loaded), {"entry-uuid-11111111": [999]})

    def test_rejects_graph_violations_loopback_route_range_and_secrets(self):
        base = _sample_cascade_entry()
        # Non-bipartite: node is Entry in c1 and Exit in c2
        non_bipartite = {
            "cascades": {
                "c1": _sample_cascade_entry("c1", entry_uuid="node-a", exit_uuid="node-b", vless_route_id=1002),
                "c2": _sample_cascade_entry("c2", entry_uuid="node-b", exit_uuid="node-c", vless_route_id=1002),
            }
        }
        with self.assertRaises(api_client.CascadeStateError):
            api_client.validate_cascades_state(non_bipartite)

        # Duplicate (entry, exit) pair
        dup_pair = {
            "cascades": {
                "c1": _sample_cascade_entry("c1", entry_uuid="node-a", exit_uuid="node-b", vless_route_id=1002),
                "c2": _sample_cascade_entry("c2", entry_uuid="node-a", exit_uuid="node-b", vless_route_id=1003),
            }
        }
        with self.assertRaises(api_client.CascadeStateError):
            api_client.validate_cascades_state(dup_pair)

        # Duplicate route ID on same Entry
        dup_route = {
            "cascades": {
                "c1": _sample_cascade_entry("c1", entry_uuid="node-a", exit_uuid="node-b", vless_route_id=1002),
                "c2": _sample_cascade_entry("c2", entry_uuid="node-a", exit_uuid="node-c", vless_route_id=1002),
            }
        }
        with self.assertRaises(api_client.CascadeStateError):
            api_client.validate_cascades_state(dup_route)

        # Loopback dial address
        for bad_addr in ("127.0.0.1", "localhost", "::1"):
            bad = {"cascades": {"ru-nl": _sample_cascade_entry(dial_addr=bad_addr)}}
            with self.assertRaises(api_client.CascadeStateError):
                api_client.validate_cascades_state(bad)

        # Invalid or reserved UUIDv4 range route IDs
        for bad_rid in (0, -1, 65536, True, 16384, 17816, 20479):
            bad = {"cascades": {"ru-nl": _sample_cascade_entry(vless_route_id=bad_rid)}}
            with self.assertRaises(api_client.CascadeStateError):
                api_client.validate_cascades_state(bad)

        # Secret keys forbidden anywhere inside cascades
        for secret_key in ("vlessUuid", "privateKey", "password", "token", "secret_key"):
            leaked = copy.deepcopy(base)
            leaked["trunk"][secret_key] = "secret-val"
            with tempfile.TemporaryDirectory() as td, self.assertRaises(api_client.CascadeStateError):
                api_client.atomic_write_state({"cascades": {"ru-nl": leaked}}, state_path=str(Path(td) / "s.json"))

        # Retired route reuse rejected
        with self.assertRaises(api_client.CascadeStateError):
            api_client.validate_cascades_state({
                "cascades": {"ru-nl": copy.deepcopy(base)},
                "cascadeRetiredRoutes": {"entry-uuid-11111111": [1002]},
            })


class TestCascadeGeodataAndSniffing(unittest.TestCase):
    def test_reuses_server_routing_geodata_and_blocks_trunk_ads(self):
        inbounds = _build_entry_inbounds("e1")
        priv_key = REALITY_TEST_PRIVATE_KEY
        inbounds[0]["rawInbound"]["streamSettings"]["realitySettings"] = {
            "show": False,
            "dest": "127.0.0.1:9443",
            "xver": 1,
            "serverNames": ["reality.example.com"],
            "privateKey": priv_key,
            "shortIds": ["abcd1234"],
        }
        inbounds[1]["rawInbound"]["streamSettings"]["security"] = "none"
        cfg = _make_baseline_entry_profile(inbounds)
        with tempfile.TemporaryDirectory() as td:
            geo_dir = Path(td)
            (geo_dir / "geosite.dat").write_bytes(b"geosite-updated-bytes")
            (geo_dir / "geoip.dat").write_bytes(b"geoip-updated-bytes")
            cron = cascade.check_entry_standard_policy_ready(
                cfg,
                {"preset": "RU"},
                entry_name="e1",
                local_geodata_dir=geo_dir,
            )
            self.assertEqual(cron, "@every 15m")

            # Missing .dat file when policy is active raises PrerequisiteError with `node reapply` hint.
            (geo_dir / "geoip.dat").unlink()
            with self.assertRaises(cascade.CascadePrerequisiteError) as ctx:
                cascade.check_entry_standard_policy_ready(
                    cfg,
                    {"preset": "RU"},
                    entry_name="e1",
                    local_geodata_dir=geo_dir,
                )
            self.assertIn("gowave-auto.sh node reapply e1", str(ctx.exception))

        # External geodata.assets or missing ads block also require `node reapply`.
        no_ads = copy.deepcopy(cfg)
        no_ads["routing"]["rules"] = [r for r in no_ads["routing"]["rules"] if api_client.ADS_BLOCK_DOMAIN_RULE not in (r.get("domain") or [])]
        with self.assertRaises(cascade.CascadePrerequisiteError) as ctx2:
            cascade.check_entry_standard_policy_ready(no_ads, {"preset": "off"}, entry_name="e1")
        self.assertIn("node reapply e1", str(ctx2.exception))

        ext_assets = copy.deepcopy(cfg)
        ext_assets["geodata"] = {"assets": {"geosite": {"url": "https://example.com/geosite.dat"}}}
        with self.assertRaises(cascade.CascadePrerequisiteError):
            cascade.check_entry_standard_policy_ready(ext_assets, {"preset": "off"}, entry_name="e1")

        # Trunk payload inbound receives ads block on Exit profile.
        exit_compiled = api_client.apply_server_routing_to_config(
            cfg,
            {"preset": "off"},
            include_ads_block=True,
            geodata_cron="@every 15m",
            trunk_inbound_tags=["vless-reality-exit-trunk"],
        )
        self.assertEqual(exit_compiled["geodata"]["cron"], "@every 15m")
        ads_rules = [r for r in exit_compiled["routing"]["rules"] if r.get("domain") == [api_client.ADS_BLOCK_DOMAIN_RULE]]
        self.assertEqual(len(ads_rules), 1)
        self.assertIn("vless-reality-exit-trunk", ads_rules[0]["inboundTag"])

    def test_compiled_entry_enables_route_only_without_mutating_assets(self):
        inbounds = _build_entry_inbounds("e2")
        priv_key = REALITY_TEST_PRIVATE_KEY
        inbounds[0]["rawInbound"]["streamSettings"]["realitySettings"] = {
            "show": False,
            "dest": "127.0.0.1:9443",
            "xver": 1,
            "serverNames": ["reality.example.com"],
            "privateKey": priv_key,
            "shortIds": ["abcd1234"],
        }
        inbounds[1]["rawInbound"]["streamSettings"]["security"] = "none"
        cfg = _make_baseline_entry_profile(inbounds)
        compiled = api_client.apply_server_routing_to_config(
            cfg,
            {"preset": "off"},
            include_ads_block=True,
            cascade_state={
                "protected_mode": True,
                "trunk_outbounds": [{"tag": "cascade-trunk-1", "protocol": "vless"}],
                "cascades": [
                    {"inbound_tags": ["vless-reality-GoWave Node e2 Profile"], "users": ["3"], "vless_route": "1002", "trunk_tag": "cascade-trunk-1"}
                ],
            },
        )
        for inb in compiled["inbounds"]:
            if inb["tag"] == "GOWAVE_NODE_API_INBOUND":
                continue
            self.assertIs(inb["sniffing"]["routeOnly"], True)

        # Verify shipped non-cascade Xray asset templates remain untouched (`routeOnly: false`).
        for asset_file in sorted(XRAY_ASSETS_DIR.glob("*.json")):
            doc = json.loads(asset_file.read_text(encoding="utf-8"))
            sniff = doc.get("sniffing") or {}
            if "routeOnly" in sniff:
                self.assertIs(sniff["routeOnly"], False, f"{asset_file.name} must keep non-cascade default")


class TestCascadeTrunkServiceIdentity(unittest.TestCase):
    def test_provision_refuses_unmanaged_collisions_and_refcounts_exit_deletion(self):
        exit_uuid = "bbbbbbbb-1111-2222-3333-444444444444"
        client = _FakePanelClient()
        res = cascade.provision_trunk_service_user(client, exit_uuid, "nl-1", "inb-exit-reality", {})
        self.assertEqual(res["username"], "gw-cascade-trunk-bbbbbbbb")
        self.assertTrue(res["vlessUuid"])
        self.assertEqual(
            cascade.lookup_trunk_service_vless_uuid(client, res["username"]),
            res["vlessUuid"],
        )

        # Unmanaged user already exists without Cascade state ownership -> refused before modifying user.
        collision_client = _FakePanelClient(
            squads=[{"uuid": "sq-1", "name": "GoWave Cascade Trunk Squad (nl-1)", "inbounds": [{"uuid": "inb-exit-reality"}]}],
            users=[{
                "id": 99,
                "uuid": "user-unmanaged",
                "username": "gw-cascade-trunk-bbbbbbbb",
                "status": "ACTIVE",
                "expireAt": "2099-01-01T00:00:00.000Z",
                "vlessUuid": str(uuid.uuid4()),
                "activeInternalSquads": [{"uuid": "sq-1"}],
            }],
        )
        with self.assertRaises(cascade.CascadeTrunkCollisionError):
            cascade.provision_trunk_service_user(collision_client, exit_uuid, "nl-1", "inb-exit-reality", {"cascades": {}})

        # Ref-counted deletion across 2 -> 1 topology: kept while 1 remains, deleted when 0 remain.
        c1 = _sample_cascade_entry("e1-nl", entry_uuid="e1", exit_uuid=exit_uuid, vless_route_id=1002)
        c1["trunk"]["service_user_uuid"] = res["uuid"]
        c1["trunk"]["service_squad_uuid"] = res["service_squad_uuid"]
        c2 = _sample_cascade_entry("e2-nl", entry_uuid="e2", exit_uuid=exit_uuid, vless_route_id=1002)
        c2["trunk"]["service_user_uuid"] = res["uuid"]
        c2["trunk"]["service_squad_uuid"] = res["service_squad_uuid"]

        self.assertFalse(cascade.cleanup_trunk_service_if_unreferenced(client, exit_uuid, {"e2-nl": c2}, c1["trunk"]))
        self.assertIsNotNone(client.get_user_by_username(res["username"]))
        self.assertTrue(cascade.cleanup_trunk_service_if_unreferenced(client, exit_uuid, {}, c2["trunk"]))
        self.assertIsNone(client.get_user_by_username(res["username"]))


class TestCascadeHostOwnershipAndReconciliation(unittest.TestCase):
    def test_4tuple_ownership_multiple_routes_per_inbound_exact_tags_and_reconcile(self):
        inbounds = _build_entry_inbounds("e1")
        # Exact inbound tag comparison never adopts prefix lookalikes
        self.assertIsNone(cascade.resolve_inbound_by_exact_tag(inbounds, "vless-reality-GoWave"))
        self.assertIsNotNone(cascade.resolve_inbound_by_exact_tag(inbounds, "vless-reality-GoWave Node e1 Profile"))
        self.assertEqual(cascade.resolve_exit_reality_inbound(inbounds)["uuid"], "inb-e1-reality")

        client = _FakePanelClient()
        with self.assertRaises(api_client.GoWaveAPIError):
            client.provision_internal_squad("bad-sq", ["inb-e1-reality", {"not": "str"}])

        # Verify host_ownership returns 4-tuple and verify_node_associations isolates direct vs cascade hosts.
        hosts = [
            {"uuid": "h-dir-1", "inbound": {"configProfileUuid": "p1", "configProfileInboundUuid": "i1"}, "nodes": ["n1"]},
            {"uuid": "h-dir-tr", "inbound": {"configProfileUuid": "p1", "configProfileInboundUuid": "i-tr"}, "nodes": ["n1"]},
            {"uuid": "h-cas-1002", "inbound": {"configProfileUuid": "p1", "configProfileInboundUuid": "i1"}, "nodes": ["n1"], "vlessRouteId": 1002},
            {"uuid": "h-cas-1003", "inbound": {"configProfileUuid": "p1", "configProfileInboundUuid": "i1"}, "nodes": ["n1"], "vlessRouteId": 1003},
        ]
        self.assertEqual(api_client.host_ownership(hosts[0]), ("p1", "i1", ("n1",), None))
        self.assertEqual(api_client.host_ownership(hosts[2]), ("p1", "i1", ("n1",), 1002))

        fake_api = api_client.GoWaveClient("http://127.0.0.1:3000")
        with mock.patch.object(
            fake_api, "list_nodes", return_value=[{"uuid": "n1", "configProfile": {"activeConfigProfileUuid": "p1", "activeInbounds": ["i1", "i-tr"]}}]
        ), mock.patch.object(fake_api, "request", return_value={"response": {"hosts": hosts}}):
            self.assertTrue(
                fake_api.verify_node_associations(
                    "n1",
                    "p1",
                    ["h-dir-1", "h-dir-tr"],
                    cascade_host_uuids={"h-cas-1002": 1002, "h-cas-1003": 1003},
                )
            )
            self.assertFalse(fake_api.verify_node_associations("n1", "p1", ["h-cas-1002", "h-dir-tr"]))

        # resume_reconcile.classify verifies direct + 1..N cascade hosts separately.
        expectation = {
            "component": "node:e1",
            "kind": "node",
            "recorded": {
                "node_uuid": "n1",
                "profile_uuid": "p1",
                "inbound_uuids": ["i1", "i-tr"],
                "host_uuids": ["h-dir-1", "h-dir-tr"],
                "cascade_hosts": [("h-cas-1002", 1002), ("h-cas-1003", 1003)],
                "host_domains": [],
            },
        }
        live = {
            "nodes": [{"uuid": "n1", "configProfile": {"activeConfigProfileUuid": "p1", "activeInbounds": ["i1", "i-tr"]}}],
            "profiles": [{"uuid": "p1", "inbounds": ["i1", "i-tr"]}],
            "hosts": hosts,
        }
        self.assertEqual(resume_reconcile.classify(expectation, live).status, resume_reconcile.MATCH)
        expectation_wrong_route = copy.deepcopy(expectation)
        expectation_wrong_route["recorded"]["cascade_hosts"] = [("h-cas-1002", 1009)]
        verdict = resume_reconcile.classify(expectation_wrong_route, live)
        self.assertEqual(verdict.reason, "cascade_host_route_changed")


class TestCascadeCompilerAndCoreRules(unittest.TestCase):
    def test_compiler_and_core_outcomes_with_absent_or_invalid_xray_path(self):
        compiler_cases = (
            TestCascadeGeodataAndSniffing("test_reuses_server_routing_geodata_and_blocks_trunk_ads"),
            TestCascadeGeodataAndSniffing("test_compiled_entry_enables_route_only_without_mutating_assets"),
            TestCascadeCompilerAndCoreRules("test_multi_cascade_ru_policy_direct_uuid_preservation_and_fail_closed_validation"),
        )
        core_class = TestCascadeCoreXrayValidation
        with mock.patch.dict(os.environ):
            os.environ.pop("GOWAVE_TEST_XRAY_BIN", None)
            result = unittest.TestResult()
            unittest.TestSuite((*compiler_cases, unittest.defaultTestLoader.loadTestsFromTestCase(core_class))).run(result)
            self.assertEqual(result.testsRun, 5)
            self.assertTrue(result.wasSuccessful(), (result.failures, result.errors))
            self.assertEqual(len(result.skipped), 2)
            for test, reason in result.skipped:
                self.assertIsInstance(test, core_class)
                self.assertIn("GOWAVE_TEST_XRAY_BIN", reason)

        with tempfile.TemporaryDirectory() as td:
            nonexec = Path(td) / "non-executable"
            nonexec.touch(mode=0o600)
            for invalid in (Path(td) / "missing", nonexec):
                with self.subTest(path=invalid), mock.patch.dict(os.environ, GOWAVE_TEST_XRAY_BIN=str(invalid)):
                    result = unittest.TestResult()
                    unittest.defaultTestLoader.loadTestsFromTestCase(core_class).run(result)
                    self.assertEqual(result.testsRun, 2)
                    self.assertEqual(len(result.errors), 2)
                    self.assertFalse(result.skipped)
                    for _, error in result.errors:
                        self.assertIn("GOWAVE_TEST_XRAY_BIN is not an executable file", error)

    def test_multi_cascade_ru_policy_direct_uuid_preservation_and_fail_closed_validation(self):
        inbounds = _build_entry_inbounds("e1")
        priv_key = REALITY_TEST_PRIVATE_KEY
        inbounds[0]["rawInbound"]["streamSettings"]["realitySettings"] = {
            "show": False,
            "dest": "127.0.0.1:9443",
            "xver": 1,
            "serverNames": ["reality.example.com"],
            "privateKey": priv_key,
            "shortIds": ["abcd1234"],
        }
        inbounds[1]["rawInbound"]["streamSettings"]["security"] = "none"
        cfg = _make_baseline_entry_profile(inbounds)

        direct_u_uuid = "a67c7160-88a1-4598-bb37-c79f9b7be712"  # bytes 6-7 = 0x4598 = 17816
        cascade_only_uuid = "b67c7160-88a1-4abc-bb37-c79f9b7be712"  # 0x4abc = 19132
        direct_entry_cascade_uuid = "c67c7160-88a1-4001-bb37-c79f9b7be712"  # 0x4001 = 16385

        panel_users = [
            {
                "id": 1,
                "username": "legacy-direct",
                "status": "ACTIVE",
                "vlessUuid": direct_u_uuid,
                "trojanPassword": "tpw",
                "activeInternalSquads": [{"uuid": "sq-mvp"}],
            },
            {
                "id": 2,
                "username": "cas-only-nl",
                "status": "ACTIVE",
                "vlessUuid": cascade_only_uuid,
                "trojanPassword": "tpw2",
                "activeInternalSquads": [{"uuid": "sq-cascade-ru-nl"}],
            },
            {
                "id": 3,
                "username": "both-de",
                "status": "ACTIVE",
                "vlessUuid": direct_entry_cascade_uuid,
                "trojanPassword": "tpw3",
                "activeInternalSquads": [{"uuid": "sq-cascade-ru-de"}],
            },
        ]
        # Direct hosts allow sq-mvp and (due to direct_entry=True on ru-de) sq-cascade-ru-de, NOT sq-cascade-ru-nl.
        direct_hosts = [
            {
                "uuid": f"dir-{i['uuid']}",
                "inbound": {"configProfileUuid": "prof-entry-1", "configProfileInboundUuid": i["uuid"]},
                "nodes": ["entry-uuid-11111111"],
                "internalSquads": {"mode": "ALLOW_ONLY", "squads": ["sq-mvp", "sq-cascade-ru-de"]},
                "isDisabled": False,
            }
            for i in inbounds
        ]
        state_data = {
            "cascades": {
                "ru-nl": _sample_cascade_entry("ru-nl", composition="cascade-only", direct_entry=False, direct_exit=False, vless_route_id=1002),
                "ru-de": _sample_cascade_entry("ru-de", exit_uuid="exit-uuid-33333333", exit_name="de-1", exit_country="DE", composition="custom", direct_entry=True, direct_exit=True, vless_route_id=1003, dial_addr="de.example.com"),
            },
            "cascadeRetiredRoutes": {"entry-uuid-11111111": [998]},
        }
        trunk_uuids = {"ru-nl": str(uuid.uuid4()), "ru-de": str(uuid.uuid4())}

        compiled = cascade.compile_entry_cascade_profile(
            cfg,
            "entry-uuid-11111111",
            {"preset": "RU", "directDomains": ["domain:custom.ru"], "blockIps": ["203.0.113.77"]},
            state_data,
            panel_users,
            direct_hosts,
            trunk_uuids,
            entry_inbounds=inbounds,
        )

        self.assertEqual([o["tag"] for o in compiled["outbounds"]], ["BLOCK", "cascade-trunk-ru-nl", "cascade-trunk-ru-de", "DIRECT"])
        self.assertEqual(compiled["routing"]["domainStrategy"], "AsIs")
        self.assertIn("203.0.113.77/32", compiled["outbounds"][3]["settings"]["finalRules"][0]["ip"])
        rules = compiled["routing"]["rules"]

        # Shared RU policy produces separate domain (10 suffixes + category-ru) and IP (geoip:ru) rules scoped per Cascade route.
        dom_1002 = next(r for r in rules if r.get("outboundTag") == "DIRECT" and r.get("vlessRoute") == "1002" and "domain" in r)
        ip_1002 = next(r for r in rules if r.get("outboundTag") == "DIRECT" and r.get("vlessRoute") == "1002" and "ip" in r)
        self.assertEqual(dom_1002["user"], ["2"])
        self.assertIn("domain:ru", dom_1002["domain"])
        self.assertIn("geosite:category-ru", dom_1002["domain"])
        self.assertEqual(ip_1002["ip"], ["geoip:ru"])

        # Trunk rules use string vlessRoute and exclude trojan-grpc.
        t_1002 = next(r for r in rules if r.get("outboundTag") == "cascade-trunk-ru-nl")
        self.assertEqual(t_1002["user"], ["2"])
        self.assertEqual(t_1002["vlessRoute"], "1002")
        self.assertNotIn("trojan-grpc-GoWave Node e1 Profile", t_1002["inboundTag"])

        # Direct VLESS/HY2 rules use exact UUID marks for users 1 and 3, never user 2 (`cascade-only`).
        dir_routes = {(tuple(r["user"]), r.get("vlessRoute")) for r in rules if r.get("outboundTag") == "DIRECT" and "vlessRoute" in r and "domain" not in r and "ip" not in r}
        self.assertEqual(dir_routes, {(("1",), "17816"), (("3",), "16385")})

        # Direct Trojan rule includes only users 1 and 3, never user 2.
        tr_rule = next(r for r in rules if r.get("outboundTag") == "DIRECT" and r.get("inboundTag") == ["trojan-grpc-GoWave Node e1 Profile"])
        self.assertEqual(tr_rule["user"], ["1", "3"])

        # Reject missing user list, integer user ID, empty user list in validator.
        with self.assertRaises(ValueError):
            api_client.apply_server_routing_to_config(
                cfg,
                {"preset": "off"},
                cascade_state={"protected_mode": True, "cascades": [{"inbound_tags": ["vless-reality-GoWave Node e1 Profile"], "vless_route": "1002", "trunk_tag": "t"}]},
            )
        with self.assertRaises(ValueError):
            api_client.apply_server_routing_to_config(
                cfg,
                {"preset": "off"},
                cascade_state={"protected_mode": True, "cascades": [{"inbound_tags": ["vless-reality-GoWave Node e1 Profile"], "users": [2], "vless_route": "1002", "trunk_tag": "t"}]},
            )
        broken = copy.deepcopy(compiled)
        broken["routing"]["rules"].append({"type": "field", "inboundTag": ["vless-reality-GoWave Node e1 Profile"], "user": [], "vlessRoute": "1009", "outboundTag": "DIRECT"})
        with self.assertRaises(ValueError):
            api_client.validate_compiled_protected_routing(broken)

        # Removing ru-nl and clearing ru-de retains BLOCK[0] because retired routes exist.
        empty_cas = {**state_data, "cascades": {}}
        after_remove = cascade.compile_entry_cascade_profile(
            cfg,
            "entry-uuid-11111111",
            {"preset": "off"},
            empty_cas,
            panel_users,
            direct_hosts,
            {},
            entry_inbounds=inbounds,
        )
        self.assertEqual(after_remove["outbounds"][0]["tag"], "BLOCK")
        self.assertEqual(after_remove["routing"]["domainStrategy"], "AsIs")


class TestCascadeCoreXrayValidation(unittest.TestCase):
    def setUp(self):
        configured = os.environ.get("GOWAVE_TEST_XRAY_BIN")
        if configured is None:
            self.skipTest("GOWAVE_TEST_XRAY_BIN is not set")
        self.xray_bin = Path(configured).resolve()
        if not self.xray_bin.is_file() or not os.access(self.xray_bin, os.X_OK):
            raise ValueError(f"GOWAVE_TEST_XRAY_BIN is not an executable file: {configured!r}")

    @staticmethod
    def _free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def test_compiled_profile_passes_xray_run_test_and_user_empty_rule_behavior(self):
        inbounds = _build_entry_inbounds("e-core")
        x25519 = subprocess.run([str(self.xray_bin), "x25519"], capture_output=True, text=True, check=True, timeout=5).stdout
        priv_key = next(line.split(":", 1)[1].strip() for line in x25519.splitlines() if line.startswith("PrivateKey:"))
        pub_key = next(line.split(":", 1)[1].strip() for line in x25519.splitlines() if line.startswith("Password"))
        inbounds[0]["rawInbound"]["streamSettings"]["realitySettings"] = {
            "show": False,
            "dest": "127.0.0.1:9443",
            "xver": 1,
            "serverNames": ["reality.example.com"],
            "privateKey": priv_key,
            "shortIds": ["abcd1234"],
        }
        inbounds[1]["rawInbound"]["streamSettings"]["security"] = "none"
        cfg = _make_baseline_entry_profile(inbounds)
        cas_entry = _sample_cascade_entry(vless_route_id=1002)
        cas_entry["trunk"]["exit_reality_public_key"] = pub_key
        compiled = cascade.compile_entry_cascade_profile(
            cfg,
            "entry-uuid-11111111",
            {"preset": "RU"},
            {"cascades": {"ru-nl": cas_entry}},
            [{"id": 3, "status": "ACTIVE", "vlessUuid": "a67c7160-88a1-4598-bb37-c79f9b7be712", "activeInternalSquads": [{"uuid": "sq-cascade-ru-nl"}]}],
            [],
            {"ru-nl": str(uuid.uuid4())},
            entry_inbounds=inbounds,
        )
        # Drop hysteria2 TLS cert path dependency if running headless without /etc/letsencrypt, supply pinned test .dat
        test_doc = copy.deepcopy(compiled)
        test_doc["inbounds"] = [i for i in test_doc["inbounds"] if i.get("protocol") != "hysteria"]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "geosite.dat").write_bytes(
                server_routing.build_test_geosite_dat({"category-ads-all": [(2, "ads.example")], "category-ru": [(2, "ru")]})
            )
            (td_path / "geoip.dat").write_bytes(server_routing.build_test_geoip_dat({"ru": ["192.0.2.0/24"]}))
            p = td_path / "entry.json"
            p.write_text(json.dumps(test_doc), encoding="utf-8")
            env = {**os.environ, "XRAY_LOCATION_ASSET": str(td_path)}
            proc = subprocess.run([str(self.xray_bin), "run", "-test", "-c", str(p)], capture_output=True, text=True, env=env, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        # Empirically prove on pinned Xray 26.11.9: omitted user or user=[] allows all, empty rules fall through to BLOCK[0].
        tunnel_hits = []

        def _http_connect_echo(srv_sock, stop_event):
            srv_sock.settimeout(0.2)
            while not stop_event.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    req = conn.recv(4096)
                    tunnel_hits.append(req.splitlines()[0] if req else b"")
                    if req.startswith(b"CONNECT "):
                        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        _ = conn.recv(4096)
                        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 7\r\n\r\nOK_ECHO")

        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(16)
        echo_port = srv_sock.getsockname()[1]
        stop_ev = threading.Event()
        t = threading.Thread(target=_http_connect_echo, args=(srv_sock, stop_ev), daemon=True)
        t.start()
        try:
            uid_10 = "11111111-1111-4598-8888-111111111111"

            def probe_rule(extra_rule):
                socks_port = self._free_port()
                vless_port = self._free_port()
                rules = [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "vless-out"}]
                if extra_rule is not None:
                    rules.append(extra_rule)
                doc = {
                    "log": {"loglevel": "info"},
                    "inbounds": [
                        {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"auth": "noauth"}},
                        {"tag": "vless-in", "listen": "127.0.0.1", "port": vless_port, "protocol": "vless", "settings": {"clients": [{"id": uid_10, "email": "10"}], "decryption": "none"}, "streamSettings": {"network": "tcp", "security": "none"}},
                    ],
                    "outbounds": [
                        {"tag": "BLOCK", "protocol": "blackhole"},
                        {"tag": "ALLOW_DIRECT", "protocol": "http", "settings": {"servers": [{"address": "127.0.0.1", "port": echo_port}]}},
                        {"tag": "vless-out", "protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": vless_port, "users": [{"id": uid_10, "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "none"}},
                    ],
                    "routing": {"domainStrategy": "AsIs", "rules": rules},
                }
                with tempfile.TemporaryDirectory() as td:
                    cp = Path(td) / "c.json"
                    lp = Path(td) / "x.log"
                    cp.write_text(json.dumps(doc), encoding="utf-8")
                    with lp.open("w", encoding="utf-8") as logf:
                        proc = subprocess.Popen([str(self.xray_bin), "run", "-c", str(cp)], stdout=logf, stderr=subprocess.STDOUT)
                        s = None
                        try:
                            for target_p in (socks_port, vless_port):
                                for _ in range(50):
                                    try:
                                        with socket.create_connection(("127.0.0.1", target_p), timeout=0.2):
                                            break
                                    except OSError:
                                        threading.Event().wait(0.05)
                            s = socket.create_connection(("127.0.0.1", socks_port), timeout=3.0)
                            s.sendall(b"\x05\x01\x00")
                            if s.recv(2) != b"\x05\x00":
                                return False, lp.read_text(errors="replace")
                            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("203.0.114.1") + struct.pack(">H", 80))
                            rep = s.recv(10)
                            if len(rep) < 2 or rep[1] != 0:
                                return False, f"rep={rep!r}\n" + lp.read_text(errors="replace")
                            s.sendall(b"GET / HTTP/1.0\r\nHost: 203.0.114.1\r\nConnection: close\r\n\r\n")
                            chunks = []
                            while True:
                                try:
                                    chunk = s.recv(4096)
                                except OSError:
                                    break
                                if not chunk:
                                    break
                                chunks.append(chunk)
                            data = b"".join(chunks)
                            return b"OK_ECHO" in data, f"data={data!r}\n" + lp.read_text(errors="replace")
                        finally:
                            if s is not None:
                                s.close()
                            proc.terminate()
                            proc.wait(timeout=3)

            ok1, log1 = probe_rule({"type": "field", "inboundTag": ["vless-in"], "outboundTag": "ALLOW_DIRECT"})
            self.assertTrue(ok1, log1)
            ok2, log2 = probe_rule({"type": "field", "inboundTag": ["vless-in"], "user": [], "outboundTag": "ALLOW_DIRECT"})
            self.assertTrue(ok2, log2)
            hits_before = len(tunnel_hits)
            ok3, log3 = probe_rule(None)
            self.assertFalse(ok3, log3)
            self.assertEqual(len(tunnel_hits), hits_before)
        finally:
            stop_ev.set()
            srv_sock.close()
            t.join(timeout=2)

    def test_retired_only_profile_passes_xray_run_test_with_csv_block_and_uuidv4_range(self):
        inbounds = _build_entry_inbounds("e-ret")
        x25519 = subprocess.run([str(self.xray_bin), "x25519"], capture_output=True, text=True, check=True, timeout=5).stdout
        priv_key = next(line.split(":", 1)[1].strip() for line in x25519.splitlines() if line.startswith("PrivateKey:"))
        inbounds[0]["rawInbound"]["streamSettings"]["realitySettings"] = {
            "show": False,
            "dest": "127.0.0.1:9443",
            "xver": 1,
            "serverNames": ["reality.example.com"],
            "privateKey": priv_key,
            "shortIds": ["abcd1234"],
        }
        inbounds[1]["rawInbound"]["streamSettings"]["security"] = "none"
        cfg = _make_baseline_entry_profile(inbounds)
        compiled = cascade.compile_entry_cascade_profile(
            cfg,
            "entry-uuid-11111111",
            {"preset": "RU"},
            {"cascades": {}, "cascadeRetiredRoutes": {"entry-uuid-11111111": [1002, 1003]}},
            [],
            [],
            {},
            entry_inbounds=inbounds,
        )
        rules = compiled["routing"]["rules"]
        block_ret = next(r for r in rules if r.get("outboundTag") == "BLOCK" and r.get("vlessRoute") == "1002,1003")
        allow_v4 = next(r for r in rules if r.get("outboundTag") == "DIRECT" and r.get("vlessRoute") == "16384-20479" and "domain" not in r and "ip" not in r)
        self.assertLess(rules.index(block_ret), rules.index(allow_v4))
        test_doc = copy.deepcopy(compiled)
        test_doc["inbounds"] = [i for i in test_doc["inbounds"] if i.get("protocol") != "hysteria"]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "geosite.dat").write_bytes(
                server_routing.build_test_geosite_dat({"category-ads-all": [(2, "ads.example")], "category-ru": [(2, "ru")]})
            )
            (td_path / "geoip.dat").write_bytes(server_routing.build_test_geoip_dat({"ru": ["192.0.2.0/24"]}))
            p = td_path / "retired.json"
            p.write_text(json.dumps(test_doc), encoding="utf-8")
            env = {**os.environ, "XRAY_LOCATION_ASSET": str(td_path)}
            proc = subprocess.run([str(self.xray_bin), "run", "-test", "-c", str(p)], capture_output=True, text=True, env=env, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestCascadeLabelsAndComposition(unittest.TestCase):
    def test_labels_disambiguation_allocator_and_composition_matrix(self):
        # Compact label when unique distinct confirmed countries
        self.assertEqual(
            cascade.cascade_host_label("vless-reality", "msk-1", "RU", "ams-1", "NL", disambiguate=False),
            "🇷🇺 RU → 🇳🇱 NL VLESS-REALITY",
        )
        # Disambiguation on duplicate pair or same country or unconfirmed country
        disamb = cascade.compute_cascade_disambiguation({
            "c1": _sample_cascade_entry("c1", entry_country="RU", exit_country="NL"),
            "c2": _sample_cascade_entry("c2", entry_country="RU", exit_country="NL", exit_name="nl-2"),
            "c3": _sample_cascade_entry("c3", entry_country="DE", exit_country="FI"),
        })
        self.assertEqual(disamb, {"c1": True, "c2": True, "c3": False})
        self.assertEqual(
            cascade.cascade_host_label("hysteria2", "msk-1", "RU", "nl-2", "NL", disambiguate=True),
            "🇷🇺 msk-1 → 🇳🇱 nl-2 HYSTERIA2",
        )
        self.assertEqual(
            cascade.cascade_host_label("vless-ws", "msk-1", "", "nl-2", "NL", disambiguate=False),
            "msk-1 → 🇳🇱 nl-2 VLESS-WS",
        )

        # Projection carries mihomoX25519=True and excludes trojan-grpc
        with mock.patch("modules.api_client.mihomo_x25519_enabled", return_value=True):
            proj = cascade.cascade_host_projection("e.example.com", "r.example.com", "msk-1", "RU", "ams-1", "NL", 1002)
        self.assertEqual(set(proj), set(cascade.CASCADE_PROFILE_KEYS))
        self.assertIs(proj["vless-reality"]["mihomoX25519"], True)
        self.assertEqual(proj["hysteria2"]["vlessRouteId"], 1002)

        # Route allocator excludes 16384..20479, retired marks, existing host marks, and direct UUID marks.
        state = {
            "cascades": {"ru-nl": _sample_cascade_entry("ru-nl", vless_route_id=1002)},
            "cascadeRetiredRoutes": {"entry-uuid-11111111": [1003]},
        }
        nxt = cascade.allocate_vless_route_id(
            "entry-uuid-11111111",
            state,
            existing_hosts=[{"inbound": {"configProfileUuid": "p", "configProfileInboundUuid": "i"}, "nodes": ["entry-uuid-11111111"], "vlessRouteId": 1004}],
            existing_users=[{"vlessUuid": "00000000-0000-03ed-0000-000000000000"}],  # 0x03ed = 1005
        )
        self.assertEqual(nxt, 1006)
        with self.assertRaises(cascade.CascadeRouteCollisionError):
            cascade.allocate_vless_route_id("entry-uuid-11111111", state, requested_id=16384)
        with self.assertRaises(cascade.CascadeRouteCollisionError):
            cascade.allocate_vless_route_id("entry-uuid-11111111", state, requested_id=1003)

        # Apply cascade hosts additively and retire cleanly on removal without wiping direct host squads.
        inbounds = _build_entry_inbounds("e1")
        direct_entry_h = {
            "uuid": "dir-entry-1",
            "inbound": {"configProfileUuid": "prof-entry-1", "configProfileInboundUuid": "inb-e1-reality"},
            "nodes": ["entry-uuid-11111111"],
            "remark": "e1 VLESS-REALITY",
            "address": "e.example.com",
            "port": 443,
            "sni": "r.example.com",
            "path": None,
            "host": None,
            "alpn": "h2,http/1.1",
            "fingerprint": "firefox",
            "securityLayer": "DEFAULT",
            "internalSquads": {"mode": "ALLOW_ONLY", "squads": ["sq-mvp"]},
            "isDisabled": False,
        }
        direct_exit_h = copy.deepcopy(direct_entry_h)
        direct_exit_h["uuid"] = "dir-exit-1"
        direct_exit_h["nodes"] = ["exit-uuid-22222222"]
        panel = _FakePanelClient(hosts=[direct_entry_h, direct_exit_h])
        applied = cascade.apply_cascade_hosts_and_squad(
            panel,
            cascade_id="ru-nl",
            entry_node_uuid="entry-uuid-11111111",
            entry_profile_uuid="prof-entry-1",
            entry_inbounds=inbounds,
            entry_panel_domain="e.example.com",
            entry_reality_domain="r.example.com",
            entry_name="e1",
            entry_country="RU",
            exit_node_uuid="exit-uuid-22222222",
            exit_name="nl-1",
            exit_country="NL",
            vless_route_id=1002,
            direct_entry=False,
            direct_exit=True,
            direct_entry_host_uuids=["dir-entry-1"],
            direct_exit_host_uuids=["dir-exit-1"],
        )
        # Re-test custom with direct_entry=True cleanly
        applied2 = cascade.apply_cascade_hosts_and_squad(
            panel,
            cascade_id="ru-de",
            entry_node_uuid="entry-uuid-11111111",
            entry_profile_uuid="prof-entry-1",
            entry_inbounds=inbounds,
            entry_panel_domain="e.example.com",
            entry_reality_domain="r.example.com",
            entry_name="e1",
            entry_country="RU",
            exit_node_uuid="exit-uuid-33333333",
            exit_name="de-1",
            exit_country="DE",
            vless_route_id=1006,
            direct_entry=True,
            direct_exit=False,
            direct_entry_host_uuids=["dir-entry-1"],
        )
        self.assertEqual(len(applied["managed_host_uuids"]), 5)
        self.assertEqual(panel.hosts[0]["internalSquads"]["squads"], ["sq-mvp", applied2["client_squad_uuid"]])

        cas_entry_record = _sample_cascade_entry("ru-de", vless_route_id=1006)
        cas_entry_record.update(applied2)
        mutable_state = {"cascadeRetiredRoutes": {}}
        cascade.remove_cascade_hosts_and_retire_route(panel, cas_entry_record, mutable_state)
        self.assertEqual(panel.hosts[0]["internalSquads"]["squads"], ["sq-mvp"])
        self.assertIn(1006, mutable_state["cascadeRetiredRoutes"]["entry-uuid-11111111"])
