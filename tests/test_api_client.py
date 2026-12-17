#!/usr/bin/env python3
import copy
import http.server
import io
import json
import os
import sqlite3
import stat
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
import sys
sys.path.insert(0, str(REPO_ROOT))
import modules.api_client as api_client
from modules.api_client import (
    GoWaveAPIError,
    GoWaveClient,
    GoWaveHostConflict,
    GoWaveNodeNameTaken,
    atomic_write_state,
    capture_domain_change_records,
    domain_change_identity,
    node_follows_domain_change,
    rename_host_domains,
    rename_profile_domains,
    restore_domain_change_records,
    rewrite_state_identity,
    save_credentials,
    rollback_provisioning,
    verify_domain_change,
    mihomo_x25519_enabled,
    parse_core_version,
    reality_fingerprint,
    read_admin_credentials,
    reapply_node_identity,
    resume_live_inventory,
    _extract_list,
    PROFILE_LABELS,
    country_flag,
    host_label,
    host_projection,
    ADS_BLOCK_DOMAIN_RULE,
    DEFAULT_GEODATA_CRON,
    DEFAULT_GEODATA_SOURCE,
    MANDATORY_BLOCK_IPS,
    MAX_SERVER_ROUTING_RULES,
    MAX_SERVER_ROUTING_RULES_FILE_BYTES,
    PINNED_GEODATA_RELEASE,
    SERVER_ROUTING_PRESETS,
    ServerRoutingStateError,
    ServerRoutingValidationError,
    apply_server_routing_to_config,
    build_direct_outbound,
    build_server_routing_state_entry,
    find_orphaned_server_routing_entries,
    get_node_server_routing,
    get_server_routing_map,
    load_server_routing_rules_file,
    normalize_server_routing_policy,
    profile_geodata_cron,
    profile_has_ads_block,
    profile_has_external_geodata_assets,
    remove_node_server_routing,
    resolve_node_profile_uuid,
    server_routing_ads_status,
    server_routing_is_active,
    server_routing_required_categories,
    set_node_server_routing,
    validate_custom_domain_rule,
    validate_custom_ip_rule,
    validate_server_routing_entry,
    validate_server_routing_preset,
)
from modules.recovery import sqlite_online_backup, write_journal_atomically


class MockGoWaveServer(http.server.BaseHTTPRequestHandler):
    registered_users = {}
    tokens = {}
    profiles = {}
    nodes = {}
    squads = {}
    hosts = {}
    users = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

        if self.path == "/api/auth/register":
            username = body["username"]
            self.registered_users[username] = body["password"]
            self.send_json(200, {"response": {"username": username}})
        elif self.path == "/api/auth/login":
            username = body["username"]
            if self.registered_users.get(username) == body["password"]:
                token = f"mock-token-for-{username}"
                self.send_json(200, {"response": {"accessToken": token}})
            else:
                self.send_json(401, {"error": "Invalid credentials"})
        elif self.path == "/api/config-profiles":
            uuid = f"profile-{len(self.profiles) + 1}"
            self.profiles[uuid] = body
            self.send_json(200, {"response": {"uuid": uuid, "name": body["name"]}})
        elif self.path == "/api/nodes":
            uuid = f"node-{len(self.nodes) + 1}"
            self.nodes[uuid] = body
            self.send_json(200, {"response": {"uuid": uuid, "name": body["name"]}})
        elif self.path == "/api/internal-squads":
            uuid = f"squad-{len(self.squads) + 1}"
            self.squads[uuid] = body
            self.send_json(200, {"response": {"uuid": uuid, "name": body["name"]}})
        elif self.path == "/api/hosts":
            uuid = f"host-{len(self.hosts) + 1}"
            self.hosts[uuid] = body
            self.send_json(200, {"response": {"uuid": uuid, "remark": body.get("remark")}})
        elif self.path == "/api/users":
            short_uuid = "suuid-12345"
            user_uuid = f"user-{len(self.users) + 1}"
            self.users[body["username"]] = {**body, "uuid": user_uuid, "shortUuid": short_uuid}
            self.send_json(200, {"response": {"uuid": user_uuid, "shortUuid": short_uuid, "username": body["username"]}})
        elif self.path == "/api/tokens":
            self.send_json(200, {"response": {"token": "gowave-scoped-api-token-xyz", "id": "token-1"}})
        else:
            self.send_json(404, {"error": "Not found"})

    def do_GET(self):
        if self.path.startswith("/api/users/by-username/"):
            username = self.path.rsplit("/", 1)[-1]
            user = self.users.get(username)
            if user is None:
                self.send_json(404, {"error": "User not found"})
            else:
                self.send_json(200, {"response": user})
            return
        if self.path == "/api/system/tools/x25519/generate":
            self.send_json(200, {"response": {"keypairs": [{"privateKey": "priv-key-base64", "publicKey": "pub-key-base64"}]}})
        elif self.path == "/api/config-profiles":
            self.send_json(200, {"response": {"configProfiles": [{"uuid": k, **v} for k, v in self.profiles.items()]}})
        elif self.path.startswith("/api/config-profiles/") and self.path.count("/") == 3:
            uuid = self.path.split("/")[3]
            profile = self.profiles.get(uuid)
            if profile is None:
                self.send_json(404, {"error": "Not found"})
            else:
                self.send_json(200, {"response": {"uuid": uuid, **profile}})
        elif self.path.startswith("/api/config-profiles/") and self.path.endswith("/computed-config"):
            uuid = self.path.split("/")[3]
            cfg_str = self.profiles.get(uuid, {}).get("config", "{}")
            self.send_json(200, {"response": {"uuid": uuid, "name": "profile", "config": cfg_str}})
        elif self.path.startswith("/api/config-profiles/") and self.path.endswith("/inbounds"):
            uuid = self.path.split("/")[3]
            cfg_raw = self.profiles.get(uuid, {}).get("config", "{}")
            cfg = json.loads(cfg_raw) if isinstance(cfg_raw, str) else cfg_raw
            cfg_inbs = cfg.get("inbounds", []) if isinstance(cfg, dict) else []
            if cfg_inbs:
                inbounds = [
                    {"uuid": f"inb-{uuid}-{i+1}", "tag": inb.get("tag", f"inb-{i+1}"), "port": inb.get("port", 8443), "protocol": inb.get("protocol", "vless")}
                    for i, inb in enumerate(cfg_inbs)
                ]
            else:
                inbounds = [
                    {"uuid": "inb-1", "tag": "vless-reality-local-node", "port": 8443, "protocol": "vless"},
                    {"uuid": "inb-2", "tag": "vless-vision-local-node", "port": 8444, "protocol": "vless"},
                    {"uuid": "inb-3", "tag": "vless-xhttp-local-node", "port": 10001, "protocol": "vless"},
                    {"uuid": "inb-4", "tag": "vless-ws-local-node", "port": 10002, "protocol": "vless"},
                    {"uuid": "inb-5", "tag": "trojan-grpc-local-node", "port": 10003, "protocol": "trojan"},
                ]
            self.send_json(200, {"response": inbounds})
        elif self.path == "/api/nodes":
            self.send_json(200, {"response": {"nodes": [{"uuid": k, **v} for k, v in self.nodes.items()]}})
        elif self.path == "/api/internal-squads":
            self.send_json(200, {"response": {"internalSquads": [{"uuid": k, **v} for k, v in self.squads.items()]}})
        elif self.path == "/api/hosts":
            self.send_json(200, {"response": {"hosts": [{"uuid": k, **v} for k, v in self.hosts.items()]}})
        elif self.path == "/api/tokens":
            self.send_json(200, {"response": {"tokens": []}})
        elif self.path == "/api/users":
            self.send_json(200, {"response": {"users": []}})
        elif self.path.startswith("/api/users/by-username/"):
            username = self.path.split("/")[-1]
            if username in self.users:
                self.send_json(200, {"response": self.users[username]})
            else:
                self.close_connection = True
                self.send_json(404, {"error": "User not found"})
        else:
            self.close_connection = True
            self.send_json(404, {"error": "Not found"})

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path.startswith("/api/hosts/") or self.path.startswith("/api/internal-squads/"):
            self.send_json(405, {"error": "Method Not Allowed"})
            return
        if self.path == "/api/internal-squads":
            s_uuid = body.get("uuid")
            if s_uuid and s_uuid in self.squads:
                self.squads[s_uuid].update(body)
        elif self.path == "/api/hosts":
            h_uuid = body.get("uuid")
            if h_uuid and h_uuid in self.hosts:
                self.hosts[h_uuid].update(body)
        elif self.path.startswith("/api/config-profiles/"):
            p_uuid = self.path.split("/")[-1]
            if p_uuid in self.profiles:
                self.profiles[p_uuid].update(body)
        elif self.path.startswith("/api/nodes/"):
            n_uuid = self.path.split("/")[-1]
            if n_uuid in self.nodes:
                self.nodes[n_uuid].update(body)
        elif self.path.startswith("/api/users/"):
            u_id = self.path.split("/")[-1]
            for user in self.users.values():
                if str(user.get("uuid")) == u_id:
                    user.update(body)
        self.send_json(200, {"response": {"status": "updated", **body}})

    def do_DELETE(self):
        if self.path.startswith("/api/tokens/"):
            token_id = self.path.split("/")[-1]
            self.send_json(200, {"response": {"status": "deleted", "id": token_id}})
        elif self.path.startswith("/api/users/"):
            uid = self.path.split("/")[-1]
            self.send_json(200, {"response": {"status": "deleted", "uuid": uid}})
        elif self.path.startswith("/api/hosts/"):
            hid = self.path.split("/")[-1]
            self.hosts.pop(hid, None)
            self.send_json(200, {"response": {"status": "deleted", "uuid": hid}})
        elif self.path.startswith("/api/internal-squads/"):
            sid = self.path.split("/")[-1]
            self.squads.pop(sid, None)
            self.send_json(200, {"response": {"status": "deleted", "uuid": sid}})
        elif self.path.startswith("/api/nodes/"):
            nid = self.path.split("/")[-1]
            self.nodes.pop(nid, None)
            self.send_json(200, {"response": {"status": "deleted", "uuid": nid}})
        elif self.path.startswith("/api/config-profiles/"):
            pid = self.path.split("/")[-1]
            self.profiles.pop(pid, None)
            self.send_json(200, {"response": {"status": "deleted", "uuid": pid}})
        else:
            self.send_json(404, {"error": "Not found"})

    def send_json(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))

    def log_message(self, format, *args):
        pass


class TestAPIClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), MockGoWaveServer)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.daemon = True
        cls.thread.start()
        cls.client = GoWaveClient(f"http://127.0.0.1:{cls.port}")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    #: The handler keeps its state on the class, so one test's registrations and
    #: tokens were visible to the next: the five tests that log in as `admin`
    #: passed only because `test_full_api_provisioning_flow` had registered that
    #: account earlier in the same run.
    ADMIN_USERNAME = "admin"
    ADMIN_PASSWORD = "admin-pass-12345"
    SHARED_STATE = (
        "registered_users", "tokens", "profiles", "nodes", "squads", "hosts", "users",
    )

    def setUp(self):
        for attribute in self.SHARED_STATE:
            setattr(MockGoWaveServer, attribute, {})
        MockGoWaveServer.registered_users[self.ADMIN_USERNAME] = self.ADMIN_PASSWORD

    def tearDown(self):
        for attribute in self.SHARED_STATE:
            setattr(MockGoWaveServer, attribute, {})

    def test_post_network_failure_is_not_retried(self):
        client = GoWaveClient("http://panel.example.test")
        with mock.patch(
            "modules.api_client.urllib.request.urlopen",
            side_effect=urllib.error.URLError("response connection lost"),
        ) as urlopen:
            with self.assertRaises(Exception):
                client.request("POST", "/api/nodes", {"name": "remote_node"})
        self.assertEqual(urlopen.call_count, 1)

    def test_post_401_reauthenticates_once_then_retries_request(self):
        client = GoWaveClient("http://panel.example.test")
        client.username = "admin"
        client.password = "secure-password"
        unauthorized = urllib.error.HTTPError(
            "http://panel.example.test/api/nodes", 401, "Unauthorized", {}, io.BytesIO(b'{"error":"unauthorized"}')
        )
        login_response = mock.MagicMock()
        login_response.__enter__.return_value = login_response
        login_response.read.return_value = b'{"response": {"accessToken": "fresh-token"}}'
        login_response.headers.get.return_value = "application/json"
        mutation_response = mock.MagicMock()
        mutation_response.__enter__.return_value = mutation_response
        mutation_response.read.return_value = b'{"created": true}'
        mutation_response.headers.get.return_value = "application/json"
        with mock.patch(
            "modules.api_client.urllib.request.urlopen",
            side_effect=[unauthorized, login_response, mutation_response],
        ) as urlopen:
            self.assertEqual(client.request("POST", "/api/nodes", {"name": "remote_node"}), {"created": True})
        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual(client.token, "fresh-token")

    def test_get_network_failure_is_retried(self):
        client = GoWaveClient("http://panel.example.test")
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b'{"ok": true}'
        response.headers.get.return_value = "application/json"
        with mock.patch(
            "modules.api_client.urllib.request.urlopen",
            side_effect=[urllib.error.URLError("temporary network failure"), response],
        ) as urlopen, mock.patch("modules.api_client.time.sleep"):
            self.assertEqual(client.request("GET", "/api/nodes"), {"ok": True})
        self.assertEqual(urlopen.call_count, 2)

    def test_recovery_journal_is_created_with_private_permissions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            journal_path = Path(tmpdir) / "journal.json"
            tmp_path = Path(f"{journal_path}.tmp")
            tmp_path.write_text("stale temporary data")
            tmp_path.chmod(0o644)
            write_journal_atomically(str(journal_path), {
                "transaction_id": "provision_private_journal",
                "op": "provision",
                "state": "PROVISION_PREPARED",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": {},
            })
            self.assertEqual(stat.S_IMODE(journal_path.stat().st_mode), 0o600)

    def test_recovery_journal_refuses_temporary_symlink(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            journal_path = Path(tmpdir) / "journal.json"
            target = Path(tmpdir) / "do-not-overwrite.txt"
            tmp_path = Path(f"{journal_path}.tmp")
            target.write_text("sentinel")
            tmp_path.symlink_to(target)
            with self.assertRaises(OSError):
                write_journal_atomically(str(journal_path), {
                    "transaction_id": "provision_symlink_journal",
                    "op": "provision",
                    "state": "PROVISION_PREPARED",
                    "timestamp": "2026-11-08T00:00:00Z",
                    "entities": {},
                })
            self.assertEqual(target.read_text(), "sentinel")
            self.assertTrue(tmp_path.is_symlink())

    def test_save_credentials(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            creds_file = Path(tmpdir) / "gowave-credentials.txt"
            login_url = "https://panel.example.com/" + "c" * 32 + "/"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com",
                             "token-xyz", str(creds_file), login_url=login_url)
            self.assertTrue(creds_file.exists())
            mode = oct(creds_file.stat().st_mode & 0o777)
            self.assertEqual(mode, "0o600")
            content = creds_file.read_text()
            self.assertIn("ADMIN_USERNAME=admin", content)
            self.assertIn("ADMIN_PASSWORD=securepass1234567890", content)
            self.assertIn("SCOPED_API_TOKEN=token-xyz", content)
            self.assertIn(f"PANEL_LOGIN_URL={login_url}", content)
            self.assertIn("PANEL_URL=https://panel.example.com\n", content)

    def test_save_credentials_refuses_temporary_symlink(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            creds_file = Path(tmpdir) / "credentials.txt"
            target = Path(tmpdir) / "do-not-overwrite.txt"
            tmp_path = Path(f"{creds_file}.tmp")
            target.write_text("sentinel")
            tmp_path.symlink_to(target)
            with self.assertRaises(OSError):
                save_credentials("admin", "secret-password", "https://panel.example.com", creds_path=str(creds_file))
            self.assertEqual(target.read_text(), "sentinel")
            self.assertTrue(tmp_path.is_symlink())

    def test_root_sqlite_backup_uses_argv_and_unique_staging_path(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_file = root / "source ' database.sqlite"
            backup_file = root / "backup ' destination.sqlite"
            connection = sqlite3.connect(db_file)
            try:
                connection.execute("CREATE TABLE sample (value TEXT)")
                connection.execute("INSERT INTO sample VALUES ('backup-ok')")
                connection.commit()
            finally:
                connection.close()

            calls = []

            def fake_run(args, **kwargs):
                # The preflight check now runs under the service account too and
                # reads its own stderr, so the fake has to answer the whole
                # call rather than the two keywords this test used to expect.
                calls.append(args)
                # The preflight call carries the database alone and answers its
                # own integrity check; the backup call carries a destination as
                # well, and that is the one the copy has to happen in.
                if args[0] == "runuser" and len(args) == 8:
                    return mock.Mock(returncode=0, stdout="ok", stderr="")
                if args[0] == "runuser" and len(args) >= 9:
                    self.assertNotIn("bash", args)
                    self.assertEqual(args[4:6], ["python3", "-c"])
                    source = sqlite3.connect(args[-2])
                    destination = sqlite3.connect(args[-1])
                    try:
                        source.backup(destination)
                    finally:
                        destination.close()
                        source.close()
                return mock.Mock(returncode=0, stdout="ok", stderr="")

            with mock.patch("modules.recovery.os.geteuid", return_value=0), \
                 mock.patch("modules.recovery._service_user_exists", return_value=True), \
                 mock.patch("modules.recovery.subprocess.run", side_effect=fake_run):
                self.assertTrue(sqlite_online_backup(str(db_file), str(backup_file)))

            self.assertTrue(any(call[0] == "chown" for call in calls))
            self.assertTrue(any(call[0] == "runuser" for call in calls))
            check = sqlite3.connect(backup_file)
            try:
                self.assertEqual(check.execute("SELECT value FROM sample").fetchone(), ("backup-ok",))
            finally:
                check.close()
            self.assertEqual(list(root.glob(".backup-*.db")), [])

    def test_atomic_write_state(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir) / "state.json"
            data = {"installationMode": "all-in-one", "domain": "vpn.example.com"}
            atomic_write_state(data, str(state_file))
            self.assertTrue(state_file.exists())
            loaded = json.loads(state_file.read_text())
            self.assertEqual(loaded["schemaVersion"], 2)
            self.assertEqual(loaded["installationMode"], "all-in-one")

    def test_atomic_state_file_uses_private_permissions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir) / "state.json"
            tmp_path = Path(f"{state_file}.tmp")
            tmp_path.write_text("stale temporary data")
            tmp_path.chmod(0o644)
            atomic_write_state({"nodes": []}, str(state_file))
            self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

    def test_atomic_state_writer_refuses_temporary_symlink(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir) / "state.json"
            target = Path(tmpdir) / "do-not-overwrite.txt"
            tmp_path = Path(f"{state_file}.tmp")
            target.write_text("sentinel")
            tmp_path.symlink_to(target)
            with self.assertRaises(OSError):
                atomic_write_state({"nodes": []}, str(state_file))
            self.assertEqual(target.read_text(), "sentinel")
            self.assertTrue(tmp_path.is_symlink())

    def test_compile_config_profile(self):
        # Case 1: Default mode without vision_domain (4 inbounds)
        profile_json = self.client.compile_config_profile("local-node", "reality.example.com", "private-key-123")
        parsed = json.loads(profile_json)
        inbounds = parsed["inbounds"]
        self.assertEqual(len(inbounds), 4)

        # Check unique node-scoped tags
        tags = [inb["tag"] for inb in inbounds]
        self.assertIn("vless-reality-local-node", tags)
        self.assertNotIn("vless-vision-local-node", tags)
        self.assertIn("vless-xhttp-local-node", tags)
        self.assertIn("vless-ws-local-node", tags)
        self.assertIn("trojan-grpc-local-node", tags)

        # Check acceptProxyProtocol is ONLY on REALITY 8443
        for inb in inbounds:
            if inb["port"] == 8443:
                self.assertTrue(inb["streamSettings"]["tcpSettings"]["acceptProxyProtocol"])
            else:
                self.assertNotIn("acceptProxyProtocol", inb["streamSettings"])

        # Check SSRF blocking in routing rules
        rules = parsed["routing"]["rules"]
        blocked_ips = rules[0]["ip"]
        self.assertIn("127.0.0.0/8", blocked_ips)
        self.assertIn("169.254.0.0/16", blocked_ips)

        # Case 2: Optional mode with vision_domain (5 inbounds)
        profile_json5 = self.client.compile_config_profile(
            "local-node", "reality.example.com", "private-key-123", vision_domain="vision.example.com"
        )
        parsed5 = json.loads(profile_json5)
        inbounds5 = parsed5["inbounds"]
        self.assertEqual(len(inbounds5), 5)
        tags5 = [inb["tag"] for inb in inbounds5]
        self.assertIn("vless-vision-local-node", tags5)
        for inb in inbounds5:
            if inb["port"] in (8443, 8444):
                self.assertTrue(inb["streamSettings"]["tcpSettings"]["acceptProxyProtocol"])

    def test_full_api_provisioning_flow(self):
        # 1. Admin registration and login
        reg = self.client.register_initial_admin("admin", "admin-pass-12345")
        self.assertIsNotNone(reg)
        token = self.client.login("admin", "admin-pass-12345")
        self.assertEqual(token, "mock-token-for-admin")

        # 2. x25519 generation
        x25519 = self.client.generate_x25519()
        self.assertEqual(x25519["privateKey"], "priv-key-base64")

        # 3. Provision Config Profile (Default: 4 inbounds)
        raw_cfg = self.client.compile_config_profile("local-node", "cdn.example.com", x25519["privateKey"])
        profile_info = self.client.provision_config_profile("GoWave Node local-node Profile", raw_cfg)
        prof_uuid = profile_info["profile_uuid"]
        inbounds = profile_info["inbounds"]
        self.assertEqual(len(inbounds), 4)

        # 4. Associate Node
        inb_uuids = [inb["uuid"] for inb in inbounds]
        node_uuid = self.client.associate_node("local-node", "127.0.0.1", 3002, prof_uuid, inb_uuids)
        self.assertIsNotNone(node_uuid)

        # 5. Provision Squad
        squad_uuid = self.client.provision_internal_squad("Default MVP Squad", inb_uuids)
        self.assertIsNotNone(squad_uuid)

        # 6. Provision Hosts (Default: 4 hosts)
        hosts = self.client.provision_hosts(prof_uuid, inbounds, node_uuid, squad_uuid, "vpn.example.com", "cdn.example.com")
        self.assertEqual(len(hosts), 4)

        # All transports use the modern Firefox uTLS preset
        fps = {h.get("remark"): h.get("fingerprint") for h in MockGoWaveServer.hosts.values()}
        for remark, fp in fps.items():
            self.assertEqual(fp, "firefox")

        # 7. Provision User
        short_uuid = self.client.provision_user("default-user", squad_uuid)
        self.assertEqual(short_uuid, "suuid-12345")

        # 8. Issue API Token
        token_info = self.client.issue_api_token()
        self.assertEqual(token_info["token"], "gowave-scoped-api-token-xyz")

    def test_optional_vision_provisioning_flow(self):
        """When panel_domain and vision_domain are provided, 6 inbounds (including Hysteria2 and Vision) are provisioned."""
        self.client.login("admin", "admin-pass-12345")
        x25519 = self.client.generate_x25519()

        raw_cfg = self.client.compile_config_profile(
            "vision-node", "cdn.example.com", x25519["privateKey"],
            vision_domain="vision.example.com", panel_domain="panel.example.com",
        )
        profile_info = self.client.provision_config_profile("GoWave Vision Profile", raw_cfg)
        prof_uuid = profile_info["profile_uuid"]
        inbounds = profile_info["inbounds"]
        self.assertEqual(len(inbounds), 6)
        tags = [inb["tag"] for inb in inbounds]
        self.assertIn("hysteria2-vision-node", tags)
        self.assertIn("vless-vision-vision-node", tags)

        inb_uuids = [inb["uuid"] for inb in inbounds]
        node_uuid = self.client.associate_node("vision-node", "127.0.0.1", 3002, prof_uuid, inb_uuids)
        squad_uuid = self.client.provision_internal_squad("Vision Squad", inb_uuids)

        hosts = self.client.provision_hosts(
            prof_uuid, inbounds, node_uuid, squad_uuid, "vpn.example.com", "cdn.example.com",
            node_name="vision-node", vision_domain="vision.example.com"
        )
        self.assertEqual(len(hosts), 6)
        remarks = {MockGoWaveServer.hosts[h].get("remark") for h in hosts}
        self.assertIn(host_label("vless-vision", "vision-node"), remarks)
        self.assertIn(host_label("hysteria2", "vision-node"), remarks)
        self.assertEqual(remarks, {host_label(key, "vision-node") for key in PROFILE_LABELS})
        fps = {MockGoWaveServer.hosts[h].get("remark"): MockGoWaveServer.hosts[h].get("fingerprint") for h in hosts}
        for remark, fp in fps.items():
            if remark == host_label("hysteria2", "vision-node"):
                self.assertIsNone(fp)
            else:
                self.assertEqual(fp, "firefox")

    def test_provision_hosts_idempotent_patch(self):
        """Re-provisioning existing hosts must execute PATCH /api/hosts with uuid in body without 405 error."""
        self.client.login("admin", "admin-pass-12345")
        x25519 = self.client.generate_x25519()
        raw_cfg = self.client.compile_config_profile("patch-test-node", "cdn.example.com", x25519["privateKey"])
        prof_info = self.client.provision_config_profile("GoWave Node patch-test Profile", raw_cfg)
        prof_uuid = prof_info["profile_uuid"]
        inbounds = prof_info["inbounds"]

        # Initial creation (POST /api/hosts)
        hosts1 = self.client.provision_hosts(prof_uuid, inbounds, "node-patch-test", "squad-patch-test", "vpn.example.com", "cdn.example.com", "patch-test-node")
        self.assertEqual(len(hosts1), 4)

        # Re-provisioning with same remark (triggers PATCH /api/hosts with uuid in body)
        hosts2 = self.client.provision_hosts(prof_uuid, inbounds, "node-patch-test", "squad-patch-test", "vpn.example.com", "cdn.example.com", "patch-test-node")
        self.assertEqual(hosts1, hosts2)

    def test_unchanged_profile_is_not_written_again(self):
        # The Panel restarts every node that uses a profile whenever the profile
        # is written, so a repeated install must not re-send an identical one.
        config = json.dumps({"inbounds": [{"tag": "a", "protocol": "vless", "port": 443}]})
        stored = json.dumps(json.loads(config), sort_keys=True, separators=(",", ":"))
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint))
            if endpoint == "/api/config-profiles":
                return {"response": {"configProfiles": [{"uuid": "profile-1", "name": "P", "config": stored}]}}
            if endpoint == "/api/config-profiles/profile-1/computed-config":
                return {"response": {"config": config}}
            if endpoint == "/api/config-profiles/profile-1/inbounds":
                return {"response": {"inbounds": [{"uuid": "inbound-1"}]}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        result = client.provision_config_profile("P", config)
        self.assertEqual(result["profile_uuid"], "profile-1")
        self.assertEqual([c for c in calls if c[0] in ("PATCH", "POST")], [])
        self.assertEqual(client.transaction_entities, [])

    def test_changed_profile_is_written_and_rolled_back(self):
        stored = json.dumps({"inbounds": [{"tag": "a", "protocol": "vless", "port": 443}]})
        changed = json.dumps({"inbounds": [{"tag": "a", "protocol": "vless", "port": 8443}]})
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint))
            if endpoint == "/api/config-profiles":
                return {"response": {"configProfiles": [{"uuid": "profile-1", "name": "P", "config": stored}]}}
            if endpoint == "/api/config-profiles/profile-1/computed-config":
                return {"response": {"config": changed}}
            if endpoint == "/api/config-profiles/profile-1/inbounds":
                return {"response": {"inbounds": [{"uuid": "inbound-1"}]}}
            if method == "PATCH":
                return {"response": {}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        client.provision_config_profile("P", changed)
        self.assertIn(("PATCH", "/api/config-profiles/profile-1"), calls)
        self.assertEqual(client.transaction_entities[0]["type"], "profile")
        self.assertEqual(client.transaction_entities[0]["before"]["config"], stored)

    def test_unchanged_node_is_not_written_again(self):
        # Writing a node's configuration starts Xray on it, so an install that
        # finds the node unchanged must leave the running data plane alone.
        node = {
            "uuid": "node-1",
            "name": "local-node",
            "address": "127.0.0.1",
            "port": 3002,
            "configProfile": {
                "activeConfigProfileUuid": "profile-1",
                "activeInbounds": [{"uuid": "inbound-1"}],
            },
        }
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint))
            if endpoint == "/api/nodes":
                return {"response": {"nodes": [node]}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        node_uuid = client.associate_node(
            "local-node", "127.0.0.1", 3002, "profile-1", ["inbound-1"],
        )
        self.assertEqual(node_uuid, "node-1")
        self.assertEqual([c for c in calls if c[0] != "GET"], [])
        self.assertEqual(client.transaction_entities, [])

    def test_node_change_is_written(self):
        node = {
            "uuid": "node-1",
            "name": "local-node",
            "address": "127.0.0.1",
            "port": 3002,
            "configProfile": {
                "activeConfigProfileUuid": "profile-1",
                "activeInbounds": [{"uuid": "inbound-1"}],
            },
        }
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint))
            if endpoint == "/api/nodes":
                return {"response": {"nodes": [node]}}
            if method == "PATCH":
                return {"response": {}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        node_uuid = client.associate_node(
            "local-node", "127.0.0.1", 3002, "profile-2", ["inbound-1"],
        )
        self.assertEqual(node_uuid, "node-1")
        self.assertIn(("PATCH", "/api/nodes/node-1"), calls)
        self.assertEqual(client.transaction_entities[0]["before"]["configProfile"], node["configProfile"])

    def test_a_name_held_by_another_address_is_refused_without_a_patch(self):
        # The Panel is the authority on names. Updating the node it lists under
        # this name would rewrite that server's address and move another
        # deployment's traffic endpoint, so the registration refuses instead.
        node = {
            "uuid": "node-other",
            "name": "ams-01",
            "address": "10.9.9.9",
            "port": 3002,
            "configProfile": {
                "activeConfigProfileUuid": "profile-other",
                "activeInbounds": [{"uuid": "inbound-other"}],
            },
        }
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint))
            if endpoint == "/api/nodes":
                return {"response": {"nodes": [node]}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        with self.assertRaises(GoWaveNodeNameTaken) as raised:
            client.associate_node("ams-01", "10.1.2.3", 3002, "profile-new", ["inbound-new"])
        self.assertIn("10.9.9.9:3002", str(raised.exception))
        self.assertIn("not 10.1.2.3:3002", str(raised.exception))
        self.assertEqual([c for c in calls if c[0] != "GET"], [], "a foreign node was written")
        self.assertEqual(client.transaction_entities, [], "a refused adoption was journalled as an update")

    def test_the_same_address_and_port_is_the_node_being_reinstalled(self):
        # A repeated install of one server meets its own name; that is the
        # identity to reconcile, not a collision.
        node = {
            "uuid": "node-1",
            "name": "ams-01",
            "address": "10.1.2.3",
            "port": 3002,
            "configProfile": {
                "activeConfigProfileUuid": "profile-1",
                "activeInbounds": [{"uuid": "inbound-1"}],
            },
        }
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint))
            if endpoint == "/api/nodes":
                return {"response": {"nodes": [node]}}
            if method == "PATCH":
                return {"response": {}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        node_uuid = client.associate_node("ams-01", "10.1.2.3", 3002, "profile-2", ["inbound-1"])
        self.assertEqual(node_uuid, "node-1")
        self.assertIn(("PATCH", "/api/nodes/node-1"), calls)

    def test_an_explicit_uuid_retries_the_node_without_looking_it_up_by_name(self):
        node = {
            "uuid": "node-1",
            "name": "renamed-on-the-panel",
            "address": "10.1.2.3",
            "port": 3002,
            "configProfile": {
                "activeConfigProfileUuid": "profile-1",
                "activeInbounds": [{"uuid": "inbound-1"}],
            },
        }
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint))
            if endpoint == "/api/nodes":
                return {"response": {"nodes": [node]}}
            if method == "PATCH":
                return {"response": {}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        node_uuid = client.associate_node(
            "ams-01", "10.1.2.3", 3002, "profile-2", ["inbound-1"], existing_node_uuid="node-1",
        )
        self.assertEqual(node_uuid, "node-1")
        self.assertIn(("PATCH", "/api/nodes/node-1"), calls)

    def test_list_nodes_reads_the_panels_inventory(self):
        client = GoWaveClient("http://panel.example.test")
        nodes = [{"uuid": "node-1", "name": "ams-01", "address": "10.1.2.3"}]

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            self.assertEqual((method, endpoint), ("GET", "/api/nodes"))
            return {"response": {"nodes": nodes}}

        client.request = fake_request
        self.assertEqual(client.list_nodes(), nodes)

    def test_parse_core_version(self):
        self.assertEqual(parse_core_version("v26.11.9"), (26, 11, 9))
        self.assertEqual(parse_core_version("26.9.9"), (26, 9, 9))
        self.assertEqual(parse_core_version("1.260327.1"), (1, 260327, 1))
        self.assertEqual(parse_core_version(""), ())
        self.assertEqual(parse_core_version(None), ())

    def test_mihomo_x25519_defaults_enabled_without_pin(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GOWAVE_MIHOMO_X25519", None)
            os.environ.pop("XRAY_SERVER_VERSION", None)
            self.assertTrue(mihomo_x25519_enabled())

    def test_mihomo_x25519_requires_hybrid_capable_server_core(self):
        # REALITY servers older than 26.9.9 accept classic X25519 key shares only.
        with patch.dict(os.environ, {"XRAY_SERVER_VERSION": "26.9.8"}, clear=False):
            os.environ.pop("GOWAVE_MIHOMO_X25519", None)
            self.assertFalse(mihomo_x25519_enabled())
        with patch.dict(os.environ, {"XRAY_SERVER_VERSION": "v26.9.9"}, clear=False):
            self.assertTrue(mihomo_x25519_enabled())
        with patch.dict(os.environ, {"XRAY_SERVER_VERSION": "26.11.9"}, clear=False):
            self.assertTrue(mihomo_x25519_enabled())

    def test_mihomo_x25519_explicit_override_wins(self):
        with patch.dict(os.environ, {"XRAY_SERVER_VERSION": "26.9.8", "GOWAVE_MIHOMO_X25519": "1"}, clear=False):
            self.assertTrue(mihomo_x25519_enabled())
        with patch.dict(os.environ, {"XRAY_SERVER_VERSION": "26.11.9", "GOWAVE_MIHOMO_X25519": "0"}, clear=False):
            self.assertFalse(mihomo_x25519_enabled())

    def test_reality_fingerprint_defaults_to_firefox(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GOWAVE_REALITY_FINGERPRINT", None)
            self.assertEqual(reality_fingerprint(), "firefox")

    def test_reality_fingerprint_env_override_is_normalized(self):
        with patch.dict(os.environ, {"GOWAVE_REALITY_FINGERPRINT": "Firefox"}, clear=False):
            self.assertEqual(reality_fingerprint(), "firefox")

    def test_reality_fingerprint_rejects_unknown_preset(self):
        with patch.dict(os.environ, {"GOWAVE_REALITY_FINGERPRINT": "opera"}, clear=False):
            with self.assertRaises(ValueError):
                reality_fingerprint()

    def test_reality_host_advertises_mihomo_x25519_hybrid(self):
        """REALITY hosts must carry mihomoX25519 so Mihomo sends an X25519MLKEM768 key share."""
        self.client.login("admin", "admin-pass-12345")
        x25519 = self.client.generate_x25519()
        raw_cfg = self.client.compile_config_profile("hybrid-node", "cdn.example.com", x25519["privateKey"])
        prof_info = self.client.provision_config_profile("GoWave Node hybrid Profile", raw_cfg)
        prof_uuid = prof_info["profile_uuid"]
        inbounds = prof_info["inbounds"]

        hosts = self.client.provision_hosts(
            prof_uuid, inbounds, "node-hybrid", "squad-hybrid",
            "vpn.example.com", "cdn.example.com", "hybrid-node"
        )

        remarks = {MockGoWaveServer.hosts[uuid].get("remark"): uuid for uuid in hosts}
        reality_label = host_label("vless-reality", "hybrid-node")
        reality_uuid = remarks[reality_label]
        self.assertIs(MockGoWaveServer.hosts[reality_uuid].get("mihomoX25519"), True)
        for remark, uuid in remarks.items():
            if remark != reality_label:
                self.assertNotIn("mihomoX25519", MockGoWaveServer.hosts[uuid], remark)

        # Re-provisioning keeps the flag and records it in the rollback snapshot.
        self.client.transaction_entities.clear()
        rehosts = self.client.provision_hosts(
            prof_uuid, inbounds, "node-hybrid", "squad-hybrid",
            "vpn.example.com", "cdn.example.com", "hybrid-node"
        )
        self.assertEqual(hosts, rehosts)
        reality_snapshot = next(
            entry for entry in self.client.transaction_entities
            if entry["type"] == "host" and entry["uuid"] == reality_uuid and entry["action"] == "updated"
        )
        self.assertIn("mihomoX25519", reality_snapshot["before"])

    def test_reality_host_omits_hybrid_flag_for_legacy_core(self):
        self.client.login("admin", "admin-pass-12345")
        x25519 = self.client.generate_x25519()
        raw_cfg = self.client.compile_config_profile("legacy-node", "cdn.example.com", x25519["privateKey"])
        prof_info = self.client.provision_config_profile("GoWave Node legacy Profile", raw_cfg)
        with patch.dict(os.environ, {"XRAY_SERVER_VERSION": "26.9.8"}, clear=False):
            os.environ.pop("GOWAVE_MIHOMO_X25519", None)
            hosts = self.client.provision_hosts(
                prof_info["profile_uuid"], prof_info["inbounds"], "node-legacy", "squad-legacy",
                "vpn.example.com", "cdn.example.com", "legacy-node"
            )
        remarks = {MockGoWaveServer.hosts[uuid].get("remark"): uuid for uuid in hosts}
        reality_uuid = remarks[host_label("vless-reality", "legacy-node")]
        self.assertIs(MockGoWaveServer.hosts[reality_uuid].get("mihomoX25519"), False)

    def test_panel_discovers_local_and_remote_nodes(self):
        """Test that Panel registers and discovers both local node and remote node via GET /api/nodes."""
        # 1. Login
        self.client.login("admin", "admin-pass-12345")

        # 2. Step A: Provision Local Node (local-node)
        x25519_local = self.client.generate_x25519()
        raw_local = self.client.compile_config_profile(
            "local-node", "reality.example.com", x25519_local["privateKey"],
            panel_domain="panel.example.com",
        )
        local_prof = self.client.provision_config_profile("GoWave Node local-node Profile", raw_local)
        local_prof_uuid = local_prof["profile_uuid"]
        local_inbounds = local_prof["inbounds"]
        self.assertEqual(len(local_inbounds), 5)
        local_inb_uuids = [inb["uuid"] for inb in local_inbounds]

        local_node_uuid = self.client.associate_node("local-node", "127.0.0.1", 3002, local_prof_uuid, local_inb_uuids)
        self.assertIsNotNone(local_node_uuid)

        squad_uuid = self.client.provision_internal_squad("Default MVP Squad", local_inb_uuids)
        local_hosts = self.client.provision_hosts(local_prof_uuid, local_inbounds, local_node_uuid, squad_uuid, "vpn.example.com", "reality.example.com", "local-node")
        self.assertEqual(len(local_hosts), 5)

        # 3. Step B: Provision Node (remote_node-1) on separate address
        x25519_remote_node = self.client.generate_x25519()
        raw_remote_node = self.client.compile_config_profile(
            "remote_node-1", "remote_node-reality.example.com", x25519_remote_node["privateKey"],
            panel_domain="node.example.com",
        )
        remote_node_prof = self.client.provision_config_profile("GoWave Node remote_node-1 Profile", raw_remote_node)
        remote_node_prof_uuid = remote_node_prof["profile_uuid"]
        remote_node_inbounds = remote_node_prof["inbounds"]
        remote_node_inb_uuids = [inb["uuid"] for inb in remote_node_inbounds]

        remote_node_uuid = self.client.associate_node("remote_node-1", "10.89.0.20", 3002, remote_node_prof_uuid, remote_node_inb_uuids)
        self.assertIsNotNone(remote_node_uuid)
        self.assertNotEqual(local_node_uuid, remote_node_uuid)

        # Link remote_node inbounds to squad
        updated_squad_uuid = self.client.provision_internal_squad("Default MVP Squad", remote_node_inb_uuids)
        self.assertEqual(squad_uuid, updated_squad_uuid)

        remote_node_hosts = self.client.provision_hosts(remote_node_prof_uuid, remote_node_inbounds, remote_node_uuid, squad_uuid, "node.example.com", "remote_node-reality.example.com", "remote_node-1")
        self.assertEqual(len(remote_node_hosts), 5)

        # 4. Step C: Query GoWave Panel API GET /api/nodes and assert panel sees BOTH nodes
        nodes_res = self.client.request("GET", "/api/nodes")
        nodes_list = _extract_list(nodes_res, "nodes")
        self.assertGreaterEqual(len(nodes_list), 2)

        nodes_by_name = {n["name"]: n for n in nodes_list}
        self.assertIn("local-node", nodes_by_name)
        self.assertIn("remote_node-1", nodes_by_name)

        # Verify local node contracts
        node_local = nodes_by_name["local-node"]
        self.assertEqual(node_local["address"], "127.0.0.1")
        self.assertEqual(node_local["port"], 3002)
        self.assertEqual(node_local["configProfile"]["activeConfigProfileUuid"], local_prof_uuid)
        self.assertEqual(set(node_local["configProfile"]["activeInbounds"]), set(local_inb_uuids))

        # Verify remote node contracts
        node_remote_node = nodes_by_name["remote_node-1"]
        self.assertEqual(node_remote_node["address"], "10.89.0.20")
        self.assertEqual(node_remote_node["port"], 3002)
        self.assertEqual(node_remote_node["configProfile"]["activeConfigProfileUuid"], remote_node_prof_uuid)
        self.assertEqual(set(node_remote_node["configProfile"]["activeInbounds"]), set(remote_node_inb_uuids))

        # Verify Internal Squad contains inbounds from BOTH nodes
        squads_res = self.client.request("GET", "/api/internal-squads")
        squads_list = _extract_list(squads_res, "internalSquads")
        mvp_squad = next(s for s in squads_list if s.get("name") == "Default MVP Squad")
        squad_inbs = set(mvp_squad.get("inbounds", []))
        self.assertTrue(set(local_inb_uuids).issubset(squad_inbs))
        self.assertTrue(set(remote_node_inb_uuids).issubset(squad_inbs))

        # Verify Host entities in GET /api/hosts include both nodes
        hosts_res = self.client.request("GET", "/api/hosts")
        hosts_list = _extract_list(hosts_res, "hosts")
        # Vision is not enabled in either profile here, so the projection holds four.
        transported = [key for key in PROFILE_LABELS if key != "vless-vision"]
        local_host_remarks = {host_label(key, "local-node") for key in transported}
        remote_node_host_remarks = {host_label(key, "remote_node-1") for key in transported}
        all_remarks = {h.get("remark") for h in hosts_list}
        self.assertTrue(local_host_remarks.issubset(all_remarks))
        self.assertTrue(remote_node_host_remarks.issubset(all_remarks))

    def test_rollback_provisioning_flow(self):
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            cfile = Path(tmpdir) / "credentials.txt"

            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))

            # Simulate uncommitted initial provisioning
            jdata = {
                "transaction_id": "provision_12345",
                "op": "provision",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [
                    {"type": "token", "uuid": "token-1", "action": "created"},
                    {"type": "user", "uuid": "user-uuid-1", "action": "created"},
                    {"type": "host", "uuid": "host-1", "action": "created"},
                    {"type": "host", "uuid": "host-2", "action": "created"},
                    {"type": "squad", "uuid": "squad-1", "action": "created"},
                    {"type": "node", "uuid": "node-1", "action": "created"},
                    {"type": "profile", "uuid": "prof-1", "action": "created"},
                ]
            }
            jfile.write_text(json.dumps(jdata))
            sfile.write_text(json.dumps({"schemaVersion": 2, "squadUuid": "squad-1"}))

            res = rollback_provisioning(str(jfile), str(sfile), str(cfile), base_url=f"http://127.0.0.1:{self.port}")
            self.assertTrue(res)

            # Check journal state transitioned to PROVISION_ROLLED_BACK
            updated_jdata = json.loads(jfile.read_text())
            self.assertEqual(updated_jdata["state"], "PROVISION_ROLLED_BACK")

    def test_rollback_rejects_dangling_symlink_recovery_journal(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            jfile.symlink_to(Path(tmpdir) / "missing-target.json")
            stderr = io.StringIO()

            with mock.patch("sys.stderr", stderr):
                result = rollback_provisioning(
                    str(jfile),
                    str(Path(tmpdir) / "state.json"),
                    str(Path(tmpdir) / "missing-credentials.txt"),
                )

            self.assertFalse(result)
            self.assertIn("OSError", stderr.getvalue())
            self.assertTrue(jfile.is_symlink())

    def test_rollback_rejects_non_regular_recovery_journal(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.fifo"
            os.mkfifo(jfile)
            stderr = io.StringIO()

            with mock.patch("sys.stderr", stderr):
                result = rollback_provisioning(
                    str(jfile),
                    str(Path(tmpdir) / "state.json"),
                    str(Path(tmpdir) / "missing-credentials.txt"),
                )

            self.assertFalse(result)
            self.assertIn("OSError", stderr.getvalue())
            self.assertTrue(jfile.exists())

    def test_rollback_journal_parse_error_does_not_echo_file_contents(self):
        marker = "sensitive-journal-content-marker"
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            jfile.write_text(marker + " { invalid json")
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr):
                result = rollback_provisioning(
                    str(jfile), str(Path(tmpdir) / "state.json"),
                    str(Path(tmpdir) / "missing-credentials.txt"),
                )
            self.assertFalse(result)
            self.assertNotIn(marker, stderr.getvalue())
            self.assertIn("JSONDecodeError", stderr.getvalue())

    def test_rollback_journal_validation_error_does_not_echo_field_values(self):
        marker = "sensitive-transaction-marker"
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            jfile.write_text(json.dumps({
                "transaction_id": marker,
                "op": "invalid-operation",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [],
            }))
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr):
                result = rollback_provisioning(
                    str(jfile), str(Path(tmpdir) / "state.json"),
                    str(Path(tmpdir) / "missing-credentials.txt"),
                )
            self.assertFalse(result)
            self.assertNotIn(marker, stderr.getvalue())
            self.assertIn("JournalValidationError", stderr.getvalue())

    def test_rollback_journal_does_not_persist_api_response_secrets(self):
        marker = "private-key-secret-marker"
        class FailingRollbackClient:
            def __init__(self, base_url):
                pass

            def login(self, username, password):
                return "mock-token"

            def delete_node(self, uuid):
                raise GoWaveAPIError(
                    f"API rejected request and echoed {marker}",
                    status_code=500,
                    response_body=f'{{"error":"{marker}"}}',
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            cfile = Path(tmpdir) / "credentials.txt"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com", creds_path=str(cfile))
            jfile.write_text(json.dumps({
                "transaction_id": "provision_redaction",
                "op": "provision",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [{"type": "node", "uuid": "node-1", "action": "created"}],
            }))

            with mock.patch("modules.api_client.GoWaveClient", FailingRollbackClient):
                result = rollback_provisioning(
                    str(jfile), str(Path(tmpdir) / "state.json"), str(cfile)
                )

            self.assertFalse(result)
            journal_text = jfile.read_text()
            self.assertNotIn(marker, journal_text)
            journal = json.loads(journal_text)
            self.assertIn("GoWaveAPIError", journal["rollback_errors"][0])
            self.assertIn("HTTP 500", journal["rollback_errors"][0])

    def test_post_persists_transaction_checkpoint_before_network_mutation(self):
        client = GoWaveClient("http://panel.example.test")
        callback = mock.Mock()
        client.transaction_callback = callback
        response = mock.MagicMock()
        response.read.return_value = b'{"ok":true}'
        response.headers.get.return_value = "application/json"
        opener = mock.MagicMock()
        opener.__enter__.return_value = response

        with mock.patch("modules.api_client.urllib.request.urlopen", return_value=opener) as urlopen:
            result = client.request("POST", "/api/nodes", {"name": "remote_node-1"})

        self.assertEqual(result, {"ok": True})
        callback.assert_called_once_with([])
        urlopen.assert_called_once()

    def test_post_aborts_before_network_when_transaction_checkpoint_fails(self):
        client = GoWaveClient("http://panel.example.test")
        client.transaction_callback = mock.Mock(side_effect=OSError("journal unavailable"))
        with mock.patch("modules.api_client.urllib.request.urlopen") as urlopen:
            with self.assertRaisesRegex(OSError, "journal unavailable"):
                client.request("POST", "/api/nodes", {"name": "remote_node-1"})
        urlopen.assert_not_called()

    def test_pending_create_is_journaled_before_api_post(self):
        """A crash after POST must leave a durable pending-create marker, not an empty ledger."""
        client = GoWaveClient(f"http://127.0.0.1:{self.port}")
        persisted = []
        client.transaction_callback = lambda entities: persisted.append(json.loads(json.dumps(entities)))

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            if method == "GET" and endpoint == "/api/nodes":
                return {"response": []}
            if method == "POST" and endpoint == "/api/nodes":
                self.assertEqual(persisted[-1], [{"type": "node", "action": "pending_create"}])
                return {"response": {"uuid": "node-pending-1"}}
            raise AssertionError(f"Unexpected request: {method} {endpoint}")

        client.request = fake_request
        node_uuid = client.associate_node("remote_node-1", "127.0.0.1", 3002, "profile-1", [])
        self.assertEqual(node_uuid, "node-pending-1")
        self.assertEqual(persisted[0], [{"type": "node", "action": "pending_create"}])
        self.assertEqual(
            persisted[1],
            [{"type": "node", "action": "created", "uuid": "node-pending-1"}],
        )

    def test_unresolved_pending_create_requires_manual_reconciliation(self):
        """A durable pending create with no UUID must never be treated as rolled back."""
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            jfile.write_text(json.dumps({
                "transaction_id": "provision_pending_create",
                "op": "provision",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [{"type": "node", "action": "pending_create"}],
            }))
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr):
                result = rollback_provisioning(
                    str(jfile), str(Path(tmpdir) / "state.json"),
                    str(Path(tmpdir) / "missing-credentials.txt"),
                    base_url=f"http://127.0.0.1:{self.port}",
                )
            self.assertFalse(result)
            journal = json.loads(jfile.read_text())
            self.assertEqual(journal["state"], "PROVISION_ROLLBACK_REQUIRED")
            self.assertIn("Unresolved node create request", journal["rollback_errors"][0])
            self.assertIn("API outcome is unknown", stderr.getvalue())

    def test_empty_applying_journal_requires_manual_rollback(self):
        cases = (
            ("provision", "PROVISION_APPLYING", {}, "PROVISION_ROLLBACK_REQUIRED"),
            ("node_add", "NODE_ADD_APPLYING", [], "NODE_ADD_ROLLBACK_REQUIRED"),
        )
        for op, state, entities, expected_state in cases:
            with self.subTest(op=op), tempfile.TemporaryDirectory() as tmpdir:
                jfile = Path(tmpdir) / "journal.json"
                jfile.write_text(json.dumps({
                    "transaction_id": f"{op}_empty_applying",
                    "op": op,
                    "state": state,
                    "node_name": "remote_node-1" if op == "node_add" else None,
                    "timestamp": "2026-11-08T00:00:00Z",
                    "entities": entities,
                }))
                stderr = io.StringIO()
                with mock.patch("sys.stderr", stderr):
                    result = rollback_provisioning(
                        str(jfile), str(Path(tmpdir) / "state.json"),
                        str(Path(tmpdir) / "missing-credentials.txt"),
                    )
                self.assertFalse(result)
                journal = json.loads(jfile.read_text())
                self.assertEqual(journal["state"], expected_state)
                self.assertIn("API side effects may exist", journal["rollback_error"])
                self.assertIn("automatic rollback is unsafe", stderr.getvalue())

    def test_http_error_message_does_not_echo_response_body(self):
        marker = "private-api-response-secret-marker"
        http_error = urllib.error.HTTPError(
            "http://panel.example.test/api/nodes",
            500,
            "Internal Server Error",
            {},
            io.BytesIO(marker.encode("utf-8")),
        )
        client = GoWaveClient("http://panel.example.test")
        with mock.patch("modules.api_client.urllib.request.urlopen", side_effect=http_error):
            with self.assertRaises(GoWaveAPIError) as ctx:
                client.request("POST", "/api/nodes", {"name": "remote_node-1"})
        self.assertIn("HTTP 500 on POST /api/nodes", str(ctx.exception))
        self.assertNotIn(marker, str(ctx.exception))
        self.assertEqual(ctx.exception.response_body, marker)

    def test_network_error_message_and_traceback_do_not_echo_transport_details(self):
        marker = "transport-secret-marker"
        client = GoWaveClient("http://panel.example.test")
        with mock.patch(
            "modules.api_client.urllib.request.urlopen",
            side_effect=urllib.error.URLError(marker),
        ):
            with self.assertRaises(GoWaveAPIError) as ctx:
                client.request("POST", "/api/nodes", {"name": "remote_node-1"})
        self.assertNotIn(marker, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_login_and_x25519_errors_do_not_echo_response_payloads(self):
        marker = "private-key-or-token-marker"
        client = GoWaveClient("http://panel.example.test")
        with mock.patch.object(client, "request", return_value={"response": {"message": marker}}):
            with self.assertRaises(GoWaveAPIError) as login_error:
                client.login("admin", "password")
            with self.assertRaises(GoWaveAPIError) as key_error:
                client.generate_x25519()
        self.assertNotIn(marker, str(login_error.exception))
        self.assertNotIn(marker, str(key_error.exception))

    def test_empty_prepared_journal_rolls_back_without_api_login(self):
        """A PREPARED journal with no recorded side effects is safe to close without credentials."""
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            jfile.write_text(json.dumps({
                "transaction_id": "provision_prepared",
                "op": "provision",
                "state": "PROVISION_PREPARED",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": {},
            }))
            res = rollback_provisioning(str(jfile), str(Path(tmpdir) / "state.json"),
                                        str(Path(tmpdir) / "missing-credentials.txt"),
                                        base_url=f"http://127.0.0.1:{self.port}")
            self.assertTrue(res)
            self.assertEqual(json.loads(jfile.read_text())["state"], "PROVISION_ROLLED_BACK")

    def test_rollback_node_add_flow(self):
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            cfile = Path(tmpdir) / "credentials.txt"

            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))

            # Simulate uncommitted remote node addition
            jdata = {
                "transaction_id": "node_add_remote_node-1",
                "op": "node_add",
                "state": "NODE_ADD_APPLYING",
                "node_name": "remote_node-1",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [
                    {"type": "host", "uuid": "host-w1", "action": "created"},
                    {"type": "node", "uuid": "node-w1", "action": "created"},
                    {"type": "profile", "uuid": "prof-w1", "action": "created"},
                ]
            }
            jfile.write_text(json.dumps(jdata))
            sfile.write_text(json.dumps({
                "schemaVersion": 2,
                "squadUuid": "squad-1",
                "nodes": [
                    {"name": "local-node", "uuid": "node-1"},
                    {"name": "remote_node-1", "uuid": "node-w1"}
                ]
            }))

            res = rollback_provisioning(str(jfile), str(sfile), str(cfile), base_url=f"http://127.0.0.1:{self.port}")
            self.assertTrue(res)

            # Check journal state transitioned to NODE_ADD_ROLLED_BACK
            updated_jdata = json.loads(jfile.read_text())
            self.assertEqual(updated_jdata["state"], "NODE_ADD_ROLLED_BACK")

            # Check remote_node-1 pruned from state.json nodes list
            updated_sdata = json.loads(sfile.read_text())
            self.assertEqual(len(updated_sdata["nodes"]), 1)
            self.assertEqual(updated_sdata["nodes"][0]["name"], "local-node")

    def test_node_add_rollback_does_not_report_success_when_local_state_is_corrupt(self):
        previous_admin = MockGoWaveServer.registered_users.get("admin")
        previous_node = MockGoWaveServer.nodes.get("node-corrupt-state")
        def restore_mock_state():
            if previous_admin is None:
                MockGoWaveServer.registered_users.pop("admin", None)
            else:
                MockGoWaveServer.registered_users["admin"] = previous_admin
            if previous_node is None:
                MockGoWaveServer.nodes.pop("node-corrupt-state", None)
            else:
                MockGoWaveServer.nodes["node-corrupt-state"] = previous_node
        self.addCleanup(restore_mock_state)
        """API entities may be compensated, but corrupt local state keeps the journal rollback-required."""
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        MockGoWaveServer.nodes["node-corrupt-state"] = {"name": "remote_node-corrupt", "uuid": "node-corrupt-state"}

        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            cfile = Path(tmpdir) / "credentials.txt"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))
            jfile.write_text(json.dumps({
                "transaction_id": "node_add_remote_node-corrupt",
                "op": "node_add",
                "state": "NODE_ADD_APPLYING",
                "node_name": "remote_node-corrupt",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [{"type": "node", "uuid": "node-corrupt-state", "action": "created"}],
            }))
            sfile.write_text("{not-json")

            result = rollback_provisioning(
                str(jfile), str(sfile), str(cfile), base_url=f"http://127.0.0.1:{self.port}"
            )

            self.assertFalse(result)
            self.assertNotIn("node-corrupt-state", MockGoWaveServer.nodes)
            journal = json.loads(jfile.read_text())
            self.assertEqual(journal["state"], "NODE_ADD_ROLLBACK_REQUIRED")
            self.assertTrue(journal["rollback_errors"])
            self.assertTrue(any("local state" in error for error in journal["rollback_errors"]))

    def test_node_add_rollback_recovers_from_valid_atomic_state_temp_file(self):
        previous_admin = MockGoWaveServer.registered_users.get("admin")
        previous_node = MockGoWaveServer.nodes.get("node-temp-state")
        def restore_mock_state():
            if previous_admin is None:
                MockGoWaveServer.registered_users.pop("admin", None)
            else:
                MockGoWaveServer.registered_users["admin"] = previous_admin
            if previous_node is None:
                MockGoWaveServer.nodes.pop("node-temp-state", None)
            else:
                MockGoWaveServer.nodes["node-temp-state"] = previous_node
        self.addCleanup(restore_mock_state)
        """A valid state.json.tmp is used when state.json is corrupt after an interrupted atomic write."""
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        MockGoWaveServer.nodes["node-temp-state"] = {"name": "remote_node-temp", "uuid": "node-temp-state"}

        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            tmp_state = Path(tmpdir) / "state.json.tmp"
            cfile = Path(tmpdir) / "credentials.txt"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))
            jfile.write_text(json.dumps({
                "transaction_id": "node_add_remote_node-temp",
                "op": "node_add",
                "state": "NODE_ADD_APPLYING",
                "node_name": "remote_node-temp",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [{"type": "node", "uuid": "node-temp-state", "action": "created"}],
            }))
            sfile.write_text("{interrupted")
            tmp_state.write_text(json.dumps({
                "schemaVersion": 2,
                "nodes": [{"name": "local-node", "uuid": "node-local"}, {"name": "remote_node-temp", "uuid": "node-temp-state"}],
            }))

            result = rollback_provisioning(
                str(jfile), str(sfile), str(cfile), base_url=f"http://127.0.0.1:{self.port}"
            )

            self.assertTrue(result)
            self.assertNotIn("node-temp-state", MockGoWaveServer.nodes)
            self.assertEqual(json.loads(sfile.read_text())["nodes"], [{"name": "local-node", "uuid": "node-local"}])
            self.assertEqual(json.loads(jfile.read_text())["state"], "NODE_ADD_ROLLED_BACK")

    def test_rollback_preserves_adopted_entities(self):
        """Rollback never deletes entities adopted from prior configurations (C-03)."""
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        MockGoWaveServer.squads["adopted-squad-uuid"] = {"name": "Default MVP Squad", "uuid": "adopted-squad-uuid"}
        MockGoWaveServer.profiles["adopted-prof-uuid"] = {"name": "GoWave Node local-node Profile", "uuid": "adopted-prof-uuid"}
        MockGoWaveServer.hosts["created-host-uuid"] = {"remark": "VLESS_REALITY@local-node", "uuid": "created-host-uuid"}

        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            cfile = Path(tmpdir) / "credentials.txt"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))

            jdata = {
                "transaction_id": "provision_test_c03",
                "op": "provision",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [
                    {"type": "profile", "uuid": "adopted-prof-uuid", "action": "adopted"},
                    {"type": "squad", "uuid": "adopted-squad-uuid", "action": "adopted"},
                    {"type": "host", "uuid": "created-host-uuid", "action": "created"},
                ]
            }
            jfile.write_text(json.dumps(jdata))
            sfile.write_text(json.dumps({"schemaVersion": 2}))

            res = rollback_provisioning(str(jfile), str(sfile), str(cfile), base_url=f"http://127.0.0.1:{self.port}")
            self.assertTrue(res)

            # Verified: created host was deleted
            self.assertNotIn("created-host-uuid", MockGoWaveServer.hosts)
            # Verified: adopted entities were NOT deleted
            self.assertIn("adopted-squad-uuid", MockGoWaveServer.squads)
            self.assertIn("adopted-prof-uuid", MockGoWaveServer.profiles)

    def test_rollback_restores_updated_entities(self):
        """Rollback restores before state for updated entities (C-03)."""
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        MockGoWaveServer.squads["squad-target"] = {
            "name": "Default MVP Squad",
            "uuid": "squad-target",
            "inbounds": ["inb-1", "inb-2", "inb-3"]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            cfile = Path(tmpdir) / "credentials.txt"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))

            jdata = {
                "transaction_id": "provision_test_restore",
                "op": "provision",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": [
                    {
                        "type": "squad",
                        "uuid": "squad-target",
                        "action": "updated",
                        "before": {"name": "Default MVP Squad", "inbounds": ["inb-1"]}
                    }
                ]
            }
            jfile.write_text(json.dumps(jdata))
            sfile.write_text(json.dumps({"schemaVersion": 2}))

            res = rollback_provisioning(str(jfile), str(sfile), str(cfile), base_url=f"http://127.0.0.1:{self.port}")
            self.assertTrue(res)

            # Verify squad inbounds were rolled back to before state
            self.assertEqual(MockGoWaveServer.squads["squad-target"]["inbounds"], ["inb-1"])

    def test_rollback_never_deletes_by_global_name_scan(self):
        """Entities sharing standard names are never deleted if they were not created in transaction (C-03)."""
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        MockGoWaveServer.profiles["unrelated-prof"] = {
            "name": "GoWave Node local-node Profile",
            "uuid": "unrelated-prof"
        }
        MockGoWaveServer.nodes["unrelated-node"] = {
            "name": "local-node",
            "uuid": "unrelated-node"
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            cfile = Path(tmpdir) / "credentials.txt"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))

            jdata = {
                "transaction_id": "provision_test_namescan",
                "op": "provision",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-08T00:00:00Z",
                "entities": {
                    "token_id": "token-only"
                }
            }
            jfile.write_text(json.dumps(jdata))
            sfile.write_text(json.dumps({"schemaVersion": 2}))

            res = rollback_provisioning(str(jfile), str(sfile), str(cfile), base_url=f"http://127.0.0.1:{self.port}")
            self.assertFalse(res)

            # Legacy UUID-only journals do not prove transaction ownership.
            updated = json.loads(jfile.read_text())
            self.assertEqual(updated["state"], "PROVISION_ROLLBACK_REQUIRED")
            self.assertIn("rollback_error", updated)
            self.assertIn("unrelated-prof", MockGoWaveServer.profiles)
            self.assertIn("unrelated-node", MockGoWaveServer.nodes)


class TestHostLabels(unittest.TestCase):
    """The label a subscription shows is one of five documented forms.

    The Panel derives the proxy name in both the Xray JSON and the Mihomo YAML
    from the Host remark, and a proxy group references that same name, so the
    remark is the one field of the record a client reads as text. The forms are
    written out here instead of being derived, because this is the assertion the
    renderer has to satisfy: a shape change in `PROFILE_LABELS` has to show up as
    a reader-visible difference, not as a test that moved with it.
    """

    EXPECTED = {
        "vless-reality": "\U0001F1F3\U0001F1F1 ams-01 VLESS-REALITY",
        "vless-vision": "\U0001F1F3\U0001F1F1 ams-01 VLESS-VISION",
        "vless-xhttp": "\U0001F1F3\U0001F1F1 ams-01 VLESS-XHTTP",
        "vless-ws": "\U0001F1F3\U0001F1F1 ams-01 VLESS-WS",
        "trojan-grpc": "\U0001F1F3\U0001F1F1 ams-01 TROJAN-GRPC",
        "hysteria2": "\U0001F1F3\U0001F1F1 ams-01 HYSTERIA2",
    }

    def test_the_six_profiles_render_the_documented_forms(self):
        self.assertEqual(set(PROFILE_LABELS), set(self.EXPECTED))
        self.assertEqual({key: host_label(key, "ams-01", "NL") for key in PROFILE_LABELS},
                         self.EXPECTED)
        self.assertEqual(
            {key: record["remark"]
             for key, record in host_projection("panel.example.com", "cdn.example.com",
                                                "ams-01", country="NL").items()},
            self.EXPECTED,
        )

    def test_a_node_without_a_confirmed_country_carries_no_flag(self):
        self.assertEqual(host_label("vless-reality", "local-node"),
                         "local-node VLESS-REALITY")
        self.assertEqual(host_projection("panel.example.com", "cdn.example.com")["vless-ws"]["remark"],
                         "local-node VLESS-WS")

    def test_the_code_is_case_and_space_insensitive_and_junk_renders_nothing(self):
        self.assertEqual(country_flag("nl"), "\U0001F1F3\U0001F1F1")
        self.assertEqual(country_flag(" DE "), "\U0001F1E9\U0001F1EA")
        for junk in ("", "ZZZ", "1L", "N L", None):
            with self.subTest(code=junk):
                self.assertEqual(country_flag(junk), "")

    def test_the_six_tokens_are_literal_and_transport_only(self):
        """The label is `<flag> <node name> <token>`, and the token is the transport.

        The damage this pins: a label built from the old prose form, or one that
        drops the name between the flag and the token, reads like a transport
        without saying which node it belongs to.
        """
        self.assertEqual(
            PROFILE_LABELS,
            {
                "vless-reality": "VLESS-REALITY",
                "vless-vision": "VLESS-VISION",
                "vless-xhttp": "VLESS-XHTTP",
                "vless-ws": "VLESS-WS",
                "trojan-grpc": "TROJAN-GRPC",
                "hysteria2": "HYSTERIA2",
            },
        )
        self.assertEqual(host_label("vless-reality", "ams-01", "NL"),
                         "\U0001F1F3\U0001F1F1 ams-01 VLESS-REALITY")
        self.assertEqual(host_label("vless-reality", "ams-01"), "ams-01 VLESS-REALITY")

    def test_two_nodes_in_one_country_are_told_apart_by_their_names(self):
        left = host_label("vless-xhttp", "ams-01", "NL")
        right = host_label("vless-xhttp", "ams-02", "NL")
        self.assertNotEqual(left, right)
        self.assertTrue(left.startswith("\U0001F1F3\U0001F1F1 "))
        # The name sits between the flag and the token, so two nodes in one
        # country differ in the middle of the label.
        self.assertIn("ams-02 ", right)

    def test_a_country_changes_the_label_and_nothing_a_client_dials(self):
        plain = host_projection("panel.example.com", "cdn.example.com", "ams-01")
        flagged = host_projection("panel.example.com", "cdn.example.com", "ams-01", country="NL")
        self.assertEqual(set(plain), set(flagged))
        for key in plain:
            with self.subTest(profile=key):
                self.assertEqual({name: value for name, value in plain[key].items() if name != "remark"},
                                 {name: value for name, value in flagged[key].items() if name != "remark"})
                self.assertNotEqual(plain[key]["remark"], flagged[key]["remark"])

    def test_the_label_survives_a_json_round_trip(self):
        """The Panel stores and answers the remark as UTF-8; no byte may be lost."""
        labels = [host_label(key, "ams-01", "NL") for key in PROFILE_LABELS]
        self.assertEqual(json.loads(json.dumps(labels)), labels)
        self.assertEqual(json.loads(json.dumps(labels))[0],
                         "\U0001F1F3\U0001F1F1 ams-01 VLESS-REALITY")

    def test_the_operator_page_shows_the_names_a_client_reads(self):
        """The page is where an operator learns what the subscription will show."""
        page = (REPO_ROOT / "docs" / "SETUP_WIZARD.md").read_text(encoding="utf-8")
        for label in self.EXPECTED.values():
            with self.subTest(label=label):
                self.assertIn(label, page)


class TestNodeCountryIsARecordedField(unittest.TestCase):
    """A node's country is the record's `countryCode`, never part of its name.

    The Panel draws the code as a flag immediately before the node name in its
    cards, table and search, and the subscription label renders the same code
    itself. A name that also carried the emoji would show two flags on the Panel
    and would put the country back inside a string the operator can rewrite.
    """

    PLAIN_NAME = "ams-01"
    NL_FLAG = "\U0001F1F3\U0001F1F1"

    def recording_client(self, nodes=()):
        client = GoWaveClient("http://panel.example.test")
        calls = []

        def fake_request(method, endpoint, data=None, headers=None, authenticate=True):
            calls.append((method, endpoint, data))
            if method == "GET" and endpoint == "/api/nodes":
                return {"response": {"nodes": list(nodes)}}
            if method == "POST" and endpoint == "/api/nodes":
                return {"response": {"uuid": "node-new"}}
            if method == "PATCH":
                return {"response": {}}
            raise AssertionError(f"unexpected request {method} {endpoint}")

        client.request = fake_request
        return client, calls

    @staticmethod
    def node_record(country="XX"):
        return {
            "uuid": "node-1",
            "name": "ams-01",
            "address": "10.1.2.3",
            "port": 3002,
            "countryCode": country,
            "configProfile": {
                "activeConfigProfileUuid": "profile-1",
                "activeInbounds": [{"uuid": "inbound-1"}],
            },
        }

    def test_a_created_node_is_sent_the_country_beside_a_plain_name(self):
        client, calls = self.recording_client()
        node_uuid = client.associate_node(
            self.PLAIN_NAME, "10.1.2.3", 3002, "profile-1", ["inbound-1"],
            country_code="NL",
        )
        self.assertEqual(node_uuid, "node-new")
        body = next(data for method, _, data in calls if method == "POST")
        self.assertEqual(body["name"], self.PLAIN_NAME)
        self.assertNotIn(self.NL_FLAG, body["name"], "the name was made to carry the flag")
        self.assertEqual(body["countryCode"], "NL")

    def test_the_label_takes_the_flag_the_name_does_not(self):
        client, calls = self.recording_client()
        client.associate_node(
            self.PLAIN_NAME, "10.1.2.3", 3002, "profile-1", ["inbound-1"],
            country_code="NL",
        )
        body = next(data for method, _, data in calls if method == "POST")
        projection = host_projection(
            "panel.example.com", "cdn.example.com", body["name"],
            country=body["countryCode"],
        )
        self.assertEqual(projection["vless-reality"]["remark"],
                         f"{self.NL_FLAG} ams-01 VLESS-REALITY")

    def test_a_rewritten_node_is_sent_the_country_and_rollback_restores_it(self):
        # The PATCH writes the country, and the journal must be able to put the
        # record back the way it was found.
        client, calls = self.recording_client([self.node_record()])
        client.associate_node(
            self.PLAIN_NAME, "10.1.2.3", 3002, "profile-2", ["inbound-1"],
            country_code="de",
        )
        body = next(data for method, _, data in calls if method == "PATCH")
        self.assertEqual(body["countryCode"], "DE")
        self.assertEqual(body["name"], self.PLAIN_NAME)
        self.assertEqual(client.transaction_entities[0]["before"]["countryCode"], "XX")

    def test_an_unconfirmed_country_writes_nothing_and_invents_no_flag(self):
        client, calls = self.recording_client()
        client.associate_node(
            self.PLAIN_NAME, "10.1.2.3", 3002, "profile-1", ["inbound-1"],
            country_code="",
        )
        body = next(data for method, _, data in calls if method == "POST")
        self.assertNotIn("countryCode", body, "an unconfirmed country was written")
        self.assertEqual(host_label("vless-reality", self.PLAIN_NAME), "ams-01 VLESS-REALITY")

    def test_a_junk_country_is_not_sent_as_a_code(self):
        client, calls = self.recording_client()
        client.associate_node(
            self.PLAIN_NAME, "10.1.2.3", 3002, "profile-1", ["inbound-1"],
            country_code="N1",
        )
        body = next(data for method, _, data in calls if method == "POST")
        self.assertNotIn("countryCode", body, "a malformed code reached the Panel")

    def test_a_rerun_fills_the_country_without_rewriting_the_node(self):
        # The node is unchanged, so the run must not re-send its name, address,
        # port or profile — the Panel answers a node write by restarting Xray on
        # it. The country is the one field this run is still adding.
        client, calls = self.recording_client([self.node_record("XX")])
        node_uuid = client.associate_node(
            self.PLAIN_NAME, "10.1.2.3", 3002, "profile-1", ["inbound-1"],
            country_code="DE",
        )
        self.assertEqual(node_uuid, "node-1")
        writes = [data for method, _, data in calls if method == "PATCH"]
        self.assertEqual(writes, [{"countryCode": "DE"}])
        self.assertEqual(client.transaction_entities[0]["before"], {"countryCode": "XX"})

    def test_a_rerun_that_confirms_the_stored_country_writes_nothing(self):
        client, calls = self.recording_client([self.node_record("DE")])
        client.associate_node(
            self.PLAIN_NAME, "10.1.2.3", 3002, "profile-1", ["inbound-1"],
            country_code="de",
        )
        self.assertEqual([call for call in calls if call[0] != "GET"], [],
                         "an unchanged node was written again")


class TestHostReconciliation(unittest.TestCase):
    """A relabelled node keeps the Hosts it already published.

    The remark is what a subscription shows, so the country flag and the node
    name both live in it and both change it. A provisioner that looked Hosts up
    by that label would create a second record for an inbound it already had,
    or adopt a record the operator made by hand. Identity is the recorded UUID,
    or the inbound/node pairing when no UUID was recorded yet.
    """

    INBOUNDS = [
        {"uuid": "inb-reality", "tag": "vless-reality-ams-01"},
        {"uuid": "inb-xhttp", "tag": "vless-xhttp-ams-01"},
        {"uuid": "inb-ws", "tag": "vless-ws-ams-01"},
        {"uuid": "inb-grpc", "tag": "trojan-grpc-ams-01"},
    ]

    def setUp(self):
        MockGoWaveServer.hosts = {}
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        self.server = http.server.HTTPServer(("127.0.0.1", 0), MockGoWaveServer)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def provision(self, node_name="ams-01", node_uuid="node-ams", known=None, country=""):
        client = GoWaveClient(self.base_url)
        return client.provision_hosts(
            "profile-ams", self.INBOUNDS, node_uuid, "squad-ams",
            "panel.example.com", "cdn.example.com", node_name,
            known_host_uuids=known, country=country,
        )

    def test_resume_associations_require_exact_profile_node_and_inbound_coverage(self):
        client = GoWaveClient(self.base_url)
        node = {
            "uuid": "node-ams",
            "configProfile": {"activeConfigProfileUuid": "profile-ams",
                              "activeInbounds": [{"uuid": "inb-reality"}]},
        }
        host = self.legacy_reality_host()
        client.list_nodes = lambda: [node]
        def read_hosts(method, endpoint):
            self.assertEqual((method, endpoint), ("GET", "/api/hosts"))
            return {"response": {"hosts": [host]}}
        client.request = read_hosts
        self.assertTrue(client.verify_node_associations("node-ams", "profile-ams", ["host-legacy"]))
        self.assertFalse(client.verify_node_associations("node-ams", "other", ["host-legacy"]))
        self.assertFalse(client.verify_node_associations("node-ams", "profile-ams", ["missing"]))
        host["nodes"] = ["node-ams", "node-other"]
        self.assertFalse(client.verify_node_associations("node-ams", "profile-ams", ["host-legacy"]))
        host["nodes"] = ["node-ams"]
        node["configProfile"]["activeInbounds"].append({"uuid": "inb-ws"})
        self.assertFalse(client.verify_node_associations("node-ams", "profile-ams", ["host-legacy"]))

    def legacy_reality_host(self, uuid="host-legacy", remark="VLESS-REALITY@ams-01", node="node-ams"):
        record = {
            "uuid": uuid,
            "remark": remark,
            "address": "panel.example.com",
            "port": 443,
            "sni": "cdn.example.com",
            "path": None,
            "host": None,
            "alpn": "h2,http/1.1",
            "fingerprint": "firefox",
            "securityLayer": "DEFAULT",
            "internalSquads": {"mode": "ALLOW_ONLY", "squads": ["squad-ams"]},
            "isDisabled": False,
            "mihomoX25519": True,
            "inbound": {"configProfileUuid": "profile-ams", "configProfileInboundUuid": "inb-reality"},
            "nodes": [node],
        }
        MockGoWaveServer.hosts[uuid] = record
        return record

    def test_a_relabel_updates_the_managed_hosts_in_place(self):
        first = self.provision(node_name="ams-01", country="NL")
        self.assertEqual(len(first), 4)
        self.assertEqual(len(MockGoWaveServer.hosts), 4)
        before = {uuid: dict(record) for uuid, record in MockGoWaveServer.hosts.items()}
        self.assertEqual(before[first[0]]["remark"], "\U0001F1F3\U0001F1F1 ams-01 VLESS-REALITY")

        second = self.provision(node_name="ams-eu", country="DE")

        self.assertEqual(second, first, "a relabel must return the identities it updated")
        self.assertEqual(len(MockGoWaveServer.hosts), 4, "a relabel must not add records")
        remarks = {uuid: record["remark"] for uuid, record in MockGoWaveServer.hosts.items()}
        self.assertEqual(remarks[first[0]], "\U0001F1E9\U0001F1EA ams-eu VLESS-REALITY")
        self.assertEqual(remarks[first[3]], "\U0001F1E9\U0001F1EA ams-eu TROJAN-GRPC")
        for uuid, record in before.items():
            self.assertEqual(MockGoWaveServer.hosts[uuid]["inbound"], record["inbound"])
            self.assertEqual(MockGoWaveServer.hosts[uuid]["nodes"], record["nodes"])
            self.assertEqual(MockGoWaveServer.hosts[uuid]["address"], record["address"])

    def test_a_legacy_record_is_adopted_by_its_ownership_not_its_label(self):
        self.legacy_reality_host()

        hosts = self.provision(node_name="ams-01")

        self.assertEqual(hosts[0], "host-legacy", "the record with this inbound and node is ours")
        self.assertEqual(len(MockGoWaveServer.hosts), 4, "the three missing inbounds are created, the fourth is updated")
        self.assertEqual(
            MockGoWaveServer.hosts["host-legacy"]["remark"],
            host_label("vless-reality", "ams-01"),
            "adoption relabels the record it proves it owns",
        )

    def test_a_stranger_holding_our_label_is_refused_rather_than_adopted(self):
        stranger = self.legacy_reality_host(
            uuid="host-stranger",
            remark=host_label("vless-reality", "ams-01"),
            node="node-other",
        )
        snapshot = json.loads(json.dumps(stranger))

        with self.assertRaises(api_client.GoWaveHostConflict) as caught:
            self.provision(node_name="ams-01")

        self.assertIn("host-stranger", str(caught.exception))
        self.assertIn("cannot prove it manages", str(caught.exception))
        self.assertEqual(MockGoWaveServer.hosts, {"host-stranger": snapshot})
        self.assertEqual(len(snapshot["nodes"]), 1)

    def test_a_claimed_host_cannot_take_a_remark_another_host_holds(self):
        """The PATCH path refuses a label a foreign Host already carries.

        The guard used to run only where no Host matched, so relabelling the
        record this run claims could produce the two indistinguishable entries the
        docstring calls unrecoverable.
        """
        claimed = self.legacy_reality_host(
            uuid="host-ours",
            remark="VLESS-REALITY-Vision@old-01",
            node="node-ams",
        )
        stranger = self.legacy_reality_host(
            uuid="host-stranger",
            remark=host_label("vless-reality", "ams-01"),
            node="node-other",
        )
        ours_before = json.loads(json.dumps(claimed))
        stranger_before = json.loads(json.dumps(stranger))

        with self.assertRaises(api_client.GoWaveHostConflict) as caught:
            self.provision(node_name="ams-01", known=["host-ours"])

        self.assertIn("host-stranger", str(caught.exception))
        self.assertIn("cannot prove it manages", str(caught.exception))
        self.assertEqual(MockGoWaveServer.hosts["host-ours"]["remark"], ours_before["remark"])
        self.assertEqual(
            MockGoWaveServer.hosts["host-stranger"]["remark"], stranger_before["remark"])

    def test_ambiguous_ownership_is_refused_and_nothing_is_written(self):
        self.legacy_reality_host(uuid="host-a", remark="VLESS-REALITY-Vision@ams-01")
        self.legacy_reality_host(uuid="host-b", remark="VLESS-REALITY-Vision@ams-01")
        snapshot = {uuid: dict(record) for uuid, record in MockGoWaveServer.hosts.items()}

        with self.assertRaises(api_client.GoWaveHostConflict) as caught:
            self.provision(node_name="ams-01")

        message = str(caught.exception)
        self.assertIn("2 Host records claim inbound inb-reality on node node-ams", message)
        self.assertIn("host-a", message)
        self.assertIn("host-b", message)
        self.assertEqual(set(MockGoWaveServer.hosts), {"host-a", "host-b"})
        for uuid, record in snapshot.items():
            self.assertEqual(MockGoWaveServer.hosts[uuid]["remark"], record["remark"])

    # -- Resume reconciliation -----------------------------------------------
    #
    # A resume compares the recorded identity with what the Panel answers. The
    # inventory is the live half of that comparison, and the re-apply is the
    # repair it names for drift. Both write through recorded UUIDs only.

    def resume_temporary(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name)

    def resume_credentials(self):
        path = self.resume_temporary() / "credentials.txt"
        path.write_text("ADMIN_USERNAME=admin\nADMIN_PASSWORD=securepass1234567890\n", encoding="utf-8")
        path.chmod(0o600)
        return path

    def test_resume_inventory_reads_nodes_hosts_and_the_panel_state_schema(self):
        MockGoWaveServer.nodes = {}
        MockGoWaveServer.profiles = {}
        MockGoWaveServer.squads = {}
        MockGoWaveServer.profiles["profile-ams"] = {
            "name": "GoWave Node ams-01 Profile",
            "config": json.dumps({"inbounds": [{"tag": "vless-reality-ams-01"}]}),
        }
        MockGoWaveServer.nodes["node-ams"] = {
            "name": "ams-01", "address": "203.0.113.7", "port": 3002,
            "configProfile": {
                "activeConfigProfileUuid": "profile-ams",
                "activeInbounds": [{"uuid": "inb-profile-ams-1"}],
            },
        }
        self.legacy_reality_host(uuid="host-ams")
        state_path = self.resume_temporary() / "state.json"
        state_path.write_text(json.dumps({"schemaVersion": 2}), encoding="utf-8")

        inventory = resume_live_inventory(
            self.resume_credentials(), state_path=state_path,
            base_url=self.base_url, profile_uuids=["profile-ams"],
        )

        self.assertTrue(inventory["reachable"])
        self.assertEqual(inventory["schema_version"], 2)
        self.assertEqual([node["uuid"] for node in inventory["nodes"]], ["node-ams"])
        self.assertEqual([host["uuid"] for host in inventory["hosts"]], ["host-ams"])
        self.assertEqual(inventory["profiles"],
                         [{"uuid": "profile-ams", "inbounds": ["inb-profile-ams-1"]}])

    def test_a_state_file_that_is_not_the_installers_is_refused(self):
        link = self.resume_temporary() / "state.json"
        link.symlink_to("/etc/passwd")
        with self.assertRaises(api_client.GoWaveAPIError):
            resume_live_inventory(
                self.resume_credentials(), state_path=link, base_url=self.base_url)

    def test_reapplying_a_drifted_node_never_creates_a_second_node(self):
        MockGoWaveServer.nodes = {}
        MockGoWaveServer.profiles = {}
        MockGoWaveServer.squads = {"squad-ams": {"name": "Default MVP Squad"}}
        MockGoWaveServer.profiles["profile-ams"] = {
            "name": "GoWave Node ams-01 Profile",
            "config": json.dumps({"inbounds": [{"tag": "vless-reality-ams-01"}]}),
        }
        # The Panel holds the recorded node, but it points at another profile:
        # that is exactly the drift the resume re-applies.
        MockGoWaveServer.nodes["node-ams"] = {
            "name": "ams-01", "address": "203.0.113.7", "port": 3002,
            "configProfile": {
                "activeConfigProfileUuid": "profile-other",
                "activeInbounds": [{"uuid": "inb-other"}],
            },
        }
        host = self.legacy_reality_host(uuid="host-ams")
        host["inbound"]["configProfileInboundUuid"] = "inb-profile-ams-1"
        host["address"] = "stale.example.com"
        state_path = self.resume_temporary() / "state.json"
        state_path.write_text(json.dumps({
            "schemaVersion": 2,
            "panelDomain": "panel.example.com",
            "realityDomain": "cdn.example.com",
            "squadUuid": "squad-ams",
            "nodes": [{
                "name": "ams-01", "address": "203.0.113.7", "port": 3002,
                "nodeDomain": "ams.example.com", "realityDomain": "cdn.example.com",
                "uuid": "node-ams", "profileUuid": "profile-ams",
                "hostUuids": ["host-ams"],
            }],
        }), encoding="utf-8")
        journal = self.resume_temporary() / "journal.json"

        result = reapply_node_identity(
            self.resume_credentials(), state_path, "node-ams",
            journal_path=journal, base_url=self.base_url,
        )

        self.assertEqual(len(MockGoWaveServer.nodes), 1,
                         "the re-apply registered a second node instead of updating the recorded one")
        self.assertIn("node-ams", MockGoWaveServer.nodes)
        self.assertEqual(
            MockGoWaveServer.nodes["node-ams"]["configProfile"]["activeConfigProfileUuid"],
            "profile-ams")
        active = MockGoWaveServer.nodes["node-ams"]["configProfile"]["activeInbounds"]
        self.assertEqual(
            [item["uuid"] if isinstance(item, dict) else item for item in active],
            ["inb-profile-ams-1"])
        self.assertEqual(len(MockGoWaveServer.hosts), 1,
                         "the re-apply created a second Host record")
        self.assertEqual(result["host_uuids"], ["host-ams"])
        self.assertEqual(json.loads(journal.read_text(encoding="utf-8"))["state"], "PROVISION_COMMITTED")

    def test_a_recorded_uuid_settles_an_otherwise_ambiguous_ownership(self):
        self.legacy_reality_host(uuid="host-a", remark="VLESS-REALITY-Vision@ams-01")
        self.legacy_reality_host(uuid="host-b", remark="VLESS-REALITY-Vision@ams-01")

        hosts = self.provision(node_name="ams-01", known=["host-a"])

        self.assertEqual(hosts[0], "host-a")
        self.assertEqual(MockGoWaveServer.hosts["host-a"]["remark"], host_label("vless-reality", "ams-01"))
        self.assertEqual(MockGoWaveServer.hosts["host-b"]["remark"], "VLESS-REALITY-Vision@ams-01")
        self.assertEqual(len(MockGoWaveServer.hosts), 5, "the duplicate is left alone, the other three are created")

    def test_rollback_puts_the_prior_labels_back(self):
        first = self.provision(node_name="ams-01")
        client = GoWaveClient(self.base_url)
        client.provision_hosts(
            "profile-ams", self.INBOUNDS, "node-ams", "squad-ams",
            "panel.example.com", "cdn.example.com", "ams-eu",
            known_host_uuids=first,
        )
        self.assertEqual(
            MockGoWaveServer.hosts[first[0]]["remark"], host_label("vless-reality", "ams-eu")
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            jfile = Path(tmpdir) / "journal.json"
            sfile = Path(tmpdir) / "state.json"
            cfile = Path(tmpdir) / "credentials.txt"
            save_credentials("admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(cfile))
            jdata = {
                "transaction_id": "provision_relabel",
                "op": "provision",
                "state": "PROVISION_APPLYING",
                "timestamp": "2026-11-24T00:00:00Z",
                "entities": client.transaction_entities,
            }
            self.assertTrue(jdata["entities"], "the relabel must have recorded what it changed")
            jfile.write_text(json.dumps(jdata))
            sfile.write_text(json.dumps({"schemaVersion": 2}))

            self.assertTrue(
                rollback_provisioning(str(jfile), str(sfile), str(cfile), base_url=self.base_url)
            )

        self.assertEqual(set(MockGoWaveServer.hosts), set(first), "a rollback restores, it never recreates")
        remarks = {uuid: record["remark"] for uuid, record in MockGoWaveServer.hosts.items()}
        self.assertEqual(remarks[first[0]], host_label("vless-reality", "ams-01"))
        self.assertEqual(remarks[first[3]], host_label("trojan-grpc", "ams-01"))

    def test_only_the_enabled_profiles_are_labelled(self):
        """Vision is the optional fifth profile: no inbound, no Host, no label."""
        four = self.provision(node_name="ams-01", country="NL")
        self.assertEqual(
            {MockGoWaveServer.hosts[uuid]["remark"] for uuid in four},
            {host_label(key, "ams-01", "NL") for key in
             ("vless-reality", "vless-xhttp", "vless-ws", "trojan-grpc")},
        )

        with_vision = self.INBOUNDS + [{"uuid": "inb-vision", "tag": "vless-vision-ams-01"}]
        client = GoWaveClient(self.base_url)
        five = client.provision_hosts(
            "profile-ams", with_vision, "node-ams", "squad-ams",
            "panel.example.com", "cdn.example.com", "ams-01",
            known_host_uuids=four, country="NL",
        )

        self.assertEqual(len(five), 5)
        self.assertIn(host_label("vless-vision", "ams-01", "NL"),
                      {MockGoWaveServer.hosts[uuid]["remark"] for uuid in five})


class TestRepeatedInstallContract(unittest.TestCase):
    """A second operator run must reuse what the installed Panel already publishes."""

    def make_client(self):
        return GoWaveClient("http://127.0.0.1:1")

    def test_an_existing_admin_is_a_login_not_a_registration_failure(self):
        client = self.make_client()
        calls = []

        def request(method, path, payload=None, authenticate=True):
            calls.append((method, path))
            if path == "/api/auth/register":
                raise api_client.GoWaveAPIError("an admin already exists", status_code=403)
            return {"response": {"accessToken": "reused-token"}}

        with mock.patch.object(client, "request", request):
            client.register_initial_admin("admin", "stored-password")

        self.assertEqual(calls, [("POST", "/api/auth/register"), ("POST", "/api/auth/login")])
        self.assertEqual(client.token, "reused-token")

    def test_a_registration_failure_the_stored_password_cannot_fix_is_raised(self):
        client = self.make_client()

        def request(method, path, payload=None, authenticate=True):
            raise api_client.GoWaveAPIError("server error", status_code=500)

        with mock.patch.object(client, "request", request):
            with self.assertRaises(api_client.GoWaveAPIError):
                client.register_initial_admin("admin", "stored-password")

    def test_a_listed_token_is_reused_instead_of_issued_twice(self):
        client = self.make_client()
        calls = []

        def request(method, path, payload=None, authenticate=True):
            calls.append((method, path))
            return {"response": {"tokens": [{"name": "gowave-auto-sub-token", "uuid": "token-1"}]}}

        with mock.patch.object(client, "request", request):
            info = client.ensure_api_token(existing_token="stored-token")

        self.assertEqual(info, {"token": "stored-token", "id": "", "reused": True})
        self.assertEqual(calls, [("GET", "/api/tokens")])

    def test_a_token_the_panel_no_longer_lists_is_issued_again(self):
        client = self.make_client()
        calls = []

        def request(method, path, payload=None, authenticate=True):
            calls.append((method, path))
            if method == "GET":
                return {"response": {"tokens": []}}
            return {"response": {"token": "fresh-token", "id": "token-2"}}

        with mock.patch.object(client, "request", request):
            info = client.ensure_api_token(existing_token="stale-token")

        self.assertEqual(info, {"token": "fresh-token", "id": "token-2", "reused": False})
        self.assertEqual(calls, [("GET", "/api/tokens"), ("POST", "/api/tokens")])

    def test_without_a_stored_token_nothing_is_looked_up(self):
        client = self.make_client()
        calls = []

        def request(method, path, payload=None, authenticate=True):
            calls.append((method, path))
            return {"response": {"token": "fresh-token", "id": "token-3"}}

        with mock.patch.object(client, "request", request):
            info = client.ensure_api_token()

        self.assertFalse(info["reused"])
        self.assertEqual(calls, [("POST", "/api/tokens")])

    def installed_profile(self):
        config = json.loads(
            self.make_client().compile_config_profile(
                "local-node", "reality.example.com", "installed-private-key",
                short_ids=["0123456789abcdef"], public_key="installed-public-key",
            )
        )
        return {"uuid": "profile-1", "name": "GoWave Node local-node Profile",
                "config": json.dumps(config)}

    def test_the_installed_reality_material_is_reused(self):
        client = self.make_client()
        profile = self.installed_profile()

        with mock.patch.object(
            client, "request", lambda *args, **kwargs: {"response": {"configProfiles": [profile]}},
        ):
            material = client.existing_reality_material(profile["name"], "reality.example.com")

        self.assertEqual(material["privateKey"], "installed-private-key")
        self.assertEqual(material["publicKey"], "installed-public-key")
        self.assertEqual(material["shortIds"], ["0123456789abcdef"])

    def test_a_profile_for_another_server_name_yields_no_material(self):
        client = self.make_client()
        profile = self.installed_profile()

        with mock.patch.object(
            client, "request", lambda *args, **kwargs: {"response": {"configProfiles": [profile]}},
        ):
            self.assertIsNone(client.existing_reality_material(profile["name"], "other.example.com"))

    def test_a_profile_with_unparsable_config_yields_no_material(self):
        client = self.make_client()
        profile = {"uuid": "profile-1", "name": "GoWave Node local-node Profile",
                   "config": "not json"}

        with mock.patch.object(
            client, "request", lambda *args, **kwargs: {"response": {"configProfiles": [profile]}},
        ):
            self.assertIsNone(
                client.existing_reality_material(profile["name"], "reality.example.com")
            )

    def test_no_profile_yields_no_material(self):
        client = self.make_client()
        with mock.patch.object(
            client, "request", lambda *args, **kwargs: {"response": {"configProfiles": []}},
        ):
            self.assertIsNone(
                client.existing_reality_material("GoWave Node local-node Profile",
                                                 "reality.example.com")
            )


class TestAttachSquadToUser(unittest.TestCase):
    """A Panel-only user is created without a squad and joins the first one."""

    def setUp(self):
        MockGoWaveServer.users = {}
        MockGoWaveServer.squads = {}
        self.server = http.server.HTTPServer(("127.0.0.1", 0), MockGoWaveServer)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
        self.client = GoWaveClient(f"http://127.0.0.1:{self.port}")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def seed_user(self, squads):
        MockGoWaveServer.users["default-user"] = {
            "uuid": "user-1",
            "username": "default-user",
            "shortUuid": "suuid-12345",
            "activeInternalSquads": squads,
        }

    def test_a_user_without_a_squad_joins_the_new_one(self):
        self.seed_user([])
        self.assertIs(self.client.attach_squad_to_user("default-user", "squad-1"), True)
        self.assertEqual(
            MockGoWaveServer.users["default-user"]["activeInternalSquads"], ["squad-1"]
        )
        # The attach is journalled with the state it replaced, so a failed node add
        # takes the squad back off the user.
        self.assertEqual(
            self.client.transaction_entities,
            [{
                "type": "user",
                "uuid": "user-1",
                "action": "updated",
                "before": {"activeInternalSquads": []},
            }],
        )

    def test_a_user_that_already_holds_a_squad_is_left_alone(self):
        self.seed_user([{"uuid": "squad-old", "name": "Operator Squad"}])
        self.assertIs(self.client.attach_squad_to_user("default-user", "squad-1"), False)
        self.assertEqual(
            MockGoWaveServer.users["default-user"]["activeInternalSquads"],
            [{"uuid": "squad-old", "name": "Operator Squad"}],
        )
        self.assertEqual(self.client.transaction_entities, [])

    def test_an_absent_user_is_not_created(self):
        self.assertIsNone(self.client.attach_squad_to_user("default-user", "squad-1"))
        self.assertEqual(MockGoWaveServer.users, {})
        self.assertEqual(self.client.transaction_entities, [])

    def test_the_rollback_takes_the_squad_back_off_the_user(self):
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        self.seed_user([])
        self.assertTrue(self.client.attach_squad_to_user("default-user", "squad-1"))
        with tempfile.TemporaryDirectory() as tmpdir:
            journal = Path(tmpdir) / "journal.json"
            state = Path(tmpdir) / "state.json"
            credentials = Path(tmpdir) / "credentials.txt"
            save_credentials(
                "admin", "securepass1234567890", "https://panel.example.com", "token-xyz", str(credentials)
            )
            state.write_text(json.dumps({"schemaVersion": 2, "nodes": [{"name": "remote_node-1"}]}), encoding="utf-8")
            write_journal_atomically(str(journal), {
                "transaction_id": "node_add_remote_node-1",
                "op": "node_add",
                "state": "NODE_ADD_VERIFYING",
                "node_name": "remote_node-1",
                "timestamp": "2026-11-20T00:00:00Z",
                "entities": self.client.transaction_entities,
            })
            self.assertTrue(
                rollback_provisioning(
                    str(journal), str(state), str(credentials),
                    base_url=f"http://127.0.0.1:{self.port}",
                )
            )
        self.assertEqual(MockGoWaveServer.users["default-user"]["activeInternalSquads"], [])


class TestDomainChangeRecords(unittest.TestCase):
    """A rename rewrites the Panel records and proves it did.

    `domain-change` used to rewrite NGINX and `.env`, print success, and leave
    `state.json`, the Host records and the compiled profile on the old domains,
    so subscriptions and REALITY clients kept naming an address the Panel no
    longer answered. These tests drive the rewrite against a Panel that answers,
    and against records it must refuse, so a rename that cannot prove the records
    changed fails instead of serving a silent mismatch.
    """

    OLD_PANEL = "old.example.com"
    OLD_REALITY = "oldcam.example.com"
    NEW_PANEL = "new.example.com"
    NEW_REALITY = "newcam.example.com"

    def setUp(self):
        MockGoWaveServer.hosts = {}
        MockGoWaveServer.profiles = {}
        MockGoWaveServer.registered_users["admin"] = "securepass1234567890"
        self.server = http.server.HTTPServer(("127.0.0.1", 0), MockGoWaveServer)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.client = GoWaveClient(self.base_url)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def identity(self):
        return {
            "previous": {"panelDomain": self.OLD_PANEL, "realityDomain": self.OLD_REALITY},
            "nodes": [{
                "name": "local-node",
                "address": "127.0.0.1",
                "uuid": "node-local",
                "hostUuids": ["host-reality", "host-xhttp"],
            }],
            "hostUuids": ["host-reality", "host-xhttp"],
            "profileUuids": ["profile-local"],
        }

    def host(self, uuid, inbound_uuid, address, sni, node="node-local",
             profile="profile-local"):
        return {
            "uuid": uuid,
            "inbound": {
                "configProfileUuid": profile,
                "configProfileInboundUuid": inbound_uuid,
            },
            "nodes": [node],
            "remark": f"VLESS — {uuid}",
            "address": address,
            "port": 443,
            "sni": sni,
            "path": None,
            "host": None,
            "alpn": "h2,http/1.1",
            "fingerprint": "firefox",
            "securityLayer": "DEFAULT",
            "internalSquads": {"mode": "ALLOW_ONLY", "squads": ["squad-local"]},
            "isDisabled": False,
        }

    def seed(self):
        MockGoWaveServer.profiles["profile-local"] = {
            "name": "GoWave Node local-node Profile",
            "config": json.dumps({
                "inbounds": [
                    {"tag": "vless-reality-local-node",
                     "streamSettings": {"realitySettings": {
                         "serverNames": [self.OLD_REALITY],
                         "shortIds": ["0123456789abcdef"],
                     }}},
                    {"tag": "vless-xhttp-local-node", "streamSettings": {}},
                ],
            }),
        }
        MockGoWaveServer.hosts["host-reality"] = self.host(
            "host-reality", "inb-reality", self.OLD_PANEL, self.OLD_REALITY,
        )
        MockGoWaveServer.hosts["host-xhttp"] = self.host(
            "host-xhttp", "inb-xhttp", self.OLD_PANEL, self.OLD_PANEL,
        )

    def test_the_local_node_follows_the_rename_and_a_remote_edge_does_not(self):
        self.assertTrue(node_follows_domain_change(
            {"name": "local-node", "address": "127.0.0.1"}, self.OLD_PANEL, self.OLD_REALITY,
        ))
        self.assertTrue(node_follows_domain_change(
            {"name": "edge", "nodeDomain": self.OLD_PANEL, "realityDomain": self.OLD_REALITY},
            self.OLD_PANEL, self.OLD_REALITY,
        ))
        self.assertFalse(node_follows_domain_change(
            {"name": "edge", "nodeDomain": "edge.example.com",
             "realityDomain": "edgecam.example.com"},
            self.OLD_PANEL, self.OLD_REALITY,
        ))
        # One matching domain and one foreign one is drift the rename does not guess about.
        self.assertFalse(node_follows_domain_change(
            {"name": "edge", "nodeDomain": self.OLD_PANEL, "realityDomain": "edgecam.example.com"},
            self.OLD_PANEL, self.OLD_REALITY,
        ))

    def test_identity_names_only_the_records_the_rename_may_rewrite(self):
        state = {
            "panelDomain": self.OLD_PANEL,
            "realityDomain": self.OLD_REALITY,
            "profileUuid": "profile-local",
            "nodes": [
                {"name": "local-node", "address": "127.0.0.1", "uuid": "node-local",
                 "hostUuids": ["host-reality"]},
                {"name": "edge", "nodeDomain": "edge.example.com",
                 "realityDomain": "edgecam.example.com", "uuid": "node-edge",
                 "hostUuids": ["host-edge"]},
            ],
        }
        identity = domain_change_identity(state)
        self.assertEqual(identity["previous"],
                         {"panelDomain": self.OLD_PANEL, "realityDomain": self.OLD_REALITY})
        self.assertEqual([entry["name"] for entry in identity["nodes"]], ["local-node"])
        self.assertEqual(identity["hostUuids"], ["host-reality"])
        self.assertEqual(identity["profileUuids"], ["profile-local"])

    def test_state_rewrite_reports_the_edge_it_left_alone(self):
        state = {
            "panelDomain": self.OLD_PANEL,
            "realityDomain": self.OLD_REALITY,
            "nodes": [
                {"name": "local-node", "address": "127.0.0.1", "uuid": "node-local",
                 "realityDomain": self.OLD_REALITY, "nodeDomain": self.OLD_PANEL},
                {"name": "edge", "nodeDomain": "edge.example.com",
                 "realityDomain": "edgecam.example.com", "uuid": "node-edge"},
            ],
        }
        report = rewrite_state_identity(
            state, self.OLD_PANEL, self.OLD_REALITY, self.NEW_PANEL, self.NEW_REALITY,
        )
        self.assertEqual(report, {"followed": ["local-node"], "untouched": ["edge"]})
        self.assertEqual(state["panelDomain"], self.NEW_PANEL)
        self.assertEqual(state["realityDomain"], self.NEW_REALITY)
        self.assertEqual(state["nodes"][0]["realityDomain"], self.NEW_REALITY)
        self.assertEqual(state["nodes"][0]["nodeDomain"], self.NEW_PANEL)
        self.assertEqual(state["nodes"][1]["nodeDomain"], "edge.example.com")
        self.assertEqual(state["nodes"][1]["realityDomain"], "edgecam.example.com")

    def test_capture_records_private_payloads_and_refuses_a_missing_host(self):
        self.seed()
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "panel-records.json"
            captured = capture_domain_change_records(self.client, self.identity(), str(snapshot))
            self.assertEqual(captured, {"hosts": 2, "profiles": 1})
            self.assertEqual(oct(snapshot.stat().st_mode & 0o777), "0o600")
            document = json.loads(snapshot.read_text(encoding="utf-8"))
            self.assertEqual([record["uuid"] for record in document["hosts"]],
                             ["host-reality", "host-xhttp"])
            self.assertEqual(document["profiles"][0]["uuid"], "profile-local")

            missing = self.identity()
            missing["hostUuids"].append("host-gone")
            with self.assertRaises(GoWaveHostConflict):
                capture_domain_change_records(self.client, missing, str(snapshot))

    def test_rename_patches_the_owned_hosts_onto_the_new_domains(self):
        self.seed()
        changed = rename_host_domains(
            self.client, self.identity(), self.OLD_PANEL, self.OLD_REALITY,
            self.NEW_PANEL, self.NEW_REALITY,
        )
        self.assertEqual(sorted(changed), ["host-reality", "host-xhttp"])
        self.assertEqual(MockGoWaveServer.hosts["host-reality"]["address"], self.NEW_PANEL)
        self.assertEqual(MockGoWaveServer.hosts["host-reality"]["sni"], self.NEW_REALITY)
        self.assertEqual(MockGoWaveServer.hosts["host-xhttp"]["sni"], self.NEW_PANEL)
        # Each write carries the record it replaced, so the journal can undo it.
        self.assertEqual(
            [entry["type"] for entry in self.client.transaction_entities],
            ["host", "host"],
        )
        self.assertEqual(
            self.client.transaction_entities[0]["before"]["address"], self.OLD_PANEL,
        )

    def test_rename_refuses_a_record_it_cannot_prove_it_owns(self):
        self.seed()
        MockGoWaveServer.hosts["host-reality"]["nodes"] = ["node-other"]
        with self.assertRaises(GoWaveHostConflict):
            rename_host_domains(
                self.client, self.identity(), self.OLD_PANEL, self.OLD_REALITY,
                self.NEW_PANEL, self.NEW_REALITY,
            )
        self.assertEqual(MockGoWaveServer.hosts["host-reality"]["address"], self.OLD_PANEL)
        self.assertEqual(MockGoWaveServer.hosts["host-xhttp"]["address"], self.OLD_PANEL, 
                         "a refused rename wrote the record it could not prove")

    def test_profile_rewrite_repoints_the_reality_server_names(self):
        self.seed()
        changed = rename_profile_domains(
            self.client, self.identity(), self.OLD_REALITY, self.NEW_REALITY,
        )
        self.assertEqual(changed, ["profile-local"])
        stored = json.loads(MockGoWaveServer.profiles["profile-local"]["config"])
        names = stored["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"]
        self.assertEqual(names, [self.NEW_REALITY])
        before = self.client.transaction_entities[0]["before"]
        self.assertEqual(
            json.loads(before["config"])["inbounds"][0]["streamSettings"]
            ["realitySettings"]["serverNames"],
            [self.OLD_REALITY],
        )

    def state_after_rename(self):
        state = {
            "panelDomain": self.NEW_PANEL,
            "realityDomain": self.NEW_REALITY,
            "defaultUserShortUuid": "suuid-12345",
            "nodes": [{
                "name": "local-node",
                "address": "127.0.0.1",
                "uuid": "node-local",
                "realityDomain": self.NEW_REALITY,
                "hostUuids": ["host-reality", "host-xhttp"],
            }],
        }
        return state

    def test_verify_accepts_the_rewritten_records_and_names_the_subscription(self):
        self.seed()
        rename_host_domains(
            self.client, self.identity(), self.OLD_PANEL, self.OLD_REALITY,
            self.NEW_PANEL, self.NEW_REALITY,
        )
        rename_profile_domains(self.client, self.identity(), self.OLD_REALITY, self.NEW_REALITY)
        report = verify_domain_change(
            self.client, self.identity(), self.state_after_rename(), self.NEW_PANEL,
            self.NEW_REALITY,
        )
        self.assertEqual(report["nodes"], ["local-node"])
        self.assertEqual(sorted(report["hosts"]), ["host-reality", "host-xhttp"])
        self.assertEqual(report["profiles"], ["profile-local"])
        self.assertEqual(report["subscriptionBase"],
                         f"https://{self.NEW_PANEL}/api/sub/suuid-12345")

    def test_verify_refuses_a_profile_that_still_compiles_the_old_name(self):
        self.seed()
        rename_host_domains(
            self.client, self.identity(), self.OLD_PANEL, self.OLD_REALITY,
            self.NEW_PANEL, self.NEW_REALITY,
        )
        with self.assertRaisesRegex(GoWaveAPIError, "still compiles the previous REALITY name"):
            verify_domain_change(
                self.client, self.identity(), self.state_after_rename(), self.NEW_PANEL,
                self.NEW_REALITY,
            )

    def test_verify_refuses_state_that_kept_the_old_domain(self):
        self.seed()
        rename_host_domains(
            self.client, self.identity(), self.OLD_PANEL, self.OLD_REALITY,
            self.NEW_PANEL, self.NEW_REALITY,
        )
        rename_profile_domains(self.client, self.identity(), self.OLD_REALITY, self.NEW_REALITY)
        state = self.state_after_rename()
        state["nodes"][0]["realityDomain"] = self.OLD_REALITY
        with self.assertRaisesRegex(GoWaveAPIError, "does not compile|previous realityDomain|realityDomain"):
            verify_domain_change(
                self.client, self.identity(), state, self.NEW_PANEL, self.NEW_REALITY,
            )

    def test_verify_refuses_a_saved_login_url_on_the_old_domain(self):
        self.seed()
        rename_host_domains(
            self.client, self.identity(), self.OLD_PANEL, self.OLD_REALITY,
            self.NEW_PANEL, self.NEW_REALITY,
        )
        rename_profile_domains(self.client, self.identity(), self.OLD_REALITY, self.NEW_REALITY)
        with tempfile.TemporaryDirectory() as tmpdir:
            credentials = Path(tmpdir) / "gowave-credentials.txt"
            credentials.write_text(
                f"PANEL_LOGIN_URL=https://{self.OLD_PANEL}/{'a' * 32}/\n", encoding="utf-8",
            )
            with self.assertRaisesRegex(GoWaveAPIError, "saved login URL"):
                verify_domain_change(
                    self.client, self.identity(), self.state_after_rename(), self.NEW_PANEL,
                    self.NEW_REALITY, str(credentials),
                )

    def test_restore_puts_the_captured_hosts_and_profile_back(self):
        self.seed()
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "panel-records.json"
            credentials = Path(tmpdir) / "gowave-credentials.txt"
            save_credentials(
                "admin", "securepass1234567890", "https://panel.example.com",
                "token-xyz", str(credentials),
            )
            capture_domain_change_records(self.client, self.identity(), str(snapshot))
            rename_host_domains(
                self.client, self.identity(), self.OLD_PANEL, self.OLD_REALITY,
                self.NEW_PANEL, self.NEW_REALITY,
            )
            rename_profile_domains(self.client, self.identity(), self.OLD_REALITY, self.NEW_REALITY)
            restored = restore_domain_change_records(
                str(snapshot), str(credentials), base_url=self.base_url,
            )
            self.assertEqual(restored, 3)
        self.assertEqual(MockGoWaveServer.hosts["host-reality"]["address"], self.OLD_PANEL)
        self.assertEqual(MockGoWaveServer.hosts["host-reality"]["sni"], self.OLD_REALITY)
        stored = json.loads(MockGoWaveServer.profiles["profile-local"]["config"])
        self.assertEqual(
            stored["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"],
            [self.OLD_REALITY],
        )

    def test_hysteria2_profile_uses_primary_cert_lineage_without_vision_lookup(self):
        raw_cfg = self.client.compile_config_profile(
            "local-node", "reality.example.com", "privkey-123",
            panel_domain="panel.example.com",
            primary_cert_dir="/etc/letsencrypt/live/panel.example.com-0001",
        )
        parsed = json.loads(raw_cfg)
        tags = [inb["tag"] for inb in parsed["inbounds"]]
        self.assertEqual(len(parsed["inbounds"]), 5)
        self.assertIn("hysteria2-local-node", tags)
        self.assertNotIn("vless-vision-local-node", tags)
        hy2 = next(inb for inb in parsed["inbounds"] if inb["tag"] == "hysteria2-local-node")
        self.assertEqual(hy2["protocol"], "hysteria")
        self.assertEqual(hy2["port"], 443)
        self.assertEqual(hy2["settings"]["version"], 2)
        stream = hy2["streamSettings"]
        self.assertEqual(stream["network"], "hysteria")
        self.assertEqual(stream["security"], "tls")
        tls = stream["tlsSettings"]
        self.assertEqual(tls["serverName"], "panel.example.com")
        self.assertEqual(tls["alpn"], ["h3"])
        self.assertTrue(tls["rejectUnknownSni"])
        cert = tls["certificates"][0]
        self.assertEqual(cert["certificateFile"], "/etc/letsencrypt/live/panel.example.com-0001/fullchain.pem")
        self.assertEqual(cert["keyFile"], "/etc/letsencrypt/live/panel.example.com-0001/privkey.pem")
        self.assertEqual(cert["ocspStapling"], 0)
        self.assertIs(cert["oneTimeLoading"], False)

    def test_domain_change_repoints_hysteria2_identity_and_preserves_legacy(self):
        self.seed()
        # Inject a Hysteria2 inbound into the local profile and state
        stored = json.loads(MockGoWaveServer.profiles["profile-local"]["config"])
        stored["inbounds"].append({
            "tag": "hysteria2-local-node",
            "protocol": "hysteria",
            "port": 443,
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {
                    "serverName": self.OLD_PANEL,
                    "alpn": ["h3"],
                    "certificates": [{
                        "certificateFile": f"/etc/letsencrypt/live/{self.OLD_PANEL}/fullchain.pem",
                        "keyFile": f"/etc/letsencrypt/live/{self.OLD_PANEL}/privkey.pem",
                    }],
                },
            },
        })
        MockGoWaveServer.profiles["profile-local"]["config"] = json.dumps(stored)
        rename_profile_domains(
            self.client, self.identity(), self.OLD_REALITY, self.NEW_REALITY,
            previous_panel=self.OLD_PANEL, new_panel=self.NEW_PANEL,
            new_primary_cert_dir=f"/etc/letsencrypt/live/{self.NEW_PANEL}-0001",
        )
        updated = json.loads(MockGoWaveServer.profiles["profile-local"]["config"])
        hy2 = next(inb for inb in updated["inbounds"] if inb.get("protocol") == "hysteria")
        self.assertEqual(hy2["streamSettings"]["tlsSettings"]["serverName"], self.NEW_PANEL)
        self.assertEqual(
            hy2["streamSettings"]["tlsSettings"]["certificates"][0]["certificateFile"],
            f"/etc/letsencrypt/live/{self.NEW_PANEL}-0001/fullchain.pem",
        )

        # State identity follows for enabled hysteria2 and stays absent for legacy state
        enabled_state = {
            "panelDomain": self.OLD_PANEL,
            "realityDomain": self.OLD_REALITY,
            "hysteria2": {
                "enabled": True,
                "port": 443,
                "protocol": "udp",
                "primaryDomain": self.OLD_PANEL,
                "primaryCertDir": f"/etc/letsencrypt/live/{self.OLD_PANEL}",
            },
            "nodes": [{"uuid": "node-local", "name": "local-node", "address": "127.0.0.1",
                       "hysteria2": {"enabled": True, "primaryDomain": self.OLD_PANEL,
                                     "primaryCertDir": f"/etc/letsencrypt/live/{self.OLD_PANEL}"}}],
        }
        rewrite_state_identity(
            enabled_state, self.OLD_PANEL, self.OLD_REALITY, self.NEW_PANEL, self.NEW_REALITY,
            new_primary_cert_dir=f"/etc/letsencrypt/live/{self.NEW_PANEL}-0001",
        )
        self.assertEqual(enabled_state["hysteria2"]["primaryDomain"], self.NEW_PANEL)
        self.assertEqual(enabled_state["hysteria2"]["primaryCertDir"], f"/etc/letsencrypt/live/{self.NEW_PANEL}-0001")
        self.assertEqual(enabled_state["nodes"][0]["hysteria2"]["primaryDomain"], self.NEW_PANEL)

        legacy_state = {
            "panelDomain": self.OLD_PANEL,
            "realityDomain": self.OLD_REALITY,
            "nodes": [{"uuid": "node-local", "name": "local-node", "address": "127.0.0.1"}],
        }
        rewrite_state_identity(
            legacy_state, self.OLD_PANEL, self.OLD_REALITY, self.NEW_PANEL, self.NEW_REALITY,
        )
        self.assertNotIn("hysteria2", legacy_state)
        self.assertNotIn("hysteria2", legacy_state["nodes"][0])


class TestServerRoutingCatalog(unittest.TestCase):
    def test_preset_catalog_matches_v2rayng_and_ru_suffix_contract(self):
        self.assertEqual(set(SERVER_ROUTING_PRESETS), {"off", "RU", "CN", "IR"})
        self.assertEqual(
            SERVER_ROUTING_PRESETS["RU"]["domains"],
            (
                "domain:ru",
                "domain:su",
                "domain:xn--p1ai",
                "domain:xn--p1acf",
                "domain:xn--80asehdb",
                "domain:xn--c1avg",
                "domain:xn--80aswg",
                "domain:xn--80adxhks",
                "domain:moscow",
                "domain:xn--d1acj3b",
                "geosite:category-ru",
            ),
        )
        self.assertEqual(SERVER_ROUTING_PRESETS["RU"]["ips"], ("geoip:ru",))
        self.assertEqual(SERVER_ROUTING_PRESETS["CN"]["domains"], ("geosite:cn",))
        self.assertEqual(SERVER_ROUTING_PRESETS["CN"]["ips"], ("geoip:cn",))
        self.assertEqual(SERVER_ROUTING_PRESETS["IR"]["domains"], ("domain:ir", "geosite:category-ir"))
        self.assertEqual(SERVER_ROUTING_PRESETS["IR"]["ips"], ("geoip:ir",))

        for preset, meta in SERVER_ROUTING_PRESETS.items():
            for rule in (*meta["domains"], *meta["ips"]):
                self.assertNotIn("private", rule)
                self.assertNotIn("google", rule)
                self.assertNotIn("udp", rule)
                self.assertNotIn("bittorrent", rule)

        with self.assertRaises(ServerRoutingValidationError):
            validate_server_routing_preset("US")
        with self.assertRaises(ServerRoutingValidationError):
            validate_server_routing_preset("ru")

    def test_custom_domain_and_ip_grammar_and_dedup(self):
        self.assertEqual(validate_custom_domain_rule("domain:ru"), "domain:ru")
        self.assertEqual(validate_custom_domain_rule("domain:Example.RU."), "domain:example.ru")
        self.assertEqual(validate_custom_domain_rule("full:API.Test.Example."), "full:api.test.example")
        self.assertEqual(validate_custom_domain_rule("domain:рф"), "domain:xn--p1ai")
        self.assertEqual(validate_custom_domain_rule("domain:пример.рф"), "domain:xn--e1afmkfd.xn--p1ai")

        invalid_domains = [
            "",
            "ir",
            "example.com",
            "regexp:.*\\.ru$",
            "geosite:google",
            "ext:custom.dat:ru",
            "keyword:yandex",
            "https://example.ru",
            "example.ru/path",
            "domain:example.ru:443",
            "domain:*.ru",
            "domain:a..b.ru",
            "domain:.example.ru",
            "domain:example.ru..",
            "domain:198.51.100.1",
            "full:bad space.ru",
        ]
        for bad in invalid_domains:
            with self.subTest(bad=bad):
                with self.assertRaises(ServerRoutingValidationError):
                    validate_custom_domain_rule(bad)

        self.assertEqual(validate_custom_ip_rule("198.51.100.5"), "198.51.100.5/32")
        self.assertEqual(validate_custom_ip_rule("2001:0db8::1"), "2001:db8::1/128")
        self.assertEqual(validate_custom_ip_rule("2001:0db8::/32"), "2001:db8::/32")
        for bad_ip in ("", "geoip:ru", "ext:geoip.dat:ru", "198.51.100.5/24", "not-an-ip", "fe80::1%eth0"):
            with self.subTest(bad_ip=bad_ip):
                with self.assertRaises(ServerRoutingValidationError):
                    validate_custom_ip_rule(bad_ip)

        normalized = normalize_server_routing_policy({
            "preset": "RU",
            "directDomains": ["domain:Example.RU.", "domain:example.ru"],
            "directIps": ["198.51.100.5", "198.51.100.5/32"],
            "blockDomains": ["full:Ads.Example.Test"],
            "blockIps": ["2001:0db8::1", "2001:db8::1/128"],
        })
        self.assertEqual(normalized["directDomains"], ["domain:example.ru"])
        self.assertEqual(normalized["directIps"], ["198.51.100.5/32"])
        self.assertEqual(normalized["blockDomains"], ["full:ads.example.test"])
        self.assertEqual(normalized["blockIps"], ["2001:db8::1/128"])
        self.assertTrue(server_routing_is_active(normalized))
        self.assertFalse(server_routing_is_active({"preset": "off"}))
        self.assertEqual(
            server_routing_required_categories({"preset": "IR"}, include_ads_block=True),
            {"geosite": ["category-ads-all", "category-ir"], "geoip": ["ir"]},
        )

    def test_rules_file_validation_limits_and_merge_semantics(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            rules_path = root / "rules.json"
            existing = {
                "preset": "RU",
                "directDomains": ["domain:keep.test"],
                "directIps": ["198.51.100.10/32"],
                "blockDomains": ["full:old-block.test"],
                "blockIps": [],
            }
            rules_path.write_text(json.dumps({
                "directDomains": [],
                "blockIps": ["203.0.113.7"],
            }), encoding="utf-8")
            merged = load_server_routing_rules_file(rules_path, existing=existing)
            self.assertEqual(merged["preset"], "RU")
            self.assertEqual(merged["directDomains"], [])
            self.assertEqual(merged["directIps"], ["198.51.100.10/32"])
            self.assertEqual(merged["blockDomains"], ["full:old-block.test"])
            self.assertEqual(merged["blockIps"], ["203.0.113.7/32"])

            dup_path = root / "dup.json"
            dup_path.write_text('{"directDomains": [], "directDomains": ["domain:a.ru"]}', encoding="utf-8")
            with self.assertRaises(ServerRoutingValidationError):
                load_server_routing_rules_file(dup_path)

            unknown_path = root / "unknown.json"
            unknown_path.write_text('{"extraKey": []}', encoding="utf-8")
            with self.assertRaises(ServerRoutingValidationError):
                load_server_routing_rules_file(unknown_path)

            null_path = root / "null.json"
            null_path.write_text('{"directDomains": null}', encoding="utf-8")
            with self.assertRaises(ServerRoutingValidationError):
                load_server_routing_rules_file(null_path)

            oversize_path = root / "oversize.json"
            oversize_path.write_bytes(b" " * (MAX_SERVER_ROUTING_RULES_FILE_BYTES + 1))
            with self.assertRaises(ServerRoutingValidationError):
                load_server_routing_rules_file(oversize_path)

            too_many_path = root / "too_many.json"
            too_many_path.write_text(
                json.dumps({"directDomains": [f"domain:n{i}.test" for i in range(MAX_SERVER_ROUTING_RULES + 1)]}),
                encoding="utf-8",
            )
            with self.assertRaises(ServerRoutingValidationError):
                load_server_routing_rules_file(too_many_path)

            link_path = root / "link.json"
            link_path.symlink_to(rules_path)
            with self.assertRaises(ServerRoutingValidationError):
                load_server_routing_rules_file(link_path)


class TestServerRoutingCompiler(unittest.TestCase):
    def setUp(self):
        self.client = GoWaveClient("http://panel.example.test")

    def test_ordinary_node_first_match_wins_and_final_rules(self):
        raw_cfg = self.client.compile_config_profile(
            "node-alpha",
            "reality.example.com",
            "priv-key-abc",
            short_ids=["0123456789abcdef"],
            public_key="pub-key-abc",
            panel_domain="panel.example.com",
            server_routing={
                "preset": "RU",
                "directDomains": ["full:override.example.test"],
                "directIps": [],
                "blockDomains": ["domain:blocked.example.test"],
                "blockIps": ["198.51.100.25"],
            },
            include_ads_block=True,
            geodata_cron=DEFAULT_GEODATA_CRON,
        )
        cfg = json.loads(raw_cfg)
        self.assertEqual(cfg["routing"]["domainStrategy"], "AsIs")
        self.assertEqual(cfg["geodata"], {"cron": "@every 15m"})
        self.assertEqual(cfg["log"], {"access": "none", "loglevel": "info"})

        expected_tags = [
            "vless-reality-node-alpha",
            "vless-xhttp-node-alpha",
            "vless-ws-node-alpha",
            "trojan-grpc-node-alpha",
            "hysteria2-node-alpha",
        ]
        self.assertEqual([inb["tag"] for inb in cfg["inbounds"]], expected_tags)
        self.assertEqual(
            cfg["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"],
            "priv-key-abc",
        )
        for inb in cfg["inbounds"]:
            self.assertIs(inb["sniffing"]["routeOnly"], True)

        direct_ob = cfg["outbounds"][0]
        self.assertEqual(direct_ob["tag"], "DIRECT")
        self.assertEqual(cfg["outbounds"][1]["tag"], "BLOCK")
        final_ips = direct_ob["settings"]["finalRules"][0]["ip"]
        for mandatory in MANDATORY_BLOCK_IPS:
            self.assertIn(mandatory, final_ips)
        self.assertIn("198.51.100.25/32", final_ips)

        rules = cfg["routing"]["rules"]
        self.assertEqual(rules[0]["outboundTag"], "BLOCK")
        self.assertEqual(rules[0]["ip"], list(MANDATORY_BLOCK_IPS))
        self.assertEqual(rules[1]["protocol"], ["bittorrent"])
        self.assertEqual(rules[2]["domain"], [ADS_BLOCK_DOMAIN_RULE])
        self.assertEqual(rules[2]["inboundTag"], expected_tags)
        self.assertEqual(rules[3]["domain"], ["domain:blocked.example.test"])
        self.assertEqual(rules[4]["ip"], ["198.51.100.25/32"])
        self.assertEqual(rules[5]["outboundTag"], "DIRECT")
        self.assertEqual(rules[5]["inboundTag"], expected_tags)
        self.assertIn("full:override.example.test", rules[5]["domain"])
        self.assertNotIn("ip", rules[5])
        self.assertNotIn("user", rules[5])
        self.assertEqual(rules[6]["outboundTag"], "DIRECT")
        self.assertEqual(rules[6]["ip"], ["geoip:ru"])
        self.assertNotIn("domain", rules[6])

    def test_preserves_api_rule_real_inbound_tags_and_disable_restores_defaults(self):
        runtime_doc = {
            "inbounds": [
                {"tag": "GOWAVE_NODE_API_INBOUND", "protocol": "tunnel", "port": 10000},
                {"tag": "custom-edge-vless", "protocol": "vless", "sniffing": {"enabled": True, "routeOnly": False}},
            ],
            "outbounds": [
                {"tag": "DIRECT", "protocol": "freedom"},
                {"tag": "BLOCK", "protocol": "blackhole"},
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"inboundTag": ["GOWAVE_NODE_API_INBOUND"], "outboundTag": "GOWAVE_NODE_API"},
                ],
            },
        }
        enabled = apply_server_routing_to_config(
            runtime_doc,
            {"preset": "IR", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": []},
            include_ads_block=True,
            trunk_inbound_tags=["trunk-in-from-exit"],
        )
        self.assertEqual(enabled["routing"]["rules"][0], {"inboundTag": ["GOWAVE_NODE_API_INBOUND"], "outboundTag": "GOWAVE_NODE_API"})
        ads_rule = next(r for r in enabled["routing"]["rules"] if r.get("domain") == [ADS_BLOCK_DOMAIN_RULE])
        self.assertEqual(ads_rule["inboundTag"], ["custom-edge-vless", "trunk-in-from-exit"])
        direct_domain_rule = next(r for r in enabled["routing"]["rules"] if r.get("outboundTag") == "DIRECT" and "domain" in r)
        self.assertEqual(direct_domain_rule["inboundTag"], ["custom-edge-vless"])
        self.assertEqual(direct_domain_rule["domain"], ["domain:ir", "geosite:category-ir"])

        disabled = apply_server_routing_to_config(enabled, {"preset": "off"}, include_ads_block=True)
        self.assertEqual(disabled["routing"]["domainStrategy"], "IPIfNonMatch")
        self.assertIs(disabled["inbounds"][1]["sniffing"]["routeOnly"], False)
        self.assertFalse(any(r.get("outboundTag") == "DIRECT" for r in disabled["routing"]["rules"]))
        self.assertTrue(any(r.get("domain") == [ADS_BLOCK_DOMAIN_RULE] for r in disabled["routing"]["rules"]))
        self.assertEqual(disabled["outbounds"][0]["settings"]["finalRules"][0]["ip"], list(MANDATORY_BLOCK_IPS))

    def test_cascade_protected_mode_exact_pairs_and_disable_retention(self):
        base = json.loads(self.client.compile_config_profile("entry-node", "reality.example.com", "priv-123"))
        cascade_state = {
            "protected_mode": True,
            "trunk_outbounds": [{"tag": "trunk-nl", "protocol": "vless"}],
            "cascades": [
                {
                    "inbound_tags": ["vless-reality-entry-node", "vless-xhttp-entry-node"],
                    "users": ["alice@test", "bob@test"],
                    "vless_route": "1",
                    "trunk_tag": "trunk-nl",
                }
            ],
            "direct_trojan_users": ["trojan-u1"],
            "direct_vless_pairs": [
                (["vless-reality-entry-node"], "direct-u1", "16384"),
                (["vless-reality-entry-node"], "direct-u2", "16385"),
            ],
        }
        compiled = apply_server_routing_to_config(
            base,
            {"preset": "RU", "blockIps": ["203.0.113.44"]},
            include_ads_block=True,
            cascade_state=cascade_state,
        )
        self.assertEqual([ob["tag"] for ob in compiled["outbounds"]], ["BLOCK", "trunk-nl", "DIRECT"])
        self.assertIn("203.0.113.44/32", compiled["outbounds"][2]["settings"]["finalRules"][0]["ip"])
        rules = compiled["routing"]["rules"]
        local_domain = next(r for r in rules if r.get("outboundTag") == "DIRECT" and "domain" in r)
        self.assertEqual(local_domain["vlessRoute"], "1")
        self.assertEqual(local_domain["user"], ["alice@test", "bob@test"])
        trojan_rule = next(r for r in rules if r.get("inboundTag") == ["trojan-grpc-entry-node"] and r.get("outboundTag") == "DIRECT")
        self.assertEqual(trojan_rule["user"], ["trojan-u1"])
        self.assertNotIn("vlessRoute", trojan_rule)
        vless_pair_rules = [r for r in rules if r.get("outboundTag") == "DIRECT" and r.get("vlessRoute") in {"16384", "16385"}]
        self.assertEqual(len(vless_pair_rules), 2)
        self.assertEqual({(tuple(r["user"]), r["vlessRoute"]) for r in vless_pair_rules}, {(("direct-u1",), "16384"), (("direct-u2",), "16385")})

        # Disabling server policy in protected mode retains AsIs, routeOnly, BLOCK first, and permissions.
        disabled = apply_server_routing_to_config(base, {"preset": "off"}, include_ads_block=True, cascade_state=cascade_state)
        self.assertEqual(disabled["routing"]["domainStrategy"], "AsIs")
        self.assertIs(disabled["inbounds"][0]["sniffing"]["routeOnly"], True)
        self.assertEqual(disabled["outbounds"][0]["tag"], "BLOCK")
        self.assertTrue(any(r.get("outboundTag") == "trunk-nl" for r in disabled["routing"]["rules"]))

        # Removing the last cascade while retaining retired routes keeps fail-closed BLOCK first,
        # explicitly blocks retired marks, and allows UUIDv4 direct + Trojan traffic without freezing user IDs.
        retired_only = apply_server_routing_to_config(
            base,
            {"preset": "RU"},
            include_ads_block=True,
            cascade_state={
                "protected_mode": True,
                "retired_routes": [1002, 1003],
                "cascades": [],
            },
        )
        self.assertEqual(retired_only["routing"]["domainStrategy"], "AsIs")
        self.assertEqual(retired_only["outbounds"][0]["tag"], "BLOCK")
        retired_rules = retired_only["routing"]["rules"]
        block_retired = next(r for r in retired_rules if r.get("outboundTag") == "BLOCK" and r.get("vlessRoute") == "1002,1003")
        allow_uuidv4 = next(r for r in retired_rules if r.get("outboundTag") == "DIRECT" and r.get("vlessRoute") == "16384-20479" and "domain" not in r and "ip" not in r)
        allow_trojan = next(r for r in retired_rules if r.get("outboundTag") == "DIRECT" and r.get("inboundTag") == ["trojan-grpc-entry-node"] and "domain" not in r and "ip" not in r)
        self.assertLess(retired_rules.index(block_retired), retired_rules.index(allow_uuidv4))
        self.assertNotIn("user", allow_uuidv4)
        self.assertNotIn("user", allow_trojan)
        with self.assertRaises(ValueError):
            bad_overlap = copy.deepcopy(retired_only)
            bad_overlap["routing"]["rules"].append({"type": "field", "inboundTag": ["vless-reality-entry-node"], "vlessRoute": "1000-1005", "outboundTag": "DIRECT"})
            api_client.validate_compiled_protected_routing(bad_overlap, require_user_allow_lists=False, expected_retired_routes=[1002, 1003])

    def test_protected_mode_applies_route_only_to_managed_trunk_inbounds(self):
        base = json.loads(self.client.compile_config_profile("entry-node", "reality.example.com", "priv-123"))
        base["inbounds"].append({
            "tag": "trunk-in",
            "listen": "127.0.0.1",
            "port": 18080,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "port": 18081, "network": "tcp"},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
        })
        compiled = apply_server_routing_to_config(
            base,
            {"preset": "off"},
            include_ads_block=True,
            trunk_inbound_tags=("trunk-in",),
            cascade_state={
                "protected_mode": True,
                "cascades": [{
                    "inbound_tags": ["vless-reality-entry-node"],
                    "users": ["alice@test"],
                    "vless_route": "1",
                    "trunk_tag": "trunk-nl",
                }],
                "trunk_outbounds": [{"tag": "trunk-nl", "protocol": "vless"}],
            },
        )
        trunk_inb = next(i for i in compiled["inbounds"] if i.get("tag") == "trunk-in")
        self.assertIs(trunk_inb["sniffing"]["routeOnly"], True)
        ads_rule = next(r for r in compiled["routing"]["rules"] if r.get("domain") == [ADS_BLOCK_DOMAIN_RULE])
        self.assertIn("trunk-in", ads_rule["inboundTag"])

    def test_standard_compiler_enables_ads_block_by_default_and_reports_status(self):
        default_cfg = json.loads(
            self.client.compile_config_profile("std-node", "reality.example.com", "priv-std")
        )
        self.assertTrue(profile_has_ads_block(default_cfg))
        self.assertEqual(server_routing_ads_status(default_cfg), "enabled")
        self.assertEqual(profile_geodata_cron(default_cfg), "")
        self.assertFalse(profile_has_external_geodata_assets(default_cfg))

        ads_idx = next(
            idx for idx, r in enumerate(default_cfg["routing"]["rules"])
            if r.get("outboundTag") == "BLOCK" and ADS_BLOCK_DOMAIN_RULE in (r.get("domain") or [])
        )
        self.assertEqual(
            default_cfg["routing"]["rules"][ads_idx]["inboundTag"],
            ["vless-reality-std-node", "vless-xhttp-std-node", "vless-ws-std-node", "trojan-grpc-std-node"],
        )

        # Standard ads block survives off / disable and stays before any whitelist or trunk rule.
        with_ru = json.loads(self.client.compile_config_profile(
            "std-node", "reality.example.com", "priv-std",
            server_routing={"preset": "RU", "directDomains": ["domain:ads.ru"]},
            geodata_cron=DEFAULT_GEODATA_CRON,
        ))
        self.assertEqual(profile_geodata_cron(with_ru), "@every 15m")
        ru_rules = with_ru["routing"]["rules"]
        ads_pos = next(i for i, r in enumerate(ru_rules) if r.get("domain") == [ADS_BLOCK_DOMAIN_RULE])
        direct_pos = next(i for i, r in enumerate(ru_rules) if r.get("outboundTag") == "DIRECT")
        self.assertLess(ads_pos, direct_pos)

        legacy_cfg = json.loads(self.client.compile_config_profile(
            "legacy-node", "reality.example.com", "priv-leg", include_ads_block=False,
        ))
        self.assertFalse(profile_has_ads_block(legacy_cfg))
        self.assertEqual(server_routing_ads_status(legacy_cfg), "legacy-missing")
        self.assertTrue(profile_has_external_geodata_assets({"geodata": {"assets": [{"url": "https://x"}]}}))


class TestServerRoutingState(unittest.TestCase):
    def test_legacy_state_unknown_version_and_secret_rejection(self):
        self.assertEqual(get_server_routing_map({"schemaVersion": 2, "nodes": []}), {})
        entry = build_server_routing_state_entry(
            {"preset": "RU", "directDomains": ["domain:example.ru"]},
            "prof-local",
            geodata_release=PINNED_GEODATA_RELEASE,
            geodata_published_at="2026-12-14T22:04:00Z",
            geosite_sha256="a" * 64,
            geoip_sha256="b" * 64,
        )
        self.assertEqual(validate_server_routing_entry(entry)["version"], 1)

        for bad_version in (0, 2, "1", True, None):
            bad = dict(entry, version=bad_version)
            with self.assertRaises(ServerRoutingStateError):
                validate_server_routing_entry(bad)

        for secret_key in ("secretKey", "sshKey", "token", "password", "privateKey"):
            bad = dict(entry, **{secret_key: "leaked"})
            with self.assertRaises(ServerRoutingStateError):
                validate_server_routing_entry(bad)

    def test_atomic_write_uuid_resolution_and_orphans(self):
        entry_local = build_server_routing_state_entry({"preset": "RU"}, "prof-local")
        entry_remote = build_server_routing_state_entry({"preset": "CN"}, "prof-remote")
        state = {
            "localNodeUuid": "node-local-uuid",
            "profileUuid": "prof-local",
            "nodes": [
                {"uuid": "node-remote-uuid", "name": "edge-1", "profileUuid": "prof-remote"},
                {"uuid": "node-no-prof", "name": "edge-2"},
            ],
        }
        set_node_server_routing(state, "node-local-uuid", entry_local)
        set_node_server_routing(state, "node-remote-uuid", entry_remote)
        self.assertEqual(resolve_node_profile_uuid(state, "node-local-uuid"), "prof-local")
        self.assertEqual(resolve_node_profile_uuid(state, "node-remote-uuid"), "prof-remote")
        self.assertEqual(resolve_node_profile_uuid(state, "node-no-prof"), "")

        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "state.json"
            atomic_write_state(state, str(state_path))
            self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o600)
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(get_node_server_routing(loaded, "node-local-uuid")["preset"], "RU")
            self.assertEqual(get_node_server_routing(loaded, "node-remote-uuid")["preset"], "CN")

            bad_state = dict(loaded)
            bad_state["serverRouting"] = {"node-local-uuid": dict(entry_local, version=99)}
            with self.assertRaises(ServerRoutingStateError):
                atomic_write_state(bad_state, str(state_path))

        set_node_server_routing(state, "orphan-uuid", entry_local)
        self.assertEqual(find_orphaned_server_routing_entries(state), ["orphan-uuid"])
        remove_node_server_routing(state, "orphan-uuid")
        self.assertEqual(find_orphaned_server_routing_entries(state), [])


if __name__ == "__main__":
    unittest.main()
