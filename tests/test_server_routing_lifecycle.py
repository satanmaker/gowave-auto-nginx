#!/usr/bin/env python3
"""Suite nonroot: server routing target verification, migration, and timer lifecycle (Tasks 2.2, 2.3, 2.7)."""
import fcntl
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from modules.api_client import (  # noqa: E402
    GoWaveClient,
    MANDATORY_BLOCK_IPS,
    atomic_write_state,
    build_server_routing_state_entry,
    get_node_server_routing,
    rename_profile_domains,
    rewrite_state_identity,
    rollback_provisioning,
    set_node_server_routing,
)
from modules.server_routing_runtime import (  # noqa: E402
    ServerRoutingRuntimeError,
    check_profile_shared_with_other_nodes,
    configs_match_runtime,
    is_managed_standard_profile,
    migrate_managed_profile_to_standard,
    verify_core_policy_compatibility,
    verify_runtime_readback_local,
)

NODE_SH = REPO_ROOT / "modules" / "node.sh"
NODE_AUTO_SH = REPO_ROOT / "gowave-node-auto.sh"
GOWAVE_AUTO_SH = REPO_ROOT / "gowave-auto.sh"
BACKUP_SH = REPO_ROOT / "assets" / "backup" / "gowave-backup.sh"


class _PanelStub:
    def __init__(self):
        self.profiles = {}
        self.nodes = {}
        self.hosts = {}


def _make_panel_handler(state: _PanelStub):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, status: int, body: dict):
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/api/nodes":
                self._send(200, {"response": {"nodes": list(state.nodes.values())}})
            elif self.path == "/api/config-profiles":
                self._send(200, {"response": {"configProfiles": [{"uuid": k, **v} for k, v in state.profiles.items()]}})
            elif self.path.startswith("/api/config-profiles/") and self.path.endswith("/computed-config"):
                uid = self.path.split("/")[3]
                prof = state.profiles.get(uid, {})
                self._send(200, {"response": {"config": prof.get("config", "{}")}})
            elif self.path == "/api/hosts":
                self._send(200, {"response": {"hosts": list(state.hosts.values())}})
            else:
                self._send(404, {"message": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length) if length else b""
            if self.path == "/api/auth/login":
                self._send(200, {"response": {"accessToken": "tok-stub"}})
            else:
                self._send(404, {"message": "not found"})

        def do_PATCH(self):
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            if self.path.startswith("/api/config-profiles/"):
                uid = self.path.split("/")[3]
                state.profiles[uid] = {"name": payload.get("name", "P"), "config": payload.get("config", "{}")}
                self._send(200, {"response": {"uuid": uid, **state.profiles[uid]}})
            else:
                self._send(404, {"message": "not found"})

    return _Handler


class _UnixGetConfigServer:
    def __init__(self, socket_path: Path, token: str, payload_fn):
        self.socket_path = socket_path
        self.token = token
        self.payload_fn = payload_fn
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(socket_path))
        self._sock.listen(5)
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self._sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                req = conn.recv(4096).decode("utf-8", errors="replace")
                if f"token={self.token}" in req and "/internal/get-config" in req:
                    body = json.dumps(self.payload_fn()).encode("utf-8")
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                        + body
                    )
                else:
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

    def close(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class TestServerRoutingLifecycle(unittest.TestCase):
    def _legacy_managed_profile(self, *, domain="old.example.com", panel="panel.example.com"):
        return {
            "log": {"access": "/dev/null", "loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "vless-reality-node-1",
                    "port": 8443,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": "client-1", "email": "default-user"}]},
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "privateKey": "priv-keep-me",
                            "shortIds": ["abcd1234"],
                            "serverNames": [domain],
                        },
                    },
                },
                {
                    "tag": "hy2-node-1",
                    "port": 443,
                    "protocol": "hysteria",
                    "streamSettings": {
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": panel,
                            "certificates": [{"certificateFile": f"/etc/letsencrypt/live/{panel}/fullchain.pem"}],
                        },
                    },
                },
            ],
            "outbounds": [
                {"tag": "DIRECT", "protocol": "freedom"},
                {"tag": "BLOCK", "protocol": "blackhole"},
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "ip": ["geoip:private"], "outboundTag": "BLOCK"},
                    {"type": "field", "protocol": ["bittorrent"], "outboundTag": "BLOCK"},
                ],
            },
        }

    def test_core_compatibility_and_local_xray_location_asset_verification(self):
        pinned = verify_core_policy_compatibility("Xray 26.11.9 (Xray, Penetrates Everything.) 2026", "RU")
        self.assertTrue(pinned["pinned"])
        self.assertEqual(pinned["preset"], "RU")

        for preset in ("RU", "CN", "IR"):
            with self.assertRaises(ServerRoutingRuntimeError):
                verify_core_policy_compatibility("Xray 26.12.1 (Xray, Penetrates Everything.)", preset)

        latest_off = verify_core_policy_compatibility("Xray 26.12.1 (Xray, Penetrates Everything.)", "off")
        self.assertEqual(latest_off["preset"], "off")
        self.assertFalse(latest_off["pinned"])

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            node_dir = root / "opt-node"
            assets_dir = root / "custom-assets"
            systemd_dir = root / "systemd"
            dropin_dir = systemd_dir / "gowave-node.service.d"
            lock_file = root / "geodata.lock"
            node_dir.mkdir()
            assets_dir.mkdir()
            dropin_dir.mkdir(parents=True)

            (dropin_dir / "20-assets.conf").write_text(
                f'[Service]\nEnvironment="XRAY_LOCATION_ASSET={assets_dir}"\n',
                encoding="utf-8",
            )
            (assets_dir / "geosite.dat").write_bytes(b"GS")
            (assets_dir / "geoip.dat").write_bytes(b"GI")

            seen_env_file = root / "seen-asset.txt"
            core_bin = node_dir / "rw-core"
            core_bin.write_text(
                f"""#!/usr/bin/env bash
if [[ "$1" == "version" ]]; then
    echo "Xray 26.11.9 (Xray, Penetrates Everything.)"
    exit 0
fi
if [[ "$1" == "run" && "$2" == "-test" ]]; then
    printf '%s' "${{XRAY_LOCATION_ASSET:-}}" > "{seen_env_file}"
    [[ -f "${{XRAY_LOCATION_ASSET:-}}/geosite.dat" && -f "${{XRAY_LOCATION_ASSET:-}}/geoip.dat" ]]
    exit $?
fi
exit 1
""",
                encoding="utf-8",
            )
            core_bin.chmod(0o755)

            cand = root / "candidate.json"
            cand.write_text(json.dumps(migrate_managed_profile_to_standard(self._legacy_managed_profile())), encoding="utf-8")

            proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'source "{NODE_SH}" && GOWAVE_SYSTEMD_DIR="{systemd_dir}" GOWAVE_NODE_GEODATA_LOCK_FILE="{lock_file}" verify_local_node_candidate_config "{cand}" RU "{node_dir}" 0',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(seen_env_file.read_text(encoding="utf-8"), str(assets_dir))

            # External GEOIP_URL in .env must refuse before rw-core test
            (node_dir / ".env").write_text("GEOIP_URL=https://evil.example/geoip.dat\n", encoding="utf-8")
            refused = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'source "{NODE_SH}" && GOWAVE_SYSTEMD_DIR="{systemd_dir}" GOWAVE_NODE_GEODATA_LOCK_FILE="{lock_file}" verify_local_node_candidate_config "{cand}" off "{node_dir}" 0',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("GEOIP_URL", refused.stderr)

    def test_remote_ssh_validation_rejects_unpinned_known_hosts_and_leading_dash(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            kh = root / "known_hosts"
            kh.write_text("", encoding="utf-8")
            ssh_log = root / "ssh.log"
            stub_ssh = root / "fake-ssh"
            stub_ssh.write_text(
                f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{ssh_log}"\ncat >/dev/null\nexit 0\n',
                encoding="utf-8",
            )
            stub_ssh.chmod(0o755)
            key_file = root / "id_ed25519"
            key_file.write_text("PRIVATE", encoding="utf-8")

            # Unpinned known_hosts refuses before SSH runs
            unpinned = subprocess.run(
                ["bash", str(NODE_AUTO_SH), "remote_verify_candidate", "203.0.113.10", "22", "root", "RU", "0"],
                input="{}",
                capture_output=True,
                text=True,
                env={**os.environ, "SSH_KNOWN_HOSTS": str(kh), "GOWAVE_SSH_BIN": str(stub_ssh)},
                check=False,
            )
            self.assertNotEqual(unpinned.returncode, 0)
            self.assertIn("not pre-pinned", unpinned.stderr)
            self.assertFalse(ssh_log.exists())

            # Pin known_hosts entry cleanly and test leading-dash refusals
            kh.write_text("203.0.113.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey\n", encoding="utf-8")
            bad_user = subprocess.run(
                ["bash", str(NODE_AUTO_SH), "remote_refresh_geodata", "203.0.113.10", "22", "-oProxyCommand=id"],
                capture_output=True,
                text=True,
                env={**os.environ, "SSH_KNOWN_HOSTS": str(kh), "GOWAVE_SSH_BIN": str(stub_ssh)},
                check=False,
            )
            self.assertEqual(bad_user.returncode, 2)
            self.assertFalse(ssh_log.exists())

            bad_rel = subprocess.run(
                ["bash", str(NODE_AUTO_SH), "remote_refresh_geodata", "203.0.113.10", "22", "root", "--help"],
                capture_output=True,
                text=True,
                env={**os.environ, "SSH_KNOWN_HOSTS": str(kh), "GOWAVE_SSH_BIN": str(stub_ssh)},
                check=False,
            )
            self.assertEqual(bad_rel.returncode, 2)
            self.assertFalse(ssh_log.exists())

            # Valid one-shot SSH invocation uses BatchMode + StrictHostKeyChecking + -i and leaves no key file behind
            before_files = set(root.iterdir())
            ok = subprocess.run(
                ["bash", str(NODE_AUTO_SH), "remote_verify_candidate", "203.0.113.10", "22", "root", "off", "0"],
                input="{}",
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "SSH_KNOWN_HOSTS": str(kh),
                    "GOWAVE_SSH_BIN": str(stub_ssh),
                    "GOWAVE_SSH_KEY": str(key_file),
                },
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            logged = ssh_log.read_text(encoding="utf-8")
            self.assertIn("-o BatchMode=yes", logged)
            self.assertIn("-o StrictHostKeyChecking=yes", logged)
            self.assertIn(f"-i {key_file}", logged)
            # Only ssh.log was added in temp workspace; no temp SSH key written on disk
            self.assertEqual(set(root.iterdir()) - before_files, {ssh_log})

    def test_profile_migration_shared_refusal_domain_change_and_runtime_readback(self):
        legacy = self._legacy_managed_profile()
        self.assertTrue(is_managed_standard_profile(legacy))
        self.assertFalse(is_managed_standard_profile({"outbounds": [{"tag": "CUSTOM", "protocol": "freedom"}], "routing": {"rules": []}}))

        policy = {
            "version": 1,
            "preset": "RU",
            "directDomains": ["domain:example.org"],
            "directIps": ["198.51.100.0/24"],
            "blockDomains": ["domain:blocked.example.test"],
            "blockIps": ["203.0.113.55/32"],
        }
        migrated = migrate_managed_profile_to_standard(legacy, policy_entry=policy)
        self.assertEqual(migrated["geodata"]["cron"], "@every 15m")
        self.assertEqual(migrated["log"]["loglevel"], "info")
        self.assertEqual(migrated["routing"]["domainStrategy"], "AsIs")
        # Existing inbound keys, shortIds, and clients preserved verbatim
        self.assertEqual(
            migrated["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"],
            "priv-keep-me",
        )
        self.assertEqual(migrated["inbounds"][0]["settings"]["clients"], [{"id": "client-1", "email": "default-user"}])
        # Ads block precedes user rules and DIRECT rules
        rules = migrated["routing"]["rules"]
        ads_idx = next(i for i, r in enumerate(rules) if r.get("domain") == ["geosite:category-ads-all"])
        direct_idx = next(i for i, r in enumerate(rules) if r.get("outboundTag") == "DIRECT")
        self.assertLess(ads_idx, direct_idx)
        # Mandatory SSRF finalRules + custom blockIps present
        direct_out = next(o for o in migrated["outbounds"] if o.get("tag") == "DIRECT")
        final_ips = [ip for fr in direct_out["settings"]["finalRules"] for ip in fr.get("ip", [])]
        for cidr in MANDATORY_BLOCK_IPS:
            self.assertIn(cidr, final_ips)
        self.assertIn("203.0.113.55/32", final_ips)

        # Runtime readback tolerates GoWave Node's injected api rule and inbound clients while checking exact routing/outbounds
        with tempfile.TemporaryDirectory() as tmpdir:
            sock = Path(tmpdir) / "node.sock"
            live_payload = json.loads(json.dumps(migrated))
            live_payload["inbounds"].append({"tag": "api", "protocol": "dokodemo-door"})
            live_payload["inbounds"][0]["settings"]["clients"].append({"id": "new-dynamic-user", "email": "u2"})
            live_payload["outbounds"].append({"tag": "api", "protocol": "freedom"})
            live_payload["routing"]["rules"].insert(
                0, {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
            )
            srv = _UnixGetConfigServer(sock, "secret-token", lambda: live_payload)
            conn_file = Path(tmpdir) / "connection.json"
            conn_file.write_text(json.dumps({"socket": str(sock), "token": "secret-token"}), encoding="utf-8")
            try:
                ok, diffs = configs_match_runtime(migrated, live_payload)
                self.assertTrue(ok, diffs)
                res = verify_runtime_readback_local(
                    migrated,
                    runtime_dir=Path(tmpdir),
                    core_reader=lambda: (31337, "12345"),
                    service_checker=lambda: True,
                    error_checker=lambda: [],
                    timeout_s=2.0,
                )
                self.assertEqual(res["pid"], 31337)
            finally:
                srv.close()

        # Shared profile refusal and domain-change preservation via stub Panel
        panel_state = _PanelStub()
        panel_state.profiles["prof-shared"] = {"name": "Shared", "config": json.dumps(migrated)}
        panel_state.nodes["node-1"] = {
            "uuid": "node-1",
            "name": "N1",
            "address": "203.0.113.10",
            "port": 3002,
            "configProfile": {"activeConfigProfileUuid": "prof-shared"},
        }
        panel_state.nodes["node-2"] = {
            "uuid": "node-2",
            "name": "N2",
            "address": "203.0.113.20",
            "port": 3002,
            "configProfile": {"activeConfigProfileUuid": "prof-shared"},
        }
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_panel_handler(panel_state))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = GoWaveClient(f"http://127.0.0.1:{server.server_port}")
            client.login("admin", "secret")
            with self.assertRaises(ServerRoutingRuntimeError):
                check_profile_shared_with_other_nodes(client, "prof-shared", "node-1")

            # After removing node-2, domain-change keeps ads block, geodata.cron, and serverRouting
            del panel_state.nodes["node-2"]
            identity = {
                "profileUuids": ["prof-shared"],
                "nodes": [{"uuid": "node-1", "name": "N1", "address": "203.0.113.10", "port": 3002, "nodeDomain": "oldn.example.com", "realityDomain": "old.example.com", "profileUuid": "prof-shared"}],
            }
            changed = rename_profile_domains(
                client, identity, "old.example.com", "new.example.com",
                previous_panel="panel.example.com", new_panel="panel2.example.com",
            )
            self.assertEqual(changed, ["prof-shared"])
            updated_doc = json.loads(panel_state.profiles["prof-shared"]["config"])
            self.assertEqual(updated_doc["geodata"]["cron"], "@every 15m")
            self.assertTrue(any(r.get("domain") == ["geosite:category-ads-all"] for r in updated_doc["routing"]["rules"]))

            state_doc = {
                "schemaVersion": 2,
                "panelDomain": "panel.example.com",
                "realityDomain": "old.example.com",
                "nodes": list(identity["nodes"]),
            }
            set_node_server_routing(
                state_doc,
                "node-1",
                build_server_routing_state_entry({"preset": "RU"}, "prof-shared"),
            )
            rewrite_state_identity(state_doc, "panel.example.com", "old.example.com", "panel2.example.com", "new.example.com")
            self.assertEqual(get_node_server_routing(state_doc, "node-1")["preset"], "RU")

            # Node rollback removes node-1 serverRouting entry too
            with tempfile.TemporaryDirectory() as tmpdir:
                jpath = Path(tmpdir) / "journal.json"
                spath = Path(tmpdir) / "state.json"
                cpath = Path(tmpdir) / "creds.txt"
                cpath.write_text("ADMIN_USERNAME=admin\nADMIN_PASSWORD=secret\n", encoding="utf-8")
                atomic_write_state(state_doc, str(spath))
                jpath.write_text(json.dumps({
                    "transaction_id": "node_add_N1",
                    "op": "node_add",
                    "state": "NODE_ADD_VERIFYING",
                    "node_name": "N1",
                    "timestamp": "2026-12-15T00:00:00Z",
                    "entities": [{"type": "profile", "uuid": "prof-shared", "action": "adopted"}],
                }), encoding="utf-8")
                ok_rb = rollback_provisioning(
                    str(jpath), str(spath), str(cpath), base_url=f"http://127.0.0.1:{server.server_port}"
                )
                self.assertTrue(ok_rb)
                reloaded = json.loads(spath.read_text(encoding="utf-8"))
                self.assertNotIn("serverRouting", reloaded)
        finally:
            server.shutdown()
            server.server_close()

        # Verify panel-only doesn't get timer in gowave-auto.sh and AIO reapply works locally
        ga_text = GOWAVE_AUTO_SH.read_text(encoding="utf-8")
        self.assertIn('if [[ "$install_mode" == "all-in-one" ]]; then\n        wait_and_install_local_geodata_timer', ga_text)
        self.assertIn("remove_local_geodata_refresh_timer || true", ga_text)
        reapply_branch = ga_text.split("        reapply)", 1)[1].split("        *)", 1)[0]
        self.assertIn("if (( is_local == 1 )); then", reapply_branch)
        self.assertLess(reapply_branch.index("if (( is_local == 1 )); then"), reapply_branch.index("ssh-keygen -F"))

    def test_timer_opt_out_preservation_teardown_and_backup_lock_journal_coordination(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            node_dir = root / "node"
            sysd_dir = root / "systemd"
            lib_dir = root / "lib"
            state_dir = root / "state"
            rt_dir = root / "run"
            lock_file = root / "geodata.lock"
            backup_store = root / "backups"
            recovery_store = root / "recovery"
            for d in (node_dir, sysd_dir, lib_dir, state_dir, rt_dir, backup_store, recovery_store):
                d.mkdir(parents=True, exist_ok=True)
            (node_dir / ".env").write_text("SECRET_KEY=dummy\nNODE_PORT=3002\n", encoding="utf-8")

            sys_log = root / "systemctl.log"
            is_enabled_state = root / "enabled.state"
            is_enabled_state.write_text("enabled\n", encoding="utf-8")
            fake_sys = root / "systemctl"
            fake_sys.write_text(
                f"""#!/usr/bin/env bash
printf '%s\\n' "$*" >> "{sys_log}"
if [[ "$1" == "is-enabled" ]]; then
    val=$(cat "{is_enabled_state}")
    printf '%s\\n' "$val"
    [[ "$val" == "enabled" ]]
    exit $?
fi
exit 0
""",
                encoding="utf-8",
            )
            fake_sys.chmod(0o755)

            env = {
                **os.environ,
                "GOWAVE_SYSTEMD_DIR": str(sysd_dir),
                "GOWAVE_GEODATA_LIB_DIR": str(lib_dir),
                "GOWAVE_NODE_GEODATA_STATE_DIR": str(state_dir),
                "GOWAVE_NODE_RUNTIME_DIR": str(rt_dir),
                "GOWAVE_NODE_GEODATA_LOCK_FILE": str(lock_file),
                "GOWAVE_SYSTEMCTL_BIN": str(fake_sys),
                "GOWAVE_GEODATA_TIMER_SKIP_READY_CHECK": "1",
            }
            # 1. First install enables timer & writes sentinel
            res1 = subprocess.run(
                ["bash", "-c", f'source "{NODE_SH}" && install_local_geodata_refresh_timer "{node_dir}" "{sysd_dir}" "{lib_dir}" "{state_dir}" "{rt_dir}"'],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertTrue((state_dir / "timer-initialized").is_file())
            self.assertTrue((sysd_dir / "gowave-geodata-refresh.timer").is_file())
            self.assertIn("enable --now", sys_log.read_text(encoding="utf-8"))

            # 2. Operator disables timer -> repeat install preserves disable without re-enabling
            sys_log.write_text("", encoding="utf-8")
            is_enabled_state.write_text("disabled\n", encoding="utf-8")
            res2 = subprocess.run(
                ["bash", "-c", f'source "{NODE_SH}" && install_local_geodata_refresh_timer "{node_dir}" "{sysd_dir}" "{lib_dir}" "{state_dir}" "{rt_dir}"'],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertNotIn("enable --now", sys_log.read_text(encoding="utf-8"))

            # 3. Holding geodata lock refuses backup & candidate verification
            with open(lock_file, "a+") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                blocked_bk = subprocess.run(
                    ["bash", str(BACKUP_SH), "backup", "--type", "node", str(root / "out.tar.gz"), str(node_dir)],
                    capture_output=True, text=True, env=env, check=False,
                )
                self.assertNotEqual(blocked_bk.returncode, 0)
                self.assertIn("lock", blocked_bk.stderr.lower())
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

            # 4. Pending refresh journal blocks node backup before creating archive
            (state_dir / "journal.json").write_text(json.dumps({"state": "ROLLBACK_PENDING"}), encoding="utf-8")
            blocked_pending = subprocess.run(
                ["bash", str(BACKUP_SH), "backup", "--type", "node", str(root / "out.tar.gz"), str(node_dir)],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertNotEqual(blocked_pending.returncode, 0)
            self.assertIn("Pending geodata", blocked_pending.stderr)
            self.assertFalse((root / "out.tar.gz").exists())

            # 5. Clear journal -> node backup succeeds; restore succeeds without enabling timer
            (state_dir / "journal.json").write_text(json.dumps({"state": "COMMITTED"}), encoding="utf-8")
            sys_log.write_text("", encoding="utf-8")
            archive = root / "node-bk.tar.gz"
            ok_bk = subprocess.run(
                ["bash", str(BACKUP_SH), "backup", "--type", "node", str(archive), str(node_dir)],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(ok_bk.returncode, 0, ok_bk.stderr)
            ok_rs = subprocess.run(
                ["bash", str(BACKUP_SH), "restore", str(archive), "--type", "node"],
                capture_output=True, text=True,
                env={**env, "NODE_DIR": str(node_dir), "RECOVERY_STORE": str(recovery_store), "JOURNAL_FILE": str(recovery_store / "journal.json")},
                check=False,
            )
            self.assertEqual(ok_rs.returncode, 0, ok_rs.stderr)
            self.assertNotIn("enable --now", sys_log.read_text(encoding="utf-8"))

            # 6. remove_local_geodata_refresh_timer cleans units, script, and sentinel
            rm_res = subprocess.run(
                ["bash", "-c", f'source "{NODE_SH}" && remove_local_geodata_refresh_timer "{sysd_dir}" "{lib_dir}" "{state_dir}"'],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(rm_res.returncode, 0, rm_res.stderr)
            self.assertFalse((sysd_dir / "gowave-geodata-refresh.timer").exists())
            self.assertFalse((lib_dir / "geodata_refresh.py").exists())
            self.assertFalse((state_dir / "timer-initialized").exists())

            # 7. remote_rollback and compensate_remote_node also clean geodata timer units
            node_auto_txt = NODE_AUTO_SH.read_text(encoding="utf-8")
            self.assertEqual(node_auto_txt.count("/etc/systemd/system/gowave-geodata-refresh.timer"), 2)

            # 8. AIO cmd_install passes geodata_cron=DEFAULT_GEODATA_CRON before wait_and_install_local_geodata_timer
            gowave_txt = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
            self.assertIn("server_routing=initial_local_policy,\n    geodata_cron=DEFAULT_GEODATA_CRON,", gowave_txt)

    def test_is_managed_standard_profile_accepts_compiled_mandatory_block_ips(self):
        client = GoWaveClient("http://127.0.0.1:3000")
        raw = client.compile_config_profile(
            "local-node",
            "reality.example.com",
            "priv-key-123",
            panel_domain="panel.example.com",
            include_hysteria2=True,
            server_routing={"preset": "off"},
        )
        self.assertTrue(is_managed_standard_profile(raw))
        migrated = migrate_managed_profile_to_standard(raw, policy_entry={"preset": "RU"})
        self.assertTrue(is_managed_standard_profile(migrated))
        broken = json.loads(raw)
        broken["routing"]["rules"] = [
            r for r in broken["routing"]["rules"]
            if not (r.get("outboundTag") == "BLOCK" and r.get("ip"))
        ]
        self.assertFalse(is_managed_standard_profile(broken))

    def test_configs_match_runtime_ignores_gowave_node_api_inbound_and_outbound(self):
        client = GoWaveClient("http://127.0.0.1:3000")
        expected = json.loads(client.compile_config_profile(
            "local-node",
            "reality.example.com",
            "priv-key-123",
            panel_domain="panel.example.com",
            include_hysteria2=True,
            server_routing={"preset": "off"},
            geodata_cron="@every 15m",
        ))
        actual = json.loads(json.dumps(expected))
        actual["inbounds"].append({"tag": "GOWAVE_NODE_API_INBOUND", "protocol": "dokodemo-door", "sniffing": {"enabled": False}})
        actual["outbounds"].append({"tag": "GOWAVE_NODE_API", "protocol": "freedom"})
        actual["routing"]["rules"].append({"type": "field", "inboundTag": ["GOWAVE_NODE_API_INBOUND"], "outboundTag": "GOWAVE_NODE_API"})
        matched, diffs = configs_match_runtime(expected, actual)
        self.assertTrue(matched, diffs)
        self.assertEqual(diffs, [])

    def test_converge_node_standard_profile_handles_absent_preset_without_none_error(self):
        from modules.api_client import normalize_server_routing_policy, remove_node_server_routing

        gowave_txt = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        self.assertIn("if policy_entry is None:\n    policy_entry = normalize_server_routing_policy({\"preset\": \"off\"})", gowave_txt)
        self.assertNotIn('{"serverRouting": {node_uuid: {"version": 1', gowave_txt)

        policy = normalize_server_routing_policy({"preset": "off"})
        entry = build_server_routing_state_entry(policy, "prof-1")
        st = {"nodes": [{"uuid": "n-1", "profileUuid": "prof-1"}], "serverRouting": {}}
        set_node_server_routing(st, "n-1", entry)
        self.assertEqual(get_node_server_routing(st, "n-1")["preset"], "off")
        remove_node_server_routing(st, "n-1")
        self.assertIsNone(get_node_server_routing(st, "n-1"))

    def test_remote_routing_bundle_is_self_contained_when_extracted(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            res = subprocess.run(
                [
                    "bash", "-c",
                    f'set -Eeuo pipefail; SCRIPT_DIR="{REPO_ROOT}"; '
                    f'source "{NODE_AUTO_SH}"; '
                    f'_build_remote_routing_bundle_b64 | base64 -d | tar -C "{t}" -xzf - && '
                    f'source "{t}/modules/node.sh" && '
                    f'PYTHONPATH="{t}" python3 -c "import modules.server_routing_runtime, modules.geodata_refresh"',
                ],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_compensate_remote_node_scopes_geodata_cleanup_to_host_root(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            scratch_host = root / "host-root"
            scratch_state = root / "state-root"
            (scratch_state / "before").mkdir(parents=True, exist_ok=True)
            targets = [
                scratch_host / "etc/systemd/system/gowave-geodata-refresh.timer",
                scratch_host / "etc/systemd/system/gowave-geodata-refresh.service",
                scratch_host / "usr/local/lib/gowave-node/geodata_refresh.py",
                scratch_host / "var/lib/gowave-node/geodata-refresh/timer-initialized",
            ]
            for p in targets:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("x", encoding="utf-8")

            node_txt = NODE_AUTO_SH.read_text(encoding="utf-8")
            start = node_txt.index("compensate_remote_node() {")
            end = node_txt.index("\nRUNNER_FUNCS", start)
            func_body = node_txt[start:end]
            rm_log = root / "rm_args.log"
            script_path = root / "test_comp.sh"
            script_path.write_text(
                func_body + "\n"
                f'RM_LOG="{rm_log}"\n'
                'systemctl() { return 0; }\n'
                'record_node_package_changes() { return 0; }\n'
                'node_targets_before_image() { printf "%s\\n" "$1/before"; }\n'
                'restore_node_targets_before_image() { return 0; }\n'
                'restore_acme_lineage() { return 0; }\n'
                f'rm() {{ printf "%s\\n" "$@" >> "$RM_LOG"; for a in "$@"; do [[ "$a" == {scratch_host}/* ]] && command rm -f -- "$a"; done; }}\n'
                'NODE_STATE_ROOT="' + str(scratch_state) + '"\n'
                'NODE_HOST_ROOT="' + str(scratch_host) + '"\n'
                '_ACME_TX_ID="tx1"\n'
                '_NODE_SERVICE_WAS_ACTIVE=0\n'
                '_NODE_SERVICE_CONFIGURED=0\n'
                '_NGINX_CONFIGS_CREATED=0\n'
                '_NGINX_BOOTSTRAP_CREATED=0\n'
                '_COVER_UNPACKED=0\n'
                '_UFW_RULES_CONFIGURED=0\n'
                '_SWAP_CREATED_BY_US=0\n'
                '_SYSCTL_CREATED_BY_US=0\n'
                '_DOT_CREATED_BY_US=0\n'
                'NODE_DOMAIN="n.example.com"\n'
                'REALITY_DOMAIN="r.example.com"\n'
                'compensate_remote_node 1 || true\n',
                encoding="utf-8",
            )
            res = subprocess.run(["bash", str(script_path)], capture_output=True, text=True, check=False, timeout=20)
            self.assertEqual(res.returncode, 0, res.stderr)
            for p in targets:
                self.assertFalse(p.exists(), f"{p} should have been removed under NODE_HOST_ROOT")
            rm_lines = [line for line in rm_log.read_text(encoding="utf-8").splitlines() if not line.startswith("-")]
            geodata_lines = [
                line for line in rm_lines
                if "geodata" in line or "timer-initialized" in line
            ]
            self.assertEqual(len(geodata_lines), 4, geodata_lines)
            self.assertTrue(all(line.startswith(str(scratch_host)) for line in geodata_lines), geodata_lines)

    def test_install_local_geodata_timer_retries_transient_empty_config_and_fails_on_timeout(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            node_dir = root / "node"
            sysd_dir = root / "systemd"
            lib_dir = root / "lib"
            state_dir = root / "state"
            rt_dir = root / "run"
            lock_file = root / "geodata.lock"
            for d in (node_dir, sysd_dir, lib_dir, state_dir, rt_dir):
                d.mkdir(parents=True, exist_ok=True)
            (node_dir / ".env").write_text("SECRET_KEY=dummy\nNODE_PORT=3002\n", encoding="utf-8")
            (node_dir / "geosite.dat").write_bytes(b"gs")
            (node_dir / "geoip.dat").write_bytes(b"gi")
            (node_dir / "geodata-manifest.json").write_text(
                json.dumps({
                    "version": 1,
                    "source": "Loyalsoldier/v2ray-rules-dat",
                    "release": "r1",
                    "geositeSha256": hashlib.sha256(b"gs").hexdigest(),
                    "geoipSha256": hashlib.sha256(b"gi").hexdigest(),
                }),
                encoding="utf-8",
            )

            sock_path = root / "node.sock"
            (rt_dir / "connection.json").write_text(json.dumps({"socket": str(sock_path), "token": "tok"}), encoding="utf-8")
            state = {"calls": 0, "force_empty": False}

            class Handler(http.server.BaseHTTPRequestHandler):
                def address_string(self):
                    return "127.0.0.1"
                def do_GET(self):
                    state["calls"] += 1
                    payload = {} if (state["force_empty"] or state["calls"] <= 2) else {"geodata": {"cron": "@every 15m"}, "log": {"loglevel": "info"}}
                    body = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                def log_message(self, fmt, *args):
                    return

            srv = socketserver.UnixStreamServer(str(sock_path), Handler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                fake_sys = root / "systemctl"
                fake_sys.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                fake_sys.chmod(0o755)
                env = {
                    **os.environ,
                    "GOWAVE_SYSTEMD_DIR": str(sysd_dir),
                    "GOWAVE_GEODATA_LIB_DIR": str(lib_dir),
                    "GOWAVE_NODE_GEODATA_STATE_DIR": str(state_dir),
                    "GOWAVE_NODE_RUNTIME_DIR": str(rt_dir),
                    "GOWAVE_NODE_GEODATA_LOCK_FILE": str(lock_file),
                    "GOWAVE_SYSTEMCTL_BIN": str(fake_sys),
                    "GOWAVE_GEODATA_TIMER_READY_TIMEOUT_SEC": "3.0",
                    "GOWAVE_GEODATA_TIMER_READY_INTERVAL_SEC": "0.05",
                }
                ok = subprocess.run(
                    ["bash", "-c", f'source "{NODE_SH}" && install_local_geodata_refresh_timer "{node_dir}" "{sysd_dir}" "{lib_dir}" "{state_dir}" "{rt_dir}"'],
                    capture_output=True, text=True, env=env, check=False, timeout=20,
                )
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertGreaterEqual(state["calls"], 3)
                self.assertTrue((sysd_dir / "gowave-geodata-refresh.timer").is_file())

                state["force_empty"] = True
                fail = subprocess.run(
                    ["bash", "-c", f'source "{NODE_SH}" && install_local_geodata_refresh_timer "{node_dir}" "{sysd_dir}" "{lib_dir}" "{state_dir}" "{rt_dir}"'],
                    capture_output=True, text=True,
                    env={**env, "GOWAVE_GEODATA_TIMER_READY_TIMEOUT_SEC": "0.25", "GOWAVE_GEODATA_TIMER_READY_INTERVAL_SEC": "0.05"},
                    check=False, timeout=20,
                )
                self.assertNotEqual(fail.returncode, 0)
                self.assertIn("Unsupported geodata.cron", fail.stderr)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
