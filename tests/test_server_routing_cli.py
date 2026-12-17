#!/usr/bin/env python3
"""Suite nonroot: CLI validation, status output, node resolution, and i18n/menu for `routing` (Tasks 3.1, 5.2)."""
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from modules.api_client import build_server_routing_state_entry, set_node_server_routing  # noqa: E402
from modules.server_routing_cli import (  # noqa: E402
    RoutingCliRuntimeError,
    RoutingCliUsageError,
    cmd_routing_status,
    cmd_status_summary,
    parse_routing_args,
    resolve_node_in_state,
)

GOWAVE_AUTO_SH = REPO_ROOT / "gowave-auto.sh"
I18N_SH = REPO_ROOT / "modules" / "i18n.sh"


class _UnixGetConfigServer:
    def __init__(self, socket_path: Path, token: str, payload: dict):
        self.socket_path = socket_path
        self.token = token
        self.payload = payload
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
                    body = json.dumps(self.payload).encode("utf-8")
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                        + body
                    )

    def close(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class TestServerRoutingCLI(unittest.TestCase):
    def _run_cli(self, *args, env=None):
        return subprocess.run(
            ["bash", str(GOWAVE_AUTO_SH), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env={**os.environ, **(env or {})},
            check=False,
        )

    def test_exit_2_before_root_and_rules_validation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            lock_file = root / "pair.lock"
            base_env = {"GOWAVE_PAIR_LOCK_FILE": str(lock_file)}

            # Invalid syntax / flags / values -> exit 2 before root and without lock
            bad_invocations = [
                ("routing",),
                ("routing", "bogus", "n1"),
                ("routing", "status"),
                ("routing", "set", "n1"),
                ("routing", "set", "n1", "--preset", "US"),
                ("routing", "set", "n1", "--preset", "RU", "--json"),
                ("routing", "set", "n1", "--preset", "RU", "--ssh-port", "0"),
                ("routing", "set", "n1", "--preset", "RU", "--ssh-port", "65536"),
                ("routing", "set", "n1", "--preset", "RU", "--ssh-user", "-oProxyCommand=id"),
                ("routing", "set", "n1", "--preset", "RU", "--ssh-key", "-badkey"),
                ("routing", "refresh-data", "n1", "--release", "--help"),
                ("routing", "disable", "n1", "--unknown"),
            ]
            for cmd in bad_invocations:
                with self.subTest(cmd=cmd):
                    res = self._run_cli(*cmd, env=base_env)
                    self.assertEqual(res.returncode, 2, f"{cmd}: {res.stderr}")
                    self.assertFalse(lock_file.exists())

            # --rules-file edge cases rejected with exit 2 before root
            wild = root / "wild.json"
            wild.write_text(json.dumps({"directDomains": ["*.ru"]}), encoding="utf-8")
            oversized = root / "big.json"
            oversized.write_bytes(b"{}" + b" " * (1024 * 1024 + 5))
            too_many = root / "many.json"
            too_many.write_text(
                json.dumps({"directDomains": [f"domain:h{i}.example.com" for i in range(10001)]}),
                encoding="utf-8",
            )
            for bad_rf in (wild, oversized, too_many):
                res = self._run_cli(
                    "routing", "set", "n1", "--preset", "RU", "--rules-file", str(bad_rf), env=base_env
                )
                self.assertEqual(res.returncode, 2, bad_rf.name)
                self.assertFalse(lock_file.exists())

            # Valid single-label domain:ru and /32-/128 dedup + missing key vs [] semantics
            valid_rf = root / "valid.json"
            valid_rf.write_text(
                json.dumps(
                    {
                        "directDomains": ["domain:ru", "full:Example.COM."],
                        "directIps": ["203.0.113.10", "203.0.113.10/32", "2001:db8::1", "2001:db8::1/128"],
                        "blockIps": [],
                    }
                ),
                encoding="utf-8",
            )
            parsed = parse_routing_args(
                ["set", "NL 1", "--preset", "RU", "--rules-file", str(valid_rf), "--ssh-user", "ops", "--ssh-port", "2222", "--yes"]
            )
            self.assertEqual(parsed["node"], "NL 1")
            self.assertEqual(parsed["ssh_user"], "ops")
            self.assertEqual(parsed["ssh_port"], 2222)
            self.assertTrue(parsed["yes"])

            # Non-root valid mutating commands exit 1 naming root, sudo, su - before lock
            if os.geteuid() != 0:
                for cmd in (
                    ("routing", "set", "n1", "--preset", "RU", "--rules-file", str(valid_rf)),
                    ("routing", "disable", "n1", "--yes"),
                    ("routing", "refresh-data", "n1", "--yes"),
                ):
                    res = self._run_cli(*cmd, env=base_env)
                    self.assertEqual(res.returncode, 1, res.stderr)
                    for kw in ("root", "sudo", "su -"):
                        self.assertIn(kw, res.stderr)
                    self.assertFalse(lock_file.exists())

    def test_node_resolution_unreadable_state_and_status_output_no_secrets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            state_path = root / "state.json"
            journal_path = root / "journal.json"
            assets_dir = root / "assets"
            runtime_dir = root / "runtime"
            geo_state = root / "geostate"
            assets_dir.mkdir()
            runtime_dir.mkdir()
            geo_state.mkdir()

            state_doc = {
                "schemaVersion": 2,
                "localNodeUuid": "uuid-local-1",
                "profileUuid": "prof-local-1",
                "nodes": [
                    {
                        "uuid": "uuid-local-1",
                        "name": "NL 1",
                        "address": "127.0.0.1",
                        "port": 3002,
                        "profileUuid": "prof-local-1",
                    },
                    {"uuid": "uuid-dup-1", "name": "Dup Node", "address": "198.51.100.1", "port": 3002, "profileUuid": "p1"},
                    {"uuid": "uuid-dup-2", "name": "Dup Node", "address": "198.51.100.2", "port": 3002, "profileUuid": "p2"},
                ],
            }
            entry = build_server_routing_state_entry(
                {"preset": "RU", "directDomains": ["domain:example.org"], "blockIps": ["203.0.113.5/32"]},
                "prof-local-1",
                geodata_release="202612142204",
                geodata_published_at="2026-12-14T22:04:00Z",
                geosite_sha256="a" * 64,
                geoip_sha256="b" * 64,
            )
            set_node_server_routing(state_doc, "uuid-local-1", entry)
            set_node_server_routing(
                state_doc,
                "uuid-dup-1",
                build_server_routing_state_entry(
                    {"preset": "off"}, "p1", geodata_release="202612142204"
                ),
            )
            state_path.write_text(json.dumps(state_doc), encoding="utf-8")

            # Spaces & UUID resolution work; duplicate name refuses demanding UUID
            self.assertEqual(resolve_node_in_state(state_doc, "NL 1")["uuid"], "uuid-local-1")
            self.assertEqual(resolve_node_in_state(state_doc, "uuid-dup-2")["address"], "198.51.100.2")
            with self.assertRaises(RoutingCliRuntimeError) as amb:
                resolve_node_in_state(state_doc, "Dup Node")
            self.assertIn("UUID", str(amb.exception))

            # Live local manifest + /internal/get-config -> live scope, separate adsBlock, ZERO secrets
            (assets_dir / "geosite.dat").write_bytes(b"GS")
            (assets_dir / "geoip.dat").write_bytes(b"GI")
            (assets_dir / "geodata-manifest.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "source": "Loyalsoldier/v2ray-rules-dat",
                        "release": "202612150100",
                        "publishedAt": "2026-12-15T01:00:00Z",
                        "geositeSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        "geoipSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    }
                ),
                encoding="utf-8",
            )
            sock = runtime_dir / "node.sock"
            srv = _UnixGetConfigServer(
                sock,
                "TOP_SECRET_UNIX_TOKEN",
                {
                    "inbounds": [{"tag": "vless-in", "streamSettings": {"realitySettings": {"privateKey": "TOP_SECRET_PRIVKEY"}}}],
                    "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "BLOCK", "protocol": "blackhole"}],
                    "routing": {
                        "rules": [
                            {"type": "field", "inboundTag": ["vless-in"], "domain": ["geosite:category-ads-all"], "outboundTag": "BLOCK"}
                        ]
                    },
                },
            )
            (runtime_dir / "connection.json").write_text(
                json.dumps({"socket": str(sock), "token": "TOP_SECRET_UNIX_TOKEN"}), encoding="utf-8"
            )
            try:
                res_json = subprocess.run(
                    [
                        sys.executable, "-m", "modules.server_routing_cli", "status",
                        str(state_path), str(journal_path), str(assets_dir), str(runtime_dir), str(geo_state),
                        "NL 1", "--json",
                    ],
                    cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
                )
                self.assertEqual(res_json.returncode, 0, res_json.stderr)
                parsed = json.loads(res_json.stdout)
                self.assertEqual(parsed["geodata"]["scope"], "live")
                self.assertEqual(parsed["geodata"]["release"], "202612150100")
                self.assertTrue(parsed["adsBlock"]["enabled"])
                self.assertNotIn("TOP_SECRET_UNIX_TOKEN", res_json.stdout)
                self.assertNotIn("TOP_SECRET_PRIVKEY", res_json.stdout)

                # Remote node shows stored snapshot scope
                rem_json = subprocess.run(
                    [
                        sys.executable, "-m", "modules.server_routing_cli", "status",
                        str(state_path), str(journal_path), str(assets_dir), str(runtime_dir), str(geo_state),
                        "uuid-dup-1", "--json",
                    ],
                    cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
                )
                self.assertEqual(rem_json.returncode, 0, rem_json.stderr)
                rem_parsed = json.loads(rem_json.stdout)
                self.assertEqual(rem_parsed["geodata"]["scope"], "stored")
            finally:
                srv.close()

            # Unreadable/corrupt state or journal -> exit 1 & status=unreadable, NEVER off
            journal_path.write_text("{broken-json", encoding="utf-8")
            unreadable_res = subprocess.run(
                [
                    sys.executable, "-m", "modules.server_routing_cli", "status",
                    str(state_path), str(journal_path), str(assets_dir), str(runtime_dir), str(geo_state),
                    "NL 1", "--json",
                ],
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(unreadable_res.returncode, 1)
            self.assertEqual(json.loads(unreadable_res.stdout)["status"], "unreadable")
            self.assertNotEqual(json.loads(unreadable_res.stdout).get("preset"), "off")

            summary = subprocess.run(
                [sys.executable, "-m", "modules.server_routing_cli", "status-summary", str(state_path), str(journal_path)],
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertIn("unreadable", summary.stdout)

    def test_i18n_and_cli_router_expose_routing(self):
        txt = GOWAVE_AUTO_SH.read_text(encoding="utf-8")
        self.assertIn('cmd_routing "$@"', txt)
        self.assertIn("|node|routing|cascade|channel|", txt)
        res = subprocess.run(
            ["bash", "-c", f'source "{I18N_SH}"; LANG=en; t menu.option.server_routing; t routing.warn.sni_spoof'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("routing", res.stdout.lower())
        self.assertIn("sni", res.stdout.lower())

    def test_status_defaults_to_off_when_node_missing_from_server_routing_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            state_path = t / "state.json"
            state_path.write_text(
                json.dumps({
                    "nodes": [{"uuid": "remote-1", "name": "remote-nl", "address": "10.0.0.2", "profileUuid": "p-1"}],
                    "serverRouting": {},
                }),
                encoding="utf-8",
            )
            journal_path = t / "journal.json"
            assets_dir = t / "assets"
            runtime_dir = t / "runtime"
            geo_state = t / "geo"
            res = subprocess.run(
                [
                    sys.executable, "-m", "modules.server_routing_cli", "status",
                    str(state_path), str(journal_path), str(assets_dir), str(runtime_dir), str(geo_state),
                    "remote-1", "--json",
                ],
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["policy"]["preset"], "off")


if __name__ == "__main__":
    unittest.main()
