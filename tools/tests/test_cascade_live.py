"""Unit tests for Live VPS EXIT_* configuration keys and Cascade runner (Task 7.5)."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from tools.live_vps.cascade import run_live_cascade_suite
from tools.live_vps.config import load_config


def _base_env_lines():
    return [
        "PANEL_IP=203.0.114.10",
        "PANEL_DOMAIN=panel.example.com",
        "PANEL_REALITY_DOMAIN=panel-rel.example.com",
        "NODE_IP=203.0.114.20",
        "NODE_DOMAIN=node1.example.com",
        "NODE_REALITY_DOMAIN=node1-rel.example.com",
        "SSH_KEY_PATH=/tmp/id_ed25519",
        "SSH_KNOWN_HOSTS=/tmp/known_hosts",
        "GOWAVE_PANEL_VERSION=1.4.1",
        "GOWAVE_NODE_VERSION=1.1.7",
        "GOWAVE_NODE_INSTALLER_COMMIT=" + ("a" * 40),
        "GOWAVE_NODE_INSTALLER_SHA256=" + ("b" * 64),
        "XRAY_SERVER_VERSION=26.11.9",
        "XRAY_CLIENT_VERSION=26.11.9",
        "MIHOMO_CLIENT_VERSION=1.19.34",
    ]


class TestCascadeLiveVPS(unittest.TestCase):
    def _load(self, extra_lines):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = Path(tmp) / "live.env"
            cfg_p.write_text("\n".join(_base_env_lines() + extra_lines) + "\n", encoding="utf-8")
            os.chmod(cfg_p, 0o600)
            return load_config(cfg_p)

    def test_exit_whitelist_keys_and_domain_ip_guards(self):
        cfg = self._load([
            "TEST_CASCADE_SUITE=true",
            "CASCADE_PLACEMENT=three-server",
            "EXIT_IP=203.0.114.30",
            "EXIT_DOMAIN=exit1.example.com",
            "EXIT_REALITY_DOMAIN=exit-rel.example.com",
            "EXIT_VISION_DOMAIN=exit-vis.example.com",
            "EXIT_SSH_PORT=2222",
            "EXPECTED_EXIT_EGRESS_IP=203.0.114.30",
        ])
        self.assertTrue(cfg.TEST_CASCADE_SUITE)
        self.assertEqual(cfg.EXIT_IP, "203.0.114.30")
        self.assertEqual(cfg.EXIT_SSH_PORT, 2222)
        self.assertEqual(cfg.CASCADE_PLACEMENT, "three-server")

        with self.assertRaisesRegex(ValueError, "CASCADE_PLACEMENT=three-server requires EXIT_IP"):
            self._load(["CASCADE_PLACEMENT=three-server"])

        with self.assertRaisesRegex(ValueError, "EXIT_IP must differ"):
            self._load([
                "EXIT_IP=203.0.114.20",
                "EXIT_DOMAIN=exit1.example.com",
                "EXIT_REALITY_DOMAIN=exit-rel.example.com",
            ])

        with self.assertRaisesRegex(ValueError, "collide"):
            self._load([
                "EXIT_IP=203.0.114.30",
                "EXIT_DOMAIN=node1.example.com",
                "EXIT_REALITY_DOMAIN=exit-rel.example.com",
            ])

    def test_run_live_cascade_suite_2server_and_3server_with_clean_teardown(self):
        cfg = self._load(["TEST_CASCADE_SUITE=true", "CASCADE_PLACEMENT=both-2server"])
        cmds = []

        class FakeSSH:
            def run(self, cmd, timeout=180):
                cmds.append(cmd)
                return type("Res", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

        state = {
            "localNodeUuid": "uuid-panel",
            "nodes": [
                {"uuid": "uuid-node", "address": "203.0.114.20"},
                {"uuid": "uuid-exit", "address": "203.0.114.30"},
            ],
        }
        res = run_live_cascade_suite(
            cfg,
            FakeSSH(),
            FakeSSH(),
            state_reader=lambda: state,
            probe_runner=lambda cid, eng, tr: {"ok": True, "udp443": {"marker": "m1"}} if tr == "HYSTERIA2" else {"ok": True},
            quota_checker=lambda cid, pl: {"limited": True, "trunk_double_charged": False, "open_quic": {"observed_s": 2}},
            outage_checker=lambda cid, pl: {"fallback_leaked": False},
        )
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["placements_verified"], ["panel-entry", "panel-exit"])
        self.assertTrue(res["outage_fail_closed"])
        self.assertTrue(res["rollback_clean"])
        self.assertEqual(len(res["udp443_observations"]), 4)
        self.assertTrue(any("cascade remove" in c for c in cmds))

        # Failure triggers clean rollback of added cascades
        cmds.clear()
        cfg3 = self._load([
            "TEST_CASCADE_SUITE=true",
            "CASCADE_PLACEMENT=three-server",
            "EXIT_IP=203.0.114.30",
            "EXIT_DOMAIN=exit1.example.com",
            "EXIT_REALITY_DOMAIN=exit-rel.example.com",
        ])
        fail_res = run_live_cascade_suite(
            cfg3,
            FakeSSH(),
            FakeSSH(),
            state_reader=lambda: state,
            probe_runner=lambda cid, eng, tr: {"ok": False, "error": "boom"},
        )
        self.assertEqual(fail_res["status"], "FAIL")
        self.assertTrue(fail_res["rollback_clean"])
        self.assertTrue(any("cascade add" in c for c in cmds))
        self.assertTrue(any("cascade remove" in c for c in cmds))


if __name__ == "__main__":
    unittest.main()
