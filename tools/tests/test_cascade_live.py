"""Unit tests for Live VPS EXIT_* configuration keys and Cascade runner (Task 7.5)."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from tools.live_vps.cascade import (
    _retry_on_transient,
    build_quic_vn_trigger_packet,
    evaluate_quota_usage,
    matches_quic_vn_reply,
    run_live_cascade_suite,
    _select_mihomo_proxy,
    _select_xray_entry,
)
from tools.live_vps.config import load_config
from tools.live_vps.runstate import MUTATING_PHASES, PHASE_PREREQUISITES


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
        "GOWAVE_PANEL_VERSION=1.5.0",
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

    def test_quic_vn_marker_quota_and_selectors(self):
        pkt, dcid, scid = build_quic_vn_trigger_packet("GOWAVE-LIVE-UDP443-abc123")
        self.assertEqual(len(pkt), 1200)
        self.assertIn(b"GOWAVE-LIVE-UDP443-abc123", pkt)
        vn_reply = bytes([0x80]) + b"\x00\x00\x00\x00" + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00\x00\x00\x01"
        self.assertTrue(matches_quic_vn_reply(vn_reply, dcid, scid))
        self.assertFalse(matches_quic_vn_reply(b"\x00\x00", dcid, scid))

        self.assertFalse(evaluate_quota_usage(760_000, total_transferred=720_000))
        self.assertTrue(evaluate_quota_usage(1_300_000, total_transferred=720_000))

        entries = [
            {"remarks": "DE -> US VLESS-REALITY", "outbounds": [{"protocol": "vless", "tag": "cas-rel"}]},
            {"remarks": "US VLESS-REALITY", "outbounds": [{"protocol": "vless", "tag": "dir-rel"}]},
        ]
        # ASCII arrow compatibility
        entries[0]["remarks"] = "DE → US VLESS-REALITY"
        self.assertEqual(_select_xray_entry(entries, "VLESS-REALITY", cascade_only=True)["tag"], "cas-rel")
        self.assertEqual(_select_xray_entry(entries, "VLESS-REALITY", cascade_only=False)["tag"], "dir-rel")

        m_doc = {
            "proxies": [
                {"name": "DE → US HYSTERIA2", "type": "hysteria2"},
                {"name": "US HYSTERIA2", "type": "hysteria2"},
            ],
            "proxy-groups": [{"name": "→ GoWave", "type": "select", "proxies": []}],
        }
        p_cas, grp = _select_mihomo_proxy(m_doc, "HYSTERIA2", cascade_only=True)
        self.assertEqual(p_cas["name"], "DE → US HYSTERIA2")
        self.assertEqual(grp, "→ GoWave")

    def test_runstate_cascade_prerequisite_keeps_mutating_phases_intact(self):
        self.assertEqual(set(MUTATING_PHASES), {"install", "traffic", "negative", "teardown"})
        self.assertEqual(PHASE_PREREQUISITES.get("cascade"), ("install",))

    def test_udp_path_blocked_marks_hysteria2_incomplete_without_failing_tcp(self):
        from types import SimpleNamespace
        from tools.live_vps.cascade import _live_probe_one

        pv = {"203.0.114.10:443": {"verdict": "blocked"}}
        res_hy2 = _live_probe_one(
            engine="xray",
            transport="HYSTERIA2",
            x_entries=[],
            m_parsed={},
            entry_ssh=SimpleNamespace(host="203.0.114.10"),
            exit_ssh=SimpleNamespace(host="203.0.114.20"),
            entry_control_source="198.51.100.1",
            entry_public_ips={"203.0.114.10"},
            expected_exit_egress="203.0.114.20",
            ca_bundle=None,
            acme_mode="staging",
            timeout=15,
            path_verdicts=pv,
        )
        self.assertEqual(res_hy2["status"], "INCOMPLETE")
        self.assertEqual(res_hy2["unmeasured_reason"], "udp_path_blocked")

        cfg = self._load(["TEST_CASCADE_SUITE=true", "CASCADE_PLACEMENT=panel-entry"])

        class FakeSSH:
            def run(self, _cmd, timeout=180):
                _ = timeout
                return type("Res", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

        state = {
            "localNodeUuid": "uuid-panel",
            "nodes": [{"uuid": "uuid-node", "address": "203.0.114.20"}],
        }
        inc_res = run_live_cascade_suite(
            cfg,
            FakeSSH(),
            FakeSSH(),
            state_reader=lambda: state,
            probe_runner=lambda _cid, _eng, tr: (
                {"ok": True, "status": "INCOMPLETE", "udp443": {"status": "INCOMPLETE", "unmeasured_reason": "udp_path_blocked"}}
                if tr == "HYSTERIA2" else {"ok": True}
            ),
            quota_checker=lambda _cid, _pl: {
                "limited": True,
                "trunk_double_charged": False,
                "open_quic": {"status": "INCOMPLETE", "unmeasured_reason": "udp_path_blocked", "observe_seconds": 0},
            },
            outage_checker=lambda _cid, _pl: {"fallback_leaked": False},
        )
        self.assertEqual(inc_res["status"], "INCOMPLETE")
        self.assertTrue(inc_res["outage_fail_closed"])
        self.assertTrue(inc_res["rollback_clean"])

    def test_panel_lease_token_delivered_over_stdin_never_argv(self):
        cfg = self._load(["TEST_CASCADE_SUITE=true", "CASCADE_PLACEMENT=panel-entry"])
        seen = []

        class RecordingSSH:
            def run(self, cmd, timeout=180, input_data=None):
                _ = timeout
                seen.append((cmd, input_data))
                return type("Res", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

        state = {
            "localNodeUuid": "uuid-panel",
            "nodes": [{"uuid": "uuid-node", "address": "203.0.114.20"}],
        }
        res = run_live_cascade_suite(
            cfg,
            RecordingSSH(),
            RecordingSSH(),
            state_reader=lambda: state,
            probe_runner=lambda _cid, _eng, _tr: {"ok": True},
            quota_checker=lambda _cid, _pl: {"limited": True, "trunk_double_charged": False},
            outage_checker=lambda _cid, _pl: {"fallback_leaked": False},
            panel_lease_token="secret-lease-token-xyz",
        )
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(any("cascade add" in cmd and inp == "GOWAVE_LEASE: secret-lease-token-xyz\n" for cmd, inp in seen))
        self.assertTrue(any("cascade remove" in cmd and inp == "GOWAVE_LEASE: secret-lease-token-xyz\n" for cmd, inp in seen))
        self.assertFalse(any("secret-lease-token-xyz" in cmd for cmd, _ in seen))

    def test_retry_on_transient_recovers_after_mid_restart_error(self):
        attempts = {"n": 0}

        def flaky():
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise RuntimeError("transient EOF during reload")
            return {"ok": True}

        from unittest import mock
        with mock.patch("tools.live_vps.cascade.time.sleep"):
            out = _retry_on_transient(flaky, timeout_s=10.0, interval_s=0.1)
        self.assertEqual(out, {"ok": True})
        self.assertEqual(attempts["n"], 3)

    def test_run_live_cascade_suite_preserves_partial_transports_and_annotates_error(self):
        from pathlib import Path
        from tools.live_vps.cascade import run_live_cascade_suite
        from tools.live_vps.config import LiveVPSConfig

        cfg = LiveVPSConfig(raw={}, values={"CASCADE_PLACEMENT": "panel-entry"})
        state = {
            "localNodeUuid": "uuid-panel",
            "nodes": [{"uuid": "uuid-node", "address": "203.0.114.20"}],
        }

        class FakeSSH:
            host = "203.0.114.10"

            def run(self, _cmd, timeout=30, input_text=None):
                class R:
                    ok = True
                    returncode = 0
                    stdout = "{}"
                    stderr = ""

                return R()

        def failing_probe(_cid, eng, tr):
            if eng == "xray" and tr == "VLESS-VISION":
                raise RuntimeError("curl: (35) Recv failure: Connection reset by peer")
            return {"ok": True}

        res = run_live_cascade_suite(
            cfg,
            FakeSSH(),
            FakeSSH(),
            state_reader=lambda: state,
            probe_runner=failing_probe,
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("xray:VLESS-VISION: curl: (35)", res["error"])
        verified_vals = list(res["transports_verified"].values())
        self.assertEqual(verified_vals, [["xray:VLESS-REALITY"]])

    def test_both_2server_removes_entry_cascade_before_exit_cascade_add(self):
        cfg = self._load(["TEST_CASCADE_SUITE=true", "CASCADE_PLACEMENT=both-2server"])
        cmds = []

        class RecordingSSH:
            def run(self, cmd, timeout=180, input_data=None):
                cmds.append(cmd)
                return type("Res", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

        state = {
            "localNodeUuid": "uuid-panel",
            "nodes": [{"uuid": "uuid-node", "address": "203.0.114.20"}],
        }
        res = run_live_cascade_suite(
            cfg,
            RecordingSSH(),
            RecordingSSH(),
            state_reader=lambda: state,
            probe_runner=lambda cid, eng, tr: {"ok": True},
        )
        self.assertEqual(res["status"], "PASS")
        cli_ops = [c for c in cmds if "cascade add" in c or "cascade remove" in c]
        self.assertEqual(len(cli_ops), 4)
        self.assertIn("cascade add", cli_ops[0])
        self.assertIn("cascade remove", cli_ops[1])
        self.assertIn("cascade add", cli_ops[2])
        self.assertIn("cascade remove", cli_ops[3])

    def test_remove_cascade_safe_treats_rc255_as_clean_when_absent_from_state(self):
        cfg = self._load(["TEST_CASCADE_SUITE=true", "CASCADE_PLACEMENT=panel-entry"])

        class DropOnRemoveSSH:
            def run(self, cmd, timeout=180, input_data=None):
                rc = 255 if "cascade remove" in cmd else 0
                return type("Res", (), {"returncode": rc, "stdout": "", "stderr": "ssh closed"})()

        state = {
            "localNodeUuid": "uuid-panel",
            "nodes": [{"uuid": "uuid-node", "address": "203.0.114.20"}],
            "cascades": {},
        }
        res = run_live_cascade_suite(
            cfg,
            DropOnRemoveSSH(),
            DropOnRemoveSSH(),
            state_reader=lambda: state,
            probe_runner=lambda _cid, _eng, _tr: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(res["rollback_clean"])
        self.assertNotIn("rollback errors", res["error"])


if __name__ == "__main__":
    unittest.main()
