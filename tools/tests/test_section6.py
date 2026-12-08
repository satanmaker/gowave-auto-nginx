#!/usr/bin/env python3
"""Unit tests for Section 6 modules: mtls, subscriptions, firewall, and nginx."""
from __future__ import annotations

import json
import socket
import ssl
import unittest
from pathlib import Path
import sys
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT))

from live_vps.subscriptions import (
    get_default_user_short_uuid,
    fetch_and_validate_xray_subscription,
    fetch_and_validate_mihomo_subscription,
)
from live_vps.firewall import probe_tcp_port, verify_master_firewall, verify_worker_firewall
from live_vps.nginx import verify_nginx_config_syntax, verify_reality_decoy_fallback
from live_vps.mtls import verify_worker_mtls
from live_vps.redaction import clear_secrets


class TestSection6Modules(unittest.TestCase):
    def setUp(self):
        clear_secrets()

    def tearDown(self):
        clear_secrets()
    def test_subscriptions_short_uuid_redaction(self):
        panel_client = MagicMock()
        panel_client.get_user_by_username.return_value = {"shortUuid": "secret-short-uuid-1234"}

        uuid = get_default_user_short_uuid(panel_client)
        self.assertEqual(uuid, "secret-short-uuid-1234")

        from live_vps.redaction import redact
        self.assertEqual(redact("User sub at https://panel.com/api/sub/secret-short-uuid-1234/clash"),
                         "User sub at https://panel.com/api/sub/[REDACTED]/clash")

    def test_xray_subscription_parsing(self):
        ctx = ssl.create_default_context()
        valid_xray_payload = {
            "outbounds": [
                {"tag": "proxy-1", "protocol": "vless", "streamSettings": {"security": "reality", "realitySettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-2", "protocol": "vless", "streamSettings": {"tlsSettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-3", "protocol": "trojan", "streamSettings": {"tlsSettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-4", "protocol": "vmess", "streamSettings": {"tlsSettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-5", "protocol": "hysteria", "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "panel.example.com", "alpn": ["h3"]}}},
                {"tag": "proxy-6", "protocol": "vless", "streamSettings": {"security": "reality", "realitySettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-7", "protocol": "vless", "streamSettings": {"tlsSettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-8", "protocol": "trojan", "streamSettings": {"tlsSettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-9", "protocol": "vmess", "streamSettings": {"tlsSettings": {"fingerprint": "firefox"}}},
                {"tag": "proxy-10", "protocol": "hysteria", "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "worker.example.com", "alpn": ["h3"]}}},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ]
        }

        mock_resp = MagicMock()
        mock_resp.headers = {"Cache-Control": "no-store"}
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(valid_xray_payload).encode("utf-8")

        with patch("urllib.request.urlopen", return_value=mock_resp), \
             patch("subprocess.run", return_value=MagicMock(returncode=0)):
            ok, res = fetch_and_validate_xray_subscription("panel.example.com", "uuid", ctx, has_vision=False)
            self.assertTrue(ok, res)
            self.assertEqual(res["proxy_outbounds_count"], 10)
            self.assertEqual(res["fingerprint"], "firefox")
            self.assertEqual(res["reality_fingerprint"], "firefox")

    def test_a_mihomo_subscription_without_no_store_is_refused(self):
        # The bucket below pins `ok=True` on a mock that carries no headers at
        # all: before the fetcher read Cache-Control, that passed for a
        # subscription any cache could keep.
        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 200
        mock_resp.headers = {}
        mock_resp.read.return_value = b"proxies: []\nrules:\n  - MATCH,DIRECT\n"

        with patch("urllib.request.urlopen", return_value=mock_resp), \
             patch("subprocess.run", return_value=MagicMock(returncode=0)):
            ok, res = fetch_and_validate_mihomo_subscription(
                "panel.example.com", "uuid", ssl.create_default_context(),
                has_vision=False)
        self.assertFalse(ok)
        self.assertIn("no-store", res["error"])

    def test_mihomo_subscription_parsing(self):
        ctx = ssl.create_default_context()
        valid_yaml_text = """
proxies:
  - name: p1
    type: vless
    client-fingerprint: firefox
  - name: p2
    type: vless
    client-fingerprint: firefox
  - name: p3
    type: trojan
    client-fingerprint: firefox
  - name: p4
    type: vmess
    client-fingerprint: firefox
  - name: p5
    type: hysteria2
    server: panel.example.com
    port: 8443
    sni: panel.example.com
    alpn:
      - h3
  - name: p6
    type: vless
    client-fingerprint: firefox
  - name: p7
    type: vless
    client-fingerprint: firefox
  - name: p8
    type: trojan
    client-fingerprint: firefox
  - name: p9
    type: vmess
    client-fingerprint: firefox
  - name: p10
    type: hysteria2
rules:
  - GEOIP,private,DIRECT,no-resolve
  - MATCH,DIRECT
"""
        mock_resp = MagicMock()
        mock_resp.headers = {"Cache-Control": "no-store"}
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 200
        mock_resp.read.return_value = valid_yaml_text.encode("utf-8")

        with patch("urllib.request.urlopen", return_value=mock_resp), \
             patch("subprocess.run", return_value=MagicMock(returncode=0)):
            ok, res = fetch_and_validate_mihomo_subscription("panel.example.com", "uuid", ctx, has_vision=False)
            self.assertTrue(ok, res)
            self.assertEqual(res["proxies_count"], 10)
            self.assertTrue(res["has_geoip_rule"])
            # The endpoint each proxy was rendered with has to be in the record:
            # a Hysteria2 entry pointing at UDP/443 or a wrong SNI also passes
            # `mihomo -t` and fails only at handshake time.
            self.assertEqual(len(res["endpoints"]), 10)
            hysteria = [item for item in res["endpoints"] if item["type"] == "hysteria2"]
            self.assertEqual(hysteria[0]["port"], 8443)
            self.assertEqual(hysteria[0]["sni"], "panel.example.com")
            self.assertEqual(hysteria[0]["alpn"], ["h3"])

    def _mihomo_subscription_with_reality(self, reality_opts: str, fingerprint: str = "firefox") -> str:
        proxies = [
            "  - name: p1",
            "    type: vless",
            f"    client-fingerprint: {fingerprint}",
            reality_opts.rstrip("\n"),
        ]
        for index in range(2, 9):
            proxies.extend([
                f"  - name: p{index}",
                "    type: vless",
                "    client-fingerprint: firefox",
            ])
        for index in range(9, 11):
            proxies.extend([
                f"  - name: p{index}",
                "    type: hysteria2",
            ])
        return "\n".join(["proxies:"] + proxies + [
            "rules:",
            "  - GEOIP,private,DIRECT,no-resolve",
            "  - MATCH,DIRECT",
            "",
        ])

    def test_mihomo_subscription_requires_reality_hybrid_share(self):
        ctx = ssl.create_default_context()
        legacy = (
            "    reality-opts:\n"
            "      public-key: pk\n"
            "      short-id: sid\n"
        )
        modern = legacy + "      support-x25519mlkem768: true\n"

        for yaml_text, expected_ok in ((legacy, False), (modern, True)):
            mock_resp = MagicMock()
            mock_resp.headers = {"Cache-Control": "no-store"}
            mock_resp.__enter__.return_value = mock_resp
            mock_resp.status = 200
            mock_resp.read.return_value = self._mihomo_subscription_with_reality(yaml_text).encode("utf-8")
            with patch("urllib.request.urlopen", return_value=mock_resp), \
                 patch("subprocess.run", return_value=MagicMock(returncode=0)):
                ok, res = fetch_and_validate_mihomo_subscription("panel.example.com", "uuid", ctx, has_vision=False)
            self.assertEqual(ok, expected_ok, res)
            if not expected_ok:
                self.assertIn("support-x25519mlkem768", res["error"])

    def test_mihomo_subscription_rejects_unexpected_reality_fingerprint(self):
        """A REALITY proxy must advertise the configured (default firefox) uTLS preset."""
        ctx = ssl.create_default_context()
        modern = (
            "    reality-opts:\n"
            "      public-key: pk\n"
            "      short-id: sid\n"
            "      support-x25519mlkem768: true\n"
        )
        mock_resp = MagicMock()
        mock_resp.headers = {"Cache-Control": "no-store"}
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 200
        mock_resp.read.return_value = self._mihomo_subscription_with_reality(
            modern, fingerprint="chrome"
        ).encode("utf-8")
        with patch("urllib.request.urlopen", return_value=mock_resp), \
             patch("subprocess.run", return_value=MagicMock(returncode=0)):
            ok, res = fetch_and_validate_mihomo_subscription("panel.example.com", "uuid", ctx, has_vision=False)
        self.assertFalse(ok)
        self.assertIn("expected 'firefox'", res["error"])

    def test_reality_fingerprint_override_is_honored(self):
        ctx = ssl.create_default_context()
        modern = (
            "    reality-opts:\n"
            "      public-key: pk\n"
            "      short-id: sid\n"
            "      support-x25519mlkem768: true\n"
        )
        mock_resp = MagicMock()
        mock_resp.headers = {"Cache-Control": "no-store"}
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 200
        mock_resp.read.return_value = self._mihomo_subscription_with_reality(
            modern, fingerprint="firefox"
        ).encode("utf-8")
        with patch("urllib.request.urlopen", return_value=mock_resp), \
             patch("subprocess.run", return_value=MagicMock(returncode=0)):
            ok, res = fetch_and_validate_mihomo_subscription(
                "panel.example.com", "uuid", ctx, has_vision=False,
                reality_fingerprint="firefox",
            )
        self.assertTrue(ok, res)
        self.assertEqual(res["reality_fingerprint"], "firefox")

    @patch("live_vps.firewall.socket.create_connection")
    def test_firewall_probe_tcp_classifies_connection_outcomes(self, create_connection):
        create_connection.side_effect = ConnectionRefusedError
        self.assertEqual(
            probe_tcp_port("192.0.2.10", 59999, timeout=0.1),
            (False, "REFUSED"),
        )

        create_connection.side_effect = socket.timeout
        self.assertEqual(
            probe_tcp_port("192.0.2.10", 59999, timeout=0.1),
            (False, "TIMEOUT"),
        )

        create_connection.side_effect = OSError("network unreachable")
        ok, reason = probe_tcp_port("192.0.2.10", 59999, timeout=0.1)
        self.assertFalse(ok)
        self.assertEqual(reason, "ERROR_OSError")

        create_connection.side_effect = None
        create_connection.return_value.__enter__.return_value = MagicMock()
        self.assertEqual(
            probe_tcp_port("192.0.2.10", 59999, timeout=0.1),
            (True, "CONNECTED"),
        )
        self.assertEqual(create_connection.call_count, 4)

    def test_firewall_vantage_overlap_incomplete(self):
        master_ssh = MagicMock()
        worker_ssh = MagicMock()

        master_ssh.run.side_effect = [
            MagicMock(ok=True, stdout="CONNECTED\n"), # positive control
            MagicMock(ok=True, stdout="203.0.113.10\n"), # master ipify
        ]
        worker_ssh.run.side_effect = [
            MagicMock(ok=True, stdout="Rule 1\n"), # ufw
            MagicMock(ok=True, stdout="-A UFW-INPUT -j DROP\n"), # iptables
        ]

        # Patch Control Machine public IP to match Master IP
        with patch("live_vps.firewall.get_control_machine_public_ip", return_value="203.0.113.10"):
            with patch("live_vps.firewall.probe_tcp_port", return_value=(False, "TIMEOUT")):
                res = verify_worker_firewall(master_ssh, worker_ssh, "198.51.100.2")
                self.assertEqual(res["status"], "INCOMPLETE")
                self.assertTrue("separate external vantage required" in res["error"])

    def test_nginx_syntax_check(self):
        ssh = MagicMock()
        ssh.run.return_value = MagicMock(ok=True, stdout="nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n", stderr="")
        ok, out = verify_nginx_config_syntax(ssh)
        self.assertTrue(ok)

    def test_nginx_reality_fallback_does_not_accept_arbitrary_http_200(self):
        with patch("socket.create_connection") as mock_conn:
            mock_tls = MagicMock()
            mock_tls.recv.side_effect = [
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\\\"ok\\\":true}",
                b"",
            ]
            ctx = MagicMock()
            ctx.wrap_socket.return_value = mock_tls
            result = verify_reality_decoy_fallback("192.0.2.20", "reality.example.com", ctx)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("did not return decoy", result["error"])

    def test_nginx_reality_decoy_rejection_on_gowave_leak(self):
        # If the response contains GoWave Panel API strings, decoy check must FAIL
        with patch("socket.create_connection") as mock_conn:
            mock_tls = MagicMock()
            mock_tls.recv.side_effect = [b"HTTP/1.1 200 OK\r\n\r\n{\"gowave\": \"leak\", \"accessToken\": \"abc\"}", b""]
            ctx = MagicMock()
            ctx.wrap_socket.return_value = mock_tls

            res = verify_reality_decoy_fallback("198.51.100.2", "reality.example.com", ctx)
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue("leaked GoWave Panel API" in res["error"])

    def test_mtls_output_parsing_and_401_distinction(self):
        master_ssh = MagicMock()
        # Mock extract_secret_key
        master_ssh.run.side_effect = [
            MagicMock(ok=True, stdout="dGVzdC1zZWNyZXQ=\n"), # rescue raw
            MagicMock(
                ok=True,
                stdout=(
                    "Payload cryptographic verification PASSED\n"
                    "Handshake SUCCESS: TLSv1.3 negotiated\n"
                    "Node response: HTTP/1.1 401 Unauthorized\n"
                ),
                returncode=0
            )
        ]
        res = verify_worker_mtls(master_ssh, "198.51.100.2", panel_client=None)
        self.assertTrue(res["payload_crypto_pass"])
        self.assertTrue(res["mtls_handshake_pass"])
        # 401 is NOT http health pass
        self.assertFalse(res["worker_http_health_pass"])
        self.assertEqual(res["status"], "FAIL")

    def test_mtls_panel_auth_uses_configured_readiness_budget(self):
        """A Worker that reconnects after applying its config profile must not fail mTLS.

        The Panel restarts Xray on the Node right after registration, so the connected
        registry is briefly empty; verification has to poll with the deployment budget
        instead of a short fixed window.
        """
        master_ssh = MagicMock()
        master_ssh.run.side_effect = [
            MagicMock(ok=True, stdout="dGVzdC1zZWNyZXQ=\n"),  # rescue raw
            MagicMock(
                ok=True,
                stdout=(
                    "Payload cryptographic verification PASSED\n"
                    "Handshake SUCCESS: TLSv1.3 negotiated\n"
                    "Node response: HTTP/1.1 200 OK\n"
                    # The verifier's own verdict, which the wrapper now reads
                    # instead of a substring of the output.
                    "mTLS 1.3 control plane verification PASSED.\n"
                ),
                returncode=0,
            ),
        ]
        panel_client = MagicMock()
        panel_client.poll_worker_ready.return_value = True

        res = verify_worker_mtls(
            master_ssh, "198.51.100.2", panel_client=panel_client, ready_timeout=120
        )

        self.assertEqual(res["status"], "PASS")
        self.assertTrue(res["panel_worker_auth_pass"])
        self.assertEqual(res["panel_worker_ready_timeout"], 120)
        panel_client.poll_worker_ready.assert_called_once_with(
            "worker-1", timeout=120, poll_interval=3
        )

    def test_mtls_panel_auth_fails_when_worker_never_reconnects(self):
        master_ssh = MagicMock()
        master_ssh.run.side_effect = [
            MagicMock(ok=True, stdout="dGVzdC1zZWNyZXQ=\n"),
            MagicMock(
                ok=True,
                stdout=(
                    "Payload cryptographic verification PASSED\n"
                    "Handshake SUCCESS: TLSv1.3 negotiated\n"
                    "Node response: HTTP/1.1 200 OK\n"
                    # The verifier's own verdict, which the wrapper now reads
                    # instead of a substring of the output.
                    "mTLS 1.3 control plane verification PASSED.\n"
                ),
                returncode=0,
            ),
        ]
        panel_client = MagicMock()
        panel_client.poll_worker_ready.return_value = False

        res = verify_worker_mtls(
            master_ssh, "198.51.100.2", panel_client=panel_client, ready_timeout=30
        )

        self.assertEqual(res["status"], "FAIL")
        self.assertFalse(res["panel_worker_auth_pass"])


if __name__ == "__main__":
    unittest.main()
