#!/usr/bin/env python3
"""Suite services: static transport-template and outbound-routing checks.

Subscription delivery with User-Agent rules is proven by the real Panel
journeys; the in-process subscription server and its simulation were removed.
Must run with unprivileged user (os.geteuid() != 0).
"""
import json
import os
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from modules.api_client import GoWaveClient


class TestServices(unittest.TestCase):

    def test_euid_separation(self):
        """Services suite must run as unprivileged user."""
        self.assertNotEqual(os.geteuid(), 0, "Suite services must run with os.geteuid() != 0")

    def test_xray_template_proxy_protocol_isolation(self):
        """Only public edge inbounds (REALITY 8443, Vision 8444) must have acceptProxyProtocol: true; 10001-10003 must NOT."""
        templates_dir = REPO_ROOT / "assets" / "xray"

        reality_cfg = json.loads((templates_dir / "vless-reality.json").read_text())
        vision_cfg = json.loads((templates_dir / "vless-vision.json").read_text())
        xhttp_cfg = json.loads((templates_dir / "vless-xhttp.json").read_text())
        ws_cfg = json.loads((templates_dir / "vless-ws.json").read_text())
        trojan_cfg = json.loads((templates_dir / "trojan-grpc.json").read_text())

        # REALITY on 8443 and Vision on 8444 must have acceptProxyProtocol true in tcpSettings
        self.assertEqual(reality_cfg["port"], 8443)
        self.assertTrue(reality_cfg.get("streamSettings", {}).get("tcpSettings", {}).get("acceptProxyProtocol"))
        self.assertEqual(vision_cfg["port"], 8444)
        self.assertTrue(vision_cfg.get("streamSettings", {}).get("tcpSettings", {}).get("acceptProxyProtocol"))

        # Inbounds behind NGINX (10001-10003) must NOT have acceptProxyProtocol
        for cfg, expected_port in [(xhttp_cfg, 10001), (ws_cfg, 10002), (trojan_cfg, 10003)]:
            self.assertEqual(cfg["port"], expected_port)
            ss = cfg.get("streamSettings", {})
            self.assertFalse(ss.get("tcpSettings", {}).get("acceptProxyProtocol", False))
            self.assertFalse(ss.get("sockopt", {}).get("acceptProxyProtocol", False))

    def test_ssrf_outbound_routing_rules(self):
        """Outbound routing rules must block cloud metadata (169.254.0.0/16) and loopback ranges."""
        client = GoWaveClient("http://127.0.0.1:3000")
        raw_json = client.compile_config_profile("test-node", "camou.example.com", "dGVzdC1wcml2YXRlLWtleQ==")
        config = json.loads(raw_json)

        routing_rules = config.get("routing", {}).get("rules", [])
        self.assertTrue(len(routing_rules) >= 2, "Expected at least 2 routing rules")

        # Find block rule
        block_rule = None
        for r in routing_rules:
            if r.get("outboundTag", "").upper() == "BLOCK":
                block_rule = r
                break

        self.assertIsNotNone(block_rule, "No outbound rule with tag 'BLOCK' found")
        blocked_ips = block_rule.get("ip", [])
        self.assertTrue(any("169.254" in ip for ip in blocked_ips), "Expected 169.254 range in blocked IPs")
        self.assertTrue(any("127." in ip or ip == "geoip:private" for ip in blocked_ips),
                        "Expected loopback or geoip:private in blocked IPs")


if __name__ == "__main__":
    unittest.main()
