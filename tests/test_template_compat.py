#!/usr/bin/env python3
"""SUB-COMPAT attributes a four-family failure to the stage that caused it.

The probe itself runs on a provisioned Panel, but the decisions it makes are
pure: which stage an empty answer belongs to, and whether a body that came back
still parses with a route to the exit. These tests drive those decisions with
real upstream bodies and with the three ways a family can fail, so a probe that
rounded every failure into one label would be caught here.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import template_compat as compat

XRAY = json.dumps({
    "outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct"}],
    "routing": {"rules": [{"outboundTag": "proxy"}]},
}).encode()
SINGBOX = json.dumps({
    "outbounds": [{"type": "selector", "tag": "default"}, {"type": "direct", "tag": "direct"}],
    "route": {"rules": [{"outbound": "default"}]},
}).encode()
YAML = b"proxies:\n  - name: n\nproxy-groups:\n  - name: proxy\nrules:\n  - MATCH,proxy\n"


class TestFamilyParsing(unittest.TestCase):
    def test_each_family_reports_a_parseable_body_with_an_exit(self):
        for family, body in (("xray-json", XRAY), ("singbox", SINGBOX),
                             ("mihomo", YAML), ("stash", YAML)):
            with self.subTest(family=family):
                facts = compat.parse_family(family, body)
                self.assertTrue(facts["parse_ok"], facts)
                self.assertTrue(facts["has_exit"], facts)
                self.assertGreater(facts["route_rules"], 0)

    def test_a_body_without_an_exit_is_not_a_working_family(self):
        direct_only = json.dumps({
            "outbounds": [{"tag": "direct"}],
            "routing": {"rules": [{"outboundTag": "direct"}]},
        }).encode()
        self.assertFalse(compat.parse_family("xray-json", direct_only)["has_exit"])
        singbox_direct = json.dumps({
            "outbounds": [{"type": "selector", "tag": "default"}, {"type": "direct", "tag": "direct"}],
            "route": {"rules": [{"outbound": "direct"}]},
        }).encode()
        self.assertFalse(compat.parse_family("singbox", singbox_direct)["has_exit"])

    def test_a_malformed_body_is_a_client_load_failure_not_a_route(self):
        for family, body in (("xray-json", b"{"), ("singbox", b"not json"),
                             ("mihomo", b"proxies: []\n"), ("stash", b"rules:\n")):
            with self.subTest(family=family):
                self.assertFalse(compat.parse_family(family, body)["parse_ok"])

    def test_the_real_upstream_split_bodies_pass_their_contract(self):
        from modules import subscription_presets as presets
        for record in presets.prepare("split-ru"):
            with self.subTest(family=record["family"]):
                facts = compat.parse_family(record["family"], record["body"])
                self.assertTrue(facts["parse_ok"], facts)
                self.assertTrue(facts["has_exit"], facts)


class TestFailureAttribution(unittest.TestCase):
    def test_an_empty_baseline_is_not_blamed_on_the_template(self):
        self.assertEqual(compat.classify({"status": 200, "bytes": 0},
                                         {"status": 200, "bytes": 100,
                                          "parse_ok": True, "has_exit": True}),
                         "baseline")

    def test_a_body_that_disappears_after_the_patch_is_a_panel_render_failure(self):
        self.assertEqual(compat.classify({"status": 200, "bytes": 100},
                                         {"status": 200, "bytes": 0}),
                         "panel-render")
        self.assertEqual(compat.classify({"status": 200, "bytes": 100},
                                         {"status": 500, "bytes": 0}),
                         "panel-render")

    def test_a_served_body_without_a_route_is_a_client_load_failure(self):
        self.assertEqual(compat.classify({"status": 200, "bytes": 100},
                                         {"status": 200, "bytes": 80,
                                          "parse_ok": True, "has_exit": False}),
                         "client-load")
        self.assertEqual(compat.classify({"status": 200, "bytes": 100},
                                         {"status": 200, "bytes": 80,
                                          "parse_ok": False, "has_exit": False}),
                         "client-load")

    def test_a_healthy_family_is_ok(self):
        self.assertEqual(compat.classify({"status": 200, "bytes": 100},
                                         {"status": 200, "bytes": 120,
                                          "parse_ok": True, "has_exit": True}),
                         "ok")


class TestRestoredDocument(unittest.TestCase):
    def test_json_key_order_does_not_make_a_restore_fail(self):
        self.assertTrue(compat.same_body(
            "xray-json", b'{"outbounds": [], "routing": {"rules": []}}',
            b'{"routing": {"rules": []}, "outbounds": []}'))
        self.assertFalse(compat.same_body(
            "xray-json", b'{"outbounds": []}', b'{"outbounds": [{"tag": "proxy"}]}'))
        self.assertFalse(compat.same_body("mihomo", b"proxies: []", b"proxies: [ ]"))


class TestRestoreImage(unittest.TestCase):
    def test_a_json_object_is_serialized_and_a_yaml_row_is_kept_verbatim(self):
        json_row = {"templateType": "XRAY_JSON", "templateJson": {"outbounds": []}}
        self.assertEqual(compat.before_image(json_row)["templateJson"], '{"outbounds":[]}')
        yaml_row = {"templateType": "MIHOMO", "templateJson": "",
                    "encodedTemplateYaml": "cHJveGllczogW10K"}
        self.assertEqual(compat.before_image(yaml_row)["encodedTemplateYaml"],
                         "cHJveGllczogW10K")


if __name__ == "__main__":
    unittest.main()
