"""Unit tests for the Podman E2E server routing acceptance cases and geodata fixtures."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.podman_e2e import catalog, server_routing


def _decode_fields(blob: bytes):
    """Minimal protobuf wire decoder yielding (field_number, wire_type, value)."""
    pos = 0
    while pos < len(blob):
        tag = 0
        shift = 0
        while True:
            byte = blob[pos]
            pos += 1
            tag |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                break
            shift += 7
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val = 0
            shift = 0
            while True:
                byte = blob[pos]
                pos += 1
                val |= (byte & 0x7F) << shift
                if not (byte & 0x80):
                    break
                shift += 7
            yield field_num, wire_type, val
        elif wire_type == 2:
            length = 0
            shift = 0
            while True:
                byte = blob[pos]
                pos += 1
                length |= (byte & 0x7F) << shift
                if not (byte & 0x80):
                    break
                shift += 7
            val = blob[pos : pos + length]
            pos += length
            yield field_num, wire_type, val
        else:
            raise AssertionError(f"unexpected wire_type={wire_type}")


def _decode_geosite_names(blob: bytes):
    names = {}
    for fnum, wtype, val in _decode_fields(blob):
        if fnum == 1 and wtype == 2:
            code = ""
            domains = []
            for sfnum, swtype, sval in _decode_fields(val):
                if sfnum == 1:
                    code = sval.decode("utf-8")
                elif sfnum == 2:
                    dtype = 0
                    dval = ""
                    for dfnum, _, dbytes in _decode_fields(sval):
                        if dfnum == 1:
                            dtype = dbytes
                        elif dfnum == 2:
                            dval = dbytes.decode("utf-8")
                    domains.append((dtype, dval))
            names[code] = domains
    return names


def _decode_geoip_cidrs(blob: bytes):
    out = {}
    for fnum, wtype, val in _decode_fields(blob):
        if fnum == 1 and wtype == 2:
            code = ""
            cidrs = []
            for gfnum, _, gval in _decode_fields(val):
                if gfnum == 1:
                    code = gval.decode("utf-8")
                elif gfnum == 2:
                    ip_b = b""
                    prefix = 0
                    for cfnum, _, cval in _decode_fields(gval):
                        if cfnum == 1:
                            ip_b = cval
                        elif cfnum == 2:
                            prefix = cval
                    cidrs.append((ip_b, prefix))
            out[code] = cidrs
    return out


class TestPodmanServerRouting(unittest.TestCase):
    """Verify protobuf `.dat` fixture builders, compiler probes, case registration, and failure modes."""

    def test_protobuf_geosite_and_geoip_builders_roundtrip(self):
        spec = server_routing.test_dat_categories_for_subnet("203.0.114.254", "203.0.114.0/24")
        geosite_bytes = server_routing.build_test_geosite_dat(spec["geosite_categories"])
        geoip_bytes = server_routing.build_test_geoip_dat(spec["geoip_categories"])

        decoded_sites = _decode_geosite_names(geosite_bytes)
        self.assertEqual(
            decoded_sites["CATEGORY-RU"],
            [(server_routing.DOMAIN_FULL, "ru-match.test"), (server_routing.DOMAIN_ROOT, "ru-sub.test")],
        )
        self.assertEqual(decoded_sites["CATEGORY-ADS-ALL"], [(server_routing.DOMAIN_FULL, "ads-block.test")])

        decoded_ips = _decode_geoip_cidrs(geoip_bytes)
        self.assertIn("RU", decoded_ips)
        self.assertIn("PRIVATE", decoded_ips)
        self.assertEqual(len(decoded_ips["RU"]), 1)
        self.assertEqual(decoded_ips["RU"][0][1], 32)
        self.assertGreaterEqual(len(decoded_ips["PRIVATE"]), 8)

    def test_subnet_fixture_uses_allocated_subnet_and_rejects_foreign_ip(self):
        spec = server_routing.test_dat_categories_for_subnet("198.51.101.254", "198.51.101.0/24")
        self.assertEqual(spec["ru_ip"], "198.51.101.254")
        self.assertTrue(spec["unmatched_ip"].startswith("198.51.101."))
        self.assertNotEqual(spec["unmatched_ip"], spec["ru_ip"])
        with self.assertRaises(ValueError):
            server_routing.test_dat_categories_for_subnet("203.0.114.254", "198.51.101.0/24")

    def test_dual_outbound_and_cascade_configs_preserve_security_and_alt_fallback(self):
        dual = server_routing.build_dual_outbound_xray_config(
            {"log": {"loglevel": "warning"}},
            {"preset": "RU", "directDomains": ["full:ads-block.test"], "directIps": [], "blockDomains": [], "blockIps": []},
            direct_port=30001,
            alt_port=30002,
            socks_port=30003,
            sink_ip="203.0.114.10",
            include_ads_block=True,
        )
        outbounds = {ob["tag"]: ob for ob in dual["outbounds"]}
        self.assertIn("DIRECT", outbounds)
        self.assertIn("ALT_OUT", outbounds)
        self.assertIn("BLOCK", outbounds)
        self.assertEqual(outbounds["DIRECT"]["settings"]["redirect"], "203.0.114.10:30001")
        self.assertEqual(outbounds["ALT_OUT"]["settings"]["redirect"], "203.0.114.10:30002")

        rules = dual["routing"]["rules"]
        self.assertEqual(rules[0]["outboundTag"], "BLOCK")
        self.assertEqual(rules[-1]["outboundTag"], "ALT_OUT")
        ads_idx = next(i for i, r in enumerate(rules) if r.get("domain") == ["geosite:category-ads-all"])
        direct_idx = next(i for i, r in enumerate(rules) if r.get("outboundTag") == "DIRECT" and "domain" in r)
        self.assertLess(ads_idx, direct_idx)

        cascade = server_routing.build_cascade_probe_xray_config(
            {"preset": "RU", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": ["198.51.100.77/32"]},
            direct_port=30011,
            alt_port=30012,
            socks_port=30013,
            trojan_port=30014,
            trunk_in_port=30015,
            sink_ip="203.0.114.10",
            include_ads_block=True,
        )
        c_rules = cascade["routing"]["rules"]
        c_block_ip = [r for r in c_rules if r.get("outboundTag") == "BLOCK" and "198.51.100.77/32" in (r.get("ip") or [])]
        self.assertTrue(c_block_ip)
        self.assertIn("trunk-in", c_block_ip[0]["inboundTag"])
        direct_ob = next(ob for ob in cascade["outbounds"] if ob["tag"] == "DIRECT")
        final_rules = direct_ob["settings"]["finalRules"]
        self.assertTrue(any("198.51.100.77/32" in (fr.get("ip") or []) and fr.get("action") == "block" for fr in final_rules))
        self.assertTrue(any(r.get("outboundTag") == "TRUNK_A" and r.get("user") == ["alice@test"] and r.get("vlessRoute") == "1" for r in c_rules))

    def test_four_cases_registered_in_driver_registry_with_mutation_probes(self):
        registry = catalog.driver_registry()
        expected = {
            "AIO-SERVER-ROUTING": "aio",
            "AIO-SERVER-ROUTING-NEG": "aio",
            "MN-SERVER-ROUTING": "multi-node",
            "MN-SERVER-ROUTING-NEG": "multi-node",
        }
        for case_id, topology in expected.items():
            self.assertIn(case_id, registry)
            self.assertIn(topology, registry[case_id])
            facts = registry[case_id][topology]
            self.assertEqual(facts["driver"].split(":")[0], "server_routing")
            self.assertIn("mutation_probe", facts["evidence"], case_id)
            self.assertIn("mutation_returncode", facts["evidence"], case_id)

    def test_host_python_script_prefers_repo_before_harness(self):
        script = server_routing._host_python_script(
            "import modules.fake_mod as m, tools.fake_tool as t\nprint(m.SRC, t.SRC)\n"
        )
        self.assertIn("_sr_pp=/repo", script)
        self.assertIn("if [ -d /harness ]; then _sr_pp=\"${_sr_pp}:/harness\"; fi", script)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            harness = root / "harness"
            (repo / "modules").mkdir(parents=True)
            (repo / "modules" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "modules" / "fake_mod.py").write_text("SRC = 'from-repo'\n", encoding="utf-8")
            (harness / "modules").mkdir(parents=True)
            (harness / "modules" / "__init__.py").write_text("", encoding="utf-8")
            (harness / "modules" / "fake_mod.py").write_text("SRC = 'from-harness'\n", encoding="utf-8")
            (harness / "tools").mkdir(parents=True)
            (harness / "tools" / "__init__.py").write_text("", encoding="utf-8")
            (harness / "tools" / "fake_tool.py").write_text("SRC = 'tool-from-harness'\n", encoding="utf-8")
            res = subprocess.run(
                [
                    "python3", "-c",
                    "import modules.fake_mod as m, tools.fake_tool as t\nprint(m.SRC, t.SRC)\n",
                ],
                env={**os.environ, "PYTHONPATH": f"{repo}:{harness}"},
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "from-repo tool-from-harness")

    def test_container_import_without_yaml_succeeds(self):
        import sys
        res = subprocess.run(
            [
                sys.executable, "-c",
                "import sys; sys.modules['yaml'] = None; "
                "from tools.podman_e2e import server_routing; "
                "print(server_routing.AIO_CASE_ID, callable(server_routing.build_dual_outbound_xray_config))",
            ],
            capture_output=True, text=True, check=False, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("AIO-SERVER-ROUTING True", res.stdout)

    def test_panel_profile_op_script_unwraps_computed_config_envelope(self):
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "modules").mkdir()
            (root / "modules" / "__init__.py").write_text("", encoding="utf-8")
            (root / "modules" / "api_client.py").write_text(
                (repo_root / "modules" / "api_client.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (root / "modules" / "geodata_refresh.py").write_text(
                (repo_root / "modules" / "geodata_refresh.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (root / "tools" / "podman_e2e").mkdir(parents=True)
            (root / "tools" / "__init__.py").write_text("", encoding="utf-8")
            (root / "tools" / "podman_e2e" / "__init__.py").write_text("", encoding="utf-8")

            computed_doc = {
                "log": {"loglevel": "info"},
                "geodata": {"cron": "@every 15m"},
                "inbounds": [{"tag": f"inb-{i}"} for i in range(5)],
                "routing": {"rules": [{"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "BLOCK"}]},
            }
            live_file = root / "config.json"
            live_file.write_text(json.dumps(computed_doc), encoding="utf-8")

            for variant in (json.dumps(computed_doc), computed_doc):
                payload_json = json.dumps({"response": {"config": variant}})
                stub_ps = f"""import json
from pathlib import Path
CREDENTIALS_FILE = "/dev/null"
def read_credentials(_p):
    return ("admin", "pw")
def login(_p, _u, _pw):
    return None
def payload(body):
    return body.get("response", body) if isinstance(body, dict) else body
class Panel:
    def call(self, method, path, body=None):
        if path.endswith("/computed-config"):
            return 200, json.loads({payload_json!r})
        return 200, {{"response": {{"name": "default", "config": {json.dumps(json.dumps(computed_doc))!r}}}}}
"""
                (root / "tools" / "podman_e2e" / "panel_surface.py").write_text(stub_ps, encoding="utf-8")
                (root / "tools" / "podman_e2e" / "server_routing.py").write_text(
                    "MANAGED_CORE_BIN = '/bin/true'\n"
                    "def wait_for_node_profile_convergence(expected_config, *, read_config, read_core, **kwargs):\n"
                    "    return {'pid': 101, 'starttime': '9001', 'live': read_config()}\n",
                    encoding="utf-8",
                )
                script = server_routing._panel_profile_op_script("verify_ads_live", "prof-1")
                patched = (
                    script
                    .replace("_sr_pp=/repo", f"_sr_pp={str(root)!r}")
                    .replace(
                        "from modules.geodata_refresh import DEFAULT_RUNTIME_DIR, file_sha256, read_core_instance, read_node_internal_config",
                        f"from modules.geodata_refresh import DEFAULT_RUNTIME_DIR, file_sha256, read_core_instance\n"
                        f"def read_node_internal_config(_p):\n"
                        f"    return json.loads({json.dumps(computed_doc)!r})",
                    )
                )
                res = subprocess.run(["bash", "-c", patched], capture_output=True, text=True, check=False, timeout=30)
                self.assertEqual(res.returncode, 0, res.stderr)
                parsed = json.loads(res.stdout)
                self.assertTrue(parsed["computed_ads"], parsed)
                self.assertTrue(parsed["live_ads"], parsed)
                self.assertTrue(parsed["tags_match"], parsed)

    def test_wait_for_node_profile_convergence_waits_out_restart_overlap(self):
        from modules.geodata_refresh import GeodataRefreshError

        expected = {"geodata": {"cron": "@every 1m"}}
        core_outcomes = [
            GeodataRefreshError("Expected exactly 1 live rw-core process, found 2"),
            (101, "9001"),
            GeodataRefreshError("Expected exactly 1 live rw-core process, found 2"),
            (102, "9002"),
            (102, "9002"),
        ]
        state = {"now": 0.0, "reads": 0, "sleeps": 0}

        def read_core():
            outcome = core_outcomes[state["reads"]]
            state["reads"] += 1
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        def clock():
            return state["now"]

        def sleep(seconds):
            state["sleeps"] += 1
            state["now"] += seconds

        result = server_routing.wait_for_node_profile_convergence(
            expected,
            read_config=lambda: {"geodata": {"cron": "@every 1m"}},
            read_core=read_core,
            timeout_seconds=5.0,
            poll_interval=0.5,
            monotonic=clock,
            sleep=sleep,
        )
        self.assertEqual((result["pid"], result["starttime"]), (102, "9002"))
        self.assertEqual(state["reads"], 5)
        self.assertEqual(state["sleeps"], 4)

    def test_wait_for_node_profile_convergence_times_out_naming_overlap(self):
        from modules.geodata_refresh import GeodataRefreshError

        state = {"now": 0.0}

        def clock():
            return state["now"]

        def sleep(seconds):
            state["now"] += seconds

        with self.assertRaises(RuntimeError) as caught:
            server_routing.wait_for_node_profile_convergence(
                {"geodata": {"cron": "@every 1m"}},
                read_config=lambda: {"geodata": {"cron": "@every 1m"}},
                read_core=lambda: (_ for _ in ()).throw(
                    GeodataRefreshError("Expected exactly 1 live rw-core process, found 2")
                ),
                timeout_seconds=2.0,
                poll_interval=1.0,
                monotonic=clock,
                sleep=sleep,
            )
        self.assertIn("found 2", str(caught.exception))

    def test_set_cron_script_waits_for_core_convergence_after_patch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "modules").mkdir()
            (root / "modules" / "__init__.py").write_text("", encoding="utf-8")
            (root / "modules" / "api_client.py").write_text(
                "def profile_has_ads_block(_cfg):\n    return False\n", encoding="utf-8"
            )
            (root / "modules" / "geodata_refresh.py").write_text(
                "DEFAULT_RUNTIME_DIR = '/run/gowave-node'\n"
                "def file_sha256(_p):\n    return '00'\n"
                "def read_core_instance():\n    return (501, '77')\n"
                "def read_node_internal_config(_p):\n    return {}\n",
                encoding="utf-8",
            )
            (root / "tools" / "podman_e2e").mkdir(parents=True)
            (root / "tools" / "__init__.py").write_text("", encoding="utf-8")
            (root / "tools" / "podman_e2e" / "__init__.py").write_text("", encoding="utf-8")
            marker = root / "converged.json"
            current = {"name": "default", "config": {"geodata": {"cron": "@every 15m"}}}
            stub_ps = f"""import json
from pathlib import Path
CREDENTIALS_FILE = "/dev/null"
STATE = {json.dumps(current)!r}
def read_credentials(_p):
    return ("admin", "pw")
def login(_p, _u, _pw):
    return None
def payload(body):
    return body.get("response", body) if isinstance(body, dict) else body
class Panel:
    def call(self, method, path, body=None):
        global STATE
        if method == "GET":
            return 200, {{"response": json.loads(STATE)}}
        if method == "PATCH":
            STATE = json.dumps(body)
            return 200, {{"response": body}}
        return 404, {{}}
"""
            (root / "tools" / "podman_e2e" / "panel_surface.py").write_text(stub_ps, encoding="utf-8")
            stub_sr = f"""import json
from pathlib import Path
MANAGED_CORE_BIN = '/bin/true'
def wait_for_node_profile_convergence(expected_config, *, read_config, read_core, **kwargs):
    Path({str(marker)!r}).write_text(json.dumps({{
        "cron": expected_config.get("geodata", {{}}).get("cron"),
        "pid": read_core()[0],
    }}), encoding="utf-8")
    return {{"pid": 501, "starttime": "77", "live": expected_config}}
"""
            (root / "tools" / "podman_e2e" / "server_routing.py").write_text(stub_sr, encoding="utf-8")
            script = server_routing._panel_profile_op_script("set_cron", "prof-1", cron="@every 1m")
            patched = script.replace("_sr_pp=/repo", f"_sr_pp={str(root)!r}")
            res = subprocess.run(["bash", "-c", patched], capture_output=True, text=True, check=False, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(res.stdout)["live_cron"], "@every 1m")
            converged = json.loads(marker.read_text(encoding="utf-8"))
            self.assertEqual(converged, {"cron": "@every 1m", "pid": 501})
