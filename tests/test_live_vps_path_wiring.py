#!/usr/bin/env python3
"""Suite nonroot: the measured path reaches both phases, the report and the operator.

``openspec/changes/live-vps-unmeasured-hysteria2/specs/live-vps-e2e/spec.md``
promises a measurement in preflight whose verdict is printed before the install
phase, a second measurement in traffic keyed by the case inventory's port, a
comparison that only trusts a preflight record from the same run, and a traffic
phase that may be measured again after an INCOMPLETE result. The runner is driven
through its own ``main`` with the hosts replaced, so the artifact is read from the
side that writes it.
"""
import contextlib
import io
import json
import shutil
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from tools import test_live_vps  # noqa: E402
from tools.live_vps import operator  # noqa: E402
from tools.live_vps.runstate import resume_gate  # noqa: E402
from test_live_vps_status import COMMIT, FakeSSHClient, RunnerCase, fake_config  # noqa: E402

PANEL = "203.0.113.10"
NODE = "203.0.113.11"


def verdict(role, host, port=443, state="blocked"):
    if state == "blocked":
        return {
            "verdict": "blocked", "role": role, "host": host, "port": port,
            "datagrams_sent": 5, "datagrams_received": 0, "control_packets": 1,
            "observed_sources": {},
        }
    return {
        "verdict": "arrived", "attribution": "direct", "role": role, "host": host,
        "port": port, "datagrams_sent": 5, "datagrams_received": 5,
        "observed_sources": {"192.0.2.71": 5},
    }


class PreflightCase(RunnerCase):
    """A fresh preflight run: the directory is created by the runner, not by the case."""

    mode = "preflight"
    status_of = {}
    verdicts = {}

    def setUp(self):
        super().setUp()
        shutil.rmtree(self.run_dir)
        self.stdout = io.StringIO()

    def extra_patches(self):
        dns_ok = SimpleNamespace(
            ok=True, expected_ip=PANEL, record_type="A",
            resolved_ips=[PANEL], error="",
        )
        return [
            mock.patch.object(test_live_vps, "check_control_machine_tools", lambda _c: {}),
            mock.patch.object(test_live_vps, "collect_remote_baseline", lambda _ssh: {}),
            mock.patch.object(test_live_vps, "check_disposable_gate", lambda _b, **_k: (True, [])),
            mock.patch.object(test_live_vps, "verify_all_domains", lambda _c: {"panel": dns_ok}),
            mock.patch.object(test_live_vps, "probe_udp_paths",
                              lambda *_a, **_k: self.verdicts),
        ]

    def run_runner(self, *extra_arguments):
        config_file = self.directory / "config.env"
        config_file.write_text("", encoding="utf-8")
        argv = ["test_live_vps.py", "--mode", "preflight",
                "--run-id", self.run_dir.name, "--config", str(config_file)]
        with contextlib.ExitStack() as stack:
            for patcher in [*self.patches(), *self.extra_patches()]:
                stack.enter_context(patcher)
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(contextlib.redirect_stdout(self.stdout))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            return test_live_vps.main()

    def output(self):
        return self.stdout.getvalue()


class TestPreflightMeasuresAndPrints(PreflightCase, unittest.TestCase):
    verdicts = {f"{NODE}:443": verdict("node", NODE)}

    def test_the_verdict_reaches_result_json(self):
        status = self.run_runner()
        self.assertEqual(status, 0, "a passing preflight is exit 0")
        preflight = self.result()["results"]["preflight"]
        self.assertEqual(preflight["udp_path"], self.verdicts)
        self.assertEqual(preflight["run_id"], self.run_dir.name)

    def test_the_banner_leads_the_output(self):
        self.run_runner()
        output = self.output()
        self.assertIn("ВНИМАНИЕ: ACME STAGING", output)
        self.assertIn("ВНИМАНИЕ: ПУТЬ UDP", output)
        self.assertLess(output.index("ВНИМАНИЕ: ACME STAGING"), output.index("ВНИМАНИЕ: ПУТЬ UDP"))
        self.assertLess(output.index("ВНИМАНИЕ: ПУТЬ UDP"), output.index("E2E Run completed"))

    def test_a_panel_only_run_does_not_name_the_panel(self):
        self.config = fake_config(install_mode="panel-only")
        self.run_runner()
        preflight = self.result()["results"]["preflight"]
        self.assertEqual(list(preflight["udp_path"]), [f"{NODE}:443"])


class TestTrafficMeasuresByInventoryPort(RunnerCase, unittest.TestCase):
    mode = "traffic"

    def setUp(self):
        super().setUp()
        self.probe_calls = []
        self.verdicts = {f"{NODE}:8443": verdict("node", NODE, port=8443)}

    def status_of_default(self):
        return {
            "preflight": {
                "status": "PASS", "run_id": self.run_dir.name,
                "udp_path": {f"{NODE}:8443": verdict("node", NODE, port=8443, state="direct")},
            },
            "verify": {"status": "PASS"},
        }

    def setUpState(self):
        self.status_of = self.status_of_default()

    def extra_patches(self):
        class MihomoResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_exception):
                return False

            def read(self):
                return b"proxies: []\n"

        def probe(targets, ports, **_kwargs):
            self.probe_calls.append((list(targets), list(ports)))
            return self.verdicts

        return [
            mock.patch.object(test_live_vps, "sweep_stale_captures", lambda _ssh: None),
            mock.patch.object(test_live_vps, "get_default_user_short_uuid", lambda _c: "uuid-1"),
            mock.patch.object(test_live_vps, "installed_node_count", lambda _mode: 1),
            mock.patch.object(test_live_vps, "expected_proxy_count", lambda **_k: 1),
            mock.patch.object(test_live_vps, "fetch_and_validate_xray_subscription",
                              lambda *_a, **_k: (True, {})),
            mock.patch.object(test_live_vps, "resolve_attribution_sources",
                              lambda *_a, **_k: ("192.0.2.71", "192.0.2.71", "")),
            mock.patch.object(test_live_vps, "fetch_v2ray_json_outbounds",
                              lambda *_a, **_k: [
                                  {"protocol": "hysteria", "tag": "HY2",
                                   "settings": {"address": NODE, "port": 8443}},
                              ]),
            mock.patch.object(test_live_vps, "run_xray_endpoint_test",
                              lambda **_k: {"status": "PASS", "tag": "HY2"}),
            mock.patch.object(test_live_vps, "run_mihomo_traffic_suite",
                              lambda **_k: {"status": "INCOMPLETE", "results": []}),
            mock.patch.object(test_live_vps, "probe_udp_paths", probe),
            mock.patch.object(test_live_vps.urllib.request, "urlopen",
                              lambda *_a, **_k: MihomoResponse()),
        ]

    def test_the_port_comes_from_the_udp_case_inventory(self):
        self.setUpState()
        self.run_runner()
        self.assertEqual(len(self.probe_calls), 1)
        _targets, ports = self.probe_calls[0]
        self.assertEqual(ports, [8443], "not the constant 443")

    def test_the_verdict_reaches_the_traffic_record(self):
        self.setUpState()
        self.run_runner()
        traffic = self.result()["results"]["traffic"]
        self.assertEqual(traffic["udp_path"], self.verdicts)

    def test_a_changed_path_is_compared_only_inside_one_run(self):
        self.setUpState()
        self.run_runner()
        traffic = self.result()["results"]["traffic"]
        self.assertTrue(traffic["path_changed_since_preflight"])
        self.assertNotIn("preflight_path_stale", traffic)

    def test_the_same_verdict_with_fewer_datagrams_is_not_a_change(self):
        self.setUpState()
        self.verdicts = {
            f"{NODE}:8443": dict(
                verdict("node", NODE, port=8443, state="direct"), datagrams_received=4,
            ),
        }
        self.run_runner()
        traffic = self.result()["results"]["traffic"]
        self.assertFalse(
            traffic["path_changed_since_preflight"],
            "a loss is reported, but arrived/direct is still arrived/direct",
        )
        self.assertEqual(traffic["path_changed_targets"], [])
        self.assertEqual(traffic["path_targets_lost"], [])

    def test_a_foreign_preflight_record_is_stale_not_a_baseline(self):
        self.status_of = self.status_of_default()
        self.status_of["preflight"]["run_id"] = "run-other"
        self.run_runner()
        traffic = self.result()["results"]["traffic"]
        self.assertTrue(traffic["preflight_path_stale"])
        self.assertNotIn("path_changed_since_preflight", traffic)


class TestTheTrafficPhaseIsRemeasurable(unittest.TestCase):
    def gate(self, status, state_run_id="run-x", call_run_id=None):
        state = {
            "test_run_id": state_run_id,
            "repository_commit": COMMIT,
            "config_fingerprint": {"PANEL_IP": PANEL},
            "results": {"verify": {"status": "PASS"}, "traffic": {"status": status}},
        }
        return resume_gate(
            state, run_id=call_run_id or state_run_id, commit=COMMIT,
            config_fingerprint={"PANEL_IP": PANEL}, phase="traffic",
        )

    def test_an_unmeasured_traffic_phase_runs_again(self):
        self.assertTrue(self.gate("INCOMPLETE").ok)

    def test_a_passed_or_failed_traffic_phase_stays_terminal(self):
        for status in ("PASS", "FAIL", "TEARDOWN_FAILED"):
            with self.subTest(status=status):
                self.assertFalse(self.gate(status).ok)

    def test_another_runs_identity_is_still_refused(self):
        self.assertFalse(self.gate("INCOMPLETE", call_run_id="run-other").ok)


class TestTheOperatorDoesNotPrintTheBanner(unittest.TestCase):
    def run_operator(self, acme_mode):
        answers = iter([
            PANEL, "22", "root", "panel.example.invalid", "reality.example.invalid", "",
            NODE, "22", "root", "node.example.invalid", "node-reality.example.invalid", "",
            "admin@example.invalid",
        ])
        prompts = []

        def fake_input(prompt=""):
            prompts.append(prompt)
            return next(answers)

        output = io.StringIO()
        with mock.patch.object(operator, "paramiko", object()), \
             mock.patch.object(operator.shutil, "which", lambda name: f"/usr/bin/{name}"), \
             mock.patch.object(operator, "load_config", side_effect=RuntimeError("stop here")), \
             mock.patch("builtins.input", side_effect=fake_input), \
             contextlib.redirect_stdout(output), \
             contextlib.redirect_stderr(io.StringIO()):
            code = operator.run_interactive(acme_mode, mode="preflight")
        return code, output.getvalue(), prompts

    def test_the_staging_consequence_is_part_of_the_question(self):
        _code, output, prompts = self.run_operator("staging")
        self.assertIn("ACME staging", output)
        self.assertTrue(any("ACME registration email" in prompt for prompt in prompts))
        self.assertNotIn("ВНИМАНИЕ", output, "the framed banner belongs to the runner")
        self.assertNotIn("+---", output)

    def test_production_prints_no_consequence(self):
        _code, output, _prompts = self.run_operator("production")
        self.assertNotIn("ACME staging", output)
        self.assertNotIn("ВНИМАНИЕ", output)


if __name__ == "__main__":
    unittest.main()
