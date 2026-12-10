#!/usr/bin/env python3
"""Suite nonroot: the live runner reports the status a run actually reached.

``openspec/changes/release-integrity/specs/live-vps-e2e/spec.md`` promises two
things a machine without a VPS can hold: a phase whose prerequisite never passed
is INCOMPLETE in both the exit code and the artifact, and a verification failure
names the case instead of disappearing. Both are driven through the product's own
``main``: the SSH clients, the locks, the CA bundle and the Panel are replaced,
everything else — the gates, ``save_run_state``, ``result.json`` — is the real
code, so the exit status and the artifact are read from the side that writes them.
"""
import contextlib
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import test_live_vps  # noqa: E402
from tools.live_vps import deployment  # noqa: E402
from tools.live_vps.runstate import ResumeVerdict  # noqa: E402

COMMIT = "4f8f6b1a2c3d4e5f60718293a4b5c6d7e8f90123"


def fake_config(**overrides) -> SimpleNamespace:
    """The configuration fields the runner reads on the way to a phase gate."""
    config = SimpleNamespace(
        panel_ip="203.0.113.10", panel_ssh_port=22, panel_ssh_user="root",
        panel_ssh_key_path="/dev/null", panel_known_hosts_path="/dev/null",
        node_ip="203.0.113.11", node_ssh_port=22, node_ssh_user="root",
        node_ssh_key_path="/dev/null", node_known_hosts_path="/dev/null",
        acme_mode="staging", panel_domain="panel.example.invalid",
        node_domain="node.example.invalid",
        panel_reality_domain="panel-reality.example.invalid",
        node_reality_domain="node-reality.example.invalid",
        api_timeout=5, panel_vision_domain=None, node_vision_domain=None,
        install_mode="all-in-one", test_traffic_verification=True,
        traffic_timeout=5, node_ready_timeout=5, enable_ipv6=False,
        panel_ipv6=None, node_ipv6=None, reality_fingerprint="",
        expected_panel_egress_ip="", expected_node_egress_ip="",
        test_teardown_policy="KEEP", values={},
    )
    config.__dict__.update(overrides)
    return config


def run_state(status_of: dict) -> dict:
    """A resumable run record whose phases hold the statuses given.

    A phase may be named by its status alone or by the whole record the phase
    writes; both land in ``results`` in the shape the runner reads.
    """
    results = {
        phase: (value if isinstance(value, dict) else {"status": value})
        for phase, value in status_of.items()
    }
    return {
        "test_run_id": "run-status",
        "repository_commit": COMMIT,
        "created_at": "2026-12-01T00:00:00+00:00",
        "config_fingerprint": test_live_vps.build_config_fingerprint(fake_config()),
        "trust": {"acme_mode": "staging"},
        "results": results,
        "overall": "RUNNING",
    }


class FakeSSHClient:
    """A connection that is opened and closed, and never used."""

    def __init__(self, host="", **_kwargs):
        self.host = host

    def run(self, *_args, **_kwargs):
        return SimpleNamespace(ok=True, stdout="", stderr="", returncode=0)

    def close(self):
        return None


class FakeLock:
    def __init__(self, *_args, **_kwargs):
        self.lease_tokens = {}
        self.last_error = ""

    def acquire(self):
        return True

    def release(self):
        return None

    def check_alive(self):
        return True


class FakePanelClient:
    def __init__(self, *_args, **_kwargs):
        pass

    def login(self, username, password):
        return "session-token"


class RunnerCase:
    """Drive ``test_live_vps.main`` with the hosts replaced and nothing else."""

    mode = ""
    status_of = {}

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.directory = Path(self._tmp.name)
        self.run_dir = self.directory / "artifacts" / f"run-{self.mode or 'verify'}"
        self.run_dir.mkdir(parents=True)
        self.credential_reads = []
        self.config = fake_config()

    def read_credentials(self, _ssh):
        self.credential_reads.append(_ssh)
        return {"ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "secret",
                "SCOPED_API_TOKEN": "scoped"}

    def patches(self):
        return [
            mock.patch.object(test_live_vps, "REPO_ROOT", self.directory),
            mock.patch.object(test_live_vps, "artifact_path",
                              lambda _root, _run_id: self.run_dir),
            mock.patch.object(test_live_vps, "load_config", lambda _path: self.config),
            mock.patch.object(test_live_vps, "get_git_head_commit", lambda: COMMIT),
            mock.patch.object(test_live_vps, "SSHClient", FakeSSHClient),
            mock.patch.object(test_live_vps, "LocalLock", FakeLock),
            mock.patch.object(test_live_vps, "RemotePairLock", FakeLock),
            mock.patch.object(test_live_vps, "build_runtime_ca_bundle", lambda _mode: None),
            mock.patch.object(test_live_vps, "create_ssl_context", lambda _bundle: None),
            mock.patch.object(test_live_vps, "check_private_key_file", lambda _path: (True, "")),
            mock.patch.object(test_live_vps, "check_ssh_trust",
                              lambda _host, _port, _path: (True, "")),
            mock.patch.object(test_live_vps, "resume_gate",
                              lambda *_a, **_k: ResumeVerdict(True, "")),
            mock.patch.object(test_live_vps, "E2EPanelClient", FakePanelClient),
            mock.patch.object(test_live_vps, "read_panel_credentials", self.read_credentials),
        ]

    def extra_patches(self):
        return []

    def run_runner(self, *extra_arguments):
        test_live_vps.save_run_state(self.run_dir, run_state(self.status_of))
        config_file = self.directory / "config.env"
        config_file.write_text("", encoding="utf-8")
        argv = ["test_live_vps.py", "--mode", self.mode, "--run-id", self.run_dir.name,
                "--config", str(config_file), *extra_arguments]
        with contextlib.ExitStack() as stack:
            for patcher in [*self.patches(), *self.extra_patches()]:
                stack.enter_context(patcher)
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(contextlib.redirect_stdout(mock.MagicMock()))
            stack.enter_context(contextlib.redirect_stderr(mock.MagicMock()))
            status = test_live_vps.main()
        return status

    def result(self):
        return json.loads((self.run_dir / "result.json").read_text(encoding="utf-8"))


class TestPrerequisiteStatusIsIncomplete(RunnerCase, unittest.TestCase):
    """A phase whose prerequisite never passed is INCOMPLETE, and reads no secret."""

    mode = "verify"
    status_of = {"install": {"status": "INCOMPLETE"}}

    def test_a_verify_run_without_a_passing_install_exits_incomplete(self):
        status = self.run_runner()
        self.assertEqual(status, 2, "INCOMPLETE is exit 2, which is what the artifact says")
        self.assertEqual(self.result()["overall"], "INCOMPLETE")

    def test_the_credential_is_not_read_before_the_gate(self):
        self.run_runner()
        self.assertEqual(self.credential_reads, [],
                         "a run whose install never passed must not touch the credential")

    def test_a_missing_prerequisite_record_is_incomplete_too(self):
        self.status_of = {}
        status = self.run_runner()
        self.assertEqual(status, 2)
        self.assertEqual(self.result()["overall"], "INCOMPLETE")
        self.assertEqual(self.credential_reads, [])

    def test_a_failed_prerequisite_still_fails_the_run(self):
        self.status_of = {"install": {"status": "FAIL"}}
        status = self.run_runner()
        self.assertEqual(status, 1, "a prerequisite that recorded FAIL is a failing run")
        self.assertEqual(self.result()["overall"], "FAIL")


class TestAFailedSubscriptionFetchIsNamed(RunnerCase, unittest.TestCase):
    """The traffic phase names the fetch that never answered."""

    mode = "traffic"
    status_of = {"verify": {"status": "PASS"}}

    def extra_patches(self):
        class MihomoResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_exception):
                return False

            def read(self):
                return b"proxies: []\n"

        def urlopen(request, **_kwargs):
            url = request.full_url if hasattr(request, "full_url") else str(request)
            if url.endswith("/v2ray-json"):
                raise urllib.error.URLError("connection reset by peer")
            return MihomoResponse()

        return [
            mock.patch.object(test_live_vps, "sweep_stale_captures", lambda _ssh: None),
            mock.patch.object(test_live_vps, "get_default_user_short_uuid", lambda _c: "uuid-1"),
            mock.patch.object(test_live_vps, "installed_node_count", lambda _mode: 1),
            mock.patch.object(test_live_vps, "expected_proxy_count", lambda **_k: 1),
            mock.patch.object(test_live_vps, "fetch_and_validate_xray_subscription",
                              lambda *_a, **_k: (True, {})),
            mock.patch.object(test_live_vps, "resolve_attribution_sources",
                              lambda *_a, **_k: ("", "", "no address")),
            mock.patch.object(test_live_vps, "run_mihomo_traffic_suite",
                              lambda **_k: {"status": "PASS", "results": []}),
            mock.patch.object(urllib.request, "urlopen", urlopen),
        ]

    def test_the_failing_fetch_is_named_in_the_traffic_record(self):
        status = self.run_runner()

        self.assertEqual(status, 2, "an unexplained INCOMPLETE is what this case ends")
        report = self.result()
        self.assertEqual(report["overall"], "INCOMPLETE")
        traffic = report["results"]["traffic"]
        self.assertIn("v2ray-json", json.dumps(traffic),
                      "the traffic record does not name the fetch that never answered")
        self.assertEqual(traffic["xray_subscription"]["status"], "INCOMPLETE")
        self.assertIn("v2ray-json", traffic["xray_subscription"]["error"])
        self.assertIn("URLError", traffic["xray_subscription"]["error"])
        named = [case for case in traffic["xray_results"]
                 if case.get("tag") == test_live_vps.V2RAY_JSON_FETCH_CASE]
        self.assertEqual(len(named), 1, "the failure has to be a case in the report")
        self.assertIn("connection reset", named[0]["error"])


class TestSubscriptionFetchRaisesRatherThanEmptying(unittest.TestCase):
    """The helper behind the phase reports a failure instead of returning nothing."""

    def test_a_failed_fetch_raises_for_the_caller_to_record(self):
        def refused(*_args, **_kwargs):
            raise urllib.error.URLError("name resolution failed")

        with mock.patch.object(urllib.request, "urlopen", refused):
            with self.assertRaises(urllib.error.URLError):
                test_live_vps.fetch_v2ray_json_outbounds("panel.example.invalid", "uuid", None)

    def test_an_answered_fetch_returns_the_outbounds_in_both_shapes(self):
        import io

        class Answered:
            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *_exception):
                return False

            def read(self):
                return self.body

        cases = (
            ([{"outbounds": [{"protocol": "vless", "tag": "one"}]}],
             [{"protocol": "vless", "tag": "one"}]),
            ({"outbounds": [{"protocol": "trojan", "tag": "two"}]},
             [{"protocol": "trojan", "tag": "two"}]),
        )
        for body, expected in cases:
            with self.subTest(body=type(body).__name__):
                with mock.patch.object(urllib.request, "urlopen",
                                       lambda *_a, **_k: Answered(json.dumps(body).encode())):
                    self.assertEqual(
                        test_live_vps.fetch_v2ray_json_outbounds("panel.example.invalid", "u", None),
                        expected,
                    )

    def test_the_record_the_phase_appends_names_the_case_and_the_fetch(self):
        record = test_live_vps.xray_fetch_failure_record(
            test_live_vps.describe_fetch_failure(urllib.error.URLError("connection reset"))
        )
        self.assertEqual(record["status"], "INCOMPLETE")
        self.assertEqual(record["tag"], test_live_vps.V2RAY_JSON_FETCH_CASE)
        self.assertIn("v2ray-json subscription fetch failed", record["error"])
        self.assertIn("URLError", record["error"])


class TestPrerequisiteExitStatus(unittest.TestCase):
    def test_panel_policy_failure_stops_both_live_topologies(self):
        for topology in ("all-in-one", "multi-node"):
            with self.subTest(topology=topology), tempfile.TemporaryDirectory() as directory:
                bundle = Path(directory) / "fixture.crt"
                bundle.touch()
                passed = SimpleNamespace(ok=True, stdout="", stderr="")
                failed = SimpleNamespace(ok=False, stdout="", stderr="ReadWritePaths: missing")
                ssh = mock.Mock()
                ssh.run.side_effect = [passed, passed, passed, passed, failed]
                config = fake_config(install_mode=topology)
                with mock.patch.object(deployment, "build_runtime_ca_bundle", return_value=bundle), \
                     mock.patch.object(deployment, "panel_install_command", return_value=("install", {})):
                    ok, details = deployment.install_panel(ssh, config)
                self.assertFalse(ok)
                self.assertEqual(details["stderr"], "ReadWritePaths: missing")
                self.assertEqual(ssh.run.call_args.args, ("bash -s",))
                payload = ssh.run.call_args.kwargs["input_data"]
                self.assertIn("verify_panel_install_policy /opt/gowave", payload)
                self.assertNotIn("update apply", payload)

    """The one rule both gates use, stated as a table."""

    def test_a_failure_is_one_and_a_missing_verdict_is_two(self):
        self.assertEqual(test_live_vps.prerequisite_exit_status("FAIL"), 1)
        self.assertEqual(test_live_vps.prerequisite_exit_status("ERROR"), 1)
        self.assertEqual(test_live_vps.prerequisite_exit_status("TEARDOWN_FAILED"), 1)
        for unfinished in ("INCOMPLETE", "SKIP", "UNKNOWN", "RUNNING", None, ""):
            with self.subTest(status=unfinished):
                self.assertEqual(test_live_vps.prerequisite_exit_status(unfinished), 2)


if __name__ == "__main__":
    unittest.main()
