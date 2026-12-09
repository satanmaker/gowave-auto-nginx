"""Suite nonroot: Vision's two policy cases, and the endpoint arithmetic they feed.

`tools/podman_e2e/vision.py` decides two sentences before anything is contacted —
which Vision combinations the configuration accepts, and which host owes the
Vision ports — and reads the endpoint total a cluster declares beside them. Each
guard is proven here by damaging exactly what it reads: a parser that stops
refusing a duplicate, a runner that accepts one, a gate that pairs the ports with
the wrong host or drops them from the default set, and a cluster whose counts
disagree with its own nodes. A guard that cannot be shown to fail on its own
damage is not a guard.
"""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import test_live_vps  # noqa: E402
from tools.podman_e2e import vision  # noqa: E402
from tools.podman_e2e.runner import RunContext  # noqa: E402

VISION_PORTS = {8444, 9444}


def context(case: unittest.TestCase, topology: str = "aio") -> RunContext:
    """A run context whose artifact root the case owns and removes.

    The root used to be `artifacts/unit/vision`, which `.gitignore` does not
    cover: constructing a context wrote a run directory into the tree, so a
    unit run left `git status` dirty and nothing ever removed it.
    """
    directory = tempfile.TemporaryDirectory(prefix="gowave-vision-unit-")
    case.addCleanup(directory.cleanup)
    return RunContext(
        topology,
        Path(directory.name),
        budget_seconds=120,
        run_id=f"podman-{topology}-vision-00000000",
    )


def ports(manifest) -> set:
    return set(manifest.get("listening_ports") or [])


def failure(callable_) -> str:
    """The message a damaged case fails with; a failure if it accepted the damage."""
    try:
        callable_()
    except AssertionError as error:
        return str(error)
    raise AssertionError("the case accepted the damage and reported nothing")


def assert_guard(message: str, fragment: str) -> None:
    """The damage has to trip the guard it was aimed at, not an earlier one."""
    if fragment not in message:
        raise AssertionError(
            f"the case failed on a different guard than the one this damage targets: {message}"
        )


class TestVisionUnitArtifacts(unittest.TestCase):
    """A unit run records into a root it owns and leaves the tree untouched."""

    def test_the_context_root_is_a_temporary_directory(self):
        run = context(self)
        self.assertNotIn("artifacts", str(run.artifact_dir.parent))
        self.assertTrue(run.artifact_dir.is_dir())
        # The cleanup registered first is the one that removes it, so this case
        # records the path and the second case proves nothing is left in the tree.
        self.assertTrue(run.artifact_dir.exists())

    def test_no_run_directory_reaches_the_repository(self):
        before = set((REPO_ROOT / "artifacts").glob("unit/**")) if (
            REPO_ROOT / "artifacts").exists() else set()
        case = TestVisionConfigCase("test_the_four_combinations_are_accepted_and_restated")
        result = unittest.TestResult()
        case.run(result)
        self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
        after = set((REPO_ROOT / "artifacts").glob("unit/**")) if (
            REPO_ROOT / "artifacts").exists() else set()
        self.assertEqual(after - before, set(), "a unit run wrote into artifacts/unit")


class TestVisionConfigCase(unittest.TestCase):
    """`VIS-CONFIG` reads the whitelist parser, so the parser is what gets damaged."""

    def test_the_four_combinations_are_accepted_and_restated(self):
        evidence = vision.case_config_contract(context(self))
        self.assertEqual(evidence["combinations"], 4)
        self.assertEqual(evidence["panel_only_vision"], vision.PANEL_VISION_DOMAIN)
        self.assertEqual(evidence["node_only_vision"], vision.NODE_VISION_DOMAIN)
        self.assertEqual(evidence["neither_panel_vision"], "absent")
        self.assertEqual(evidence["duplicate_classes"], 8)
        self.assertEqual(evidence["runner_returncode"], 1)
        self.assertIn("Config parse error", evidence["runner_message"])

    def test_the_field_clause_fails_when_the_parser_drops_a_domain(self):
        dropped = SimpleNamespace(panel_vision_domain=None, node_vision_domain=None)
        with mock.patch.object(vision, "load_config", lambda path: dropped):
            message = failure(lambda: vision.case_config_contract(context(self)))
        assert_guard(message, "the panel-only configuration parsed PANEL_VISION_DOMAIN")

    def test_the_duplicate_clause_fails_when_the_parser_accepts_a_duplicate(self):
        def permissive(path: Path):
            values = dict(
                line.split("=", 1)
                for line in Path(path).read_text(encoding="utf-8").splitlines()
                if "=" in line
            )
            return SimpleNamespace(
                panel_vision_domain=values.get("PANEL_VISION_DOMAIN"),
                node_vision_domain=values.get("NODE_VISION_DOMAIN"),
            )

        with mock.patch.object(vision, "load_config", permissive):
            message = failure(lambda: vision.case_config_contract(context(self)))
        assert_guard(message, "was accepted by the whitelist parser")

    def test_the_runner_clause_fails_when_the_runner_exits_zero(self):
        accepted = SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(vision.subprocess, "run", lambda *a, **k: accepted):
            message = failure(lambda: vision.case_config_contract(context(self)))
        assert_guard(message, "accepted a duplicate Vision domain and exited 0")

    def test_the_run_directory_clause_fails_when_a_run_directory_appears(self):
        run_id = vision.RUN_ID.format(topology="aio")
        directory = REPO_ROOT / "artifacts" / "live-vps" / run_id
        self.addCleanup(lambda: directory.is_dir() and directory.rmdir())

        def creates(path, *a, **k):
            directory.mkdir(parents=True, exist_ok=True)
            return SimpleNamespace(returncode=1, stdout="", stderr="Config parse error: duplicate")

        with mock.patch.object(vision.subprocess, "run", creates):
            message = failure(lambda: vision.case_config_contract(context(self)))
        assert_guard(message, "for a configuration it refused")


class TestVisionGateCase(unittest.TestCase):
    """`VIS-GATE` reads the runner's own eligibility decision, one manifest per host."""

    def run_with(self, transform) -> dict:
        real = test_live_vps.evaluate_preflight_eligibility

        def fake(config, **kwargs):
            return transform(real(config, **kwargs), config, kwargs)

        with mock.patch.object(test_live_vps, "evaluate_preflight_eligibility", fake):
            return vision.case_port_gate(context(self, "multi-node"))

    def failure_with(self, transform) -> str:
        return failure(lambda: self.run_with(transform))

    def test_the_four_combinations_pair_the_gate_with_the_host(self):
        evidence = vision.case_port_gate(context(self))
        self.assertEqual(evidence["combinations"], 4)
        self.assertFalse(evidence["panel_only_panel_gate"])
        self.assertTrue(evidence["panel_only_node_gate"])
        self.assertTrue(evidence["node_only_panel_gate"])
        self.assertFalse(evidence["node_only_node_gate"])
        self.assertEqual(evidence["both_gates"], "False/False")
        self.assertEqual(evidence["neither_gates"], "True/True")
        self.assertEqual(evidence["panel_only_status"], "FAIL")
        self.assertEqual(evidence["unowed_vision_ports_status"], "PASS")
        self.assertEqual(evidence["default_port_status"], "FAIL")

    def test_the_configured_host_clause_fails_when_the_ports_are_never_required(self):
        def accepts_everything(verdict, config, kwargs):
            verdict.update(
                panel_gate_ok=True, node_gate_ok=True, panel_gate_errors=[],
                node_gate_errors=[], status="PASS",
            )
            return verdict

        assert_guard(
            self.failure_with(accepts_everything),
            "while its own Vision domain is configured and the disposable gate accepted it",
        )

    def test_the_unconfigured_host_clause_fails_when_the_set_is_widened_to_the_run(self):
        def widened(verdict, config, kwargs):
            if ports(kwargs["node_baseline"]) & VISION_PORTS and (
                config.panel_vision_domain or config.node_vision_domain
            ):
                verdict["node_gate_ok"] = False
                verdict["node_gate_errors"] = ["port 8444 is in use"]
                verdict["status"] = "FAIL"
            return verdict

        assert_guard(
            self.failure_with(widened),
            "the Node owes no Vision ports, but the gate refused it",
        )

    def test_the_node_clause_fails_when_only_the_panel_is_consulted(self):
        def panel_only(verdict, config, kwargs):
            verdict["node_gate_ok"] = True
            verdict["node_gate_errors"] = []
            verdict["status"] = "PASS" if verdict["panel_gate_ok"] else "FAIL"
            return verdict

        assert_guard(
            self.failure_with(panel_only),
            "the Node holds 8444 and 9444 while its own Vision domain is configured",
        )

    def test_the_exempt_panel_clause_fails_when_the_panel_is_always_held(self):
        def always_held(verdict, config, kwargs):
            if ports(kwargs["panel_baseline"]) & VISION_PORTS:
                verdict["panel_gate_ok"] = False
                verdict["panel_gate_errors"] = ["port 8444 is in use"]
                verdict["status"] = "FAIL"
            return verdict

        assert_guard(
            self.failure_with(always_held),
            "the Panel owes no Vision ports, but the gate refused it",
        )

    def test_the_disabled_clause_fails_when_the_ports_are_demanded_while_off(self):
        def demands_when_off(verdict, config, kwargs):
            if not config.panel_vision_domain and not config.node_vision_domain:
                for host, key in (("panel_baseline", "panel"), ("node_baseline", "node")):
                    if ports(kwargs[host]) & VISION_PORTS:
                        verdict[f"{key}_gate_ok"] = False
                        verdict[f"{key}_gate_errors"] = ["port 8444 is in use"]
                        verdict["status"] = "FAIL"
            return verdict

        assert_guard(
            self.failure_with(demands_when_off),
            "no Vision domain is configured and the gate still demanded the Vision ports",
        )

    def test_the_port_naming_clause_fails_when_the_refusal_names_no_port(self):
        def unnamed(verdict, config, kwargs):
            for key in ("panel", "node"):
                if verdict[f"{key}_gate_ok"] is False:
                    verdict[f"{key}_gate_errors"] = ["a required port is in use"]
            return verdict

        assert_guard(
            self.failure_with(unnamed),
            "refusal does not name port 8444",
        )

    def test_the_status_clause_fails_when_a_refused_gate_reports_pass(self):
        def always_pass(verdict, config, kwargs):
            verdict["status"] = "PASS"
            return verdict

        assert_guard(
            self.failure_with(always_pass),
            "reported 'PASS' rather than FAIL",
        )

    def test_the_sharp_clause_fails_when_the_gate_reads_the_neighbours_manifest(self):
        def neighbour(verdict, config, kwargs):
            if config.panel_vision_domain and not ports(kwargs["panel_baseline"]) & VISION_PORTS:
                if ports(kwargs["node_baseline"]) & VISION_PORTS:
                    verdict["node_gate_ok"] = False
                    verdict["node_gate_errors"] = ["port 8444 is in use"]
                    verdict["status"] = "FAIL"
            return verdict

        assert_guard(
            self.failure_with(neighbour),
            "the port set was widened to a host that owes nothing",
        )

    def test_the_default_set_clause_fails_when_the_exempt_host_is_exempt_from_all(self):
        def exempt(verdict, config, kwargs):
            if not config.node_vision_domain:
                verdict["node_gate_ok"] = True
                verdict["node_gate_errors"] = []
            if not config.panel_vision_domain:
                verdict["panel_gate_ok"] = True
                verdict["panel_gate_errors"] = []
            verdict["status"] = (
                "PASS" if verdict["panel_gate_ok"] and verdict["node_gate_ok"] else "FAIL"
            )
            return verdict

        assert_guard(
            self.failure_with(exempt),
            "the gate accepted it: a host exempt from the Vision ports is not exempt",
        )


def cluster(panel: int, node: int = 0, *, hosts_for_panel=None, extra_hosts=()) -> dict:
    """A Panel cluster whose node and host records carry the counts asked for."""
    records = [{
        "name": "local-node", "uuid": "panel-uuid",
        "inbounds": [f"panel-{index}" for index in range(panel)],
    }]
    hosts = [{"inbound": f"panel-{index}", "nodes": ["panel-uuid"]} for index in range(panel)]
    if node:
        records.append({
            "name": "node-1", "uuid": "node-uuid",
            "inbounds": [f"node-{index}" for index in range(node)],
        })
        hosts += [{"inbound": f"node-{index}", "nodes": ["node-uuid"]} for index in range(node)]
    if hosts_for_panel is not None:
        hosts = [host for host in hosts if host["nodes"] != ["panel-uuid"]]
        hosts = list(hosts_for_panel) + hosts
    hosts = list(hosts) + list(extra_hosts)
    return {
        "nodes": {"status": 200, "records": records},
        "hosts": {"status": 200, "records": hosts},
    }


PANEL = ("panel", "local-node", 5)
NODE = ("node", "node-1", 4)


class TestEndpointContract(unittest.TestCase):
    """The endpoint total a combination owes, read from the Panel's own records."""

    def test_the_envelope_clause_fails_when_the_probe_reports_no_cluster(self):
        # The probe prints its report under a `cluster` key beside the login it
        # used; a case that read node records from the envelope would find none
        # and call a cluster empty, so the envelope itself is refused by name.
        message = failure(
            lambda: vision.cluster_document("NGX-04", {"login": {"status": 200}})
        )
        assert_guard(message, "returned no cluster structure")

    def test_a_cluster_that_declares_the_combination_passes(self):
        evidence = vision.endpoint_contract(
            "NGX-04", cluster(5, 4), (PANEL, NODE), 2, 18,
        )
        self.assertEqual(evidence["panel_inbounds"], 5)
        self.assertEqual(evidence["panel_hosts"], 5)
        self.assertEqual(evidence["node_inbounds"], 4)
        self.assertEqual(evidence["node_hosts"], 4)
        self.assertEqual(evidence["endpoints"], 9)
        self.assertEqual(evidence["runtime_cases"], 18)

    def test_a_single_node_cluster_is_read_without_a_name(self):
        evidence = vision.endpoint_contract(
            "NGX-04", cluster(5), (("panel", None, 5),), 2, 10,
        )
        self.assertEqual(evidence["endpoints"], 5)

    def test_the_node_read_fails_when_the_api_refuses(self):
        broken = cluster(5)
        broken["nodes"]["status"] = 502
        message = failure(
            lambda: vision.endpoint_contract("NGX-04", broken, (("panel", None, 5),), 2, 10)
        )
        assert_guard(message, "GET /api/nodes returned 502")

    def test_the_name_clause_fails_when_the_node_is_not_there(self):
        misnamed = cluster(5)
        misnamed["nodes"]["records"][0]["name"] = "some-other-node"
        message = failure(
            lambda: vision.endpoint_contract("NGX-04", misnamed, (PANEL,), 2, 10)
        )
        assert_guard(message, "the Panel reports no node 'local-node'")

    def test_the_inbound_count_fails_when_a_node_carries_the_wrong_number(self):
        message = failure(
            lambda: vision.endpoint_contract(
                "NGX-04", cluster(5, 5), (PANEL, NODE), 2, 18,
            )
        )
        assert_guard(message, "node runs 5 inbounds, expected 4")

    def test_the_host_count_fails_when_an_inbound_publishes_no_host(self):
        short = cluster(5, hosts_for_panel=[
            {"inbound": f"panel-{index}", "nodes": ["panel-uuid"]} for index in range(4)
        ])
        message = failure(
            lambda: vision.endpoint_contract("NGX-04", short, (PANEL,), 2, 10)
        )
        assert_guard(message, "panel publishes 4 hosts, expected one per inbound (5)")

    def test_the_stray_clause_fails_when_a_host_names_an_inbound_the_node_lacks(self):
        strayed = cluster(5, extra_hosts=(
            {"inbound": "someone-else", "nodes": ["panel-uuid"]},
        ))
        strayed["hosts"]["records"] = [
            host for host in strayed["hosts"]["records"] if host["inbound"] != "panel-4"
        ]
        message = failure(
            lambda: vision.endpoint_contract("NGX-04", strayed, (PANEL,), 2, 10)
        )
        assert_guard(message, "publish an inbound the node does not run")

    def test_the_total_clause_fails_when_the_two_nodes_disagree(self):
        message = failure(
            lambda: vision.endpoint_contract(
                "NGX-04", cluster(5, 4), (PANEL, NODE), 2, 17,
            )
        )
        assert_guard(message, "which do not multiply to it")


if __name__ == "__main__":
    unittest.main()
