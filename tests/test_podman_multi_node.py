#!/usr/bin/env python3
"""Suite nonroot: the Multi-Node topology, provisioning path, and its cases.

The Multi-Node suite runs two real installed hosts, so most of what can go
wrong there cannot be reproduced in a unit test. What *can* be held here is the
part the live run depends on being right: which roles the topology creates,
which addresses they own, what command provisions the Node, and how the
Node's own report is read. A mistake in any of them turns a real product
defect into a harness failure — or worse, a wrong node into a passing case.
"""
import base64
import contextlib
import copy
from datetime import datetime, timezone
import hashlib
import io
import json
import os
import re
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(TESTS_DIR))

from tools.podman_e2e import acme_mode, aio, budget, gate_tiers, ingress, ingress_matrix, lock_cases, matrix, mtls, multi_node, panel_surface, runstate_cases, tls_anchors, topology  # noqa: E402
from tools.podman_e2e.runner import Case, CaseBlocked  # noqa: E402
from test_podman_aio import (  # noqa: E402
    BROKEN_TAIL, VISION_OTHER_SHA, VISION_ROUTED_SHA, nginx_probe, vision_answer,
    vision_contour,
)


class _StubContext:
    topology_name = "multi-node"

    def __init__(self, root):
        self.run_id = "podman-multi-node-test-00000000"
        self.topology = "multi-node"
        self.secret_dir = root
        self.environment = {}

    def resource_name(self, prefix):
        return f"{prefix}-test"

    def add_cleanup(self, action):
        pass


class _StubPodman:
    def __init__(self, root):
        self.context = _StubContext(root)
        self.started = []
        self.scripts = []

    def network_subnets(self):
        return []

    def run(self, **kwargs):
        self.started.append(kwargs["name"])
        return kwargs["name"]

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        """The Node's own status report, naming the core the matrix pinned.

        A tuple names the core its node deployed, so the stub answers that read
        from the manifest: a hard-coded version would keep the fake answering
        after the matrix's pin moved, and the case would be comparing against a
        core this deployment never configured.
        """
        self.scripts.append(script)
        core = matrix.product(matrix.load()).get("xray_version", "")
        body = json.dumps({"status": {"stdout": f"Xray Core: {core}\n"}})
        return subprocess.CompletedProcess(["bash", "-lc", script], 0, body, "")


class TestMultiNodePlan(unittest.TestCase):
    """The run plan must give every role its own address."""

    def test_every_role_gets_a_distinct_address_on_both_networks(self):
        plan = topology.allocate_plan([])
        control = {
            "dns": plan.dns_ip,
            "panel": plan.target_ip,
            "pebble": plan.pebble_ip,
            "echo": plan.echo_ip,
            "client": plan.client_ip,
            "engine": plan.engine_client_ip,
            "node": plan.node_ip,
            "untrusted": plan.untrusted_ip,
        }
        self.assertEqual(len(set(control.values())), len(control),
                         "two roles sharing an address would make attribution impossible")
        data = {"panel": plan.data_target_ip, "echo": plan.data_echo_ip,
                "node": plan.data_node_ip}
        self.assertEqual(len(set(data.values())), len(data))
        for address in data.values():
            self.assertTrue(address.startswith("203.") or address.startswith("198."),
                            f"{address} is outside the data plane's global ranges")

    def test_the_node_is_not_the_panel(self):
        plan = topology.allocate_plan([])
        self.assertNotEqual(plan.node_ip, plan.target_ip)
        self.assertNotEqual(plan.data_node_ip, plan.data_target_ip)

    def test_the_second_node_address_belongs_to_no_other_role(self):
        # The Panel keys a node by its address, so the address a second
        # registration needs has to be one no role already holds.
        plan = topology.allocate_plan([])
        addresses = [
            plan.target_ip, plan.node_ip, plan.second_node_ip,
            plan.dns_ip, plan.pebble_ip, plan.echo_ip,
            plan.client_ip, plan.engine_client_ip, plan.untrusted_ip,
        ]
        self.assertEqual(len(set(addresses)), len(addresses))


class TestMultiNodeRoles(unittest.TestCase):
    """5.1: the run's roles exist, own distinct addresses, and are the ones cases name."""

    PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

    def setUp(self):
        # The AIO suite already has a Podman stand-in that records every start,
        # so the role test uses it rather than a second, weaker imitation.
        from tests.test_podman_topology import FakePodman

        self.podman = FakePodman()
        self.addCleanup(self.podman.context.run_cleanup)
        lock = unittest.mock.patch.object(topology, "NETWORK_RESERVATION_LOCK",
                                          self.podman.context.secret_dir / "networks.lock")
        lock.start()
        self.addCleanup(lock.stop)
        self.host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])

    def _create(self):
        from tools.podman_e2e import acme_fixture

        with unittest.mock.patch.object(acme_fixture.AcmeFixture, "issued_root",
                                        return_value=self.PEM), \
                unittest.mock.patch.object(acme_fixture.AcmeFixture, "wait_ready",
                                           return_value=None):
            self.host.create()
        return self.host

    def _runs(self):
        return {kwargs["name"]: kwargs for kwargs in self.podman.runs}

    def test_create_starts_every_declared_role_that_is_not_on_demand(self):
        host = self._create()
        started = [role["container"] for role in host.require_roles()]
        self.assertEqual(len(started), 6, "the change declares six roles")
        self.assertIn(host.client_name, started)
        self.assertIn(host.target_name, started)
        self.assertIn(host.node_name, started)
        self.assertIn(host.untrusted_name, started)
        self.assertIn(host.echo_name, started)
        self.assertIn(host.engine_client_name, started)

    def test_every_role_owns_its_own_addresses(self):
        host = self._create()
        addresses = [
            address for role in host.roles() for address in role["addresses"]
        ]
        self.assertEqual(len(set(addresses)), len(addresses),
                         "two roles sharing an address would make attribution impossible")

    def test_only_the_two_nodes_are_product_installed(self):
        host = self._create()
        installed = {role["role"] for role in host.roles() if role["product_installed"]}
        self.assertEqual(installed, {"panel", "node"})

    def test_the_node_and_the_panel_start_before_the_denial_vantage_is_used(self):
        host = self._create()
        order = list(host.started)
        self.assertLess(order.index(host.target_name), order.index(host.node_name),
                        "the Node is provisioned from the Panel, so the Panel is first")
        self.assertLess(order.index(host.node_name), order.index(host.untrusted_name),
                        "a denial runs after both nodes exist, or it proves nothing")

    def test_the_node_is_a_privileged_systemd_host_and_the_denial_role_is_not(self):
        self._create()
        runs = self._runs()
        self.assertTrue(runs[self.host.node_name]["privileged"])
        self.assertEqual(runs[self.host.node_name]["systemd"], "always")
        self.assertFalse(runs[self.host.untrusted_name]["privileged"])
        self.assertEqual(runs[self.host.untrusted_name]["systemd"], "false")

    def test_the_denial_role_runs_the_clean_image_so_a_real_login_can_be_attempted(self):
        # The fixture image has no SSH client, so the refusal would be skipped
        # rather than measured. The clean target image carries one and still
        # holds no product package, credential, or node identity.
        from tools.podman_e2e import target_image

        self._create()
        runs = self._runs()
        self.assertEqual(
            runs[self.host.untrusted_name]["image_alias"],
            target_image.tag(self.host.distribution),
        )
        self.assertNotEqual(
            runs[self.host.untrusted_name]["image_alias"],
            topology.FIXTURE_IMAGE,
        )

    def test_a_role_that_never_started_is_refused_by_name(self):
        host = self._create()
        host.started.remove(host.node_name)
        with self.assertRaises(topology.TopologyError) as caught:
            host.require_roles()
        self.assertIn(host.node_name, str(caught.exception))

    def test_the_panel_is_the_runs_dual_stack_host_and_the_node_is_not(self):
        # 6.7: the product reads the kernel rather than a flag, so the two branches
        # only exist if both roles are given opposite answers before either install
        # runs. Swapping them would make the case inspect one branch twice.
        host = self._create()
        panel = "".join(script for name, script in self.podman.scripts
                         if name == host.target_name)
        node = "".join(script for name, script in self.podman.scripts
                         if name == host.node_name)
        self.assertIn("echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6", panel)
        self.assertIn("echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6", panel)
        self.assertIn("readarray -t addresses < /proc/net/if_inet6", panel)
        self.assertNotIn("echo 1 > /proc/sys/net/ipv6", panel)
        self.assertIn("echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6", node)
        self.assertIn("echo 1 > /proc/sys/net/ipv6/conf/lo/disable_ipv6", node)
        self.assertNotIn("echo 0 > /proc/sys/net/ipv6", node)
        self.assertEqual(host.ipv6_address, topology.IPV6_HOST_ADDRESS)
        self.assertIn(
            (host.target_name, ["cat", "/proc/net/if_inet6"]),
            [tuple(entry) for entry in self.podman.execs],
            "the address the product will read has to be confirmed, not assumed",
        )

    def test_the_on_demand_engine_role_is_not_required_before_a_case_needs_it(self):
        host = self._create()
        self.assertNotIn(host.engine_client_name, host.started)
        host.require_roles()

    def test_the_second_node_is_a_clean_systemd_host_on_the_address_it_registers(self):
        # The registration needs a host the pair does not hold, and the case that
        # needs it starts it: the same image, resolver and SSH preparation the
        # Node had, on the address no role owns, with the second node's names.
        host = self._create()
        address = host.plan.second_node_ip
        domains = ("node-two.testbed.internal", "node-two-reality.testbed.internal")
        started = host.start_secondary_node("second-node", address, domains)
        run = self._runs()["second-node"]
        self.assertTrue(run["privileged"])
        self.assertEqual(run["systemd"], "always")
        self.assertIn(address, list(run["extra_args"]))
        self.assertIn(host.plan.dns_ip, list(run["extra_args"]))
        self.assertEqual(list(run["aliases"]), list(domains))
        self.assertIn("second-node", host.started)
        scripts = [script for name, script in self.podman.scripts if name == "second-node"]
        self.assertTrue(any("disable_ipv6" in script for script in scripts),
                        "the second Node has to take the same IPv4-only branch as the first")
        self.assertTrue(any("ssh-keygen -A" in script for script in scripts),
                        "a shared image carries one host key for every container it starts")
        self.assertEqual(started["address"], address)


def _ssh_ed25519(seed, comment):
    """A well-formed ed25519 public key line, so the fingerprint helper is exercised for real."""
    blob = b"\x00\x00\x00\x0b" + b"ssh-ed25519" + b"\x00\x00\x00\x20" + seed
    return f"ssh-ed25519 {base64.b64encode(blob).decode('ascii')} {comment}"


PANEL_PUBLIC_KEY = _ssh_ed25519(b"m" * 32, "root@panel")
NODE_HOST_KEY = _ssh_ed25519(b"w" * 32, "root@node")


def _append_targets(script):
    """The files a shell snippet appends to, read out of its own ``>>`` redirects."""
    targets = []
    for fragment in script.split(">>")[1:]:
        words = fragment.split()
        if words:
            targets.append(words[0].rstrip(";"))
    return targets


class _TrustPodman(_StubPodman):
    """A Podman stand-in whose only fidelity is whether stdin reaches the command.

    ``drop_stdin`` names the files whose append must be silently lost. That is
    precisely what ``podman exec`` without ``-i`` did: the command exited 0 and
    the file stayed empty, so the product's own preflight was the first thing to
    notice the missing key.
    """

    def __init__(self, root, drop_stdin=()):
        super().__init__(root)
        self.drop_stdin = tuple(drop_stdin)
        self.files = {}

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        if "ssh-keygen" in script:
            self.files[(name, "/root/.ssh/id_ed25519.pub")] = PANEL_PUBLIC_KEY + "\n"
            return subprocess.CompletedProcess(["bash"], 0, "", "")
        return self.exec(name, ["bash", "-c", script], check=check, input_text=input_text, timeout=timeout)

    def exec(self, name, argv, check=True, input_text=None, timeout=300):
        if argv[0] == "cat":
            content = self.files.get((name, argv[1]))
            if content is None:
                return subprocess.CompletedProcess(argv, 1, "", f"cat: {argv[1]}: No such file")
            return subprocess.CompletedProcess(argv, 0, content, "")
        if argv[0] == "bash":
            for target in _append_targets(argv[2]):
                if input_text is None or any(fragment in target for fragment in self.drop_stdin):
                    continue
                key = (name, target)
                self.files[key] = self.files.get(key, "") + input_text
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(f"unexpected exec: {argv}")


class TestNodeTrustPin(unittest.TestCase):
    """5.2: the trust the product preflight checks is proven, never assumed."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def host(self, **kwargs):
        podman = _TrustPodman(Path(self.tmp.name), **kwargs)
        host = topology.MultiNodeTopology(podman, egress_resolvers=["192.0.2.53"])
        podman.files[(host.node_name, "/etc/ssh/ssh_host_ed25519_key.pub")] = NODE_HOST_KEY + "\n"
        return host

    def test_the_pin_is_reported_and_present_on_both_sides(self):
        host = self.host()
        evidence = host.pin_node_trust()
        files = host.podman.files
        self.assertIn(topology.MultiNodeTopology._key_blob(PANEL_PUBLIC_KEY),
                      files[(host.node_name, "/root/.ssh/authorized_keys")])
        self.assertIn(topology.MultiNodeTopology._key_blob(NODE_HOST_KEY),
                      files[(host.target_name, "/root/.ssh/known_hosts")])
        self.assertEqual(evidence["known_hosts_entry"], host.plan.node_ip)
        self.assertTrue(evidence["panel_key_fingerprint"].startswith("SHA256:"))

    def test_a_lost_authorized_key_write_is_refused_by_name(self):
        host = self.host(drop_stdin=("authorized_keys",))
        with self.assertRaises(topology.TopologyError) as caught:
            host.pin_node_trust()
        self.assertIn("authorized_keys", str(caught.exception))
        self.assertIn(host.node_name, str(caught.exception))

    def test_a_lost_known_hosts_write_is_refused_before_the_product_preflight(self):
        host = self.host(drop_stdin=("known_hosts",))
        with self.assertRaises(topology.TopologyError) as caught:
            host.pin_node_trust()
        self.assertIn("known_hosts", str(caught.exception))
        self.assertIn(host.target_name, str(caught.exception))

    def test_a_second_address_is_pinned_under_the_key_the_node_presents_now(self):
        host = self.host()
        host.pin_node_trust()
        rotated = _ssh_ed25519(b"r" * 32, "root@node")
        host.podman.files[(host.node_name, "/etc/ssh/ssh_host_ed25519_key.pub")] = rotated + "\n"
        entry = host.pin_node_address(host.plan.second_node_ip)
        pinned = host.podman.files[(host.target_name, "/root/.ssh/known_hosts")]
        self.assertIn(f"{host.plan.second_node_ip} {rotated}", pinned)
        self.assertNotIn(f"{host.plan.second_node_ip} {NODE_HOST_KEY}", pinned)
        self.assertTrue(entry.startswith(host.plan.second_node_ip))

    def test_the_second_host_pin_reaches_both_sides_of_the_handshake(self):
        host = self.host()
        address = host.plan.second_node_ip
        host.podman.files[("second", "/etc/ssh/ssh_host_ed25519_key.pub")] = NODE_HOST_KEY + "\n"
        evidence = host.pin_secondary_trust("second", address)
        files = host.podman.files
        self.assertIn(
            topology.MultiNodeTopology._key_blob(PANEL_PUBLIC_KEY),
            files[("second", "/root/.ssh/authorized_keys")],
        )
        self.assertIn(
            f"{address} {NODE_HOST_KEY}",
            files[(host.target_name, "/root/.ssh/known_hosts")],
        )
        self.assertEqual(evidence["address"], address)
        self.assertTrue(evidence["host_key_fingerprint"].startswith("SHA256:"))

    def test_a_second_host_without_its_own_key_is_refused_by_name(self):
        host = self.host()
        with self.assertRaises(topology.TopologyError) as caught:
            host.pin_secondary_trust("second", host.plan.second_node_ip)
        self.assertIn("second", str(caught.exception))

    def test_an_address_is_refused_by_name_when_the_node_has_no_host_key(self):
        host = self.host()
        del host.podman.files[(host.node_name, "/etc/ssh/ssh_host_ed25519_key.pub")]
        with self.assertRaises(topology.TopologyError) as caught:
            host.pin_node_address(host.plan.second_node_ip)
        self.assertIn("no ed25519 host key", str(caught.exception))
        self.assertIn(host.plan.second_node_ip, str(caught.exception))

    def test_a_lost_second_address_write_is_refused_by_name(self):
        host = self.host(drop_stdin=("known_hosts",))
        # The key is already pinned under the Node's own address, so only a
        # check of the address line itself can notice that this write was lost.
        host.podman.files[(host.target_name, "/root/.ssh/known_hosts")] = (
            f"{host.plan.node_ip} {NODE_HOST_KEY}\n"
        )
        with self.assertRaises(topology.TopologyError) as caught:
            host.pin_node_address(host.plan.second_node_ip)
        self.assertIn("did not land", str(caught.exception))
        self.assertIn(host.plan.second_node_ip, str(caught.exception))


class TestPodmanExecAttachesStdin(unittest.TestCase):
    """Delivery over stdin only happens when ``podman exec`` is handed ``-i``."""

    def podman(self):
        from tools.podman_e2e.podman import Podman
        from tools.podman_e2e.runner import RunContext

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with unittest.mock.patch("tools.podman_e2e.podman.podman_binary", return_value="/usr/bin/podman"):
            instance = Podman(RunContext(
                "multi-node", Path(tmp.name), budget_seconds=60,
                run_id="podman-multi-node-stdin-00000000",
            ))
        calls = []

        def record(args, check=True, input_text=None, timeout=300):
            calls.append((list(args), input_text))
            return subprocess.CompletedProcess(list(args), 0, "", "")

        instance._run = record
        return instance, calls

    def test_an_append_travels_over_attached_stdin(self):
        podman, calls = self.podman()
        podman.exec("node", ["bash", "-c", "cat >> /root/.ssh/authorized_keys"],
                    input_text=PANEL_PUBLIC_KEY + "\n")
        argv, delivered = calls[0]
        self.assertEqual(argv[:5], ["exec", "-i", "node", "bash", "-c"])
        self.assertEqual(delivered, PANEL_PUBLIC_KEY + "\n")

    def test_a_command_without_input_does_not_attach_stdin(self):
        podman, calls = self.podman()
        podman.exec("node", ["cat", "/etc/ssh/ssh_host_ed25519_key.pub"])
        argv, delivered = calls[0]
        self.assertNotIn("-i", argv)
        self.assertIsNone(delivered)


class TestMultiNodeZone(unittest.TestCase):
    """The fixture zone has to answer for the Node's names as well."""

    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.podman = _StubPodman(Path(self.tmp.name))

    def test_the_zone_resolves_the_node_names_to_the_node(self):
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        records = host.zone()["records"]
        self.assertEqual(records[topology.NODE_DOMAIN]["A"], [host.plan.node_ip])
        self.assertEqual(records[topology.NODE_REALITY_DOMAIN]["A"], [host.plan.node_ip])
        self.assertNotIn(topology.NODE_VISION_DOMAIN, records,
                         "an unconfigured Vision domain must not resolve at all")

    def test_the_node_vision_domain_appears_only_when_configured(self):
        host = topology.MultiNodeTopology(
            self.podman,
            egress_resolvers=["192.0.2.53"],
            node_vision_domain=topology.NODE_VISION_DOMAIN,
        )
        records = host.zone()["records"]
        self.assertEqual(records[topology.NODE_VISION_DOMAIN]["A"], [host.plan.node_ip])

    def test_the_panel_names_keep_pointing_at_the_panel(self):
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        records = host.zone()["records"]
        self.assertEqual(records[topology.PANEL_DOMAIN]["A"], [host.plan.target_ip])
        self.assertEqual(records[topology.REALITY_DOMAIN]["A"], [host.plan.target_ip])

    def test_the_endpoint_accepts_payloads_only_from_both_node_identities(self):
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        self.assertEqual(host.echo_allow_sources(),
                         [host.plan.data_target_ip, host.plan.data_node_ip])
        for client_ip in (host.plan.client_ip, host.plan.engine_client_ip):
            self.assertNotIn(client_ip, host.echo_allow_sources(),
                             "a client vantage cannot own a node's egress identity")


class TestNodeProvisioningCommand(unittest.TestCase):
    """The Node is provisioned by the operator's own command, not by the harness."""

    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.podman = _StubPodman(Path(self.tmp.name))

    def test_the_command_is_the_operator_entrypoint_with_positional_roles(self):
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        script = host.node_add_script("node-1")
        self.assertTrue(script.startswith(f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node add"))
        self.assertIn(f"'{host.plan.node_ip}'", script)
        self.assertIn(f"'{host.node_domain}'", script)
        self.assertIn(f"'{host.node_reality_domain}'", script)
        self.assertNotIn("--vision-domain", script)

    def test_the_vision_flag_is_opt_in_per_node(self):
        host = topology.MultiNodeTopology(
            self.podman,
            egress_resolvers=["192.0.2.53"],
            node_vision_domain=topology.NODE_VISION_DOMAIN,
        )
        script = host.node_add_script()
        self.assertIn(f"--vision-domain '{topology.NODE_VISION_DOMAIN}'", script)

    def test_the_registered_node_name_is_not_the_container_name(self):
        # The Panel knows the Node as node-1 while the container that runs
        # its image carries the run's own name, so a command that addresses the
        # registered node has to be handed the former.
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        self.assertEqual(host.node_node_name, topology.NODE_NODE_NAME)
        self.assertNotEqual(host.node_node_name, host.node_name)
        self.assertIn(f"'{host.node_node_name}'", host.node_add_script())

    def test_the_command_carries_no_secret(self):
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        script = host.node_add_script()
        for forbidden in ("SECRET_KEY", "ADMIN_PASSWORD", "accessToken"):
            self.assertNotIn(forbidden, script)

    def test_an_operator_environment_is_written_before_the_product_command(self):
        # The Panel's shell is what forwards the variable over the SSH stdin
        # stream, so the control's opt-out has to be on this line rather than in
        # the container's creation environment.
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        script = host.node_add_script(
            "node-core-hole", environment={"XRAY_SERVER_VERSION": "latest"},
        )
        self.assertTrue(script.startswith("XRAY_SERVER_VERSION=latest "))
        self.assertIn(f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node add", script)

    def test_a_command_without_an_environment_is_the_operator_command_alone(self):
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        self.assertTrue(host.node_add_script().startswith("bash "))

    def test_another_hosts_address_and_names_replace_the_topology_defaults(self):
        host = topology.MultiNodeTopology(self.podman, egress_resolvers=["192.0.2.53"])
        script = host.node_add_script(
            "node-core-hole", address="203.0.113.9",
            node_domain="hole.example", reality_domain="hole-reality.example",
            vision_domain="",
        )
        self.assertIn("'203.0.113.9'", script)
        self.assertIn("'hole.example'", script)
        self.assertIn("'hole-reality.example'", script)
        self.assertNotIn("--vision-domain", script)
        self.assertNotIn(str(host.plan.node_ip), script)


class TestNodeControlReport(unittest.TestCase):
    """The Node's own report is the evidence the Panel address case asserts on."""

    REPORT = """\
== node service ==
active
== listeners ==
0.0.0.0:3002
== established peers ==
0      0      10.89.0.11:3002     10.89.0.10:54122
0      0      10.89.0.11:3002     10.89.0.10:54124
0      0      10.89.0.11:443      10.89.0.40:51000
== firewall ==
Status: active
3002                       ALLOW       10.89.0.10             # GoWave Auto NGINX
22/tcp                     ALLOW       Anywhere
"""

    def test_the_report_is_split_into_the_sections_the_cases_assert_on(self):
        facts = multi_node.parse_node_control(self.REPORT)
        self.assertEqual(facts["node_service"], "active")
        self.assertEqual(facts["listeners"], ["0.0.0.0:3002"])

    def test_only_control_port_peers_are_reported(self):
        facts = multi_node.parse_node_control(self.REPORT)
        self.assertEqual(facts["peers"], ["10.89.0.10"],
                         "a data-plane connection to :443 is not a control-plane peer")

    def test_duplicate_peers_are_collapsed(self):
        facts = multi_node.parse_node_control(self.REPORT)
        self.assertEqual(len(facts["peers"]), 1)

    def test_a_dual_stack_socket_reports_the_panel_as_plain_ipv4(self):
        # The node binds ``::``, so an IPv4 Panel arrives on an IPv6 socket and
        # ``ss`` prints the peer as ``[::ffff:10.89.0.10]:port``. Comparing that
        # text with the plan's address would fail on notation, not on routing.
        report = self.REPORT.replace(
            "10.89.0.11:3002     10.89.0.10:54122",
            "[::ffff:10.89.0.11]:3002     [::ffff:10.89.0.10]:54122",
        ).replace(
            "10.89.0.11:3002     10.89.0.10:54124",
            "[::ffff:10.89.0.11]:3002     [::ffff:10.89.0.10]:54124",
        )
        facts = multi_node.parse_node_control(report)
        self.assertEqual(facts["peers"], ["10.89.0.10"])

    def test_a_plain_ipv6_peer_keeps_its_own_notation(self):
        self.assertEqual(multi_node.normalize_peer_host("[fd00::1]"), "fd00::1")
        self.assertEqual(multi_node.normalize_peer_host("[::ffff:203.0.113.9]"), "203.0.113.9")
        self.assertEqual(multi_node.normalize_peer_host("[not-an-address]"), "[not-an-address]")

    def test_the_firewall_rule_names_the_panel_address(self):
        facts = multi_node.parse_node_control(self.REPORT)
        self.assertEqual(
            multi_node.firewall_panel_sources(facts["firewall"]), ["10.89.0.10"],
        )

    def test_a_generic_rule_is_not_mistaken_for_a_control_plane_rule(self):
        rules = [
            "3002                       ALLOW       Anywhere",
            "3002/tcp                   ALLOW       Anywhere",
        ]
        self.assertEqual(multi_node.firewall_panel_sources(rules), [])

    def test_an_empty_report_is_an_empty_report(self):
        facts = multi_node.parse_node_control("")
        self.assertEqual(facts, {"node_service": "", "listeners": [], "peers": [], "firewall": []})


class _ReadbackPodman:
    def __init__(self, product):
        self.product = product

    def exec_bash(self, name, script, check=True, input_text=None, timeout=60):
        self.product.scripts.append((name, script))
        return subprocess.CompletedProcess(
            ["bash", "-lc", script], 0, json.dumps(self.product.document), "")


class _ReadbackProduct:
    """A Panel whose only job is to carry the readback command and answer it."""

    def __init__(self, panel_ip):
        self.scripts = []
        self.document = {
            "schema_version": 1,
            "host_id": "node.testbed.internal",
            "role": "node",
            "installer_revision": "local",
            "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "controls": {
                name: {"policy": "required", "status": "verified", "reason_code": code,
                       "recovery": "not-needed", "evidence_codes": [code]}
                for name, code in (("firewall", "FW_APPLIED"),
                                   ("ssh_protection", "JAIL_ACTIVE"),
                                   ("security_updates", "APT_EFFECTIVE"))
            } | {"dot": {"policy": "off", "status": "skipped", "reason_code": "DOT_DISABLED",
                         "recovery": "not-needed", "evidence_codes": ["DOT_DISABLED"]}},
        }
        self.podman = _ReadbackPodman(self)
        self.node = types.SimpleNamespace(
            plan=types.SimpleNamespace(node_ip=panel_ip[:-1] + "11", target_ip=panel_ip))

    def require_installed(self):
        return types.SimpleNamespace(target_name="aio-test")


class TestNodeSecurityReadback(unittest.TestCase):
    """The readback asks for the policy the install applied, not for a fixed pool.

    The Node's allow rule is derived from the Panel's own control address, and
    the subnet each cell draws is chosen per run. A literal address matched only
    the cell that drew that pool: every other cell verified a policy its Node
    had never been given and reported a firewall it had actually configured as
    `FW_NOT_EFFECTIVE`.
    """

    def test_the_readback_asks_for_the_runs_own_panel_address(self):
        for panel_ip in ("10.90.0.10", "10.91.0.10", "10.89.0.10"):
            with self.subTest(panel_ip=panel_ip):
                product = _ReadbackProduct(panel_ip)
                facts = multi_node.verify_node_security_readback_via_ssh(
                    product, multi_node.NODE_RESUME_CASE_ID, product.node)
                self.assertEqual(facts.get("ready"), "ready",
                                 f"the readback could not read a ready report: {facts}")
                script = product.scripts[-1][1]
                self.assertIn(f"--node-security-readback 3002 {panel_ip} ", script)
                for other in ("10.89.0.10", "10.90.0.10", "10.91.0.10"):
                    if other != panel_ip:
                        self.assertNotIn(other, script,
                                         "the readback still names an address the install never used")


class _AddressProduct:
    """A product stub: it reports what the Node said and what the plan expects."""

    def __init__(self, peers, sources, service="active", listeners=("0.0.0.0:3002",)):
        self.reported = {
            "node_service": service,
            "listeners": list(listeners),
            "peers": list(peers),
            "firewall": [
                f"{multi_node.NODE_PORT}  ALLOW  {source}  # GoWave Auto NGINX"
                for source in sources
            ],
        }
        self.topology = type("Host", (), {"plan": topology.allocate_plan([])})()

    def require_installed(self):
        return self.topology

    def node_control_facts(self, case_id, timeout=120):
        return self.reported


class TestPanelAddressCase(unittest.TestCase):
    """PODNET-PANEL-ADDR fails closed on every way the Node could talk to the wrong host."""

    def _run(self, product):
        return multi_node.MultiNodeProduct.node_address_facts(
            product, multi_node.PANEL_ADDRESS_CASE_ID,
        )

    def _panel(self, product):
        return product.topology.plan.target_ip

    def test_the_run_address_is_accepted_when_the_node_uses_it(self):
        product = _AddressProduct([], [])
        product.reported["peers"] = [self._panel(product)]
        product.reported["firewall"] = [
            f"3002  ALLOW  {self._panel(product)}  # GoWave Auto NGINX"
        ]
        facts = self._run(product)
        self.assertEqual(facts["panel_address"], self._panel(product))
        self.assertEqual(facts["firewall_sources"], [self._panel(product)])

    def test_a_public_source_is_rejected(self):
        product = _AddressProduct([], ["203.0.113.9"])
        product.reported["peers"] = [self._panel(product)]
        with self.assertRaises(AssertionError) as caught:
            self._run(product)
        self.assertIn("instead of only the Panel's run address", str(caught.exception))

    def test_no_live_connection_from_the_panel_is_rejected(self):
        product = _AddressProduct(["10.89.0.99"], [])
        product.reported["firewall"] = [
            f"3002  ALLOW  {self._panel(product)}  # GoWave Auto NGINX"
        ]
        with self.assertRaises(AssertionError) as caught:
            self._run(product)
        self.assertIn("no live Panel-to-Node connection", str(caught.exception))

    def test_a_peer_outside_the_run_network_is_rejected(self):
        product = _AddressProduct([], [])
        product.reported["peers"] = [self._panel(product), "185.0.0.9"]
        product.reported["firewall"] = [
            f"3002  ALLOW  {self._panel(product)}  # GoWave Auto NGINX"
        ]
        with self.assertRaises(AssertionError) as caught:
            self._run(product)
        self.assertIn("outside the run network", str(caught.exception))

    def test_an_inactive_node_service_is_rejected(self):
        product = _AddressProduct([], [])
        product.reported["node_service"] = "failed"
        product.reported["peers"] = [self._panel(product)]
        with self.assertRaises(AssertionError) as caught:
            self._run(product)
        self.assertIn("instead of active", str(caught.exception))

    def test_a_missing_control_listener_is_rejected(self):
        product = _AddressProduct([], [])
        product.reported["listeners"] = []
        product.reported["peers"] = [self._panel(product)]
        with self.assertRaises(AssertionError) as caught:
            self._run(product)
        self.assertIn("listens on no control port", str(caught.exception))


class _RegistrationProduct:
    """A product stub: it reports the Panel's node table and the Node's core."""

    combination = "neither"
    expected_inbound_total = 8

    def __init__(self, hosts=2, name=None, connected=True, endpoint_port=3002,
                 inbound_count=8, core_status=None, core_binary=None, control=None):
        plan = topology.allocate_plan([])
        self.topology = type("Host", (), {"plan": plan})()
        name = name or topology.NODE_NODE_NAME
        self.matrix = matrix.load()
        pin = matrix.product(self.matrix).get("xray_version", "")
        # Both readings default to the pin the matrix configures, so a test has to
        # name the value it wants to see rejected instead of relying on a typo.
        self.core_status = pin if core_status is None else core_status
        self.core_binary = pin if core_binary is None else core_binary
        self.control = control if control is not None else {
            "control_returncode": 1,
            "control_matched_lines": ["dial tcp: api.github.com"],
            "control_core_path": "absent",
            "cleanup": {"nodes_after": {"count": 2}},
        }
        self.surface = {
            "nodes": {
                "names": sorted(["local-node", name]),
                "endpoints": sorted([
                    "127.0.0.1:3002",
                    f"{plan.node_ip}:{endpoint_port}",
                ]),
                "connected": {"local-node": True, name: connected},
                "count": 2,
                "connected_count": 2 if connected else 1,
                "inbound_count": inbound_count,
                "inbound_types": ["vless", "trojan"],
            },
            "hosts": {"count": hosts},
            "unauthenticated_nodes_status": 401,
        }

    def require_installed(self):
        return self.topology

    def add_node(self):
        return {"node_add_returncode": 0}

    def node_core_version(self, case_id):
        return self.core_status

    def node_core_binary(self, case_id):
        return {"binary": "/opt/gowave-node/rw-core", "version": self.core_binary}

    def node_core_control(self, case_id):
        return self.control

    def wait_for_nodes(self, case_id, expected):
        return {"nodes": {"count": 2, "connected_count": 2}}

    def panel_surface(self, case_id):
        return {"surface": self.surface}


class TestNodeRegistrationCase(unittest.TestCase):
    """NODE-04 names the registered Node instead of counting nodes."""

    def _evidence(self, product):
        return multi_node.case_node_registration(product)

    def test_the_registered_node_is_named_with_its_endpoint_and_connection(self):
        product = _RegistrationProduct()
        evidence = self._evidence(product)
        self.assertEqual(evidence["node_endpoint"],
                         f"{product.topology.plan.node_ip}:3002")
        self.assertIn(topology.NODE_NODE_NAME, evidence["panel_node_names"])
        self.assertIs(evidence["panel_node_connected"][topology.NODE_NODE_NAME], True)

    def test_two_nodes_without_the_node_name_are_rejected(self):
        with self.assertRaises(AssertionError) as caught:
            self._evidence(_RegistrationProduct(name="node-2"))
        self.assertIn("none of them is the registered Node", str(caught.exception))

    def test_a_node_registered_on_the_wrong_port_is_rejected(self):
        with self.assertRaises(AssertionError) as caught:
            self._evidence(_RegistrationProduct(endpoint_port=3003))
        self.assertIn("instead of registering the Node at", str(caught.exception))

    def test_a_registered_but_disconnected_node_is_rejected(self):
        with self.assertRaises(AssertionError) as caught:
            self._evidence(_RegistrationProduct(connected=False))
        self.assertIn("rather than connected", str(caught.exception))

    def test_a_node_total_that_disagrees_with_the_configuration_is_rejected(self):
        with self.assertRaises(AssertionError) as caught:
            self._evidence(_RegistrationProduct(inbound_count=7))
        self.assertIn("active inbounds in total", str(caught.exception))

    def test_the_node_core_is_read_from_both_the_status_and_the_binary(self):
        product = _RegistrationProduct()
        evidence = self._evidence(product)
        pin = matrix.product(product.matrix)["xray_version"]
        self.assertEqual(evidence["node_core_version_from_status"], pin)
        self.assertEqual(evidence["node_core_version_from_binary"], pin)
        self.assertEqual(evidence["node_core_binary"]["binary"],
                         multi_node.NODE_CORE_BINARY)
        self.assertEqual(evidence["core_hole_control"], product.control)

    def test_a_node_status_naming_another_core_is_rejected(self):
        with self.assertRaises(AssertionError) as caught:
            self._evidence(_RegistrationProduct(core_status="Xray 25.1.1"))
        message = str(caught.exception)
        self.assertIn("the Node's status reports", message)
        self.assertIn("25.1.1", message)

    def test_a_node_binary_naming_another_core_is_rejected(self):
        with self.assertRaises(AssertionError) as caught:
            self._evidence(_RegistrationProduct(core_binary="26.11.90"))
        self.assertIn("the Node's binary reports", str(caught.exception))

    def test_node_renewal_dry_run_evidence_checks_node_lineages(self):
        stdout = (
            "Verifying renewal of the node.testbed.internal lineage with a dry run...\n"
            "Congratulations, all simulated renewals succeeded:\n"
            "  /etc/letsencrypt/live/node.testbed.internal/fullchain.pem (success)\n"
            "Verifying renewal of the node-reality.testbed.internal lineage with a dry run...\n"
            "Congratulations, all simulated renewals succeeded:\n"
            "  /etc/letsencrypt/live/node-reality.testbed.internal/fullchain.pem (success)\n"
        )
        probe = {
            "invocations": [
                {
                    "lineage": "node.testbed.internal",
                    "server": "https://pebble.testbed.internal:14000/dir",
                    "no_random_sleep_flag": True,
                    "non_interactive": True,
                    "elapsed_seconds": 1.1,
                    "succeeded": True,
                },
                {
                    "lineage": "node-reality.testbed.internal",
                    "server": "https://pebble.testbed.internal:14000/dir",
                    "no_random_sleep_flag": True,
                    "non_interactive": True,
                    "elapsed_seconds": 1.3,
                    "succeeded": True,
                },
            ],
            "random_delay_messages": [],
        }
        facts = aio.parse_renewal_dry_run_evidence(
            stdout, probe, ["node.testbed.internal", "node-reality.testbed.internal"],
        )
        self.assertEqual(facts["missing_stdout_lineages"], [])
        self.assertEqual(facts["missing_certbot_lineages"], [])
        self.assertTrue(facts["all_have_no_random_sleep_flag"])
        self.assertEqual(facts["total_elapsed_seconds"], 2.4)


class TestRunnerEntrypoint(unittest.TestCase):
    """The CLI's flags must reach the suite; a dropped flag is a silent coverage gap."""

    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _main(self, argv):
        from tools import run_podman_e2e

        captured = {}

        class _Podman:
            def __init__(self, context):
                self.context = context
                captured["environment"] = dict(context.environment)

            def remove_stale_runs(self):
                # The entrypoint reclaims what a killed run left behind; this stub
                # owns no host, so nothing is older than the age limit.
                return []

            def register_cleanup(self):
                pass

        class _Runner:
            def __init__(self, context):
                pass

            def add(self, case):
                pass

            def on_failure(self, hook):
                captured["failure_hook"] = hook

            def execute(self):
                return 0

        def suite(podman, topology, distribution, vision=False, node_vision=False, **kwargs):
            captured.update(
                topology=topology, distribution=distribution,
                vision=vision, node_vision=node_vision,
                panel_version=kwargs.get("panel_version"),
            )
            return []

        for name, value in (("Podman", _Podman), ("Runner", _Runner), ("build_suite", suite)):
            patcher = unittest.mock.patch.object(run_podman_e2e, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        argv = list(argv) + ["--artifact-root", str(self.tmp.name)]
        # The CLI reports its artifact directory and its usage errors on the
        # standard streams; a unit test is not the place for either.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = run_podman_e2e.main(argv)
        self.assertEqual(status, 0)
        return captured

    def test_both_vision_flags_reach_the_multi_node_suite(self):
        captured = self._main(["--topology", "multi-node", "--vision", "--node-vision"])
        self.assertEqual(captured["topology"], "multi-node")
        self.assertTrue(captured["vision"])
        self.assertTrue(captured["node_vision"])

    def test_an_unset_flag_reaches_the_suite_as_false(self):
        captured = self._main(["--topology", "multi-node"])
        self.assertFalse(captured["vision"])
        self.assertFalse(captured["node_vision"])

    def test_the_artifact_names_the_vision_combination_the_flags_select(self):
        """`result.json` has to say which of the four Multi-Node configurations ran.

        `enabled`/`disabled` describes All-in-One, so a Multi-Node run labelled
        that way cannot be matched to the positive-case count it owes — the
        matrix states one count per combination, and two of them are 18.
        """
        cases = (
            (["--topology", "aio"], "disabled"),
            (["--topology", "aio", "--vision"], "enabled"),
            (["--topology", "multi-node"], "neither"),
            (["--topology", "multi-node", "--vision"], "panel-only"),
            (["--topology", "multi-node", "--node-vision"], "node-only"),
            (
                ["--topology", "multi-node", "--vision", "--node-vision"],
                "both",
            ),
        )
        for argv, expected in cases:
            with self.subTest(argv=" ".join(argv)):
                self.assertEqual(self._main(argv)["environment"]["vision"], expected)

    def test_the_failure_bundle_is_wired_before_any_case_runs(self):
        captured = self._main(["--topology", "multi-node"])
        self.assertTrue(
            callable(captured.get("failure_hook")),
            "a red case must leave the diagnostics the entrypoint is responsible for wiring",
        )

    def test_the_aio_topology_rejects_the_node_vision_flag(self):
        with self.assertRaises(SystemExit) as caught:
            self._main(["--topology", "aio", "--node-vision"])
        self.assertEqual(caught.exception.code, 2)

    def test_panel_version_flag_forwards_to_suite_and_environment(self):
        captured = self._main(["--topology", "multi-node", "--panel-version", "1.6.0"])
        self.assertEqual(captured["panel_version"], "1.6.0")
        self.assertEqual(captured["environment"]["panel_version_expected"], "1.6.0")
        self.assertEqual(captured["environment"]["panel_version_override"], "1.6.0")

    def test_panel_version_omitted_uses_matrix_default(self):
        captured = self._main(["--topology", "aio"])
        expected_pin = str(matrix.product(matrix.load())["panel_version"])
        self.assertIsNone(captured["panel_version"])
        self.assertEqual(captured["environment"]["panel_version_expected"], expected_pin)
        self.assertNotIn("panel_version_override", captured["environment"])

    def test_multi_node_product_propagates_panel_version_override(self):
        podman = _StubPodman(Path(self.tmp.name))
        product = multi_node.MultiNodeProduct(podman, "debian-13", panel_version="1.6.0")
        self.assertEqual(product.panel.expected_panel_version(), "1.6.0")
        topo = topology.MultiNodeTopology(
            podman, distribution="debian-13", panel_version=product.panel_version,
            plan=topology.NetworkPlan("203.0.114.0/24"), egress_resolvers=["192.0.2.53"],
        )
        self.assertEqual(topo.install_environment()["GOWAVE_PANEL_VERSION"], "1.6.0")


class TestMultiNodeCounts(unittest.TestCase):
    """The suite owes the matrix's positive count for its own configuration."""

    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.podman = _StubPodman(Path(self.tmp.name))

    def _product(self, vision=False, node_vision=False):
        return multi_node.MultiNodeProduct(
            self.podman, vision=vision, node_vision=node_vision,
        )

    def test_the_four_vision_combinations_are_named_and_counted(self):
        expected = {
            (False, False): ("neither", 20),
            (True, False): ("panel-only", 22),
            (False, True): ("node-only", 22),
            (True, True): ("both", 24),
        }
        for flags, (name, count) in expected.items():
            product = self._product(*flags)
            self.assertEqual(product.combination, name)
            self.assertEqual(product.positive_case_count, count)

    def test_the_inbound_total_follows_the_per_node_configuration(self):
        self.assertEqual(self._product().expected_inbound_total, 10)
        self.assertEqual(self._product(vision=True).expected_inbound_total, 11)
        self.assertEqual(self._product(node_vision=True).expected_inbound_total, 11)
        self.assertEqual(self._product(True, True).expected_inbound_total, 12)

    def test_the_count_comes_from_the_matrix_not_from_this_module(self):
        data = matrix.load()
        self.assertEqual(
            multi_node.MultiNodeProduct(self.podman).positive_case_count,
            matrix.positive_count(data, "multi-node", False, False),
        )
        with self.assertRaises(KeyError):
            matrix.combination("aio", vision=False, node_vision=True)


class _MatrixProduct(multi_node.MultiNodeProduct):
    """The real product with the two readiness guards satisfied by a scripted run.

    Nothing else is replaced: the tuple enumeration, the declared/executed
    registries and every assertion stay the product's own, so a test drives the
    same count path the live suite does.
    """

    def __init__(self, vision=False, node_vision=False):
        self._root = tempfile.TemporaryDirectory()
        super().__init__(_StubPodman(Path(self._root.name)),
                         vision=vision, node_vision=node_vision)
        plan = topology.allocate_plan([])
        self.topology = type(
            "Host", (), {"plan": plan, "node_name": "node-test"},
        )()

    def cleanup(self):
        self._root.cleanup()

    def require_installed(self):
        return self.topology

    def require_node(self):
        return self.topology


class TestMatrixCase(unittest.TestCase):
    """MN-MATRIX: the positive cases are exactly the matrix tuples of both nodes."""

    def expected_ids(self, product):
        expected = []
        for node, node_vision in (("panel", product.vision), ("node", product.node_vision)):
            for inbound, client in matrix.tuples(product.matrix, node_vision):
                expected.append(matrix.case_id(
                    product.matrix, multi_node.matrix_data.MULTI_NODE, str(inbound["id"]),
                    client, node=node,
                ))
        return expected

    def product(self, vision=False, node_vision=False, declared=None, results=None):
        product = _MatrixProduct(vision=vision, node_vision=node_vision)
        self.addCleanup(product.cleanup)
        expected = self.expected_ids(product)
        product.declare_data_plane(expected if declared is None else declared)
        product.panel.data_plane_results = dict(
            results if results is not None else {case_id: "PASS" for case_id in expected}
        )
        return product, expected

    def reject(self, expected_text, vision=False, node_vision=False, declared=None,
               results=None):
        product, _expected = self.product(
            vision=vision, node_vision=node_vision, declared=declared, results=results,
        )
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_matrix(product)
        self.assertIn(expected_text, str(caught.exception))

    def test_the_vision_less_run_owes_the_twenty_tuples_on_both_clients(self):
        product, expected = self.product()
        evidence = multi_node.case_matrix(product)
        self.assertEqual(len(expected), 20)
        self.assertEqual(evidence["vision"], "neither")
        self.assertEqual(evidence["inbounds"], 10)
        self.assertEqual(evidence["clients"], 2)
        self.assertEqual(evidence["expected_positive_cases"], 20)
        self.assertEqual(evidence["declared_cases"], 20)
        self.assertEqual(evidence["executed_cases"], 20)
        self.assertEqual(evidence["passed_cases"], 20)
        self.assertEqual(evidence["per_node"]["panel"],
                         {"inbounds": 5, "clients": ["mihomo", "xray"], "cases": 10})
        self.assertEqual(evidence["per_node"]["node"],
                         {"inbounds": 5, "clients": ["mihomo", "xray"], "cases": 10})

    def test_each_vision_combination_owes_its_own_positive_count(self):
        expected = {
            (False, False): ("neither", 20, 5, 5),
            (True, False): ("panel-only", 22, 6, 5),
            (False, True): ("node-only", 22, 5, 6),
            (True, True): ("both", 24, 6, 6),
        }
        for flags, (name, count, panel_inbounds, node_inbounds) in expected.items():
            product, expected_ids = self.product(*flags)
            evidence = multi_node.case_matrix(product)
            self.assertEqual(len(expected_ids), count, flags)
            self.assertEqual(evidence["vision"], name)
            self.assertEqual(evidence["expected_positive_cases"], count)
            self.assertEqual(evidence["per_node"]["panel"]["cases"], panel_inbounds * 2)
            self.assertEqual(evidence["per_node"]["node"]["cases"], node_inbounds * 2)
            self.assertEqual(evidence["passed_cases"], count)

    def test_a_node_that_never_ran_one_client_fails_the_run(self):
        product, _expected = self.product()
        enumerated = multi_node.matrix_data.tuples

        def xray_only(data, vision):
            return [(inbound, client) for inbound, client in enumerated(data, vision)
                    if client == "xray"]

        with unittest.mock.patch.object(multi_node.matrix_data, "tuples", xray_only):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_matrix(product)
        self.assertIn("the panel node ran ['xray'] instead of every matrix client "
                      "['mihomo', 'xray']", str(caught.exception))

    def test_a_declared_case_the_matrix_never_enumerates_fails_the_run(self):
        _, expected = self.product()
        self.reject("unexplained ['MN-DP-panel-REALITY-singbox']",
                    declared=expected + ["MN-DP-panel-REALITY-singbox"])

    def test_a_matrix_tuple_the_suite_never_declared_fails_the_run(self):
        _, expected = self.product()
        self.reject("missing ['MN-DP-node-TROJAN-GRPC-mihomo']",
                    declared=[case_id for case_id in expected
                              if case_id != "MN-DP-node-TROJAN-GRPC-mihomo"])

    def test_a_declared_case_that_produced_no_result_fails_the_run(self):
        _product, expected = self.product()
        results = {case_id: "PASS" for case_id in expected}
        del results["MN-DP-panel-XHTTP-mihomo"]
        self.reject("produced no result: MN-DP-panel-XHTTP-mihomo", results=results)

    def test_a_failed_tuple_fails_the_run_even_when_the_count_matches(self):
        _product, expected = self.product(node_vision=True)
        results = {case_id: "PASS" for case_id in expected}
        results["MN-DP-node-VISION-xray"] = "FAIL"
        self.reject("did not pass: MN-DP-node-VISION-xray",
                    node_vision=True, results=results)

    def test_a_case_outside_the_matrix_is_not_counted_as_a_green_one(self):
        _, expected = self.product()
        results = {case_id: "PASS" for case_id in expected}
        results["MN-DP-panel-EXTRA-mihomo"] = "PASS"
        self.reject("but the matrix declares 20", results=results)

    def test_a_matrix_count_its_own_inbounds_do_not_produce_fails_the_run(self):
        product, _expected = self.product()
        product.matrix["topologies"]["multi-node"]["positive_case_counts"]["neither"] = 17
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_matrix(product)
        self.assertIn("declares 17 positive case(s)", str(caught.exception))

    def test_the_case_is_blocked_when_no_install_has_run(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        product = multi_node.MultiNodeProduct(_StubPodman(Path(root.name)))
        with self.assertRaises(CaseBlocked) as caught:
            multi_node.case_matrix(product)
        self.assertIn(multi_node.INSTALL_CASE_ID, str(caught.exception))


class _Completed:
    """The shape a Podman exec returns, without a container behind it."""

    def __init__(self, payload=None, returncode=0, stdout=None, stderr=""):
        self.returncode = returncode
        self.stdout = json.dumps(payload) if stdout is None else stdout
        self.stderr = stderr


def _denial_facts(plan, vantage, **overrides):
    """What the endpoint should report for one refused direct attempt."""
    identity = plan.client_ip if vantage == "control" else plan.engine_client_ip
    node_ids = sorted({plan.data_target_ip, plan.data_node_ip})
    facts = {
        "endpoint": f"{plan.echo_ip}:18080",
        "accepted": False,
        "status": 403,
        "reason": "HTTP 403 source-not-allowed",
        "source_ip": identity,
        "recorded": False,
        "denied_recorded": True,
        "denied_source_ip": identity,
        "denied_sources": [identity],
        "payload_sources": node_ids,
        "allowed_sources": node_ids,
    }
    facts.update(overrides)
    return facts


class _EgressHost:
    """Two node identities and the endpoint's answers to the direct probes."""

    def __init__(self, plan, facts_for=None):
        self.plan = plan
        self.facts_for = facts_for
        self.probes = []

    def node_data_ip(self, node=""):
        return str({
            "panel": self.plan.data_target_ip,
            "node": self.plan.data_node_ip,
        }[node])

    def direct_egress_facts(self, vantage, timeout=300):
        self.probes.append(vantage)
        result = self.facts_for(self.plan, vantage) if self.facts_for else _denial_facts(
            self.plan, vantage)
        return result if isinstance(result, _Completed) else _Completed(result)


class _EgressProduct(_MatrixProduct):
    def __init__(self, facts_for=None, vision=False, node_vision=False):
        super().__init__(vision=vision, node_vision=node_vision)
        self.topology = _EgressHost(self.topology.plan, facts_for)


class TestEgressCase(unittest.TestCase):
    """MN-EGRESS: the endpoint's observed source is the attribution evidence."""

    def product(self, vision=False, node_vision=False, sources=None, facts_for=None):
        product = _EgressProduct(facts_for, vision=vision, node_vision=node_vision)
        self.addCleanup(product.cleanup)
        expected = {
            case_id: product.topology.node_data_ip(node)
            for case_id, _inbound, _client, node in multi_node.data_plane_cases(product)
        }
        product.declare_data_plane(list(expected))
        for case_id, source in (expected if sources is None else sources).items():
            product.record_data_plane_source(case_id, source)
        return product, expected

    def reject(self, expected_text, **kwargs):
        product, _expected = self.product(**kwargs)
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_egress(product)
        self.assertIn(expected_text, str(caught.exception))

    def test_the_run_attributes_every_case_to_its_node_and_refuses_both_vantages(self):
        product, expected = self.product()
        plan = product.topology.plan
        evidence = multi_node.case_egress(product)
        self.assertEqual(len(expected), 20)
        self.assertEqual(evidence["panel_identity"], plan.data_target_ip)
        self.assertEqual(evidence["node_identity"], plan.data_node_ip)
        self.assertEqual(evidence["attributed_cases"], 20)
        self.assertEqual(evidence["per_node"]["panel"],
                         {"identity": plan.data_target_ip, "cases": 10})
        self.assertEqual(evidence["per_node"]["node"],
                         {"identity": plan.data_node_ip, "cases": 10})
        self.assertEqual(evidence["payload_sources"],
                         sorted({plan.data_target_ip, plan.data_node_ip}))
        self.assertEqual(evidence["denied_sources"],
                         sorted({plan.client_ip, plan.engine_client_ip}))
        self.assertEqual(product.topology.probes, ["control", "engine"])
        self.assertEqual(evidence["denials"]["control"]["source_ip"], plan.client_ip)
        self.assertIn("source-not-allowed", evidence["denials"]["control"]["reason"])

    def test_the_vision_combination_does_not_change_the_attribution(self):
        product, expected = self.product(vision=True, node_vision=True)
        plan = product.topology.plan
        evidence = multi_node.case_egress(product)
        self.assertEqual(len(expected), 24)
        self.assertEqual(evidence["attributed_cases"], 24)
        self.assertEqual(evidence["per_node"]["panel"]["cases"], 12)
        self.assertEqual(evidence["per_node"]["node"]["cases"], 12)

    def test_a_node_tuple_that_left_from_the_panel_fails_by_name(self):
        product, expected = self.product()
        plan = product.topology.plan
        sources = dict(expected)
        sources["MN-DP-node-REALITY-xray"] = plan.data_target_ip
        self.reject(
            "MN-DP-node-REALITY-xray left from "
            f"{plan.data_target_ip} instead of the node {plan.data_node_ip}",
            sources=sources,
        )

    def test_a_matrix_case_without_egress_evidence_fails_the_run(self):
        product, expected = self.product()
        sources = dict(expected)
        del sources["MN-DP-panel-REALITY-xray"]
        self.reject("left no egress evidence: MN-DP-panel-REALITY-xray", sources=sources)

    def test_a_cluster_whose_nodes_share_an_identity_fails_the_run(self):
        with unittest.mock.patch.object(
            topology.NetworkPlan, "data_node_ip",
            new=property(lambda self: self.data_target_ip),
        ):
            self.reject("the Panel and the Node share the egress identity")

    def test_a_direct_attempt_the_endpoint_accepted_fails_the_run(self):
        def accepted(plan, vantage):
            return _denial_facts(plan, vantage, accepted=True, status=200, recorded=True)

        self.reject("the control delivered a payload straight at the endpoint",
                    facts_for=accepted)

    def test_a_denial_attributed_to_a_node_fails_the_run(self):
        def misattributed(plan, vantage):
            return _denial_facts(plan, vantage, denied_source_ip=plan.data_node_ip)

        self.reject("instead of the control vantage", facts_for=misattributed)

    def test_a_refusal_without_a_recorded_denial_fails_the_run(self):
        def silent(plan, vantage):
            return _denial_facts(plan, vantage, denied_recorded=False)

        self.reject("without recording the denial", facts_for=silent)

    def test_an_allowlist_wider_than_the_two_nodes_fails_the_run(self):
        def wide(plan, vantage):
            allowed = sorted({plan.data_target_ip, plan.data_node_ip, plan.client_ip})
            return _denial_facts(plan, vantage, allowed_sources=allowed)

        self.reject("the endpoint accepts payloads from", facts_for=wide)

    def test_a_payload_the_fixture_recorded_from_a_client_fails_the_run(self):
        def leaked(plan, vantage):
            sources = sorted({plan.data_target_ip, plan.data_node_ip, plan.client_ip})
            return _denial_facts(plan, vantage, payload_sources=sources)

        self.reject("the endpoint's own record shows payloads from", facts_for=leaked)

    def test_a_direct_probe_that_printed_no_json_blocks_the_case(self):
        def broken(_plan, _vantage):
            return _Completed(None, stdout="", returncode=0)

        self.reject("did not print JSON", facts_for=broken)

    def test_the_case_is_blocked_when_no_install_has_run(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        product = multi_node.MultiNodeProduct(_StubPodman(Path(root.name)))
        with self.assertRaises(CaseBlocked) as caught:
            multi_node.case_egress(product)
        self.assertIn(multi_node.INSTALL_CASE_ID, str(caught.exception))


class TestDataPlaneSourceEvidence(unittest.TestCase):
    """The tuple's own body is what supplies the egress attribution case's facts."""

    def product(self):
        product = _MatrixProduct()
        self.addCleanup(product.cleanup)
        return product

    def test_a_transfer_records_the_address_the_endpoint_observed(self):
        product = self.product()
        inbound, client = matrix.tuples(product.matrix, vision=False)[0]
        case_id = matrix.case_id(
            product.matrix, multi_node.matrix_data.MULTI_NODE, str(inbound["id"]), client,
            node="node",
        )
        with unittest.mock.patch.object(
            multi_node.aio, "_data_plane_case",
            return_value={"source_ip": product.topology.plan.data_node_ip},
        ):
            evidence = multi_node.data_plane_case(product, inbound, client, "node")
        self.assertEqual(evidence["source_ip"], product.topology.plan.data_node_ip)
        self.assertEqual(product.data_plane_sources[case_id],
                         product.topology.plan.data_node_ip)

    def test_a_failed_tuple_records_no_attribution(self):
        product = self.product()
        inbound, client = matrix.tuples(product.matrix, vision=False)[0]
        with unittest.mock.patch.object(
            multi_node.aio, "_data_plane_case", side_effect=AssertionError("no delivery"),
        ):
            with self.assertRaises(AssertionError):
                multi_node.data_plane_case(product, inbound, client, "panel")
        self.assertEqual(product.data_plane_sources, {})


class _SshCompleted:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _SshTrustPodman:
    """A two-host stand-in for OpenSSH, the Node's filesystem, and the remote script.

    It encodes the three rules the case depends on: a connection succeeds only
    when the pinned key equals the host's current key, the remote script deletes
    the planted snapshot, and each flag below can break exactly one of them so
    the case has to refuse it.
    """

    COVER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICoverCoverCoverCoverCoverCover"
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOriginalOriginalOriginalOriginal"
    ROTATED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRotatedRotatedRotatedRotatedRotated"

    def __init__(
        self, *, rotate=True, wrong_pin_opens=False, stale_pin_opens=False,
        leaks_command=False, refusal="Host key verification failed.",
        delete_on_success=True,
    ):
        self.node_ip = ""
        self.node_key = self.KEY
        self.original_key = self.KEY
        self.rotated = False
        self.pins = {}
        self.sentinel = False
        self.rotate = rotate
        self.wrong_pin_opens = wrong_pin_opens
        self.stale_pin_opens = stale_pin_opens
        self.leaks_command = leaks_command
        self.refusal = refusal
        self.delete_on_success = delete_on_success

    # ------------------------------------------------------------ podman API
    def exec(self, name, argv, check=True, input_text=None, timeout=None):
        if name == "panel" and argv[:2] == ["bash", "-c"] and "cat > " in argv[2]:
            self.pins[argv[2].split("cat > ", 1)[1]] = input_text or ""
            return _SshCompleted(0)
        if name == "node" and argv[:2] == ["test", "-f"]:
            return _SshCompleted(0 if self.sentinel else 1)
        if name == "node" and argv[:1] == ["cat"]:
            return _SshCompleted(0, self.node_key + "\n")
        raise AssertionError(f"unexpected exec on {name}: {argv}")

    def exec_bash(self, name, script, check=True, input_text=None, timeout=None):
        if name == "node" and "install -d" in script:
            self.sentinel = True
            return _SshCompleted(0)
        if name == "panel" and "mn-sshkey-cover.pub" in script:
            return _SshCompleted(0, self.COVER + "\n")
        if name == "node" and "ssh-keygen -A" in script:
            if self.rotate:
                self.node_key = self.ROTATED
                self.rotated = True
            return _SshCompleted(0)
        if name == "panel" and "remote_finalize" in script:
            return self._remote_finalize(script)
        raise AssertionError(f"unexpected bash script on {name}: {script[:200]!r}")

    # ------------------------------------------------------------- the rules
    def _remote_finalize(self, script):
        path = script.split("SSH_KNOWN_HOSTS=", 1)[1].split()[0].strip("'\"")
        if path in self.pins:
            pinned = self.pins[path]
        elif path == "/root/.ssh/known_hosts":
            # The harness pinned the Node's original key before node add.
            pinned = f"{self.node_ip} {self.original_key}\n"
        else:
            pinned = ""
        fields = pinned.split()
        # A known_hosts line is "<host> <type> <blob>", so the blob is third.
        key = fields[2] if len(fields) > 2 else ""
        accepted = key and key == self.node_key.split()[1]
        if not accepted and path.endswith("wrong-key") and self.wrong_pin_opens:
            accepted = True
        if not accepted and self.rotated and self.stale_pin_opens and key == self.original_key.split()[1]:
            accepted = True
        if not accepted:
            if self.leaks_command:
                self.sentinel = False
                return _SshCompleted(
                    255, "Node ACME recovery snapshot finalized.\n", self.refusal + "\n",
                )
            return _SshCompleted(255, "", self.refusal + "\n")
        if self.delete_on_success:
            self.sentinel = False
        return _SshCompleted(0, "Node ACME recovery snapshot finalized.\n")


class _SshKeyProduct:
    """The case's product surface, with the real remote-finalize command builder."""

    def __init__(self, podman):
        self.podman = podman
        self.host = type("Host", (), {
            "plan": topology.allocate_plan([]),
            "target_name": "panel",
            "node_name": "node",
        })()
        podman.node_ip = self.host.plan.node_ip

    def require_installed(self):
        return self.host

    def remote_finalize(self, known_hosts, transaction, timeout=0):
        return multi_node.MultiNodeProduct.remote_finalize(
            self, known_hosts, transaction, timeout,
        )


class TestSshHostKeyCase(unittest.TestCase):
    """MN-SSHKEY: the pin gates the command, and a rotation needs a new pin."""

    def _run(self, **flags):
        product = _SshKeyProduct(_SshTrustPodman(**flags))
        return multi_node.case_ssh_host_key(product), product

    def test_the_pinned_key_gates_every_operation_and_a_rotation_is_adopted(self):
        evidence, product = self._run()
        self.assertIs(evidence["wrong_key_refused"], True)
        self.assertIs(evidence["wrong_key_executed_remotely"], False)
        self.assertIs(evidence["old_key_rejected"], True)
        self.assertIs(evidence["old_key_executed_remotely"], False)
        self.assertIs(evidence["new_key_accepted"], True)
        self.assertIs(evidence["new_key_executed_remotely"], True)
        self.assertNotEqual(evidence["node_host_key_before"],
                            evidence["node_host_key_after"])
        self.assertIs(product.podman.sentinel, False)
        for path in ("/root/.ssh/known_hosts", "/root/.ssh/known_hosts-wrong-key"):
            self.assertTrue(product.podman.pins[path].startswith(evidence["node_ip"]))

    def test_a_wrong_pin_that_still_connects_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(wrong_pin_opens=True)
        self.assertIn("a different key was pinned", str(caught.exception))

    def test_a_refusal_that_still_runs_the_script_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(leaks_command=True)
        self.assertIn("ran although the pinned host key was not the Node's",
                      str(caught.exception))

    def test_a_refusal_without_the_ssh_verification_message_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(refusal="Permission denied (publickey).")
        self.assertIn("without OpenSSH naming the verification failure",
                      str(caught.exception))

    def test_a_rotation_that_changes_nothing_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(rotate=False)
        self.assertIn("did not change", str(caught.exception))

    def test_a_stale_pin_accepted_after_rotation_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(stale_pin_opens=True)
        self.assertIn("stale pin was accepted", str(caught.exception))

    def test_a_re_pinned_key_that_never_reaches_the_node_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(delete_on_success=False)
        self.assertIn("still on the Node", str(caught.exception))

    def test_the_suite_runs_the_trust_case_before_the_provisioning_path(self):
        ids = [case.id for case in stub_suite(self)]
        self.assertLess(ids.index(multi_node.SSH_KEY_CASE_ID),
                        ids.index(multi_node.NODE_ADD_CASE_ID))


class _SshDownPodman:
    """A two-host stand-in for OpenSSH, the Node's units, and its data plane.

    Six rules the case depends on are encoded here: the daemon is a unit plus a
    socket unit and *either* of them can put a daemon on 22 for the next
    connection, so both have to go down; the node is a different unit that the
    daemon cannot take with it; the planted snapshot disappears only when a
    remote command really runs; and the Node keeps carrying payload while its
    own SSH is down. Each flag below breaks exactly one rule.
    """

    def __init__(
        self, *, stop_leaves_active=False, socket_leaves_active=False,
        leaks_command=False,
        refusal="ssh: connect to host 10.89.0.12 port 22: Connection refused",
        node_unit="active", down_delivered=True, down_status=200,
        down_source_ip=None, start_fails=False, delete_on_recovery=True,
    ):
        self.ssh_active = True
        self.ssh_socket_active = True
        self.sentinel = False
        self.state_calls = []
        self.remote_calls = 0
        self.stop_leaves_active = stop_leaves_active
        self.socket_leaves_active = socket_leaves_active
        self.leaks_command = leaks_command
        self.refusal = refusal
        self.node_unit = node_unit
        self.down_delivered = down_delivered
        self.down_status = down_status
        self.down_source_ip = down_source_ip
        self.start_fails = start_fails
        self.delete_on_recovery = delete_on_recovery

    # ------------------------------------------------------------ podman API
    def exec(self, name, argv, check=True, input_text=None, timeout=None):
        if name == "node" and argv[:2] == ["test", "-f"]:
            return _SshCompleted(0 if self.sentinel else 1)
        raise AssertionError(f"unexpected exec on {name}: {argv}")

    def exec_bash(self, name, script, check=True, input_text=None, timeout=None):
        ssh_unit = multi_node.SSH_UNIT
        ssh_socket = multi_node.SSH_SOCKET_UNIT
        if name == "node" and "install -d" in script:
            self.sentinel = True
            self.state_calls.append("plant")
            return _SshCompleted(0)
        if name == "node" and f"systemctl stop {ssh_socket}" in script:
            self.state_calls.append("stop")
            if not self.stop_leaves_active:
                self.ssh_active = False
            if not self.socket_leaves_active:
                self.ssh_socket_active = False
            return _SshCompleted(0, self._ssh_states())
        if name == "node" and f"systemctl start {ssh_socket}" in script:
            self.state_calls.append("start")
            if self.start_fails:
                return _SshCompleted(0, self._ssh_states())
            self.ssh_active = True
            self.ssh_socket_active = True
            return _SshCompleted(0, self._ssh_states())
        if name == "node" and f"systemctl is-active {multi_node.NODE_UNIT}" in script:
            return _SshCompleted(0, self.node_unit + "\n")
        if name == "panel" and "remote_finalize" in script:
            return self._remote_finalize()
        raise AssertionError(f"unexpected bash script on {name}: {script[:200]!r}")

    def _ssh_states(self):
        service = "active" if self.ssh_active else "inactive"
        socket = "active" if self.ssh_socket_active else "inactive"
        return f"service={service}\nsocket={socket}\n"

    # ------------------------------------------------------------- the rules
    def _remote_finalize(self):
        self.remote_calls += 1
        # Socket activation is the reason this is not just "is the service up":
        # an active ssh.socket starts a daemon for the very next connection.
        if not self.ssh_active and not self.ssh_socket_active:
            if self.leaks_command:
                self.sentinel = False
                return _SshCompleted(
                    255, "Node ACME recovery snapshot finalized.\n", self.refusal + "\n",
                )
            return _SshCompleted(255, "", self.refusal + "\n")
        if self.delete_on_recovery:
            self.sentinel = False
        return _SshCompleted(0, "Node ACME recovery snapshot finalized.\n")


class _SshDownProduct:
    """The case's product surface, with the real remote-finalize command builder."""

    def __init__(self, podman):
        self.podman = podman
        self.host = type("Host", (), {
            "plan": topology.allocate_plan([]),
            "target_name": "panel",
            "node_name": "node",
        })()
        self.panel = type("Panel", (), {
            "subscription_payloads": lambda _self, case_id: {},
        })()
        self.transfers = 0
        self.asserted_transfer = ()
        if podman.down_source_ip is None:
            podman.down_source_ip = self.host.plan.data_node_ip

    def require_installed(self):
        return self.host

    def node_tuple(self):
        return {"id": 1}, "v2rayNG/1.10.0"

    def node_transfer(self, case_id, node, inbound, client, expect_refusal=False):
        self.asserted_transfer = (case_id, node, inbound, client, expect_refusal)
        self.transfers += 1
        # The baseline is the control the case reads before the fault, so it is
        # always a delivered payload; only the transfer taken while sshd is down
        # is the fault's to degrade.
        delivered = True if self.transfers == 1 else self.podman.down_delivered
        status = 200 if self.transfers == 1 else self.podman.down_status
        source_ip = (self.host.plan.data_node_ip if self.transfers == 1
                     else self.podman.down_source_ip)
        return {
            "delivered": delivered,
            "status": status,
            "request_id_match": True,
            "body_match": True,
            "source_ip": source_ip,
            "reason": "",
        }

    def remote_finalize(self, known_hosts, transaction, timeout=0):
        return multi_node.MultiNodeProduct.remote_finalize(
            self, known_hosts, transaction, timeout,
        )


class TestSshServiceDownCase(unittest.TestCase):
    """MN-SSH-DOWN: losing sshd blocks the controller and nothing else."""

    def _run(self, **flags):
        product = _SshDownProduct(_SshDownPodman(**flags))
        return multi_node.case_ssh_service_down(product), product

    def test_a_node_without_sshd_refuses_the_operation_and_keeps_serving(self):
        evidence, product = self._run()
        self.assertEqual(evidence["ssh_unit_after_stop"], "inactive")
        self.assertEqual(evidence["ssh_socket_after_stop"], "inactive")
        self.assertEqual(evidence["ssh_unit_after_start"], "active")
        self.assertEqual(evidence["ssh_socket_after_start"], "active")
        self.assertNotEqual(evidence["refused_returncode"], 0)
        self.assertEqual(evidence["refusal_names_transport"], "true")
        self.assertEqual(evidence["remote_effect_during_fault"], "false")
        self.assertEqual(evidence["node_unit_with_sshd_down"], "active")
        self.assertEqual(evidence["node_status_with_sshd_down"], 200)
        self.assertEqual(evidence["node_source_ip_with_sshd_down"],
                         product.host.plan.data_node_ip)
        self.assertEqual(evidence["recovered_returncode"], 0)
        self.assertEqual(evidence["remote_effect_after_restore"], "true")
        self.assertEqual(evidence["node_ip"], product.host.plan.node_ip)
        self.assertEqual(product.asserted_transfer[1], "node")
        self.assertIs(product.asserted_transfer[4], True)
        self.assertEqual(product.podman.state_calls, ["plant", "stop", "start"])
        self.assertEqual(product.podman.remote_calls, 2)
        self.assertIs(product.podman.ssh_active, True)
        self.assertIs(product.podman.ssh_socket_active, True)
        self.assertIs(product.podman.sentinel, False)

    def test_a_stop_that_leaves_the_daemon_active_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(stop_leaves_active=True)
        self.assertIn("the Node still answers for SSH after", str(caught.exception))

    def test_a_stop_that_leaves_the_socket_activating_is_refused(self):
        # Ubuntu 24.04 answers on 22 through ssh.socket even with ssh.service
        # stopped, so a case that only stops the service proves nothing.
        with self.assertRaises(AssertionError) as caught:
            self._run(socket_leaves_active=True)
        self.assertIn("ssh.socket='active'", str(caught.exception))

    def test_a_refusal_that_still_runs_the_script_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(leaks_command=True)
        self.assertIn("the remote script ran although the Node's sshd was stopped",
                      str(caught.exception))

    def test_a_refusal_that_does_not_name_the_transport_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(refusal="kex_exchange_identification: Connection closed by remote host")
        self.assertIn("did not name a connection failure", str(caught.exception))

    def test_a_refusal_left_to_host_key_verification_is_refused(self):
        # Both lines are needed: the case accepts only a refusal that names the
        # transport, so a verification failure has to be the extra one.
        with self.assertRaises(AssertionError) as caught:
            self._run(refusal=(
                "Host key verification failed.\n"
                "ssh: connect to host 10.89.0.12 port 22: Connection refused"
            ))
        self.assertIn("was refused by host-key verification", str(caught.exception))

    def test_losing_ssh_that_takes_the_node_with_it_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(node_unit="inactive")
        self.assertIn("losing SSH took the node with it", str(caught.exception))

    def test_a_node_that_stops_carrying_payload_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(down_delivered=False, down_status=0)
        self.assertIn("stopped carrying payload while only its sshd was down",
                      str(caught.exception))

    def test_a_payload_that_left_from_another_address_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(down_source_ip="10.89.0.2")
        self.assertIn("instead of the Node's data address", str(caught.exception))

    def test_a_fault_that_does_not_restore_the_daemon_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(start_fails=True)
        self.assertIn("left the Node's daemon 'inactive'", str(caught.exception))

    def test_a_recovery_that_leaves_the_snapshot_is_refused(self):
        with self.assertRaises(AssertionError) as caught:
            self._run(delete_on_recovery=False)
        self.assertIn("reported success without removing the planted snapshot",
                      str(caught.exception))

    def test_a_failed_check_still_brings_the_daemon_back(self):
        # Every later case needs the controller's SSH path, so a red here must
        # not leave the Node unreachable.
        product = _SshDownProduct(_SshDownPodman(node_unit="inactive"))
        with self.assertRaises(AssertionError):
            multi_node.case_ssh_service_down(product)
        self.assertIs(product.podman.ssh_active, True)
        self.assertIn("start", product.podman.state_calls)

    def test_the_suite_runs_the_fault_after_the_node_it_faults(self):
        ids = [case.id for case in stub_suite(self)]
        self.assertLess(ids.index(multi_node.SSH_KEY_CASE_ID),
                        ids.index(multi_node.SSH_DOWN_CASE_ID))
        self.assertLess(ids.index(multi_node.NODE_ADD_CASE_ID),
                        ids.index(multi_node.SSH_DOWN_CASE_ID))
        self.assertLess(ids.index(multi_node.SSH_DOWN_CASE_ID), ids.index("SUB-SERVED"))


class TestSuiteOrderRoots(unittest.TestCase):
    """A suite-order assertion owns the artifact root it reads."""

    def test_the_three_order_cases_leave_no_temporary_directory(self):
        before = {path for path in Path(tempfile.gettempdir()).glob("tmp*")}
        for name, test in (
            ("ssh-key", TestSshHostKeyCase(
                "test_the_suite_runs_the_trust_case_before_the_provisioning_path")),
            ("ssh-down", TestSshServiceDownCase(
                "test_the_suite_runs_the_fault_after_the_node_it_faults")),
            ("packet", TestPacketWrongHostCase("test_the_case_is_registered_after_the_matrix_case")),
        ):
            with self.subTest(case=name):
                result = unittest.TestResult()
                test.run(result)
                self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
        after = {path for path in Path(tempfile.gettempdir()).glob("tmp*")}
        self.assertEqual(after - before, set(), "an order case left its artifact root in /tmp")


class TestHttpProbeReportsRatherThanRaises(unittest.TestCase):
    """A malformed response is a JSON report, not a traceback.

    `main` caught `ProbeError`, `OSError` and `ssl.SSLError`; `http.client`
    raises `HTTPException` for a bad status line, which is not an `OSError`, so
    the case that reads the probe's stdout saw a traceback.
    """

    def run_probe(self, raise_exc):
        from tools.podman_e2e import http_probe

        original = http_probe.fetch

        def failing(*_args, **_kwargs):
            raise raise_exc

        http_probe.fetch = failing
        try:
            code = http_probe.main(["--url", "http://127.0.0.1:1/"])
        finally:
            http_probe.fetch = original
        return code

    def test_a_bad_status_line_is_reported_as_json(self):
        import http.client

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = self.run_probe(http.client.BadStatusLine("garbage"))
        self.assertEqual(code, 1)
        report = json.loads(buffer.getvalue())
        self.assertIn("BadStatusLine", report["error"])
        self.assertEqual(report["url"], "http://127.0.0.1:1/")

    def test_an_incomplete_read_is_reported_as_json(self):
        import http.client

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = self.run_probe(http.client.IncompleteRead(b"partial"))
        self.assertEqual(code, 1)
        self.assertIn("IncompleteRead", json.loads(buffer.getvalue())["error"])


class TestDataPlaneBlockOrder(unittest.TestCase):
    """An insertion that keeps the order passes; a swap does not."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = TestMultiNodeSuite(
            "test_the_data_plane_cases_follow_the_node_audit")
        # The guard reads the suite the case's own setUp builds, so that setUp has
        # to run here too.
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def guard(self, transform):
        original = multi_node.cases

        def patched(podman):
            return transform(list(original(podman)))

        with unittest.mock.patch.object(multi_node, "cases", patched):
            self.case.test_the_data_plane_cases_follow_the_node_audit()

    def test_an_unrelated_insertion_that_keeps_the_order_passes(self):
        def insert(cases):
            cases.insert(0, cases[0])
            return cases

        self.guard(insert)

    def test_a_swap_of_two_data_plane_cases_fails(self):
        def swap(cases):
            positions = [index for index, case in enumerate(cases)
                         if case.id.startswith("MN-DP-")]
            first, second = positions[0], positions[1]
            cases[first], cases[second] = cases[second], cases[first]
            return cases

        with self.assertRaises(AssertionError) as caught:
            self.guard(swap)
        self.assertIn("does not appear consecutively", str(caught.exception))


class TestMultiNodeSuite(unittest.TestCase):
    """The declared suite is what the runner executes, and its ids are stable."""

    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.podman = _StubPodman(Path(self.tmp.name))

    def assertSequence(self, ids, expected):
        """``expected`` appears consecutively and in this order, wherever it sits.

        The guards below are about ordering — one case reading what the previous
        one wrote — not about an offset. A guard written as ``ids[20:23]`` fails
        for an insertion that changed no ordering at all, which is exactly what
        importing the live scenarios does, so the block is located instead of
        counted.
        """
        for start in range(len(ids) - len(expected) + 1):
            if ids[start:start + len(expected)] == list(expected):
                return
        self.fail(f"{list(expected)} does not appear consecutively in {ids}")

    def test_the_suite_starts_with_the_install_and_then_provisions_the_node(self):
        suite = multi_node.cases(self.podman)
        self.assertIsInstance(suite[0], Case)
        ids = [case.id for case in suite]
        self.assertEqual(ids[0], multi_node.INSTALL_CASE_ID, "the install is the first case")
        # The observer reads the trace the provisioning just wrote, and the
        # duplicate-add case re-runs the very verb that trace recorded, so both
        # sit between the deployment and the cases that audit what it produced.
        # Each step is named rather than counted: a case imported between two of
        # them changes no ordering, and this guard is about ordering.
        for earlier, later in (
            (multi_node.INSTALL_CASE_ID, multi_node.SSH_KEY_CASE_ID),
            (multi_node.SSH_KEY_CASE_ID, multi_node.NODE_ADD_CASE_ID),
            (multi_node.NODE_ADD_CASE_ID, multi_node.ARGV_OBSERVER_CASE_ID),
            (multi_node.ARGV_OBSERVER_CASE_ID, multi_node.DUPLICATE_ADD_CASE_ID),
            (multi_node.DUPLICATE_ADD_CASE_ID, multi_node.PANEL_ADDRESS_CASE_ID),
        ):
            with self.subTest(order=f"{earlier} before {later}"):
                self.assertLess(ids.index(earlier), ids.index(later))
        # The pair-wide lock cases start the product's own holder over SSH into
        # both containers, and the Node carries a python3 only once the
        # provisioning above has run there.
        self.assertSequence(ids, [
            lock_cases.LOCK_CASE_ID, lock_cases.LOCK_LOSS_CASE_ID,
            lock_cases.LOCK_PATH_CASE_ID, lock_cases.CLI_CASE_ID,
            lock_cases.NESTED_CASE_ID,
        ])
        self.assertEqual({case.topology for case in suite}, {"multi-node"})

    def test_every_case_declares_a_positive_timeout(self):
        for case in multi_node.cases(self.podman):
            self.assertGreater(case.timeout_seconds, 0, case.id)

    def test_the_suite_is_built_from_the_case_ids_the_catalog_knows(self):
        from tools.podman_e2e import catalog

        known = {entry["id"] for entry in catalog.build_catalog()["cases"]}
        for case in multi_node.cases(self.podman):
            self.assertIn(case.id, known, f"{case.id} is not in the shared catalog")

    def test_the_mtls_cases_follow_the_verifier_then_the_negative_controls(self):
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, [f"MTLS-0{number}" for number in range(1, 9)])

    def test_the_management_denial_pair_follows_the_control_plane_proof(self):
        # 5.8: an untrusted vantage and the allowed one are measured after the
        # Panel's mTLS path is proven, so a refusal can be told from an outage.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, [f"MTLS-0{number}" for number in range(1, 9)]
                            + ["FW-01", "FW-02"])

    def test_the_panel_access_case_follows_the_denial_pair(self):
        # 6.6: FW-03 asks the same question of the Panel's own rules that the
        # pair above asked of the Node's, so it reads them while the cluster
        # is healthy and before the cases that only observe the Panel.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, ["FW-01", "FW-02", multi_node.PANEL_ACCESS_CASE_ID])
        self.assertLess(ids.index(multi_node.PANEL_ACCESS_CASE_ID), ids.index("CLUS-01"))
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[multi_node.PANEL_ACCESS_CASE_ID].timeout_seconds,
                         multi_node.FIREWALL_TIMEOUT_SECONDS)
        self.assertEqual(suite[multi_node.PANEL_ACCESS_CASE_ID].topology, "multi-node")

    def test_the_ipv6_case_follows_the_firewall_pair(self):
        # 6.7: FW-04 re-reads the same decisions through the other address family
        # while both roles are healthy, so a later change to either install cannot
        # be read as an IPv6 effect.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, ["FW-02", multi_node.PANEL_ACCESS_CASE_ID,
                                  multi_node.IPV6_CASE_ID])
        self.assertLess(ids.index(multi_node.PANEL_ACCESS_CASE_ID),
                        ids.index(multi_node.IPV6_CASE_ID))
        self.assertLess(ids.index(multi_node.IPV6_CASE_ID), ids.index("CLUS-01"))
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[multi_node.IPV6_CASE_ID].timeout_seconds,
                         multi_node.IPV6_TIMEOUT_SECONDS)
        self.assertEqual(suite[multi_node.IPV6_CASE_ID].topology, "multi-node")

    def test_the_cluster_audit_follows_the_control_plane_proof(self):
        # FW-04 re-reads the firewall decisions over IPv6 and FW-06 reads the
        # Node half of the same pair, so both run while the hosts are healthy
        # and before the cases that only observe the Panel.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, [multi_node.IPV6_CASE_ID, ingress_matrix.NODE_CASE_ID,
                                  "CLUS-01", "CLUS-02", "CLUS-03"])

    def test_the_node_state_audit_follows_the_cluster_audit(self):
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, ["CLUS-01", "CLUS-02", "CLUS-03", "NODE-05", "NODE-06"])

    def test_the_vision_independence_case_follows_the_node_config(self):
        # 5.10: the per-node Vision proof reads the config NODE-06 has just
        # compared, so it runs once that assignment is established and before any
        # data plane traffic.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, ["NODE-05", "NODE-06", multi_node.VISION_CASE_ID])

    def test_the_data_plane_cases_follow_the_node_audit(self):
        # 5.7: a payload has to traverse the Node too, so the matrix tuples of
        # both nodes run once the Node's own config is applied. The block is
        # named from the matrix — panel's tuples, then the node's, in the
        # order the matrix declares them — rather than counted with `ids[start +
        # 7]`, which shifted under every insertion and could not see a swap.
        ids = [case.id for case in multi_node.cases(self.podman)]
        expected = [multi_node.VISION_CASE_ID] + self.data_plane_ids(vision=False,
                                                                     node_vision=False)
        self.assertSequence(ids, expected)

    def data_plane_ids(self, vision=False, node_vision=False):
        """Every data-plane case id, derived from the matrix rather than the suite."""
        data = matrix.load()
        ids = []
        for node, node_vision in (("panel", vision), ("node", node_vision)):
            for inbound, client in matrix.tuples(data, node_vision):
                ids.append(matrix.case_id(
                    data, multi_node.matrix_data.MULTI_NODE, str(inbound["id"]),
                    client, node=node,
                ))
        return ids

    def test_the_budget_case_is_declared_last(self):
        # It reads this topology's deadline and the clock two hosts spent, so no
        # case may close the report behind it. It starts no container and reads no
        # cluster, which is why the cases after VIS-06 — which leaves the cluster
        # incomplete on purpose — are the two that read the run's own record, the
        # three gates, and this one.
        suite = multi_node.cases(self.podman)
        self.assertEqual([case.id for case in suite][-9:],
                         [multi_node.VIS_COMPENSATION_CASE_ID,
                          runstate_cases.RUN_ID_CASE_ID,
                          runstate_cases.RESUME_CASE_ID,
                          acme_mode.CASE_ID,
                          tls_anchors.CASE_ID,
                          gate_tiers.PREPUSH_CASE_ID,
                          gate_tiers.COVERAGE_CASE_ID,
                          gate_tiers.DIVERGENCE_CASE_ID,
                          budget.BUDGET_CASE_ID])
        self.assertEqual(suite[-1].topology, "multi-node")

    def test_every_node_contributes_its_own_matrix_tuples(self):
        data = matrix.load()
        ids = {case.id for case in multi_node.cases(self.podman)}
        expected = {
            matrix.case_id(data, "multi-node", str(inbound["id"]), client, node=node)
            for node in (matrix.load()["topologies"]["multi-node"]["nodes"])
            for inbound, client in matrix.tuples(data, vision=False)
        }
        self.assertEqual(len(expected), 20)
        self.assertTrue(expected <= ids, f"missing: {sorted(expected - ids)}")

    def test_the_data_plane_count_is_the_matrix_positive_count(self):
        for vision, node_vision, count in (
            (False, False, 20), (True, False, 22), (False, True, 22), (True, True, 24),
        ):
            suite = multi_node.cases(self.podman, vision=vision, node_vision=node_vision)
            data_plane = [case.id for case in suite if case.id.startswith("MN-DP-")]
            self.assertEqual(len(data_plane), count, (vision, node_vision))
            self.assertEqual(len(set(data_plane)), count, "no tuple may be counted twice")

    def test_the_vision_tuples_are_only_on_the_node_that_was_configured(self):
        panel_only = [case.id for case in multi_node.cases(self.podman, vision=True)]
        self.assertIn("MN-DP-panel-VISION-xray", panel_only)
        self.assertNotIn("MN-DP-node-VISION-xray", panel_only)
        node_only = [case.id for case in multi_node.cases(self.podman, node_vision=True)]
        self.assertIn("MN-DP-node-VISION-xray", node_only)
        self.assertNotIn("MN-DP-panel-VISION-xray", node_only)
        self.assertEqual(
            len([case_id for case_id in node_only if case_id.startswith("MN-DP-")]), 22,
        )

    def test_the_suite_declares_exactly_the_data_plane_cases_it_runs(self):
        suite = multi_node.cases(self.podman)
        product = multi_node.MultiNodeProduct(self.podman)
        declared = {case_id for case_id, _inbound, _client, _node in
                    multi_node.data_plane_cases(product)}
        self.assertEqual(
            declared,
            {case.id for case in suite if case.id.startswith("MN-DP-")},
        )

    def test_the_declared_cases_live_in_one_registry_on_the_panel(self):
        product = multi_node.MultiNodeProduct(self.podman)
        product.declare_data_plane(["MN-DP-panel-REALITY-xray"])
        self.assertEqual(product.declared_data_plane, ["MN-DP-panel-REALITY-xray"])
        self.assertEqual(product.panel.declared_data_plane,
                         ["MN-DP-panel-REALITY-xray"])
        product.record_data_plane("MN-DP-panel-REALITY-xray", "PASS")
        self.assertEqual(product.data_plane_results,
                         {"MN-DP-panel-REALITY-xray": "PASS"})

    def test_the_count_case_closes_the_matrix_before_the_subscriptions(self):
        # 5.11: the count case reads the verdicts the tuples recorded, so it runs
        # after every one of them and before the cases that only read the Panel.
        # 5.12: attribution reads the same run and the endpoint, so it follows the
        # count and still precedes revocation, which would revoke a client.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertEqual(
            ids[ids.index(multi_node.MATRIX_CASE_ID) - 1], "MN-DP-node-HYSTERIA2-mihomo",
            "the count case no longer follows the last data-plane tuple",
        )
        for earlier, later in (
            ("MN-DP-node-HYSTERIA2-mihomo", multi_node.MATRIX_CASE_ID),
            (multi_node.MATRIX_CASE_ID, multi_node.EGRESS_CASE_ID),
            (multi_node.EGRESS_CASE_ID, multi_node.SSH_DOWN_CASE_ID),
            (multi_node.SSH_DOWN_CASE_ID, "SUB-SERVED"),
            ("SUB-SERVED", "SUB-B64"),
        ):
            self.assertLess(ids.index(earlier), ids.index(later))
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[multi_node.MATRIX_CASE_ID].timeout_seconds,
                         multi_node.MATRIX_TIMEOUT_SECONDS)
        self.assertEqual(suite[multi_node.EGRESS_CASE_ID].timeout_seconds,
                         multi_node.EGRESS_TIMEOUT_SECONDS)

    def test_the_panel_client_trust_case_reads_the_panel_beside_the_refusal_case(self):
        # APIC-01 asks the controller's own HTTPS client about the Panel the
        # refusal case has just proven is serving, and both run on the healthy
        # pair before the lifecycle cases restart it.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(ids, [aio.AUTH_NEGATIVE_CASE_ID, aio.PANEL_API_CLIENT_CASE_ID,
                                  aio.REDACTION_CASE_ID])
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[aio.PANEL_API_CLIENT_CASE_ID].topology, "multi-node")
        self.assertEqual(suite[aio.PANEL_API_CLIENT_CASE_ID].timeout_seconds, 300)

    def test_the_lifecycle_cases_run_last_because_they_fault_the_node(self):
        # 5.9: revocation and the Node's own stop/start/restart change the
        # cluster under the suite, so nothing that observes a healthy cluster may
        # run after them. 6.12 then re-provisions that Node and renames the
        # Panel, so it closes the install-facing run instead of reading what they
        # left behind. 9.2's VIS-06 follows it because it needs that Node whole
        # before it provisions a second node onto it and observes the compensation
        # that tears it down. The cases after them start no container: the run's
        # own record is read from the state it wrote, the three gates read the
        # tree and the run's artifacts, and GATE-BUDGET reads the clock of the
        # whole run.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertSequence(
            ids,
            [multi_node.REVOCATION_CASE_ID, multi_node.OUTAGE_CASE_ID,
             multi_node.RESTART_CASE_ID, multi_node.ACME80_CASE_ID,
             multi_node.VIS_COMPENSATION_CASE_ID],
        )
        self.assertEqual(
            ids[-8:],
            [runstate_cases.RUN_ID_CASE_ID, runstate_cases.RESUME_CASE_ID,
             acme_mode.CASE_ID, tls_anchors.CASE_ID,
             gate_tiers.PREPUSH_CASE_ID, gate_tiers.COVERAGE_CASE_ID,
             gate_tiers.DIVERGENCE_CASE_ID, budget.BUDGET_CASE_ID],
        )

    def test_the_incomplete_compensation_case_follows_the_node_reprovision(self):
        # 9.2 VIS-06: the case provisions a second node onto the Node and lets
        # the failed compensation tear it down, so it may not run before ACME80 —
        # which needs that Node whole — and nothing that reads a healthy cluster
        # may run after it.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertEqual(ids.index(multi_node.VIS_COMPENSATION_CASE_ID),
                         ids.index(multi_node.ACME80_CASE_ID) + 1)
        self.assertEqual(ids[-1], budget.BUDGET_CASE_ID)
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[multi_node.VIS_COMPENSATION_CASE_ID].topology, "multi-node")
        self.assertEqual(
            suite[multi_node.VIS_COMPENSATION_CASE_ID].timeout_seconds,
            multi_node.NODE_ADD_TIMEOUT_SECONDS + multi_node.NODE_HEALTH_TIMEOUT_SECONDS,
        )

    def test_the_nginx_configuration_case_precedes_the_lifecycle_cases(self):
        # 6.1: both roles' trees are validated and reloaded while the cluster is
        # healthy, so a later revocation cannot be read as a reload effect.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertLess(ids.index(multi_node.NGINX_CONFIG_CASE_ID),
                        ids.index(multi_node.REVOCATION_CASE_ID))
        self.assertLess(ids.index("SUB-B64"), ids.index(multi_node.NGINX_CONFIG_CASE_ID))
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[multi_node.NGINX_CONFIG_CASE_ID].timeout_seconds,
                         multi_node.NGX_CONFIG_CASE_TIMEOUT_SECONDS)

    def test_the_tls_surface_case_precedes_the_lifecycle_cases(self):
        # 6.2: both roles' certificates are read from a healthy cluster, so a
        # later Node shutdown cannot be blamed for what the client saw here.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertLess(ids.index(multi_node.NGINX_CONFIG_CASE_ID), ids.index(aio.TLS_CASE_ID))
        self.assertLess(ids.index(aio.TLS_CASE_ID), ids.index(multi_node.REVOCATION_CASE_ID))
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[aio.TLS_CASE_ID].timeout_seconds,
                         multi_node.TLS_CASE_TIMEOUT_SECONDS)
        self.assertEqual(suite[aio.TLS_CASE_ID].topology, "multi-node")

    def test_the_vision_route_case_precedes_the_lifecycle_cases(self):
        # 9.2 NGX-04: both nodes' contours are read from the running cluster and
        # from the traffic each name receives, so a later Node shutdown or a
        # renamed Panel cannot be blamed for what the client saw here.
        ids = [case.id for case in multi_node.cases(self.podman)]
        self.assertLess(ids.index(aio.VISION_ROUTE_CASE_ID),
                        ids.index(multi_node.REVOCATION_CASE_ID))
        suite = {case.id: case for case in multi_node.cases(self.podman)}
        self.assertEqual(suite[aio.VISION_ROUTE_CASE_ID].topology, "multi-node")
        self.assertEqual(suite[aio.VISION_ROUTE_CASE_ID].timeout_seconds,
                         2 * aio.VISION_ROUTE_TIMEOUT_SECONDS)


class _VisionRoutePodman:
    """The two hosts' probes, answered in the order the case asks for them."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        self.calls.append((container, script, timeout))
        return subprocess.CompletedProcess(["bash", "-lc", script], 0, self.answers.pop(0), "")


class _VisionRouteHost:
    """The Panel's client role: one fetch per URL, answered in order."""

    target_name = "aio-panel"
    node_name = "node-01"

    def __init__(self, reports):
        self.client_reports = list(reports)
        self.client_calls = []

    def client_http(self, url, **kwargs):
        self.client_calls.append({"url": url, **kwargs})
        return self.client_reports.pop(0)


class _VisionRouteProduct:
    """The cluster the Vision route case reads, without containers.

    The case counts the route against the Panel's own node records, so the
    cluster is rendered from this product's arithmetic: one identifier per
    inbound the node's own Vision flag owes, published by one host each. A
    fixture with written-out numbers would stay green while that arithmetic
    broke.
    """

    def __init__(self, vision=False, node_vision=False, answers=(), reports=()):
        self.vision = vision
        self.node_vision = node_vision
        self.matrix = matrix.load()
        self.podman = _VisionRoutePodman(answers)
        self.host = _VisionRouteHost(reports)

    def require_node(self):
        return self.host

    @property
    def panel_inbound_count(self) -> int:
        return len(matrix.inbounds(self.matrix, vision=self.vision))

    @property
    def node_inbound_count(self) -> int:
        return len(matrix.inbounds(self.matrix, vision=self.node_vision))

    @property
    def positive_case_count(self) -> int:
        return matrix.positive_count(
            self.matrix, matrix.MULTI_NODE, self.vision, self.node_vision,
        )

    def cluster_facts(self, case_id):
        records = [
            {"name": multi_node.LOCAL_NODE_NAME, "uuid": "panel-uuid",
             "inbounds": [f"panel-{index}" for index in range(self.panel_inbound_count)]},
            {"name": topology.NODE_NODE_NAME, "uuid": "node-uuid",
             "inbounds": [f"node-{index}" for index in range(self.node_inbound_count)]},
        ]
        hosts = [
            {"inbound": value, "nodes": [record["uuid"]]}
            for record in records for value in record["inbounds"]
        ]
        return {
            "nodes": {"status": 200, "records": records},
            "hosts": {"status": 200, "records": hosts},
        }


class TestVisionRouteCase(unittest.TestCase):
    """NGX-04 on a cluster: each node's own contour, or its own absence."""

    def _reports(self, name=topology.NODE_VISION_DOMAIN, sha=VISION_ROUTED_SHA):
        return [
            cover_vision_report(f"https://{name}/", 200, sha, [name]),
            cover_vision_report(f"https://{topology.COVER_DOMAIN}/", 200, sha,
                                [topology.COVER_DOMAIN]),
            cover_vision_report(f"https://{name}/api/nodes", 404, VISION_OTHER_SHA, [name]),
        ]

    def _product(self, vision=False, node_vision=True, answers=None, reports=None):
        return _VisionRouteProduct(
            vision=vision, node_vision=node_vision,
            answers=answers if answers is not None else [
                vision_contour(target=None, listen=0, bound=(), root=""),
                vision_contour(domain=topology.NODE_VISION_DOMAIN),
                vision_answer(),
                vision_answer("HTTP/1.1 400 Bad Request", ""),
            ],
            reports=self._reports() if reports is None else reports,
        )

    def test_each_node_is_read_against_its_own_name_and_its_own_answer(self):
        product = self._product()
        evidence = multi_node.case_vision_route(product)
        self.assertEqual(evidence["panel"]["combination"], "disabled")
        self.assertEqual(evidence["node"]["combination"], "enabled")
        self.assertEqual(evidence["panel"]["vision_domain"], topology.VISION_DOMAIN)
        self.assertEqual(evidence["node"]["vision_domain"], topology.NODE_VISION_DOMAIN)
        self.assertEqual(evidence["node"]["route_status"], 200)
        self.assertEqual(evidence["node"]["proxied_sha256"], VISION_ROUTED_SHA)
        self.assertEqual([call[0] for call in product.podman.calls],
                         ["aio-panel", "node-01", "node-01", "node-01"])
        self.assertIn(topology.VISION_DOMAIN, product.podman.calls[0][1])
        self.assertIn(topology.NODE_VISION_DOMAIN, product.podman.calls[1][1])
        self.assertIn(aio.VISION_FALLBACK_LISTEN, product.podman.calls[1][1])
        self.assertEqual(
            [call["url"] for call in product.host.client_calls],
            [f"https://{topology.NODE_VISION_DOMAIN}/",
             f"https://{topology.COVER_DOMAIN}/",
             f"https://{topology.NODE_VISION_DOMAIN}/api/nodes"],
        )

    def test_the_panels_absence_cannot_satisfy_the_nodes_contour(self):
        # A Node installed without the domain is the common case, and the case
        # has to prove that absence rather than let the Panel's route answer for
        # it: flipping only the flags leaves the contour's own answers in place,
        # and each node must be refused for what it actually runs.
        product = self._product(
            vision=True, node_vision=False,
            answers=[vision_contour(), vision_answer(), vision_answer(
                "HTTP/1.1 400 Bad Request", ""),
                vision_contour(domain=topology.NODE_VISION_DOMAIN)],
            reports=self._reports(name=topology.VISION_DOMAIN),
        )
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_vision_route(product)
        self.assertIn("the Node is installed without a Vision domain and still routes",
                      str(caught.exception))

    def test_a_node_whose_own_contour_fails_is_named_as_the_node(self):
        product = self._product(
            answers=[
                vision_contour(target=None, listen=0, bound=(), root=""),
                vision_contour(domain=topology.NODE_VISION_DOMAIN,
                               target="127.0.0.1:8443"),
            ],
        )
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_vision_route(product)
        self.assertIn("the Node routes", str(caught.exception))


def cover_vision_report(url, status, sha, san=(), version="TLSv1.3", length=1024):
    """One independent-client fetch, in the shape the probe prints it."""
    probe = {
        "url": url,
        "status": status,
        "body_length": length,
        "body_sha256": sha,
        "body_snippet": "",
        "peer": {"san": list(san), "tls_version": version, "issuer": "CN=Pebble Intermediate CA"},
    }
    return {"returncode": 0, "probe": probe, "stdout": json.dumps(probe), "stderr": ""}


_COVER_PANEL_IP = "10.89.0.10"
_COVER_NODE_IP = "10.89.0.11"


class _CoverPodman:
    """A stub that answers with a role's decision output and its rendered vhost."""

    ROLES = {"aio-panel": "panel", "node-01": "node"}

    def __init__(self, decisions=None, configs=None, decision_returncode=0):
        self.decisions = decisions if decisions is not None else {
            "panel": _cover_decision_output(
                resolved=_COVER_PANEL_IP, own=(_COVER_PANEL_IP, "172.16.0.5")),
            "node": _cover_node_output(),
        }
        self.decision_returncode = decision_returncode
        self.configs = configs if configs is not None else {
            "panel": _cover_vhost("reality.testbed.internal"),
            "node": _cover_vhost("node-reality.testbed.internal", ""),
        }
        self.scripts = {}

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        role = self.ROLES[container]
        self.scripts[role] = script
        if self.decision_returncode:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], self.decision_returncode, "", "no such function")
        return subprocess.CompletedProcess(["bash", "-lc"], 0, self.decisions[role], "")

    def exec(self, container, argv, check=True, input_text=None, timeout=120):
        text = self.configs.get(self.ROLES[container])
        if text is None:
            return subprocess.CompletedProcess(
                argv, 1, "", "cat: No such file or directory")
        return subprocess.CompletedProcess(argv, 0, text, "")


class _CoverProduct:
    def __init__(self, podman):
        self.podman = podman

    def require_node(self):
        return type("Node", (), {
            "target_name": "aio-panel",
            "node_name": "node-01",
            "node_domain": topology.NODE_DOMAIN,
            "reality_domain": topology.REALITY_DOMAIN,
            "node_reality_domain": topology.NODE_REALITY_DOMAIN,
        })()


def _cover_vhost(reality_domain, names="testbed.internal www.testbed.internal"):
    names = f" {names}" if names else ""
    return (
        "server {\n"
        "    listen 127.0.0.1:9443 ssl proxy_protocol;\n"
        f"    server_name {reality_domain}{names};\n"
        "}\n"
    )


_COVER_PANEL_REFUSALS = {
    "": "",
    topology.COVER_DOMAIN: "",
    topology.PANEL_DOMAIN:
        "Error: the cover domain and the Panel domain are the same name; "
        "the Panel keeps its own route.",
    "not_a_name":
        "Error: GOWAVE_COVER_DOMAIN 'not_a_name' is not a fully qualified domain name.",
}


def _cover_decision_output(resolved="10.89.0.10", own=("10.89.0.10",),
                           answers=None, refusals=None):
    """The Panel's table: every documented selection, and the cover domain it resolves to."""
    answers = multi_node.PANEL_COVER_SELECTIONS if answers is None else answers
    refusals = _COVER_PANEL_REFUSALS if refusals is None else refusals
    lines = [f"apex\t{resolved}"] + [f"self\t{address}" for address in own]
    lines += [f"derived\t{domain}\t{cover_domain}" for domain, cover_domain in answers.items()]
    lines += [f"refusals\t{domain}\t{message}" for domain, message in refusals.items()]
    return "\n".join(lines) + "\n"


def _cover_node_output(*defined):
    """The Node's answer: no cover domain, and any cover domain function its payload still defines."""
    lines = [f"apexdef\t{name}" for name in defined]
    lines.append("apex\t")
    return "\n".join(lines) + "\n"


class TestCoverDeriveCase(unittest.TestCase):
    """NGX-COVER-DERIVE: the Panel carries the selected cover domain, the Node none."""

    def _run(self, podman):
        return multi_node.case_cover_derive(_CoverProduct(podman))

    def test_the_panel_binds_the_selected_cover_domain_and_the_node_names_only_its_own(self):
        evidence = self._run(_CoverPodman())
        self.assertEqual(evidence["panel"]["derived"],
                         multi_node.PANEL_COVER_SELECTIONS)
        self.assertEqual(evidence["panel"]["cover_domain"], "testbed.internal")
        self.assertTrue(evidence["panel"]["cover_names_bound"])
        self.assertIn("www.testbed.internal", evidence["panel"]["server_names"])
        # The Node owns no cover domain at all: its cover carries only the cover
        # name its site was rendered for, which is also its REALITY SNI.
        self.assertEqual(evidence["node"]["cover_name"], topology.NODE_REALITY_DOMAIN)
        self.assertEqual(evidence["node"]["apex_defined"], [])
        self.assertEqual(evidence["node"]["apex_decided"], "")
        self.assertEqual(evidence["node"]["server_names"],
                         [topology.NODE_REALITY_DOMAIN])
        self.assertEqual(evidence["panel"]["vhost"],
                         "/etc/nginx/conf.d/gowave-cover.conf")
        self.assertEqual(evidence["node"]["vhost"],
                         "/etc/nginx/conf.d/gowave-node-cover.conf")

    def test_the_node_asks_its_payload_whether_it_still_defines_an_cover_domain(self):
        podman = _CoverPodman()
        self._run(podman)
        self.assertIn(f"source {topology.REPO_IN_CONTAINER}/modules/nginx.sh",
                      podman.scripts["panel"])
        self.assertIn(multi_node.NODE_PAYLOAD, podman.scripts["node"])
        for function in multi_node.COVER_DECISION_FUNCTIONS:
            self.assertIn(function, podman.scripts["node"])
        self.assertNotIn("modules/nginx.sh", podman.scripts["node"])

    def test_the_generated_tables_run_the_shipped_decisions(self):
        # The payload read is the fragile half of the Node probe, so both roles'
        # scripts are executed against the files this checkout ships. The Panel's
        # selected cover domain does not resolve on a developer host, so its table is the
        # refusal branch; the Node's half is host-independent.
        for role in ("panel", "node"):
            with self.subTest(role=role):
                script = multi_node.cover_decision_script(
                    role, topology.PANEL_DOMAIN).replace(
                        topology.REPO_IN_CONTAINER, str(REPO_ROOT))
                res = subprocess.run(["bash", "-c", script],
                                     capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                facts = multi_node.parse_cover_decision(res.stdout)
                multi_node.require_cover_decision(
                    multi_node.COVER_DERIVE_CASE_ID, role, role, facts)

    def test_an_unknown_role_is_refused(self):
        with self.assertRaises(ValueError):
            multi_node.cover_decision_script("denial", topology.PANEL_DOMAIN)

    def test_a_node_that_still_defines_an_cover_domain_is_rejected(self):
        podman = _CoverPodman(decisions={
            "panel": _cover_decision_output(own=(_COVER_PANEL_IP,)),
            "node": _cover_node_output("cover_domain_for"),
        })
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("still defines the cover-domain decision", str(caught.exception))

    def test_a_silent_refusal_is_rejected(self):
        podman = _CoverPodman(decisions={
            "panel": _cover_decision_output(own=(_COVER_PANEL_IP,), refusals={}),
            "node": _cover_node_output(),
        })
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("without saying why", str(caught.exception))

    def test_a_first_two_label_derivation_is_rejected(self):
        podman = _CoverPodman(configs={
            "panel": _cover_vhost("reality.testbed.internal",
                                   "panel.testbed www.panel.testbed"),
            "node": _cover_vhost("node-reality.testbed.internal", ""),
        })
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("first-two-label derivation", str(caught.exception))

    def test_a_role_that_resolves_the_cover_domain_must_name_it(self):
        podman = _CoverPodman(configs={
            "panel": _cover_vhost("reality.testbed.internal", ""),
            "node": _cover_vhost("node-reality.testbed.internal", ""),
        })
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("so its cover has to carry", str(caught.exception))

    def test_a_node_cover_that_claims_the_panel_cover_domain_is_rejected(self):
        podman = _CoverPodman(configs={
            "panel": _cover_vhost("reality.testbed.internal"),
            "node": _cover_vhost("node-reality.testbed.internal",
                                   "testbed.internal www.testbed.internal"),
        })
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("has to name only its own cover name", str(caught.exception))

    def test_a_decision_that_cannot_run_is_rejected(self):
        podman = _CoverPodman(decision_returncode=127)
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("could not run its own cover-domain decision", str(caught.exception))

    def test_a_missing_vhost_is_rejected_by_path(self):
        podman = _CoverPodman(configs={"panel": None, "node": _cover_vhost("w.testbed.internal")})
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("/etc/nginx/conf.d/gowave-cover.conf", str(caught.exception))

    def test_the_case_runs_after_the_tls_surface_and_before_the_lifecycle_cases(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ids = [case.id for case in multi_node.cases(_StubPodman(Path(tmp.name)))]
        suite = {case.id: case for case in multi_node.cases(_StubPodman(Path(tmp.name)))}
        self.assertLess(ids.index(aio.TLS_CASE_ID),
                        ids.index(multi_node.COVER_DERIVE_CASE_ID))
        self.assertLess(ids.index(multi_node.COVER_DERIVE_CASE_ID),
                        ids.index(multi_node.REVOCATION_CASE_ID))
        self.assertEqual(suite[multi_node.COVER_DERIVE_CASE_ID].timeout_seconds,
                         multi_node.COVER_DERIVE_TIMEOUT_SECONDS)
        self.assertEqual(suite[multi_node.COVER_DERIVE_CASE_ID].topology, "multi-node")


# The assets the template's pages point at, so the site case must fetch each one
# and get it back with the type NGINX's own mime table assigns.
_COVER_SITE_ASSETS = (
    "/favicon.svg",
    "/static/ico/evergreen.ico",
    "/static/art/hero-1.svg",
    "/static/demo.js",
    "/static/site.css",
)


class _CoverSiteHost:
    """The Control Machine's answer: one rendered tree, served by path."""

    target_name = "aio-panel"

    def __init__(self, files, overrides=None, types=None, unreachable=None):
        self.files = files
        self.overrides = overrides or {}
        self.types = types if types is not None else dict(multi_node.COVER_SITE_ASSET_TYPES)
        self.unreachable = unreachable or {}
        self.requests = []
        self.timeouts = []

    def client_http(self, url, timeout=30, **kwargs):
        self.requests.append(url)
        self.timeouts.append(timeout)
        rest = url.split("://", 1)[1]
        path = rest[rest.index("/"):] if "/" in rest else "/"
        if path in self.unreachable:
            return {"url": url, "returncode": 1, "stdout": "",
                    "stderr": self.unreachable[path]}
        document = multi_node.cover_site_path(path)
        payload = self.overrides.get(path, self.files.get(document))
        if payload is None:
            probe = {"url": url, "method": "GET", "status": 404, "headers": {},
                     "body_length": 0, "body_sha256": "", "body_snippet": ""}
            return {"url": url, "returncode": 0, "stdout": json.dumps(probe),
                    "stderr": "", "probe": probe}
        leaf = document.rsplit("/", 1)[-1]
        suffix = f".{leaf.rsplit('.', 1)[-1].lower()}" if "." in leaf else ""
        content_type = self.types.get(suffix, "text/html")
        probe = {
            "url": url,
            "method": "GET",
            "status": 200,
            "headers": {"content-type": content_type},
            "body_length": len(payload),
            "body_sha256": hashlib.sha256(payload).hexdigest(),
            "body_snippet": payload[:300].decode("utf-8", "replace"),
            "peer": {},
        }
        return {"url": url, "returncode": 0, "stdout": json.dumps(probe),
                "stderr": "", "probe": probe}


class _CoverSitePodman:
    """The Panel's role: answer with the script's own output, nothing else."""

    def __init__(self, output, returncode=0, stderr=""):
        self.output = output
        self.returncode = returncode
        self.stderr = stderr
        self.scripts = []

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        self.scripts.append({"container": container, "script": script, "timeout": timeout})
        return subprocess.CompletedProcess(
            ["bash", "-lc"], self.returncode,
            self.output if not self.returncode else "", self.stderr,
        )


class _CoverSiteProduct:
    def __init__(self, podman, host):
        self.podman = podman
        self.host = host

    def require_node(self):
        return self.host


class TestCoverSiteCase(unittest.TestCase):
    """NGX-COVER-SITE: the cover domain serves one complete, plausibly branded site.

    The rendered tree is produced by the *shipped* render function into a
    temporary root, so the assertions run against the template and the brand
    rule as they are deployed rather than against a fixture that repeats them.
    """

    cover_domain = topology.COVER_DOMAIN

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "cover-reality"
        self.render()

    def render(self, brand=""):
        """Render the shipped template into this test's own root."""
        prefix = f"GOWAVE_COVER_BRAND={brand} " if brand else ""
        script = (
            "set -eu\n"
            f"source \"{REPO_ROOT}/modules/nginx.sh\"\n"
            f"{prefix}render_cover_site \"{self.root}\" \"{self.cover_domain}\"\n"
        )
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def tree(self):
        return {
            str(path.relative_to(self.root)): path.read_bytes()
            for path in sorted(self.root.rglob("*")) if path.is_file()
        }

    def output(self):
        """What the Panel's own script prints for this tree."""
        script = multi_node.cover_site_script(self.cover_domain)
        script = script.replace(multi_node.COVER_SITE_ROOT, str(self.root))
        script = script.replace(topology.REPO_IN_CONTAINER, str(REPO_ROOT))
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def run_case(self, host=None, output=None, podman=None):
        files = self.tree()
        host = host if host is not None else _CoverSiteHost(files)
        podman = podman if podman is not None else _CoverSitePodman(
            self.output() if output is None else output)
        return multi_node.case_cover_site(_CoverSiteProduct(podman, host)), host

    def test_the_shipped_site_passes_every_assertion(self):
        evidence, host = self.run_case()
        self.assertEqual(evidence["cover_domain"], self.cover_domain)
        self.assertEqual(evidence["brand"], "Testbed")
        self.assertEqual(sorted(evidence["documents"]), sorted(multi_node.COVER_SITE_DOCUMENTS))
        self.assertEqual(evidence["placeholders"], [])
        self.assertEqual(evidence["leaks"], {})
        self.assertGreaterEqual(evidence["files"], len(multi_node.COVER_SITE_DOCUMENTS))
        for path in multi_node.COVER_SITE_PAGES:
            self.assertEqual(evidence["pages"][path]["status"], 200)
            self.assertEqual(evidence["pages"][path]["content_type"], "text/html")
        self.assertTrue(host.requests)
        for url in host.requests:
            self.assertTrue(url.startswith(f"https://{self.cover_domain}/"), url)

    def test_every_asset_the_pages_reference_is_fetched_with_its_type(self):
        evidence, _ = self.run_case()
        self.assertEqual(sorted(evidence["assets"]), sorted(_COVER_SITE_ASSETS))
        self.assertEqual(evidence["assets"]["/static/site.css"]["content_type"], "text/css")
        self.assertEqual(evidence["assets"]["/static/art/hero-1.svg"]["content_type"],
                         "image/svg+xml")
        self.assertEqual(evidence["assets"]["/static/demo.js"]["content_type"],
                         "application/javascript")
        self.assertEqual(evidence["assets"]["/static/ico/evergreen.ico"]["content_type"],
                         "image/x-icon")
        self.assertEqual(evidence["assets"]["/favicon.svg"]["content_type"],
                         "image/svg+xml")

    def test_each_fetch_is_bounded_by_its_own_timeout(self):
        _, host = self.run_case()
        self.assertEqual(set(host.timeouts), {multi_node.COVER_SITE_PROBE_TIMEOUT_SECONDS})
        self.assertLess(multi_node.COVER_SITE_PROBE_TIMEOUT_SECONDS,
                        multi_node.COVER_SITE_TIMEOUT_SECONDS)

    def test_the_script_reads_the_root_the_product_renders(self):
        script = multi_node.cover_site_script(self.cover_domain)
        self.assertIn(f"root={multi_node.COVER_SITE_ROOT}", script)
        self.assertIn(f"source {topology.REPO_IN_CONTAINER}/modules/nginx.sh", script)
        self.assertIn("cover_brand_from_domain", script)
        shipped = subprocess.run(
            ["bash", "-c",
             f"source \"{REPO_ROOT}/modules/nginx.sh\"; printf '%s' \"$COVER_REALITY_ROOT\""],
            capture_output=True, text=True,
        )
        self.assertEqual(shipped.returncode, 0, shipped.stderr)
        self.assertEqual(shipped.stdout, multi_node.COVER_SITE_ROOT)

    def test_the_brand_mirror_matches_the_shipped_function(self):
        cover_domains = ("testbed.internal", "vision.testbed.internal",
                  "my-cool.brand.example", "example.com")
        script = (
            "set -eu\n"
            f"source \"{REPO_ROOT}/modules/nginx.sh\"\n"
            + "".join(f"cover_brand_from_domain {cover_domain}\n" for cover_domain in cover_domains)
        )
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        shipped = result.stdout.splitlines()
        self.assertEqual(shipped, [multi_node.cover_brand_from_apex(cover_domain) for cover_domain in cover_domains])
        # The second-to-last label is the brand, not the whole cover domain.
        self.assertEqual(multi_node.cover_brand_from_apex("testbed.internal"), "Testbed")
        self.assertEqual(multi_node.cover_brand_from_apex("my-cool.brand.example"),
                         "Brand")

    def test_a_site_branded_for_another_name_is_rejected(self):
        # GOWAVE_COVER_BRAND lets an operator override the brand, and the site
        # then no longer says the name the cover domain derives; the pages show it.
        self.render(brand="Copperline")
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("not titled with the brand 'Testbed'", str(caught.exception))
        self.assertIn("Copperline", str(caught.exception))

    def test_a_derivation_that_disagrees_with_the_cover_domain_is_rejected(self):
        output = self.output().replace(
            f"brand\t{self.cover_domain}\tTestbed", f"brand\t{self.cover_domain}\tTestbed Internal")
        with self.assertRaises(AssertionError) as caught:
            self.run_case(output=output)
        self.assertIn("second-to-last label", str(caught.exception))

    def test_a_surviving_placeholder_is_rejected(self):
        page = self.root / "product" / "index.html"
        page.write_text(page.read_text(encoding="utf-8") + "{{BRAND}}\n", encoding="utf-8")
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("template placeholder", str(caught.exception))
        self.assertIn("product/index.html", str(caught.exception))

    def test_a_page_that_names_the_management_surface_is_rejected(self):
        page = self.root / "index.html"
        page.write_text(
            page.read_text(encoding="utf-8").replace(
                "</body>", "<p>status at 127.0.0.1:9443/server-status</p></body>"),
            encoding="utf-8",
        )
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("management surface", str(caught.exception))
        self.assertIn("index.html", str(caught.exception))

    def test_a_front_page_without_the_brand_in_its_title_is_rejected(self):
        page = self.root / "index.html"
        text = page.read_text(encoding="utf-8")
        start, end = text.index("<title>"), text.index("</title>") + len("</title>")
        page.write_text(text[:start] + "<title>Welcome</title>" + text[end:],
                        encoding="utf-8")
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("is not titled with the brand", str(caught.exception))

    def test_a_missing_document_is_rejected(self):
        (self.root / "guides" / "index.html").unlink()
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("missing ['guides/index.html']", str(caught.exception))

    def test_a_served_page_that_differs_from_the_rendered_file_is_rejected(self):
        host = _CoverSiteHost(self.tree(), overrides={"/demo/": b"<html>elsewhere</html>"})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("not serving the site the product rendered", str(caught.exception))

    def test_an_asset_served_with_the_wrong_type_is_rejected(self):
        types = dict(multi_node.COVER_SITE_ASSET_TYPES, **{".css": "text/plain"})
        host = _CoverSiteHost(self.tree(), types=types)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("'text/plain' instead of 'text/css'", str(caught.exception))

    def test_an_asset_the_listener_does_not_serve_is_rejected(self):
        files = self.tree()
        del files["static/ico/evergreen.ico"]
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=_CoverSiteHost(files))
        self.assertIn("answered 404 instead of serving static/ico/evergreen.ico",
                      str(caught.exception))

    def test_a_client_that_returns_no_report_is_rejected(self):
        host = _CoverSiteHost(self.tree(), unreachable={"/": "Connection refused"})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("produced no report", str(caught.exception))
        self.assertIn("Connection refused", str(caught.exception))

    def test_a_panel_that_cannot_read_its_tree_is_rejected(self):
        podman = _CoverSitePodman("", returncode=1, stderr="cd: no such file")
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("could not read its rendered cover site", str(caught.exception))

    def test_the_case_runs_between_the_derive_case_and_the_refusal_case(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        suite = multi_node.cases(_StubPodman(Path(tmp.name)))
        ids = [case.id for case in suite]
        self.assertEqual(ids.count(multi_node.COVER_SITE_CASE_ID), 1)
        self.assertLess(ids.index(multi_node.COVER_DERIVE_CASE_ID),
                        ids.index(multi_node.COVER_SITE_CASE_ID))
        self.assertLess(ids.index(multi_node.COVER_SITE_CASE_ID),
                        ids.index(multi_node.COVER_UNRESOLVED_CASE_ID))
        case = {case.id: case for case in suite}[multi_node.COVER_SITE_CASE_ID]
        self.assertEqual(case.timeout_seconds, multi_node.COVER_SITE_TIMEOUT_SECONDS)
        self.assertEqual(case.topology, "multi-node")


_COVER_ROUTE_INDEX = b"<html><title>A home for considered work | Testbed</title></html>"
_COVER_ROUTE_INDEX_SHA = hashlib.sha256(_COVER_ROUTE_INDEX).hexdigest()
_COVER_ROUTE_404 = b"<html><title>Not found | Testbed</title></html>"
_COVER_ROUTE_404_SHA = hashlib.sha256(_COVER_ROUTE_404).hexdigest()
_COVER_ROUTE_PANEL_API = b'{"error":"unauthorized"}'
_COVER_ROUTE_PANEL_MAP = (
    "map $ssl_preread_server_name $sni_backend {",
    "    panel.testbed.internal 127.0.0.1:7443;",
    "    reality.testbed.internal 127.0.0.1:8443;",
    "    testbed.internal 127.0.0.1:9443;",
    "    www.testbed.internal 127.0.0.1:9443;",
    "    default 127.0.0.1:8443;",
    "}",
)
_COVER_ROUTE_VISION_MAP = (
    "map $ssl_preread_server_name $sni_backend {",
    "    panel.testbed.internal 127.0.0.1:7443;",
    "    reality.testbed.internal 127.0.0.1:8443;",
    "    vision.testbed.internal 127.0.0.1:8444;",
    "    testbed.internal 127.0.0.1:9443;",
    "    www.testbed.internal 127.0.0.1:9443;",
    "    default 127.0.0.1:8443;",
    "}",
)
_COVER_ROUTE_NODE_MAP = (
    "map $ssl_preread_server_name $node_dest {",
    "    node.testbed.internal 127.0.0.1:7443;",
    "    node-reality.testbed.internal 127.0.0.1:8443;",
    "    default 127.0.0.1:8443;",
    "}",
)
_COVER_ROUTE_PANEL_LINEAGES = {
    "/etc/letsencrypt/live/reality.testbed.internal/cert.pem": [
        "reality.testbed.internal", "testbed.internal", "www.testbed.internal",
    ],
}
_COVER_ROUTE_NODE_LINEAGES = {
    "/etc/letsencrypt/live/node-reality.testbed.internal/cert.pem": [
        "node.testbed.internal", "node-reality.testbed.internal",
    ],
}


def _cover_route_output(map_lines=None, listens=None, bound=None, lineages=None):
    """One role's route script output, in the shape the parser reads."""
    map_lines = _COVER_ROUTE_PANEL_MAP if map_lines is None else map_lines
    listens = ["7:    listen 127.0.0.1:9443 ssl proxy_protocol;"] if listens is None else listens
    bound = bound if bound is not None else {"443": ["0.0.0.0", "[::]"], "9443": ["127.0.0.1"]}
    lineages = _COVER_ROUTE_PANEL_LINEAGES if lineages is None else lineages
    lines = [f"mapraw\t{line}" for line in map_lines]
    lines += [f"cover\t{line}" for line in listens]
    for port, addresses in bound.items():
        lines += [f"bound\t{port}\t{address}:{port}" for address in addresses]
    for path, sans in lineages.items():
        lines.append(f"lineage\t{path}\tDNS:{', DNS:'.join(sans)}, ")
    return "\n".join(lines) + "\n"


def _cover_route_decision_output(domain, cover_domain, reason=""):
    return f"decision\t{domain}\t{cover_domain}\t{reason}\n"


def _shell_attempts(script):
    """The attempts the shell probe was handed, as the case built them."""
    body = script.split("<<'PATHS'\n", 1)[1].split("\nPATHS\n", 1)[0]
    rows = [row.split("\t") for row in body.splitlines() if row]
    return [
        {"label": row[0], "address": row[1], "port": int(row[2])} for row in rows
    ]


class _CoverRoutePodman:
    """Both roles' own scripts, plus the client's TCP attempts."""

    ROLES = {"aio-panel": "panel", "node-01": "node"}
    CLIENT = {"client-01": "client", "untrusted-01": "untrusted"}

    def __init__(self, routes=None, decisions=None, site_output=None, outcomes=None,
                 scripts=None):
        self.routes = routes if routes is not None else {
            "panel": _cover_route_output(),
            "node": _cover_route_output(
                _COVER_ROUTE_NODE_MAP, lineages=_COVER_ROUTE_NODE_LINEAGES,
            ),
        }
        self.decisions = decisions if decisions is not None else {
            "panel": _cover_route_decision_output("panel.testbed.internal", "testbed.internal"),
            # The Node owns no cover domain: its answer is an empty cover domain and no reason.
            "node": _cover_route_decision_output("node.testbed.internal", ""),
        }
        self.site_output = site_output if site_output is not None else (
            f"file\tindex.html\t{_COVER_ROUTE_INDEX_SHA}\t{len(_COVER_ROUTE_INDEX)}\n"
            f"file\t404.html\t{_COVER_ROUTE_404_SHA}\t{len(_COVER_ROUTE_404)}\n"
        )
        self.outcomes = outcomes or {}
        self.scripts = {} if scripts is None else scripts
        self.attempts = []

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        if container in self.CLIENT:
            return self._attempt(container, script)
        role = self.ROLES[container]
        if "ssl_preread" in script:
            self.scripts.setdefault(role, {})["route"] = script
            return subprocess.CompletedProcess(["bash", "-lc"], 0, self.routes[role], "")
        if "cover_domain_for" in script or "apexdef" in script:
            self.scripts.setdefault(role, {})["decision"] = script
            return subprocess.CompletedProcess(["bash", "-lc"], 0, self.decisions[role], "")
        self.scripts.setdefault(role, {})["site"] = script
        return subprocess.CompletedProcess(["bash", "-lc"], 0, self.site_output, "")

    def _attempt(self, container, script):
        attempts = _shell_attempts(script)
        self.attempts.append((self.CLIENT[container], attempts))
        lines = []
        for attempt in attempts:
            outcome = self.outcomes.get(
                attempt["label"],
                "CONNECTED" if attempt["port"] == 443 else "REFUSED",
            )
            lines.append("\t".join([
                "path", attempt["label"], attempt["address"], str(attempt["port"]),
                outcome, "1", "",
            ]))
        return subprocess.CompletedProcess(["bash", "-lc"], 0,
                                           "\n".join(lines) + "\n", "")

    def exec(self, container, argv, check=True, input_text=None, timeout=120):
        raise AssertionError(f"unexpected python probe in {container}: {argv}")


class _CoverRouteHost:
    """The client role and the two hosts' addresses, as the case reads them."""

    target_name = "aio-panel"
    panel_domain = topology.PANEL_DOMAIN
    reality_domain = topology.REALITY_DOMAIN
    vision_domain = None
    node_name = "node-01"
    node_domain = "node.testbed.internal"
    node_reality_domain = "node-reality.testbed.internal"
    node_vision_domain = ""
    client_name = "client-01"
    untrusted_name = "untrusted-01"

    def __init__(self, pages=None, status=None, sans=None, paths=None, insecure=None):
        self.pages = pages if pages is not None else {
            "testbed.internal": _COVER_ROUTE_INDEX,
            "reality.testbed.internal": _COVER_ROUTE_INDEX,
            "probe.testbed.internal": _COVER_ROUTE_INDEX,
            "panel.testbed.internal": b"<html>panel login</html>",
        }
        self.status = status or {}
        # Per-request answers: ``"<name><path>" -> (status, body)``. Anything not
        # listed falls back to the site's own pages, so a path a management
        # probe asks is refused with the cover site's 404.html.
        self.paths = paths or {}
        self.insecure = [] if insecure is None else insecure
        self.sans = sans if sans is not None else list(
            _COVER_ROUTE_PANEL_LINEAGES[
                "/etc/letsencrypt/live/reality.testbed.internal/cert.pem"])
        self.plan = type("Plan", (), {"target_ip": "10.89.0.10", "node_ip": "10.89.0.11"})()

    def client_http(self, url, timeout=30, **kwargs):
        if kwargs.get("insecure"):
            self.insecure.append(url)
        name, _, path = url.split("://", 1)[1].partition("/")
        path = f"/{path}"
        answer = self.paths.get(f"{name}{path}")
        redirect = None
        if answer is None:
            if path == "/":
                if name == "www.testbed.internal" and name not in self.status and name not in self.pages:
                    answer = (301, b"")
                    redirect = "https://testbed.internal/"
                else:
                    answer = (self.status.get(name, 200), self.pages.get(name, b""))
            elif name == self.panel_domain and path == "/api/nodes":
                answer = (401, _COVER_ROUTE_PANEL_API)
            else:
                answer = (404, _COVER_ROUTE_404)
        status, payload = answer
        headers = {"content-type": "text/html"}
        if redirect:
            headers["location"] = redirect
        probe = {
            "url": url,
            "method": "GET",
            "status": status,
            "headers": headers,
            "body_length": len(payload),
            "body_sha256": hashlib.sha256(payload).hexdigest(),
            "body_snippet": payload[:300].decode("utf-8", "replace"),
            "peer": {"san": list(self.sans), "tls_version": "TLSv1.3"},
        }
        return {"url": url, "returncode": 0, "stdout": json.dumps(probe),
                "stderr": "", "probe": probe}


class _CoverRouteProduct:
    def __init__(self, podman, host):
        self.podman = podman
        self.host = host

    def require_node(self):
        return self.host


class TestCoverRouteCase(unittest.TestCase):
    """NGX-COVER-ROUTE: the cover is a loopback target, never a network surface."""

    def run_case(self, podman=None, host=None):
        podman = podman if podman is not None else _CoverRoutePodman()
        host = host if host is not None else _CoverRouteHost()
        return multi_node.case_cover_route(_CoverRouteProduct(podman, host))

    def test_both_roles_keep_the_cover_on_the_loopback_and_route_every_name(self):
        evidence = self.run_case()
        self.assertEqual(evidence["apex"], "testbed.internal")
        panel = evidence["roles"]["panel"]
        self.assertEqual(panel["cover_names"],
                         ["testbed.internal", "www.testbed.internal"])
        self.assertEqual(panel["routes"]["testbed.internal"], "127.0.0.1:9443")
        self.assertEqual(panel["routes"]["www.testbed.internal"], "127.0.0.1:9443")
        self.assertEqual(panel["routes"]["default"], "127.0.0.1:8443")
        self.assertEqual(panel["bindings"]["bound_9443"], ["127.0.0.1"])
        self.assertTrue(panel["lineage"])
        node = evidence["roles"]["node"]
        self.assertEqual(node["cover_names"], [])
        self.assertNotIn("127.0.0.1:9443", node["routes"].values())
        self.assertEqual(node["lineage"][
            "/etc/letsencrypt/live/node-reality.testbed.internal/cert.pem"],
            ["node.testbed.internal", "node-reality.testbed.internal"])

    def test_the_client_sees_the_page_on_the_site_names_and_a_redirect_on_www(self):
        evidence = self.run_case()
        for key in ("apex", "reality"):
            with self.subTest(name=key):
                self.assertEqual(evidence["client"][key]["status"], 200)
                self.assertEqual(evidence["client"][key]["body_sha256"], _COVER_ROUTE_INDEX_SHA)
                self.assertIn("testbed.internal", evidence["client"][key]["san"])
                self.assertIn("www.testbed.internal", evidence["client"][key]["san"])
        www = evidence["client"]["www"]
        self.assertEqual(www["status"], 301)
        self.assertEqual(www["location"], "https://testbed.internal/")
        self.assertIn("www.testbed.internal", www["san"])
        self.assertNotEqual(evidence["client"]["panel"]["body_sha256"], _COVER_ROUTE_INDEX_SHA)

    def test_both_client_networks_reach_443_and_neither_reaches_the_cover(self):
        podman = _CoverRoutePodman()
        evidence = self.run_case(podman=podman)
        self.assertEqual(sorted(evidence["paths"]), ["client", "untrusted"])
        for origin, attempts in podman.attempts:
            with self.subTest(origin=origin):
                self.assertEqual({attempt["port"] for attempt in attempts}, {443, 9443})
        for entry in evidence["paths"]["client"].values():
            if isinstance(entry, dict) and entry.get("port") == 9443:
                self.assertEqual(entry["outcome"], "REFUSED")

    def test_a_role_that_decides_an_cover_domain_must_route_it_to_the_cover(self):
        routes = _cover_route_output(tuple(
            line for line in _COVER_ROUTE_PANEL_MAP
            if line.strip().split(" ", 1)[0]
            not in ("testbed.internal", "www.testbed.internal")
        ))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={"panel": routes,
                                                    "node": _cover_route_output(
                                                        _COVER_ROUTE_NODE_MAP,
                                                        lineages=_COVER_ROUTE_NODE_LINEAGES)}))
        self.assertIn("instead of the loopback cover 127.0.0.1:9443", str(caught.exception))

    def test_a_node_that_decides_an_cover_domain_owes_a_route_it_cannot_serve(self):
        decisions = {
            "panel": _cover_route_decision_output("panel.testbed.internal", "testbed.internal"),
            "node": _cover_route_decision_output("node.testbed.internal",
                                             "testbed.internal"),
        }
        podman = _CoverRoutePodman(decisions=decisions)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman)
        self.assertIn("decided a cover domain it does not own", str(caught.exception))

    def test_a_vpn_name_sent_to_the_cover_is_rejected(self):
        routes = _cover_route_output(tuple(
            "    reality.testbed.internal 127.0.0.1:9443;" if line.strip().startswith(
                "reality.testbed.internal") else line
            for line in _COVER_ROUTE_PANEL_MAP
        ))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("to the cover listener", str(caught.exception))

    def test_a_default_that_is_not_the_nodes_own_reality_is_rejected(self):
        routes = _cover_route_output(tuple(
            "    default 127.0.0.1:9443;" if line.strip().startswith("default") else line
            for line in _COVER_ROUTE_PANEL_MAP
        ))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("defaults to '127.0.0.1:9443'", str(caught.exception))

    def test_a_vpn_name_on_another_port_is_rejected(self):
        routes = _cover_route_output(tuple(
            "    reality.testbed.internal 127.0.0.1:7443;" if line.strip().startswith(
                "reality.testbed.internal") else line
            for line in _COVER_ROUTE_PANEL_MAP
        ))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("does not keep its own route", str(caught.exception))

    def test_a_run_without_vision_does_not_demand_a_vision_route(self):
        # A default run installs no Vision inbound, so its map carries no Vision
        # name; demanding one would fail a healthy host.
        evidence = self.run_case()
        self.assertNotIn("vision.testbed.internal",
                         evidence["roles"]["panel"]["routes"])
        self.assertEqual(evidence["roles"]["panel"]["routes"]["default"], "127.0.0.1:8443")

    def test_a_run_with_vision_routes_the_vision_name(self):
        host = _CoverRouteHost()
        host.vision_domain = "vision.testbed.internal"
        podman = _CoverRoutePodman(routes={
            "panel": _cover_route_output(_COVER_ROUTE_VISION_MAP),
            "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                          lineages=_COVER_ROUTE_NODE_LINEAGES),
        })
        evidence = self.run_case(podman=podman, host=host)
        self.assertEqual(evidence["roles"]["panel"]["routes"]["vision.testbed.internal"],
                         "127.0.0.1:8444")

    def test_a_run_with_vision_must_route_the_vision_name(self):
        host = _CoverRouteHost()
        host.vision_domain = "vision.testbed.internal"
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("vision.testbed.internal", str(caught.exception))
        self.assertIn("does not keep its own route", str(caught.exception))

    def test_a_cover_bound_beyond_the_loopback_is_rejected(self):
        routes = _cover_route_output(bound={"443": ["0.0.0.0"], "9443": ["0.0.0.0"]})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("binds its cover to ['0.0.0.0']", str(caught.exception))

    def test_a_role_without_a_cover_listener_is_rejected(self):
        routes = _cover_route_output(bound={"443": ["0.0.0.0"], "9443": []})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("has no 9443 listener", str(caught.exception))

    def test_a_cover_vhost_listening_in_the_clear_is_rejected(self):
        routes = _cover_route_output(listens=["7:    listen 9443 ssl proxy_protocol;"])
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("listens outside the loopback listener", str(caught.exception))

    def test_a_host_whose_443_is_not_public_is_rejected(self):
        routes = _cover_route_output(bound={"443": ["127.0.0.1"], "9443": ["127.0.0.1"]})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("does not accept 443 on a wildcard address", str(caught.exception))

    def test_a_lineage_that_does_not_cover_the_pair_is_rejected(self):
        routes = _cover_route_output(lineages={
            "/etc/letsencrypt/live/reality.testbed.internal/cert.pem": [
                "reality.testbed.internal", "testbed.internal",
            ],
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_CoverRoutePodman(routes={
                "panel": routes,
                "node": _cover_route_output(_COVER_ROUTE_NODE_MAP,
                                              lineages=_COVER_ROUTE_NODE_LINEAGES),
            }))
        self.assertIn("certificate lineage naming ['testbed.internal', "
                      "'www.testbed.internal']", str(caught.exception))

    def test_a_name_that_serves_another_page_is_rejected(self):
        host = _CoverRouteHost(pages={
            "testbed.internal": _COVER_ROUTE_INDEX,
            "www.testbed.internal": b"<html>other site</html>",
            "reality.testbed.internal": _COVER_ROUTE_INDEX,
            "panel.testbed.internal": b"<html>panel login</html>",
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("instead of a redirect to the apex", str(caught.exception))
        self.assertIn("www.testbed.internal", str(caught.exception))

    def test_a_certificate_that_does_not_name_www_is_rejected(self):
        host = _CoverRouteHost(sans=["reality.testbed.internal", "testbed.internal"])
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("does not name www.testbed.internal", str(caught.exception))

    def test_every_name_that_terminates_on_the_cover_refuses_management_paths(self):
        host = _CoverRouteHost()
        evidence = self.run_case(host=host)
        names = evidence["management"]["names"]
        # The alias redirects before a management path can be asked, so it is
        # not one of the names whose own 404 is read.
        self.assertEqual(sorted(names), sorted([
            topology.COVER_DOMAIN, topology.REALITY_DOMAIN, topology.PROBE_UNMAPPED_SNI,
        ]))
        for name, paths in names.items():
            with self.subTest(name=name):
                self.assertEqual(sorted(paths), sorted(aio.COVER_MANAGEMENT_PATHS))
                for path, fact in paths.items():
                    self.assertEqual(fact["status"], 404, path)
                    self.assertEqual(fact["sha256"], _COVER_ROUTE_404_SHA, path)
        self.assertEqual(evidence["management"]["panel_anonymous_api_status"], 401)
        self.assertNotEqual(
            evidence["management"]["panel_anonymous_api_sha256"], _COVER_ROUTE_404_SHA)

    def test_the_unlisted_sni_is_read_without_a_name_pin(self):
        host = _CoverRouteHost()
        evidence = self.run_case(host=host)
        self.assertEqual(evidence["client"]["unmapped"]["body_sha256"],
                         _COVER_ROUTE_INDEX_SHA)
        self.assertIn(f"https://{topology.PROBE_UNMAPPED_SNI}/", host.insecure)

    def test_a_management_path_answered_on_the_cover_fails_the_run(self):
        host = _CoverRouteHost(paths={
            f"{topology.COVER_DOMAIN}/api/": (200, b'{"nodes":[]}'),
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("published a management interface", str(caught.exception))

    def test_a_management_path_refused_with_another_body_fails_the_run(self):
        host = _CoverRouteHost(paths={
            f"{topology.COVER_DOMAIN}/api/nodes": (404, b"<html>nginx</html>"),
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("not the cover site's own 404.html", str(caught.exception))

    def test_a_panel_that_answers_the_management_read_fails_the_control(self):
        host = _CoverRouteHost(paths={
            f"{topology.PANEL_DOMAIN}/api/nodes": (200, b'{"nodes":[]}'),
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("control that tells the Panel from the cover is gone",
                      str(caught.exception))

    def test_a_panel_name_served_by_the_cover_fails_the_control(self):
        host = _CoverRouteHost(paths={
            f"{topology.PANEL_DOMAIN}/api/nodes": (403, _COVER_ROUTE_404),
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("is served by the cover rather than by the Panel",
                      str(caught.exception))

    def test_a_site_without_a_404_document_is_rejected(self):
        podman = _CoverRoutePodman(site_output=(
            f"file\tindex.html\t{_COVER_ROUTE_INDEX_SHA}\t{len(_COVER_ROUTE_INDEX)}\n"
        ))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("rendered no 404.html", str(caught.exception))

    def test_a_panel_name_serving_the_cover_page_is_rejected(self):
        host = _CoverRouteHost(pages={
            "testbed.internal": _COVER_ROUTE_INDEX,
            "reality.testbed.internal": _COVER_ROUTE_INDEX,
            "probe.testbed.internal": _COVER_ROUTE_INDEX,
            "panel.testbed.internal": _COVER_ROUTE_INDEX,
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("does not keep its own route", str(caught.exception))

    def test_a_cover_reachable_from_a_client_network_is_rejected(self):
        podman = _CoverRoutePodman(outcomes={"untrusted-panel-9443": "CONNECTED"})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("reached 10.89.0.10:9443", str(caught.exception))
        self.assertIn("exposed to a client network", str(caught.exception))

    def test_a_network_that_cannot_reach_443_proves_nothing(self):
        podman = _CoverRoutePodman(outcomes={"client-node-443": "TIMEOUT"})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("could not reach 10.89.0.11:443", str(caught.exception))

    def test_the_scripts_run_the_shipped_decisions_and_read_the_running_tree(self):
        podman = _CoverRoutePodman()
        self.run_case(podman=podman)
        for role in ("panel", "node"):
            with self.subTest(role=role):
                route = podman.scripts[role]["route"]
                self.assertIn("nginx -T", route)
                self.assertIn("sport = :9443", route)
                self.assertIn("openssl x509", route)
                self.assertNotIn("zone", route)
        self.assertIn("gowave-cover.conf", podman.scripts["panel"]["route"])
        self.assertIn("gowave-node-cover.conf", podman.scripts["node"]["route"])
        self.assertIn("source", podman.scripts["panel"]["decision"])
        self.assertIn("gowave-node-auto.sh", podman.scripts["node"]["decision"])
        self.assertIn(f"cover_domain_for {topology.PANEL_DOMAIN} 10.89.0.10",
                      podman.scripts["panel"]["decision"])

    def test_the_case_runs_after_the_cover_site_and_before_the_refusal_case(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        suite = multi_node.cases(_StubPodman(Path(tmp.name)))
        ids = [case.id for case in suite]
        self.assertEqual(ids.count(multi_node.COVER_ROUTE_CASE_ID), 1)
        self.assertLess(ids.index(multi_node.COVER_SITE_CASE_ID),
                        ids.index(multi_node.COVER_ROUTE_CASE_ID))
        self.assertLess(ids.index(multi_node.COVER_ROUTE_CASE_ID),
                        ids.index(multi_node.COVER_UNRESOLVED_CASE_ID))
        case = {case.id: case for case in suite}[multi_node.COVER_ROUTE_CASE_ID]
        self.assertEqual(case.timeout_seconds, multi_node.COVER_ROUTE_TIMEOUT_SECONDS)
        self.assertEqual(case.topology, "multi-node")


_COVER_OTHER_IP = "10.89.0.2"
_COVER_LINEAGE = "/etc/letsencrypt/live/reality.testbed.internal/cert.pem"


def _cover_probe_output(probe, answers=None, apex_rendered="", reason=None):
    """One steered probe as the deployed decision would print it."""
    answers = probe["answers"] if answers is None else answers
    lines = [f"resolved\t{name}\t{value}" for name, value in answers.items()]
    if reason is None and not apex_rendered:
        failing = [name for name, expected in answers.items()
                   if expected != probe["server_ip"]]
        reason = multi_node.cover_refusal_message(failing, probe["server_ip"])
    lines.append(f"decision\t{probe['domain']}\t{apex_rendered}\t{reason or ''}")
    return "\n".join(lines) + "\n"


_COVER_PROBE_IPS = {"panel": _COVER_PANEL_IP, "node": _COVER_NODE_IP}


def _cover_node_probe_output(probe, answers=None):
    """The Node's probe answer: the steered pair, and no cover domain decision at all."""
    answers = probe["answers"] if answers is None else answers
    lines = [f"resolved\t{name}\t{value}" for name, value in answers.items()]
    lines.append(f"decision\t{probe['domain']}\t\t")
    return "\n".join(lines) + "\n"


def _cover_probe_outputs(override=None):
    """Every role's probe outputs, in the order the case runs them.

    The overrides are the Panel's, because a Node has no decision to render or
    to word: only a steered answer applies to its half.
    """
    override = override or {}
    outputs = {}
    for role, server_ip in _COVER_PROBE_IPS.items():
        entries = []
        for probe in multi_node.cover_probe_matrix(server_ip, _COVER_OTHER_IP):
            changed = override.get(probe["label"], {})
            if role == "panel":
                entries.append(_cover_probe_output(probe, **changed))
            else:
                entries.append(_cover_node_probe_output(
                    probe, answers=changed.get("answers"),
                ))
        outputs[role] = entries
    return outputs


def _cover_state_output(domain, cover_domain, answers, own, apex_rendered, reason,
                        claims=(), lineages=None, site_bytes="4096"):
    """One role's state script output; `claims` may be a single line or a tuple."""
    if isinstance(claims, str):
        claims = (claims,)
    lines = [f"resolved\t{name}\t{answers.get(name, '')}"
             for name in (cover_domain, f"www.{cover_domain}")]
    lines += [f"self\t{address}" for address in own]
    lines.append(f"decision\t{domain}\t{apex_rendered}\t{reason}")
    lines.append(f"site\t{multi_node.COVER_SITE_INDEX}\t{site_bytes}")
    lines += [f"claim\t{claim}" for claim in claims]
    for path, text in (lineages or {}).items():
        lines.append(f"lineage\t{path}\t{text}")
    return "\n".join(lines) + "\n"


def _cover_default_states():
    """One rendered Panel and one Node that owns no cover domain, as a healthy run leaves them."""
    cover_domain = topology.COVER_DOMAIN
    both = {cover_domain: _COVER_PANEL_IP, f"www.{cover_domain}": _COVER_PANEL_IP}
    panel = _cover_state_output(
        topology.PANEL_DOMAIN, cover_domain, both,
        (_COVER_PANEL_IP, "203.0.114.10"), cover_domain, "",
        claims=(f"/etc/nginx/conf.d/gowave-cover.conf:12:    server_name "
                f"reality.{cover_domain} {cover_domain} www.{cover_domain};"),
        lineages={_COVER_LINEAGE: "X509v3 Subject Alternative Name:   "
                                  f"DNS:reality.{cover_domain}, DNS:{cover_domain}, DNS:www.{cover_domain}"},
    )
    node = _cover_state_output(
        topology.NODE_DOMAIN, cover_domain, both,
        (_COVER_NODE_IP,), "", "",
        claims=("/etc/nginx/conf.d/gowave-node-cover.conf:12:    server_name "
                f"node-reality.{cover_domain};",),
        lineages={
            "/etc/letsencrypt/live/node-reality.testbed.internal/cert.pem":
                "X509v3 Subject Alternative Name:   DNS:node-reality.testbed.internal",
        },
        site_bytes="4096",
    )
    return {"panel": panel, "node": node}


class _CoverHost:
    """The topology surface the refusal case reads: zone, plan, and role names."""

    target_name = "aio-panel"
    node_name = "node-01"
    node_domain = topology.NODE_DOMAIN
    node_reality_domain = topology.NODE_REALITY_DOMAIN

    class plan:
        target_ip = _COVER_PANEL_IP
        node_ip = _COVER_NODE_IP
        echo_ip = _COVER_OTHER_IP

    def __init__(self):
        self.zones = []

    def zone(self):
        return {
            "ttl": 60,
            "records": {topology.PANEL_DOMAIN: {"A": [_COVER_PANEL_IP]}},
            "behavior": {"mode": "answer", "delay_ms": 0},
        }

    def write_dns_zone(self, data):
        self.zones.append(data)


class _CoverUnresolvedPodman:
    """Answers the steered probes in order and the role state from per-role facts."""

    ROLES = {"aio-panel": "panel", "node-01": "node"}

    def __init__(self, probe_outputs=None, states=None,
                 probe_returncode=0, state_returncode=0):
        self.probe_outputs = probe_outputs or _cover_probe_outputs()
        self.states = states or _cover_default_states()
        self.probe_returncode = probe_returncode
        self.state_returncode = state_returncode
        self.scripts = {}
        self.probes_run = {"panel": 0, "node": 0}

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        role = self.ROLES[container]
        self.scripts.setdefault(role, []).append(script)
        if "grep -rHnE" in script:
            code, output = self.state_returncode, self.states[role]
        else:
            # The three probes of one role differ only in the zone they were
            # steered with, so the stub answers them in the order they run.
            index = self.probes_run[role]
            self.probes_run[role] += 1
            code, output = self.probe_returncode, self.probe_outputs[role][index]
        if code:
            return subprocess.CompletedProcess(["bash", "-lc"], code, "", "boom")
        return subprocess.CompletedProcess(["bash", "-lc"], 0, output, "")


class _CoverUnresolvedProduct:
    def __init__(self, podman, host=None):
        self.podman = podman
        self.host = host or _CoverHost()

    def require_node(self):
        return self.host


class TestCoverUnresolvedCase(unittest.TestCase):
    """NGX-COVER-UNRESOLVED steers the cover domain pair and reads both roles' state."""

    def _run(self, podman, host=None):
        product = _CoverUnresolvedProduct(podman, host)
        return multi_node.case_cover_unresolved(product), product

    def test_every_probe_refuses_and_names_the_records_it_withheld(self):
        evidence, _ = self._run(_CoverUnresolvedPodman())
        cover_domain = topology.COVER_DOMAIN
        www = f"www.{cover_domain}"
        probes = evidence["probes"]["panel"]
        self.assertEqual(sorted(probes),
                         ["apex_missing", "both_elsewhere", "www_missing"])
        self.assertEqual([probe["apex_rendered"] for probe in probes.values()],
                         ["", "", ""])
        self.assertEqual(probes["www_missing"]["steered"],
                         {cover_domain: _COVER_PANEL_IP, www: ""})
        self.assertEqual(probes["apex_missing"]["steered"],
                         {cover_domain: "", www: _COVER_PANEL_IP})
        self.assertEqual(probes["both_elsewhere"]["steered"],
                         {cover_domain: _COVER_OTHER_IP, www: _COVER_OTHER_IP})
        self.assertIn(f"{www} does not resolve to {_COVER_PANEL_IP}",
                      probes["www_missing"]["refusal"])
        self.assertIn(f"— {cover_domain} does not resolve",
                      probes["apex_missing"]["refusal"])
        self.assertNotIn(f"www.{cover_domain}", probes["apex_missing"]["refusal"],
                         "the refusal for the cover domain alone named a record that did resolve")
        self.assertIn(f"{cover_domain} {www} do not resolve to {_COVER_PANEL_IP}",
                      probes["both_elsewhere"]["refusal"])

    def test_every_node_probe_reports_no_cover_domain_and_no_refusal(self):
        evidence, _ = self._run(_CoverUnresolvedPodman())
        cover_domain = topology.COVER_DOMAIN
        www = f"www.{cover_domain}"
        probes = evidence["probes"]["node"]
        self.assertEqual(sorted(probes),
                         ["apex_missing", "both_elsewhere", "www_missing"])
        self.assertEqual([probe["apex_rendered"] for probe in probes.values()],
                         ["", "", ""])
        self.assertEqual([probe["refusal"] for probe in probes.values()],
                         ["", "", ""])
        self.assertEqual(probes["www_missing"]["steered"],
                         {cover_domain: _COVER_NODE_IP, www: ""})
        self.assertEqual(probes["apex_missing"]["steered"],
                         {cover_domain: "", www: _COVER_NODE_IP})
        self.assertEqual(probes["both_elsewhere"]["steered"],
                         {cover_domain: _COVER_OTHER_IP, www: _COVER_OTHER_IP})

    def test_the_panel_that_holds_the_cover_domain_shows_it_rendered(self):
        evidence, _ = self._run(_CoverUnresolvedPodman())
        panel = evidence["panel"]
        self.assertEqual(panel["server_ip"], _COVER_PANEL_IP)
        self.assertEqual(panel["apex_rendered"], topology.COVER_DOMAIN)
        self.assertEqual(panel["cover_page_bytes"], 4096)
        self.assertEqual(panel["covered_by"], [_COVER_LINEAGE])

    def test_the_node_claims_neither_half_of_the_panel_cover_domain(self):
        evidence, _ = self._run(_CoverUnresolvedPodman())
        node = evidence["node"]
        self.assertEqual(node["apex_rendered"], "")
        self.assertEqual(node["cover_names"], [topology.NODE_REALITY_DOMAIN])
        self.assertNotIn(topology.COVER_DOMAIN, node["claimed_names"])
        self.assertNotIn(f"www.{topology.COVER_DOMAIN}", node["claimed_names"])

    def test_the_zone_is_steered_per_probe_and_then_restored(self):
        evidence, product = self._run(_CoverUnresolvedPodman())
        self.assertTrue(evidence["zone_restored"])
        cover_domain = topology.COVER_DOMAIN
        www = f"www.{cover_domain}"
        zones = product.host.zones
        # Six steered writes — one per role and probe — then the restore that the
        # state read needs and the restore the case guarantees.
        self.assertEqual(len(zones), 8)
        www_missing, apex_missing, both_elsewhere, node_first = zones[:4]
        self.assertNotIn(www, www_missing["records"])
        self.assertEqual(www_missing["records"][cover_domain], {"A": [_COVER_PANEL_IP]})
        self.assertNotIn(cover_domain, apex_missing["records"])
        self.assertEqual(apex_missing["records"][www], {"A": [_COVER_PANEL_IP]})
        self.assertEqual(both_elsewhere["records"][cover_domain], {"A": [_COVER_OTHER_IP]})
        self.assertEqual(both_elsewhere["records"][www], {"A": [_COVER_OTHER_IP]})
        self.assertEqual(node_first["records"][cover_domain], {"A": [_COVER_NODE_IP]},
                         "the probe must be steered towards the role that runs it")
        # The deployment domain keeps the answer the install published, and the
        # installed pair comes back, so a later case cannot inherit a steered zone.
        for zone in zones:
            self.assertEqual(zone["records"][topology.PANEL_DOMAIN],
                             {"A": [_COVER_PANEL_IP]})
        self.assertEqual(zones[-1], product.host.zone())

    def test_the_zone_is_restored_when_a_check_fails(self):
        podman = _CoverUnresolvedPodman(probe_returncode=127)
        product = _CoverUnresolvedProduct(podman)
        with self.assertRaises(AssertionError):
            multi_node.case_cover_unresolved(product)
        self.assertEqual(len(product.host.zones), 2)
        self.assertEqual(product.host.zones[-1], product.host.zone())

    def test_a_probe_the_fixture_answered_differently_is_rejected(self):
        cover_domain = topology.COVER_DOMAIN
        podman = _CoverUnresolvedPodman(probe_outputs=_cover_probe_outputs({
            "www_missing": {"answers": {cover_domain: _COVER_PANEL_IP,
                                        f"www.{cover_domain}": _COVER_PANEL_IP}},
        }))
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("cannot stand for the pair it was steered to withhold",
                      str(caught.exception))

    def test_a_probe_that_renders_the_cover_domain_is_rejected(self):
        podman = _CoverUnresolvedPodman(probe_outputs=_cover_probe_outputs({
            "www_missing": {"apex_rendered": topology.COVER_DOMAIN},
        }))
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("so a lineage ACME cannot validate would be requested",
                      str(caught.exception))

    def test_a_refusal_that_blames_the_wrong_record_is_rejected(self):
        cover_domain = topology.COVER_DOMAIN
        podman = _CoverUnresolvedPodman(probe_outputs=_cover_probe_outputs({
            "www_missing": {"reason":
                            f"Cover domain disabled — {cover_domain} does not resolve "
                            f"to {_COVER_PANEL_IP}, so HTTP-01 would fail."},
        }))
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("instead of naming the records that did not resolve",
                      str(caught.exception))

    def test_a_rendered_role_without_a_claiming_vhost_is_rejected(self):
        podman = _CoverUnresolvedPodman()
        cover_domain = topology.COVER_DOMAIN
        states = dict(podman.states)
        states["panel"] = _cover_state_output(
            topology.PANEL_DOMAIN, cover_domain,
            {cover_domain: _COVER_PANEL_IP, f"www.{cover_domain}": _COVER_PANEL_IP},
            (_COVER_PANEL_IP,), cover_domain, "",
            claims=(f"/etc/nginx/conf.d/gowave-cover.conf:12:    server_name "
                    f"reality.{cover_domain};",),
            lineages={_COVER_LINEAGE: f"DNS:reality.{cover_domain}, DNS:{cover_domain}, DNS:www.{cover_domain}"},
        )
        podman.states = states
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("rendered no vhost claiming", str(caught.exception))

    def test_a_rendered_role_without_a_lineage_for_the_pair_is_rejected(self):
        podman = _CoverUnresolvedPodman()
        cover_domain = topology.COVER_DOMAIN
        states = dict(podman.states)
        states["panel"] = _cover_state_output(
            topology.PANEL_DOMAIN, cover_domain,
            {cover_domain: _COVER_PANEL_IP, f"www.{cover_domain}": _COVER_PANEL_IP},
            (_COVER_PANEL_IP,), cover_domain, "",
            claims=(f"/etc/nginx/conf.d/gowave-cover.conf:12:    server_name "
                    f"reality.{cover_domain} {cover_domain} www.{cover_domain};",),
            lineages={_COVER_LINEAGE: f"DNS:reality.{cover_domain}"},
        )
        podman.states = states
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("holds no certificate covering both", str(caught.exception))

    def test_a_rendered_role_without_a_page_is_rejected(self):
        podman = _CoverUnresolvedPodman()
        cover_domain = topology.COVER_DOMAIN
        states = dict(podman.states)
        states["panel"] = _cover_state_output(
            topology.PANEL_DOMAIN, cover_domain,
            {cover_domain: _COVER_PANEL_IP, f"www.{cover_domain}": _COVER_PANEL_IP},
            (_COVER_PANEL_IP,), cover_domain, "",
            claims=(f"gowave-cover.conf:12:    server_name reality.{cover_domain} {cover_domain} "
                    f"www.{cover_domain};",),
            lineages={_COVER_LINEAGE: f"DNS:{cover_domain}, DNS:www.{cover_domain}"},
            site_bytes="",
        )
        podman.states = states
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("left no rendered cover page", str(caught.exception))

    def test_a_node_probe_that_decides_an_cover_domain_is_rejected(self):
        cover_domain = topology.COVER_DOMAIN
        outputs = _cover_probe_outputs()
        probe = multi_node.cover_probe_matrix(_COVER_NODE_IP, _COVER_OTHER_IP)[0]
        outputs["node"][0] = _cover_node_probe_output(probe).replace(
            f"decision\t{probe['domain']}\t\t",
            f"decision\t{probe['domain']}\t{cover_domain}\t",
        )
        podman = _CoverUnresolvedPodman(probe_outputs=outputs)
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("decided a cover domain it does not own", str(caught.exception))

    def test_a_node_cover_that_names_the_panel_cover_domain_is_rejected(self):
        podman = _CoverUnresolvedPodman()
        cover_domain = topology.COVER_DOMAIN
        states = dict(podman.states)
        states["node"] = states["node"].replace(
            f"server_name node-reality.{cover_domain};",
            f"server_name node-reality.{cover_domain} {cover_domain} www.{cover_domain};",
        )
        podman.states = states
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("owns no apex but a vhost still claims", str(caught.exception))

    def test_a_node_that_already_issued_the_lineage_is_rejected(self):
        podman = _CoverUnresolvedPodman()
        cover_domain = topology.COVER_DOMAIN
        states = dict(podman.states)
        states["node"] += (f"lineage\t/etc/letsencrypt/live/node-reality.{cover_domain}/cert.pem\t"
                             f"DNS:node-reality.{cover_domain}, DNS:{cover_domain}\n")
        podman.states = states
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("owns no apex but holds a lineage naming it", str(caught.exception))

    def test_a_node_cover_naming_anything_else_is_rejected(self):
        podman = _CoverUnresolvedPodman()
        cover_domain = topology.COVER_DOMAIN
        states = dict(podman.states)
        states["node"] = states["node"].replace(
            f"server_name node-reality.{cover_domain};",
            f"server_name node-alias.{cover_domain};",
        )
        podman.states = states
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("cover vhost has to name only", str(caught.exception))

    def test_a_state_that_cannot_be_read_is_rejected(self):
        podman = _CoverUnresolvedPodman(state_returncode=2)
        with self.assertRaises(AssertionError) as caught:
            self._run(podman)
        self.assertIn("could not report its cover state", str(caught.exception))

    def test_the_probe_scripts_run_the_shipped_decisions(self):
        # The installed payload is the fragile half, so both roles' scripts are
        # executed against the files this checkout ships.
        cover_domain = topology.COVER_DOMAIN
        for role, server_ip in _COVER_PROBE_IPS.items():
            for probe in multi_node.cover_probe_matrix(server_ip, _COVER_OTHER_IP):
                with self.subTest(role=role, probe=probe["label"]):
                    # One settle attempt: this host has no resolver, so a probe
                    # that waited would spin for the whole retry budget.
                    script = multi_node.cover_probe_script(
                        role, probe, attempts=1, settle="0").replace(
                        topology.REPO_IN_CONTAINER, str(REPO_ROOT))
                    res = subprocess.run(["bash", "-c", script],
                                         capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    facts = multi_node.parse_cover_state(res.stdout)
                    self.assertEqual(set(facts["resolved"]), {cover_domain, f"www.{cover_domain}"})
                    self.assertEqual(list(facts["decisions"]), [probe["domain"]])
                    decision = facts["decisions"][probe["domain"]]
                    self.assertEqual(decision["apex"], "")
                    self.assertEqual(facts["apexdef"], [])
                    if role == "panel":
                        self.assertIn("Cover domain disabled", decision["reason"])
                    else:
                        self.assertEqual(decision["reason"], "")

    def test_the_probe_waits_for_the_steered_pair_and_flushes_before_reading(self):
        # The install already resolved these names through the same resolver, and
        # the fixture reloads its zone on a poll, so a probe that read once would
        # decide on the previous zone's answers.
        probe = multi_node.cover_probe_matrix(_COVER_PANEL_IP, _COVER_OTHER_IP)[0]
        script = multi_node.cover_probe_script("panel", probe)
        self.assertIn(f"{{1..{multi_node.COVER_PROBE_SETTLE_ATTEMPTS}}}", script)
        self.assertIn(f"sleep {multi_node.COVER_PROBE_SETTLE_SECONDS}", script)
        self.assertIn("flush-caches", script)
        self.assertLess(script.index("flush-caches"), script.index("apex_ip=$(read_half"))
        self.assertIn(f"want_apex={_COVER_PANEL_IP}", script)
        self.assertIn("want_www=''", script)
        state = multi_node.cover_state_script(
            "panel", topology.PANEL_DOMAIN, _COVER_PANEL_IP,
            {topology.COVER_DOMAIN: _COVER_PANEL_IP,
             f"www.{topology.COVER_DOMAIN}": _COVER_PANEL_IP})
        self.assertLess(state.index("flush-caches"), state.index('apex_ip=$(read_half'))

    def test_the_installed_pair_is_read_from_the_published_zone(self):
        zone = _CoverHost().zone()
        cover_domain = topology.COVER_DOMAIN
        zone["records"][cover_domain] = {"A": [_COVER_PANEL_IP]}
        self.assertEqual(multi_node.cover_published_answers(zone),
                         {cover_domain: _COVER_PANEL_IP, f"www.{cover_domain}": ""},
                         "an absent half must be read as unanswered, not as unknown")

    def test_the_state_script_reads_the_files_a_rendered_cover_domain_leaves(self):
        script = multi_node.cover_state_script(
            "panel", topology.PANEL_DOMAIN, _COVER_PANEL_IP,
            multi_node.cover_published_answers(_CoverHost().zone()))
        for fragment in (multi_node.COVER_SITE_INDEX, "server_name", "subjectAltName",
                         "hostname -I", "getent ahostsv4"):
            self.assertIn(fragment, script)
        self.assertIn(f"source {topology.REPO_IN_CONTAINER}/modules/nginx.sh", script)

    def test_the_node_state_script_reads_the_payload_it_must_not_decide_from(self):
        script = multi_node.cover_state_script(
            "node", topology.NODE_DOMAIN, _COVER_NODE_IP,
            multi_node.cover_published_answers(_CoverHost().zone()))
        self.assertIn(multi_node.NODE_PAYLOAD, script)
        self.assertNotIn("$(cover_domain_for", script)
        self.assertNotIn("modules/nginx.sh", script)
        for fragment in (multi_node.COVER_SITE_INDEX, "server_name", "subjectAltName"):
            self.assertIn(fragment, script)

    def test_the_case_runs_beside_the_derivation_and_before_the_lifecycle_cases(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ids = [case.id for case in multi_node.cases(_StubPodman(Path(tmp.name)))]
        suite = {case.id: case for case in multi_node.cases(_StubPodman(Path(tmp.name)))}
        self.assertLess(ids.index(multi_node.COVER_DERIVE_CASE_ID),
                        ids.index(multi_node.COVER_UNRESOLVED_CASE_ID))
        self.assertLess(ids.index(multi_node.COVER_UNRESOLVED_CASE_ID),
                        ids.index(multi_node.REVOCATION_CASE_ID))
        case = suite[multi_node.COVER_UNRESOLVED_CASE_ID]
        self.assertEqual(case.timeout_seconds,
                         multi_node.COVER_UNRESOLVED_TIMEOUT_SECONDS)
        self.assertEqual(case.topology, "multi-node")


class TestMtlsVerifierReport(unittest.TestCase):
    """MTLS-01/02: the verifier's own lines are the only evidence accepted."""

    VERIFIED = """\
Verifying mTLS 1.3 handshake with HKDF-derived SNI on 10.89.0.11:3002...
Derived HKDF SNI (rw-v1): 0f1e2d3c4b5a69788796a5b4c3d2e1f0.9a8b7.c0m
Payload cryptographic verification PASSED (CA signature, node EC keypair match, RSA JWT public key).
Initiating mutual TLS 1.3 handshake to https://10.89.0.11:3002 with SNI '0f1e...'
Handshake SUCCESS: TLSv1.3 negotiated.
Node response: HTTP/1.1 200 OK
mTLS 1.3 control plane verification PASSED.
"""

    def test_the_payload_proof_must_precede_the_socket_attempt(self):
        facts = mtls.parse_verifier_output(self.VERIFIED)
        self.assertTrue(facts["payload_crypto_pass"])
        self.assertTrue(facts["payload_verified_before_socket"])
        self.assertTrue(facts["handshake_pass"])

    def test_a_payload_proof_printed_after_the_handshake_is_not_an_ordered_proof(self):
        reordered = self.VERIFIED.replace(
            "Payload cryptographic verification PASSED", "DELAYED-MARKER",
        ).replace(
            "mTLS 1.3 control plane verification PASSED.",
            mtls.PAYLOAD_MARKER,
        )
        facts = mtls.parse_verifier_output(reordered)
        self.assertTrue(facts["payload_crypto_pass"])
        self.assertFalse(facts["payload_verified_before_socket"],
                         "the socket attempt preceded the payload proof")

    def test_a_missing_payload_proof_is_reported_as_missing(self):
        facts = mtls.parse_verifier_output(self.VERIFIED.replace(mtls.PAYLOAD_MARKER, ""))
        self.assertFalse(facts["payload_crypto_pass"])
        self.assertFalse(facts["payload_verified_before_socket"])

    def test_http_200_and_401_are_told_apart(self):
        self.assertEqual(mtls.parse_verifier_output(self.VERIFIED)["response"], "health")
        unauthenticated = self.VERIFIED.replace("HTTP/1.1 200 OK", "HTTP/1.1 401 Unauthorized")
        facts = mtls.parse_verifier_output(unauthenticated)
        self.assertEqual(facts["response"], "unauthenticated")
        self.assertEqual(facts["status_line"], "HTTP/1.1 401 Unauthorized")
        self.assertTrue(facts["handshake_pass"], "a 401 is still a completed handshake")

    def test_an_unrecognised_status_is_neither_health_nor_authentication(self):
        facts = mtls.parse_verifier_output(self.VERIFIED.replace("HTTP/1.1 200 OK", "HTTP/1.1 502 Bad Gateway"))
        self.assertEqual(facts["response"], "other")
        self.assertEqual(mtls.classify_response(""), "none")

    def test_the_derived_sni_is_never_recorded(self):
        self.assertEqual(mtls.sanitized_lines(self.VERIFIED.__str__()), [
            line for line in self.VERIFIED.splitlines() if not line.startswith(mtls.SNI_PREFIX)
        ])
        self.assertNotIn("0f1e2d3c4b5a69788796a5b4c3d2e1f0", mtls.safe_tail(
            type("Result", (), {"stdout": self.VERIFIED, "stderr": ""})(),
        ))

    def test_the_positive_check_is_the_operators_own_path(self):
        script = mtls.positive_script("10.89.0.11", 3002)
        self.assertIn('secret="$(extract_secret_key)"', script)
        self.assertIn('verify_node_mtls_health "$secret" 3002 10.89.0.11 full', script)
        self.assertNotIn("base64", script,
                         "the extractor output is already encoded and must not be re-encoded")


class TestMtlsNegativeReport(unittest.TestCase):
    """MTLS-04..08: each negative control is classified by who refused."""

    def test_the_report_is_the_last_json_line(self):
        stdout = 'warning: something\n{"untrusted_client": {"outcome": "TLS_REJECTED"}}\n'
        self.assertEqual(mtls.parse_negative_report(stdout),
                         {"untrusted_client": {"outcome": "TLS_REJECTED"}})

    def test_garbage_is_an_empty_report_rather_than_an_exception(self):
        self.assertEqual(mtls.parse_negative_report("Traceback (most recent call last):\n{"), {})
        self.assertEqual(mtls.parse_negative_report(""), {})

    def test_the_negative_script_targets_the_node_and_keeps_the_payload_local(self):
        script = mtls.negative_script("10.89.0.11", 3002)
        self.assertIn('node_ip = "10.89.0.11"', script)
        self.assertIn("port = 3002", script)
        self.assertIn("extract_secret_key", script,
                      "the Panel's own extractor is the only accepted source")
        self.assertIn("SERVER_CERT_REJECTED", script,
                      "a server-trust failure must not be reported as a Node rejection")


class _MtlsProduct:
    """A product stub: the verifier facts and the negative report, nothing else."""

    POSITIVE = {
        "returncode": 0,
        "payload_crypto_pass": True,
        "payload_verified_before_socket": True,
        "handshake_pass": True,
        "handshake_line": "Handshake SUCCESS: TLSv1.3 negotiated.",
        "status_line": "HTTP/1.1 200 OK",
        "response": "health",
        "tail": "",
    }
    REPORT = {
        "untrusted_client": {"outcome": "TLS_REJECTED", "error": "SSLError"},
        "absent_client": {"outcome": "TLS_REJECTED", "error": "SSLError"},
        "mismatched_crypto_failed": True,
        "mismatched_socket_calls": 0,
        "untrusted_ca": {"outcome": "SERVER_CERT_REJECTED",
                         "error": "SSLCertVerificationError"},
        "wrong_sni": {"outcome": "TLS_REJECTED", "error": "SSLError"},
    }

    def __init__(self, positive=None, report=None, connected=True, negative_exit=0):
        self.positive = dict(self.POSITIVE, **(positive or {}))
        self.facts = {
            "returncode": negative_exit,
            "report": dict(self.REPORT) if report is None else report,
            "tail": "",
        }
        self.connected = connected

    def require_node(self):
        return None

    def mtls_positive(self):
        return self.positive

    def mtls_negatives(self):
        return self.facts

    def mtls_negative_report(self, case_id):
        return multi_node.MultiNodeProduct.mtls_negative_report(self, case_id)

    def mtls_negative_outcome(self, case_id, key):
        return multi_node.MultiNodeProduct.mtls_negative_outcome(self, case_id, key)

    def panel_surface(self, case_id):
        return {"surface": {
            "nodes": {"connected": {topology.NODE_NODE_NAME: self.connected}},
            "unauthenticated_nodes_status": 401,
        }}


class TestMtlsCases(unittest.TestCase):
    """MTLS-01..08: every case fails closed on the outcome it must not accept."""

    def _run(self, case, product):
        return case(product)

    def test_the_verified_handshake_is_accepted(self):
        facts = self._run(multi_node.case_mtls_verifier, _MtlsProduct())
        self.assertTrue(facts["payload_verified_before_socket"])
        self.assertEqual(facts["node_response"], "HTTP/1.1 200 OK")

    def test_a_payload_proof_after_the_socket_is_refused(self):
        product = _MtlsProduct({"payload_verified_before_socket": False})
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_verifier, product)
        self.assertIn("after the socket attempt", str(caught.exception))

    def test_a_failed_verifier_is_refused_with_its_own_output(self):
        product = _MtlsProduct({"returncode": 1, "handshake_pass": False,
                                "tail": "Error: mTLS 1.3 handshake failed: timeout"})
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_verifier, product)
        self.assertIn("exited 1", str(caught.exception))
        self.assertIn("handshake failed", str(caught.exception))

    def test_http_200_sets_both_flags(self):
        facts = self._run(multi_node.case_mtls_http_classification, _MtlsProduct())
        self.assertTrue(facts["mtls_handshake_pass"])
        self.assertTrue(facts["node_http_health_pass"])

    def test_http_401_is_a_handshake_without_health(self):
        product = _MtlsProduct({"response": "unauthenticated",
                                "status_line": "HTTP/1.1 401 Unauthorized"})
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_http_classification, product)
        message = str(caught.exception)
        self.assertIn("MTLS_HANDSHAKE_PASS", message)
        self.assertIn("NODE_HTTP_HEALTH_PASS is not", message)

    def test_a_handshake_that_never_happened_says_nothing_about_http(self):
        product = _MtlsProduct({"handshake_pass": False})
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_http_classification, product)
        self.assertIn("never succeeded", str(caught.exception))

    def test_the_panel_registry_is_the_only_panel_authentication_proof(self):
        facts = self._run(multi_node.case_mtls_panel_auth, _MtlsProduct(connected=True))
        self.assertTrue(facts["panel_node_auth_pass"])
        for state in (False, None):
            product = _MtlsProduct(connected=state)
            with self.assertRaises(AssertionError) as caught:
                self._run(multi_node.case_mtls_panel_auth, product)
            self.assertIn("cannot stand in", str(caught.exception))

    def test_an_untrusted_client_certificate_must_be_rejected_by_the_handshake(self):
        facts = self._run(multi_node.case_mtls_untrusted_client, _MtlsProduct())
        self.assertEqual(facts["untrusted_client"]["outcome"], "TLS_REJECTED")
        answered = _MtlsProduct(report=dict(
            _MtlsProduct.REPORT,
            untrusted_client={"outcome": "HTTP_RESPONSE", "status_line": "HTTP/1.1 200 OK"},
        ))
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_untrusted_client, answered)
        self.assertIn("HTTP_RESPONSE", str(caught.exception))

    def test_an_absent_client_certificate_must_be_rejected_by_the_handshake(self):
        facts = self._run(multi_node.case_mtls_absent_client, _MtlsProduct())
        self.assertEqual(facts["absent_client"]["outcome"], "TLS_REJECTED")
        silent = _MtlsProduct(report=dict(
            _MtlsProduct.REPORT, absent_client={"outcome": "NO_RESPONSE", "version": "TLSv1.3"},
        ))
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_absent_client, silent)
        self.assertIn("NO_RESPONSE", str(caught.exception))

    def test_a_mismatched_pair_must_fail_locally_without_a_socket(self):
        facts = self._run(multi_node.case_mtls_mismatched_pair, _MtlsProduct())
        self.assertEqual(facts["sockets_opened"], 0)
        remote = _MtlsProduct(report=dict(_MtlsProduct.REPORT, mismatched_socket_calls=1))
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_mismatched_pair, remote)
        self.assertIn("not local", str(caught.exception))
        accepted = _MtlsProduct(report=dict(_MtlsProduct.REPORT, mismatched_crypto_failed=False))
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_mismatched_pair, accepted)
        self.assertIn("does not match", str(caught.exception))

    def test_an_untrusted_ca_is_a_client_side_failure_not_a_node_rejection(self):
        facts = self._run(multi_node.case_mtls_untrusted_ca, _MtlsProduct())
        self.assertEqual(facts["untrusted_ca"]["outcome"], "SERVER_CERT_REJECTED")
        misclassified = _MtlsProduct(report=dict(
            _MtlsProduct.REPORT, untrusted_ca={"outcome": "TLS_REJECTED", "error": "SSLError"},
        ))
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_untrusted_ca, misclassified)
        self.assertIn("client-side certificate verification failure", str(caught.exception))

    def test_a_wrong_sni_is_recorded_however_it_arrives(self):
        for outcome in ("TLS_REJECTED", "HTTP_RESPONSE"):
            report = dict(_MtlsProduct.REPORT, wrong_sni={"outcome": outcome})
            facts = self._run(multi_node.case_mtls_wrong_sni, _MtlsProduct(report=report))
            self.assertEqual(facts["wrong_sni"]["outcome"], outcome)
        unanswered = _MtlsProduct(report=dict(
            _MtlsProduct.REPORT, wrong_sni={"outcome": "NO_RESPONSE", "version": "TLSv1.3"},
        ))
        with self.assertRaises(AssertionError) as caught:
            self._run(multi_node.case_mtls_wrong_sni, unanswered)
        self.assertIn("unanswered", str(caught.exception))

    def test_a_probe_that_produced_no_report_blocks_instead_of_inventing_failures(self):
        for case in (multi_node.case_mtls_untrusted_client,
                     multi_node.case_mtls_absent_client,
                     multi_node.case_mtls_mismatched_pair,
                     multi_node.case_mtls_untrusted_ca,
                     multi_node.case_mtls_wrong_sni):
            with self.assertRaises(CaseBlocked) as caught:
                case(_MtlsProduct(negative_exit=1, report={}))
            self.assertIn("produced no report", str(caught.exception))


class _RecordingPodman:
    """A Podman stand-in that records what the mTLS probes ask the Panel to run."""

    def __init__(self):
        self.exec_bash_calls = []
        self.exec_calls = []

    def exec_bash(self, name, script, check=True, input_text=None, timeout=0):
        self.exec_bash_calls.append((name, script, input_text))
        return type("Result", (), {"returncode": 0, "stdout": TestMtlsVerifierReport.VERIFIED,
                                   "stderr": ""})()

    def exec(self, name, argv, check=True, input_text=None, timeout=0):
        self.exec_calls.append((name, list(argv), input_text))
        return type("Result", (), {"returncode": 0, "stderr": "",
                                   "stdout": '{"untrusted_client": {"outcome": "TLS_REJECTED"}}'})()


class TestMtlsProbeMemoization(unittest.TestCase):
    """The probes run once per run, on the Panel, and never carry the payload."""

    def _product(self):
        import types

        podman = _RecordingPodman()
        product = multi_node.MultiNodeProduct.__new__(multi_node.MultiNodeProduct)
        product.podman = podman
        product.topology = types.SimpleNamespace(
            target_name="aio-test",
            plan=types.SimpleNamespace(node_ip="10.89.0.11"),
        )
        product.node_add_outcome = types.SimpleNamespace(ok=True)
        product.mtls_positive_facts = None
        product.mtls_negative_facts = None
        product.panel = types.SimpleNamespace(require_installed=lambda: None)
        return product, podman

    def test_the_positive_probe_runs_once_for_both_cases(self):
        product, podman = self._product()
        product.mtls_positive()
        product.mtls_positive()
        self.assertEqual(len(podman.exec_bash_calls), 1)
        name, script, input_text = podman.exec_bash_calls[0]
        self.assertEqual(name, "aio-test")
        self.assertIn("extract_secret_key", script)
        self.assertIn("10.89.0.11", script)
        self.assertIsNone(input_text, "the payload is extracted inside the Panel")

    def test_the_negative_probe_runs_once_and_keeps_the_payload_out_of_argv(self):
        product, podman = self._product()
        product.mtls_negatives()
        product.mtls_negatives()
        self.assertEqual(len(podman.exec_calls), 1)
        name, argv, input_text = podman.exec_calls[0]
        self.assertEqual(name, "aio-test")
        self.assertEqual(argv[:2], ["python3", "-c"])
        self.assertIn("extract_secret_key", argv[2])
        self.assertIsNone(input_text)


def node_record(name=None, connected=True, uuid="uuid-digest", inbounds=("in-1", "in-2"),
                  versions=None, status_message=""):
    """One Panel registry record, shaped like the cluster probe's own output."""
    return {
        "name": name or topology.NODE_NODE_NAME,
        "address": topology.allocate_plan([]).node_ip,
        "port": multi_node.NODE_PORT,
        "connected": connected,
        "uuid": uuid,
        "profile": "profile-digest",
        "inbounds": list(inbounds),
        "inbound_specs": [],
        "state": {"connecting": False, "disabled": False, "status_message": status_message},
        "versions": versions or {"node": "v1.2.3", "xray": "v26.11.9"},
    }


def delivered(source_ip):
    return {
        "delivered": True, "status": 200, "request_id_match": True, "body_match": True,
        "source_ip": source_ip, "reason": "",
    }


def refused():
    return {
        "delivered": False, "status": None,
        "reason": "ConnectionRefusedError: [Errno 111] Connection refused",
    }


class _LifecycleProduct(multi_node.MultiNodeProduct):
    """The real product with its probes and unit actions scripted.

    Only the network- and systemd-facing methods are replaced: the tuple
    selection, the Panel record reads and every assertion stay the product's own,
    so a test drives the same decision path the live run does and can script the
    states a real Node takes seconds or minutes to reach.
    """

    def __init__(self, transfers=(), services=(), panel_connected=True, before=None,
                 main_pid="4242", healthy=None, peer_sets=None):
        self._root = tempfile.TemporaryDirectory()
        super().__init__(_StubPodman(Path(self._root.name)))
        self.topology = type("Host", (), {
            "plan": topology.allocate_plan([]),
            "node_name": "node-test",
            "target_name": "panel-test",
        })()
        self.node_add_outcome = topology.InstallOutcome(0, "", "", 1.0, "node add")
        self.before_record = dict(before or node_record())
        self.node_template = dict(self.before_record)
        self.panel_connected = panel_connected
        self.main_pid = main_pid
        self.panel_address = self.topology.plan.target_ip
        self.healthy = healthy or {"peers": [self.panel_address], "node_service": "active"}
        # One entry per control-probe poll; the last entry repeats, so a test scripts
        # "down, then up" by giving two sets and a permanent state by giving one.
        self.peer_sets = [list(entry) for entry in (peer_sets or [[self.panel_address]])]
        self.peer_calls = 0
        self._transfers = list(transfers)
        self._services = list(services)
        self.transfer_calls = []
        self.service_calls = []
        self.panel.subscription_payloads = lambda case_id: {}

    def cleanup(self):
        self._root.cleanup()

    # ------------------------------------------------------------ scripted I/O
    def require_installed(self):
        return self.topology

    def require_node(self):
        return self.topology

    def set_node_connected(self, connected):
        self.panel_connected = connected

    def cluster_facts(self, case_id):
        node = dict(self.node_template)
        node["connected"] = self.panel_connected
        panel = dict(self.node_template)
        panel.update({"name": multi_node.LOCAL_NODE_NAME, "connected": True})
        return {"nodes": {"records": [node, panel]}}

    def wait_for_node_report(self, case_id):
        return dict(self.before_record)

    def node_main_pid(self, case_id):
        return self.main_pid

    def node_control_facts(self, case_id, timeout=120):
        self.peer_calls += 1
        peers = self.peer_sets.pop(0) if len(self.peer_sets) > 1 else self.peer_sets[0]
        return {
            "peers": list(peers), "node_service": "active",
            "listeners": [str(multi_node.NODE_PORT)], "firewall": {},
        }

    def node_address_facts(self, case_id):
        return dict(self.healthy)

    def node_transfer(self, case_id, node, inbound, client, expect_refusal=False):
        self.transfer_calls.append((case_id, node, inbound["id"], client, expect_refusal))
        if not self._transfers:
            raise AssertionError("the case made an unscripted transfer")
        return dict(self._transfers.pop(0))

    def node_service(self, action, case_id):
        self.service_calls.append(action)
        if not self._services:
            raise AssertionError(f"the case ran an unscripted systemctl {action}")
        return dict(self._services.pop(0))


def stop_and_start(stop_state="inactive", start_state="active", start_returncode=0):
    return [
        {"action": "stop", "returncode": 0, "state": stop_state, "main_pid": "0", "detail": ""},
        {"action": "start", "returncode": start_returncode, "state": start_state,
         "main_pid": "5151" if start_state == "active" else "0", "detail": ""},
    ]


class TestNodeOutageCase(unittest.TestCase):
    """MN-OUTAGE fails closed on every way the degradation could be misread."""

    def product(self, **kwargs):
        product = _LifecycleProduct(**kwargs)
        self.addCleanup(product.cleanup)
        return product

    def poll_once(self):
        return lambda predicate, *args, **kwargs: predicate()

    def transition(self, *actions):
        """Apply one scripted Panel state per poll, then evaluate the predicate."""
        pending = list(actions)

        def poll(predicate, *args, **kwargs):
            if pending:
                pending.pop(0)()
            return predicate()

        return poll

    def test_the_degradation_is_observed_and_the_same_subscription_recovers(self):
        product = self.product(
            transfers=[
                delivered(product_ip := topology.allocate_plan([]).data_node_ip),
                refused(),
                delivered(topology.allocate_plan([]).data_target_ip),
                delivered(product_ip),
            ],
            services=stop_and_start(),
        )
        with unittest.mock.patch.object(
            multi_node, "wait_until",
            self.transition(lambda: product.set_node_connected(False),
                            lambda: product.set_node_connected(True)),
        ):
            evidence = multi_node.case_node_outage(product)
        self.assertEqual([call[1] for call in product.transfer_calls],
                         ["node", "node", "panel", "node"])
        self.assertTrue(all(call[4] for call in product.transfer_calls),
                        "every fault-time transfer has to be refusal-tolerant")
        self.assertEqual(product.service_calls, ["stop", "start"])
        self.assertTrue(evidence["panel_node_offline"])
        self.assertTrue(evidence["panel_local_node_connected"])
        self.assertIsNone(evidence["refused_status"])
        self.assertEqual(evidence["panel_control_source_ip"],
                         topology.allocate_plan([]).data_target_ip)
        self.assertEqual(evidence["recovered_source_ip"],
                         topology.allocate_plan([]).data_node_ip)

    def test_a_node_that_keeps_delivering_after_stopping_fails_the_case(self):
        product = self.product(
            transfers=[delivered(topology.allocate_plan([]).data_node_ip),
                       delivered(topology.allocate_plan([]).data_node_ip)],
            services=stop_and_start(),
        )
        with unittest.mock.patch.object(
            multi_node, "wait_until",
            self.transition(lambda: product.set_node_connected(False),
                            lambda: product.set_node_connected(True)),
        ):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_outage(product)
        self.assertIn("still carried a payload", str(caught.exception))

    def test_a_fault_the_panel_cannot_survive_is_not_attributed_to_the_node(self):
        product = self.product(
            transfers=[delivered(topology.allocate_plan([]).data_node_ip),
                       refused(), refused()],
            services=stop_and_start(),
        )
        with unittest.mock.patch.object(
            multi_node, "wait_until",
            self.transition(lambda: product.set_node_connected(False),
                            lambda: product.set_node_connected(True)),
        ):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_outage(product)
        self.assertIn("cannot be attributed to the Node", str(caught.exception))

    def test_the_fault_is_removed_even_when_a_check_fails(self):
        product = self.product(
            transfers=[delivered(topology.allocate_plan([]).data_node_ip),
                       delivered(topology.allocate_plan([]).data_node_ip)],
            services=stop_and_start(),
        )
        with unittest.mock.patch.object(
            multi_node, "wait_until",
            self.transition(lambda: product.set_node_connected(False),
                            lambda: product.set_node_connected(True)),
        ):
            with self.assertRaises(AssertionError):
                multi_node.case_node_outage(product)
        self.assertEqual(product.service_calls, ["stop", "start"],
                         "a failed case must still start the unit it stopped")

    def test_a_unit_that_does_not_come_back_fails_the_case(self):
        product = self.product(
            transfers=[delivered(topology.allocate_plan([]).data_node_ip),
                       refused(),
                       delivered(topology.allocate_plan([]).data_target_ip)],
            services=stop_and_start(start_state="failed", start_returncode=1),
        )
        with unittest.mock.patch.object(
            multi_node, "wait_until",
            self.transition(lambda: product.set_node_connected(False),
                            lambda: product.set_node_connected(True)),
        ):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_outage(product)
        self.assertIn("left the Node at 'failed'", str(caught.exception))

    def panel_and_dead_data_plane(self, *actions):
        """Let the connection waits follow a scripted state, but never let the data plane return."""
        pending = list(actions)

        def poll(predicate, timeout_seconds, description, **kwargs):
            if "connection" in description:
                if pending:
                    pending.pop(0)()
                return predicate()
            return False

        return poll

    def test_a_node_that_never_carries_the_subscription_again_fails_the_case(self):
        product = self.product(
            transfers=[delivered(topology.allocate_plan([]).data_node_ip),
                       refused(),
                       delivered(topology.allocate_plan([]).data_target_ip)],
            services=stop_and_start(),
        )
        with unittest.mock.patch.object(
            multi_node, "wait_until",
            self.panel_and_dead_data_plane(
                lambda: product.set_node_connected(False),
                lambda: product.set_node_connected(True),
            ),
        ):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_outage(product)
        self.assertIn("never carried the same subscription again", str(caught.exception))

    def test_a_panel_that_never_reports_the_node_offline_fails_the_wait(self):
        product = self.product()
        with unittest.mock.patch.object(multi_node, "wait_until", lambda *args, **kwargs: False):
            with self.assertRaises(AssertionError) as caught:
                product.wait_for_node_connection(multi_node.OUTAGE_CASE_ID, False, 1)
        self.assertIn("still reports", str(caught.exception))


class TestNodePeerWait(unittest.TestCase):
    """The control dial is waited for, never inferred from the Panel's flag."""

    def product(self, **kwargs):
        product = _LifecycleProduct(**kwargs)
        self.addCleanup(product.cleanup)
        return product

    def poll(self, attempts=8):
        def poll(predicate, timeout_seconds, description, **kwargs):
            for _ in range(attempts):
                if predicate():
                    return True
            return False

        return poll

    def test_the_dial_is_polled_until_the_panels_address_appears(self):
        panel = topology.allocate_plan([]).target_ip
        product = self.product(peer_sets=[[], ["10.89.0.44"], [panel]])
        with unittest.mock.patch.object(multi_node, "wait_until", self.poll()):
            facts = product.wait_for_node_peer(multi_node.RESTART_CASE_ID, 30)
        self.assertEqual(product.peer_calls, 3, "a peer set without the Panel is not the answer")
        self.assertEqual(facts["peers"], [panel])
        self.assertIn("peer_wait_seconds", facts)

    def test_a_dial_that_never_returns_fails_with_the_peers_it_saw(self):
        product = self.product(peer_sets=[[]])
        with unittest.mock.patch.object(multi_node, "wait_until", self.poll()):
            with self.assertRaises(AssertionError) as caught:
                product.wait_for_node_peer(multi_node.RESTART_CASE_ID, 30)
        message = str(caught.exception)
        self.assertIn("did not come back within 30s", message)
        self.assertIn("peers none", message)


class TestNodeRestartCase(unittest.TestCase):
    """MN-RESTART proves a new process came up without a new registration."""

    def product(self, **kwargs):
        product = _LifecycleProduct(**kwargs)
        self.addCleanup(product.cleanup)
        return product

    def poll_once(self):
        return lambda predicate, *args, **kwargs: predicate()

    def restart(self, pid="5151", state="active", returncode=0):
        return {"action": "restart", "returncode": returncode, "state": state,
                "main_pid": pid, "detail": ""}

    def test_the_restart_keeps_the_node_and_the_subscription_transfers(self):
        plan = topology.allocate_plan([])
        product = self.product(
            transfers=[delivered(plan.data_node_ip)],
            services=[self.restart()],
        )
        with unittest.mock.patch.object(multi_node, "wait_until", self.poll_once()):
            evidence = multi_node.case_node_restart(product)
        self.assertEqual(product.service_calls, ["restart"])
        self.assertEqual(evidence["unit_after_restart"], "active")
        self.assertEqual(evidence["main_pid_before"], "4242")
        self.assertEqual(evidence["main_pid_after"], "5151")
        self.assertEqual(evidence["panel_node_endpoint"],
                         f"{plan.node_ip}:{multi_node.NODE_PORT}")
        self.assertEqual(evidence["recovered_source_ip"], plan.data_node_ip)

    def test_a_process_that_was_not_replaced_fails_the_case(self):
        product = self.product(services=[self.restart(pid="4242")])
        with unittest.mock.patch.object(multi_node, "wait_until", self.poll_once()):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_restart(product)
        self.assertIn("kept main PID", str(caught.exception))

    def test_a_failed_restart_fails_the_case(self):
        product = self.product(services=[self.restart(state="failed", returncode=1)])
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_node_restart(product)
        self.assertIn("systemctl restart gowave-node.service", str(caught.exception))

    def test_a_unit_that_is_not_active_after_the_restart_fails_the_case(self):
        product = self.product(services=[self.restart(state="activating")])
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_node_restart(product)
        self.assertIn("right after the restart", str(caught.exception))

    def test_a_restart_that_re_registers_the_node_fails_the_case(self):
        product = self.product(transfers=[], services=[self.restart()])
        product.node_template["uuid"] = "another-uuid"
        with unittest.mock.patch.object(multi_node, "wait_until", self.poll_once()):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_restart(product)
        self.assertIn("re-registered the Node instead of restarting it",
                      str(caught.exception))

    def test_a_changed_inbound_assignment_fails_the_case(self):
        product = self.product(services=[self.restart()])
        product.node_template["inbounds"] = ["in-1"]
        with unittest.mock.patch.object(multi_node, "wait_until", self.poll_once()):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_restart(product)
        self.assertIn("now assigns the Node", str(caught.exception))

    def test_a_rejected_config_after_the_restart_fails_the_case(self):
        product = self.product(services=[self.restart()])
        product.node_template["state"] = {
            "connecting": False, "disabled": False, "status_message": "config rejected",
        }
        with unittest.mock.patch.object(multi_node, "wait_until", self.poll_once()):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_restart(product)
        self.assertIn("node status message", str(caught.exception))

    def panel_and_dead_data_plane(self, *actions):
        """Let the connection waits follow a scripted state, but never let the data plane return."""
        pending = list(actions)

        def poll(predicate, timeout_seconds, description, **kwargs):
            if "connection" in description:
                if pending:
                    pending.pop(0)()
                return predicate()
            return False

        return poll

    def test_a_subscription_that_never_transfers_again_fails_the_case(self):
        product = self.product(
            transfers=[refused()], services=[self.restart()],
        )
        with unittest.mock.patch.object(
            multi_node, "wait_until", self.panel_and_dead_data_plane(),
        ):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_node_restart(product)
        self.assertIn("never carried the subscription captured before the restart",
                      str(caught.exception))


class _ScriptedPodman:
    """A podman stub that answers the Node's unit commands with a fixed script output."""

    def __init__(self, stdout, returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr
        self.scripts = []

    def exec_bash(self, name, script, check=True, input_text=None, timeout=0):
        self.scripts.append((name, script))
        return type("Result", (), {
            "returncode": self.returncode, "stdout": self.stdout, "stderr": self.stderr,
        })()


class TestNodeUnitControl(unittest.TestCase):
    """The unit action is the operator's own and its exit code is never lost."""

    def product(self, stdout, returncode=0, stderr=""):
        product = multi_node.MultiNodeProduct.__new__(multi_node.MultiNodeProduct)
        product.podman = _ScriptedPodman(stdout, returncode, stderr)
        product.topology = type("Host", (), {
            "node_name": "node-test", "plan": topology.allocate_plan([]),
        })()
        product.node_add_outcome = topology.InstallOutcome(0, "", "", 1.0, "node add")
        product.panel = type("Panel", (), {"require_installed": lambda self: None})()
        return product, product.podman

    REPORT = (
        "==returncode\n0\n"
        "==active\ninactive\n"
        "==mainpid\n0\n"
    )

    def test_the_action_runs_against_the_nodes_own_unit(self):
        product, podman = self.product(self.REPORT)
        facts = product.node_service("stop", multi_node.OUTAGE_CASE_ID)
        name, script = podman.scripts[0]
        self.assertEqual(name, "node-test")
        self.assertIn("systemctl stop gowave-node.service </dev/null", script)
        self.assertIn("rc=$?", script)
        self.assertEqual(facts["action"], "stop")
        self.assertEqual(facts["returncode"], 0)
        self.assertEqual(facts["state"], "inactive")
        self.assertEqual(facts["main_pid"], "0")

    def test_a_failed_action_reports_its_exit_code_and_output(self):
        product, _ = self.product(
            "==returncode\n1\n==active\nfailed\n==mainpid\n0\n",
            stderr="Job for gowave-node.service failed because the control process exited",
        )
        facts = product.node_service("restart", multi_node.RESTART_CASE_ID)
        self.assertEqual(facts["returncode"], 1)
        self.assertEqual(facts["state"], "failed")
        self.assertIn("control process exited", facts["detail"])

    def test_an_output_without_a_return_code_is_not_a_success(self):
        product, _ = self.product("")
        facts = product.node_service("start", multi_node.OUTAGE_CASE_ID)
        self.assertIsNone(facts["returncode"])
        self.assertEqual(facts["detail"], "")


class _NginxConfigProduct(multi_node.MultiNodeProduct):
    """The real product with both roles' host probes scripted, role by role."""

    def __init__(self, results):
        self._root = tempfile.TemporaryDirectory()
        super().__init__(_StubPodman(Path(self._root.name)))
        self.topology = type("Host", (), {
            "target_name": "panel-test",
            "node_name": "node-test",
            "node_domain": topology.NODE_DOMAIN,
        })()
        self.node_add_outcome = topology.InstallOutcome(0, "", "", 1.0, "node add")
        self.panel.host = type("Host", (), {"target_name": "panel-test"})()
        self.panel.outcome = topology.InstallOutcome(0, "", "", 1.0, "install")
        self.results = list(results)
        self.calls = []
        self.podman.exec_bash = self._exec_bash

    def _exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        self.calls.append((name, script))
        stdout, returncode = self.results.pop(0)
        return subprocess.CompletedProcess(["bash", "-lc", script], returncode, stdout, "")

    def cleanup(self):
        self._root.cleanup()


class TestNginxConfigCase(unittest.TestCase):
    """NGX-05: both roles validate and reload their own generated NGINX tree."""

    def product(self, results):
        product = _NginxConfigProduct(results)
        self.addCleanup(product.cleanup)
        return product

    def phases(self, container_domain):
        return [
            (json.dumps(nginx_probe("before", domain=container_domain)), 0),
            (json.dumps(nginx_probe("break", test=1, tail=BROKEN_TAIL, present=True,
                                    domain=container_domain)), 0),
            (json.dumps(nginx_probe("restore", after_workers=("5100",),
                                    domain=container_domain)), 0),
        ]

    def test_the_case_runs_the_contract_on_the_panel_and_on_the_node(self):
        product = self.product(
            self.phases(topology.PANEL_DOMAIN) + self.phases(topology.NODE_DOMAIN),
        )
        evidence = multi_node.case_nginx_config(product)
        self.assertEqual([call[0] for call in product.calls],
                         ["panel-test"] * 3 + ["node-test"] * 3)
        self.assertEqual(set(evidence), {"panel", "node"})
        self.assertEqual(evidence["panel"]["primary_domain"], topology.PANEL_DOMAIN)
        self.assertEqual(evidence["node"]["primary_domain"], topology.NODE_DOMAIN)
        self.assertTrue(all(record["role"] for record in evidence.values()))

    def test_the_panel_is_validated_before_the_node_is_touched(self):
        product = self.product(
            self.phases(topology.PANEL_DOMAIN) + self.phases(topology.NODE_DOMAIN),
        )
        multi_node.case_nginx_config(product)
        self.assertIn(topology.PANEL_DOMAIN, product.calls[0][1])
        self.assertIn(topology.NODE_DOMAIN, product.calls[3][1])

    def test_a_node_finding_names_the_node_and_the_reason(self):
        broken_node = nginx_probe("break", test=1, tail=BROKEN_TAIL, present=True,
                                    domain=topology.NODE_DOMAIN)
        broken_node["after_hook"]["worker_pids"] = ["4300"]
        product = self.product(
            self.phases(topology.PANEL_DOMAIN)
            + [(json.dumps(nginx_probe("before", domain=topology.NODE_DOMAIN)), 0),
               (json.dumps(broken_node), 0),
               (json.dumps(nginx_probe("restore", after_workers=("5100",),
                                       domain=topology.NODE_DOMAIN)), 0)]
        )
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_nginx_config(product)
        message = str(caught.exception)
        self.assertIn("the Node", message)
        self.assertIn("reloaded NGINX with an invalid configuration", message)
        self.assertEqual(product.calls[-1][0], "node-test",
                         "the Node's own tree has to be restored")

    def test_a_case_without_a_provisioned_node_is_blocked(self):
        product = self.product([])
        product.node_add_outcome = None
        with self.assertRaises(CaseBlocked) as caught:
            multi_node.case_nginx_config(product)
        self.assertIn(multi_node.NODE_ADD_CASE_ID, str(caught.exception))


class _TlsProduct(_NginxConfigProduct):
    """The real product with only the wiring TLS-01 reads left live."""


class TestTlsSurfaceCase(unittest.TestCase):
    """TLS-01: each role's own certificate is validated from the Control Machine."""

    def product(self):
        product = _TlsProduct([])
        self.addCleanup(product.cleanup)
        return product

    def contract(self, calls):
        def record(host, case_id, role, domain, expected_status, container="", path="/"):
            calls.append({
                "host": host, "case_id": case_id, "role": role, "domain": domain,
                "status": expected_status, "container": container, "path": path,
            })
            return {"role": role, "domain": domain}
        return record

    def test_both_roles_are_validated_for_their_own_names(self):
        product = self.product()
        calls = []
        with unittest.mock.patch.object(aio, "tls_surface_contract", self.contract(calls)):
            evidence = multi_node.case_tls_surface(product)
        self.assertEqual([call["role"] for call in calls], ["the Panel", "the Node"])
        self.assertEqual([call["domain"] for call in calls],
                         [topology.PANEL_DOMAIN, topology.NODE_DOMAIN])
        # Both roles answer their own cover page on `/`; the certificate SAN pin
        # is what still proves which role's vhost terminated the connection.
        self.assertEqual([call["status"] for call in calls], [200, 200])
        self.assertEqual([call["container"] for call in calls], ["", "node-test"])
        self.assertEqual(set(call["case_id"] for call in calls), {aio.TLS_CASE_ID})
        self.assertEqual(set(evidence), {"panel", "node"})

    def test_the_handshake_is_always_driven_from_the_control_machine(self):
        product = self.product()
        calls = []
        with unittest.mock.patch.object(aio, "tls_surface_contract", self.contract(calls)):
            multi_node.case_tls_surface(product)
        self.assertTrue(all(call["host"] is product.panel for call in calls),
                        "no role may be probed from the host it runs on")

    def test_a_node_finding_names_the_node_and_the_reason(self):
        product = self.product()

        def refuse(host, case_id, role, domain, expected_status, container="", path="/"):
            if role == "the Node":
                aio.require(case_id, False, f"{role}: the certificate names "
                            f"{domain!r} instead of {domain!r}")
            return {"role": role, "domain": domain}

        with unittest.mock.patch.object(aio, "tls_surface_contract", refuse):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_tls_surface(product)
        self.assertIn("the Node", str(caught.exception))

    def test_a_case_without_a_provisioned_node_is_blocked(self):
        product = self.product()
        product.node_add_outcome = None
        with self.assertRaises(CaseBlocked) as caught:
            multi_node.case_tls_surface(product)
        self.assertIn(multi_node.NODE_ADD_CASE_ID, str(caught.exception))


class TestPanelAccessCase(unittest.TestCase):
    """FW-03 is only a firewall verdict when the denials are attributable.

    The Panel's rule set is read once here and the three origins report what
    they observed; every failure below is a way a green-looking case could in
    fact have proven nothing — a firewall that is off, a service that is down, a
    port nobody filtered, or a rule that never saw the packet.
    """

    PACKETS = {22: 5, 80: 3, 443: 9, 3002: 2, 7443: 0}

    def path(self, outcome, address="10.89.0.11", port=3002, **extra):
        observed = {
            "address": address,
            "port": port,
            "outcome": outcome,
            "elapsed_ms": 12,
            "banner": None,
            "detail": "",
        }
        observed.update(extra)
        return observed

    def rule_set(self, packets=None, policy_packets=7):
        counts = dict(self.PACKETS)
        counts.update(packets or {})

        def allow(port):
            return [{"target": "ACCEPT", "source": "",
                     "line": f"-A ufw-user-input -p tcp -m tcp --dport {port} -j ACCEPT"}]

        return {
            "active": True,
            "default_incoming": "deny",
            "input_policy": "DROP",
            "input_policy_packets": policy_packets,
            "input_policy_bytes": 420,
            "ports": list(multi_node.FIREWALL_PORTS),
            "allows": {22: allow(22), 80: allow(80), 443: allow(443), 3002: [], 7443: []},
            "blocks": {
                22: [], 80: [], 443: [],
                3002: [{"target": "DROP", "source": "",
                        "line": "-A ufw-user-input -p tcp -m tcp --dport 3002 -j DROP"}],
                7443: [{"target": "DROP", "source": "",
                        "line": "-A ufw-user-input -p tcp -m tcp --dport 7443 -j DROP"}],
            },
            "counters": {
                port: [{"packets": counts[port], "bytes": None,
                        "target": "ACCEPT", "source": ""}]
                for port in multi_node.FIREWALL_PORTS
            },
            # The local node is bound on loopback only, the panel API too; the
            # published ports answer on every address.
            "listeners": {
                22: ["0.0.0.0"], 80: ["0.0.0.0"], 443: ["0.0.0.0"],
                3002: ["127.0.0.1"], 7443: ["127.0.0.1"],
            },
            "ufw": ["Status: active"],
        }

    def facts(self):
        # The counters moved for every rule the case dialled, including the
        # panel API port now that the security contract gives it an explicit
        # deny rule of its own.
        after_packets = {
            port: count + 2 for port, count in self.PACKETS.items()
        }
        return {
            "before": self.rule_set(),
            "after": self.rule_set(packets=after_packets, policy_packets=9),
            "origins": {
                multi_node.ORIGIN_CONTROL_MACHINE: {
                    "operator-ssh": self.path("CONNECTED", port=22,
                                              banner="SSH-2.0-OpenSSH_9.6"),
                    "node": self.path("REFUSED"),
                    "panel-api": self.path("TIMEOUT", port=7443),
                },
                multi_node.ORIGIN_PUBLISHED: {
                    "https": self.path("CONNECTED", port=443, address="203.0.114.11"),
                    "node": self.path("TIMEOUT", address="203.0.114.11"),
                },
                multi_node.ORIGIN_LOCAL: {
                    "https": self.path("CONNECTED", port=443, address="127.0.0.1"),
                    "node": self.path("CONNECTED", address="127.0.0.1"),
                    "panel-api": self.path("CONNECTED", port=7443, address="127.0.0.1"),
                },
            },
            "https": {"returncode": 0, "probe": {
                "status": 200, "peer": {"tls_version": "TLSv1.3"},
            }},
            "http": {"returncode": 0, "probe": {
                "status": 301, "headers": {"location": f"https://{topology.COVER_DOMAIN}/"},
            }},
            "cover": topology.COVER_DOMAIN,
            "addresses": {
                multi_node.ORIGIN_CONTROL_MACHINE: "10.89.0.11",
                multi_node.ORIGIN_PUBLISHED: "203.0.114.11",
                multi_node.ORIGIN_LOCAL: "127.0.0.1",
            },
        }

    def contract(self, facts=None):
        return multi_node.panel_access_contract(facts or self.facts(), "FW-03")

    def test_the_four_origins_and_their_counters_are_evidence(self):
        evidence = self.contract()
        self.assertEqual(sorted(evidence["origins"]), sorted([
            multi_node.ORIGIN_CONTROL_MACHINE, multi_node.ORIGIN_PUBLISHED,
            multi_node.ORIGIN_LOCAL,
        ]))
        self.assertEqual(evidence["input_policy"], "DROP")
        self.assertEqual(evidence["default_incoming"], "deny")
        self.assertEqual(evidence["packets_moved"],
                         {"22": 2, "80": 2, "443": 2, "3002": 2, "7443": 2})
        self.assertEqual(evidence["input_policy_packets_moved"], 2)
        self.assertEqual(evidence["https_tls_version"], "TLSv1.3")
        self.assertTrue(evidence["http_location"].startswith("https://"))
        self.assertEqual(
            evidence["origins"][multi_node.ORIGIN_LOCAL]["node"]["outcome"], "CONNECTED",
        )

    def test_an_inactive_firewall_is_not_a_pass(self):
        facts = self.facts()
        facts["before"]["active"] = False
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("UFW is not active", str(caught.exception))

    def test_an_answered_panel_api_port_publishes_the_management_interface(self):
        facts = self.facts()
        facts["origins"][multi_node.ORIGIN_CONTROL_MACHINE]["panel-api"] = self.path(
            "CONNECTED", port=7443,
        )
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("panel API", str(caught.exception))

    def test_a_reachable_node_port_from_the_published_address_is_a_finding(self):
        facts = self.facts()
        facts["origins"][multi_node.ORIGIN_PUBLISHED]["node"] = self.path(
            "CONNECTED", address="203.0.114.11",
        )
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("widened the rule set", str(caught.exception))

    def test_a_rule_that_counted_nothing_proves_the_attempts_missed_it(self):
        facts = self.facts()
        facts["after"]["counters"][3002] = [{"packets": 2, "bytes": None,
                                             "target": "DROP", "source": ""}]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("counted no packet", str(caught.exception))

    def test_a_dead_loopback_service_invalidates_every_refusal(self):
        facts = self.facts()
        facts["origins"][multi_node.ORIGIN_LOCAL]["panel-api"] = self.path(
            "REFUSED", port=7443, address="127.0.0.1",
        )
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("service is down", str(caught.exception))

    def test_a_wildcard_panel_listener_is_not_loopback_only(self):
        facts = self.facts()
        facts["before"]["listeners"][7443] = ["0.0.0.0"]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("not loopback only", str(caught.exception))

    def test_an_unblocked_node_port_is_a_decision_the_install_never_made(self):
        facts = self.facts()
        facts["before"]["blocks"][3002] = []
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("carves out no block rule", str(caught.exception))

    def test_a_missing_attempt_names_what_the_probe_did_report(self):
        facts = self.facts()
        del facts["origins"][multi_node.ORIGIN_CONTROL_MACHINE]["panel-api"]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        message = str(caught.exception)
        self.assertIn("reported nothing for 'panel-api'", message)
        self.assertIn("'operator-ssh'", message)


class TestIpv6PolicyCase(unittest.TestCase):
    """FW-04 only means something if both branches are forced, not inherited.

    A run whose host happens to have no IPv6 exercises the disabled branch twice
    and still reads green, so every failure below is a way that could happen: an
    enabled host whose install ignored the kernel, a v6 chain that mirrors
    nothing, an internal port published on the second stack, or an IPv4-only host
    that was in fact reachable over IPv6.
    """

    PORTS = multi_node.FIREWALL_PORTS

    def rules(self, chain, allows=(), blocks=(), scoped=None):
        """A rule dump in the shape the parser produces, with the given verdicts."""
        allow_map = {port: [] for port in self.PORTS}
        block_map = {port: [] for port in self.PORTS}
        for port in allows:
            allow_map[port] = [{"target": "ACCEPT", "source": "",
                                "line": f"-A {chain} -p tcp -m tcp --dport {port} -j ACCEPT"}]
        for port, source in (scoped or {}).items():
            allow_map[port] = [{"target": "ACCEPT", "source": source,
                                "line": f"-A {chain} -s {source} -p tcp -m tcp --dport {port} -j ACCEPT"}]
        for port in blocks:
            block_map[port] = [{"target": "DROP", "source": "",
                                "line": f"-A {chain} -p tcp -m tcp --dport {port} -j DROP"}]
        return {"allows": allow_map, "blocks": block_map}

    def panel(self):
        """The dual-stack role: both families carry the same decisions."""
        v6 = self.rules("ufw6-user-input", allows=(22, 80, 443), blocks=(3002,))
        v4 = self.rules("ufw-user-input", allows=(22, 80, 443), blocks=(3002,))
        return {
            "active": True,
            "default_incoming": "deny",
            "input_policy": "DROP",
            "allows": v4["allows"],
            "blocks": v4["blocks"],
            "counters": {port: [] for port in self.PORTS},
            # A wildcard v6 socket is what `ss` reports for a `listen [::]`.
            "listeners": {22: ["0.0.0.0", "[::]"], 80: ["0.0.0.0", "[::]"],
                          443: ["0.0.0.0", "[::]"],
                          3002: ["127.0.0.1"], 7443: ["127.0.0.1"]},
            "ipv6": {
                "declared": "yes",
                "kernel_addresses": ["fd00000000000000000000000000000a"],
                "kernel_disabled": False,
                "active": True,
                "allows": v6["allows"],
                "blocks": v6["blocks"],
                "counters": {port: [] for port in self.PORTS},
                "listens": {"[::]:443": ["stream.conf"], "[::]:80": ["panel.conf"]},
                "rules_returncode": 0,
                "chain_returncode": 0,
                "error": "",
            },
        }

    def node(self):
        """The IPv4-only role: no address, no v6 chain, unchanged v4 rules."""
        v6 = self.rules("ufw6-user-input")
        v4 = self.rules("ufw-user-input", allows=(22, 80, 443), scoped={3002: "10.89.0.10"})
        return {
            "active": True,
            "default_incoming": "deny",
            "input_policy": "DROP",
            "allows": v4["allows"],
            "blocks": v4["blocks"],
            "counters": {port: [] for port in self.PORTS},
            "listeners": {22: ["0.0.0.0"], 80: ["0.0.0.0"], 443: ["0.0.0.0"],
                          3002: ["0.0.0.0"], 7443: []},
            "ipv6": {
                "declared": "no",
                "kernel_addresses": [],
                "kernel_disabled": True,
                "active": False,
                "allows": v6["allows"],
                "blocks": v6["blocks"],
                "counters": {port: [] for port in self.PORTS},
                "listens": {},
                "rules_returncode": 0,
                "chain_returncode": 1,
                "error": "No chain/target/match by that name.",
            },
        }

    def path(self, outcome, address=None, port=443, **extra):
        observed = {
            "address": address or topology.IPV6_HOST_ADDRESS,
            "port": port,
            "outcome": outcome,
            "elapsed_ms": 4,
            "detail": "",
        }
        observed.update(extra)
        return observed

    def facts(self):
        return {
            "panel": self.panel(),
            "node": self.node(),
            "address": topology.IPV6_HOST_ADDRESS,
            "panel_paths": {
                "https": self.path("CONNECTED", port=443),
                "http": self.path("CONNECTED", port=80),
                # The node binds a wildcard on both families, so a probe from the
                # host itself reaches it: ufw-before-input accepts `-i lo` before
                # any user rule runs. Only the port's absence looks like REFUSED.
                "node": self.path("CONNECTED", port=3002),
                "panel-api": self.path("REFUSED", port=7443),
            },
            "node_paths": {
                "ssh-port": self.path("UNREACHABLE", address="::1", port=22,
                                 detail="[Errno 99] Cannot assign requested address"),
            },
            "limitation": {"status": "NOT_APPLICABLE", "reason": "no IPv6 origin in this network"},
        }

    def contract(self, facts=None):
        return multi_node.ipv6_contract(facts or self.facts(), "FW-04")

    def test_the_two_branches_are_evidence(self):
        evidence = self.contract()
        self.assertTrue(evidence["panel"]["v6_chain"])
        self.assertEqual(evidence["panel"]["declared"], "yes")
        self.assertEqual(sorted(evidence["panel"]["v6_listens"]),
                         ["[::]:443", "[::]:80"])
        self.assertEqual(evidence["panel"]["paths"]["node"]["outcome"], "CONNECTED")
        self.assertTrue(evidence["node"]["kernel_disabled"])
        self.assertEqual(evidence["node"]["declared"], "no")
        self.assertEqual(evidence["node"]["v6_rules"]["allows"]["3002"], [])
        self.assertEqual(evidence["limitation"]["status"], "NOT_APPLICABLE")

    def test_a_host_with_ipv6_whose_firewall_declares_it_off_is_a_finding(self):
        facts = self.facts()
        facts["panel"]["ipv6"]["declared"] = "no"
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("IPV6=no", str(caught.exception))

    def test_an_enabled_host_without_a_v6_chain_is_unfiltered(self):
        facts = self.facts()
        facts["panel"]["ipv6"]["active"] = False
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("no ufw6-user-input chain", str(caught.exception))

    def test_the_node_port_may_not_be_accepted_on_the_v6_stack(self):
        facts = self.facts()
        facts["panel"]["ipv6"]["allows"][3002] = self.rules(
            "ufw6-user-input", allows=(3002,),
        )["allows"][3002]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("accept the local node port", str(caught.exception))

    def test_a_v6_chain_without_the_node_block_is_not_a_mirror(self):
        facts = self.facts()
        facts["panel"]["ipv6"]["blocks"][3002] = []
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("no block for the local node port", str(caught.exception))

    def test_an_internal_port_published_on_v6_is_a_finding(self):
        facts = self.facts()
        facts["panel"]["ipv6"]["listens"]["[::]:7443"] = ["panel.conf"]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("listen [::]` for the internal port 7443", str(caught.exception))

    def test_an_enabled_host_that_renders_no_v6_listener_did_not_read_the_kernel(self):
        facts = self.facts()
        del facts["panel"]["ipv6"]["listens"]["[::]:443"]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("renders no `listen [::]` for port 443", str(caught.exception))

    def test_a_rendered_listener_without_a_wildcard_socket_is_not_a_publication(self):
        # A rendered ``listen [::]:443`` that never became a socket is a config
        # file, not a service: the case has to read the live socket table.
        facts = self.facts()
        facts["panel"]["listeners"][443] = ["0.0.0.0"]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("binds no wildcard IPv6 socket", str(caught.exception))

    def test_a_node_block_scoped_to_one_source_does_not_keep_the_port_off_network(self):
        # A block aimed at a single address leaves every other v6 peer with only
        # the default policy between it and the node port, which is not the
        # decision the IPv4 rules make.
        facts = self.facts()
        facts["panel"]["ipv6"]["blocks"][3002] = [
            {"target": "DROP", "source": "::1",
             "line": "-A ufw6-user-input -s ::1/128 -p tcp -m tcp --dport 3002 -j DROP"},
        ]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("only covers a named source", str(caught.exception))

    def test_a_panel_api_answered_over_v6_is_published(self):
        facts = self.facts()
        facts["panel_paths"]["panel-api"] = self.path("CONNECTED", port=7443)
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("keeps it unpublished", str(caught.exception))

    def test_a_v6_timeout_is_not_the_same_observation_as_no_socket(self):
        facts = self.facts()
        facts["panel_paths"]["panel-api"] = self.path("TIMEOUT", port=7443)
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("timeout would mean the v6 rule set dropped a packet",
                      str(caught.exception))

    def test_a_panel_without_an_address_never_exercised_the_enabled_branch(self):
        facts = self.facts()
        facts["panel"]["ipv6"]["kernel_addresses"] = []
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("enabled branch was never reachable", str(caught.exception))

    def test_an_ipv4_only_node_declaring_v6_was_misread_by_the_install(self):
        facts = self.facts()
        facts["node"]["ipv6"]["declared"] = "yes"
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("misread the host", str(caught.exception))

    def test_a_node_with_v6_listeners_is_not_an_ipv4_only_host(self):
        facts = self.facts()
        facts["node"]["ipv6"]["listens"]["[::]:443"] = ["stream.conf"]
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("renders `listen [::]` entries", str(caught.exception))

    def test_a_reachable_node_over_v6_means_the_stack_was_never_absent(self):
        facts = self.facts()
        facts["node_paths"]["ssh-port"] = self.path("CONNECTED", address="::1", port=22)
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("no IPv6' from 'IPv6 blocked", str(caught.exception))

    def test_enabling_v6_may_not_close_the_ipv4_port(self):
        facts = self.facts()
        facts["panel"]["allows"][443] = []
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("stopped publishing port 443 on IPv4", str(caught.exception))

    def test_the_node_keeps_its_scoped_control_port_allow(self):
        facts = self.facts()
        facts["node"]["allows"][3002] = []
        with self.assertRaises(AssertionError) as caught:
            self.contract(facts)
        self.assertIn("control port 3002", str(caught.exception))


_ACME_TOKEN_SHA = hashlib.sha256(multi_node.ACME_CHALLENGE_TOKEN.encode("utf-8")).hexdigest()
_ACME_PANEL_VHOST_LINES = (
    "7:    listen 80 default_server;",
    "8:    listen [::]:80;",
    "9:    server_name panel.testbed.internal reality.testbed.internal "
    "testbed.internal www.testbed.internal;",
    "14:        root /var/www/gowave-acme;",
)
_ACME_NODE_VHOST_LINES = (
    "3:    listen 80 default_server;",
    "4:    server_name node.testbed.internal node-reality.testbed.internal;",
    "6:        root /var/www/gowave-acme;",
)
_ACME_POST_CHANGE_PANEL_VHOST_LINES = (
    "7:    listen 80 default_server;",
    "8:    listen [::]:80;",
    "9:    server_name panel2.testbed.internal reality2.testbed.internal "
    "testbed.internal www.testbed.internal;",
    "14:        root /var/www/gowave-acme;",
)
_ACME_POST_CHANGE_PANEL_MAP = (
    "map $ssl_preread_server_name $sni_backend {",
    "    panel2.testbed.internal 127.0.0.1:7443;",
    "    reality2.testbed.internal 127.0.0.1:8443;",
    "    testbed.internal 127.0.0.1:9443;",
    "    www.testbed.internal 127.0.0.1:9443;",
    "    default 127.0.0.1:8443;",
    "}",
)
_ACME_POST_CHANGE_LINEAGES = {
    "/etc/letsencrypt/live/reality2.testbed.internal/cert.pem": [
        "reality2.testbed.internal", "testbed.internal", "www.testbed.internal",
    ],
}


def _acme_vhost_output(lines, enabled=("gowave",), stale=(), webroot=True, present=True):
    rows = [f"present\t{1 if present else 0}"] + [f"line\t{line}" for line in lines]
    rows.append(f"webroot\t{1 if webroot else 0}")
    rows += [f"enabled\t{name}" for name in enabled]
    rows += [f"stale\t{name}" for name in stale]
    return "\n".join(rows) + "\n"


class _Acme80Podman:
    """Both roles' port 80 trees, the client's probes, and the domain change."""

    def __init__(self, panel=None, panel_after=None, node=None, cover=None,
                 change_returncode=0, reapply_returncode=0):
        self.panel = panel if panel is not None else _acme_vhost_output(_ACME_PANEL_VHOST_LINES)
        self.panel_after = panel_after if panel_after is not None else (
            _acme_vhost_output(_ACME_POST_CHANGE_PANEL_VHOST_LINES)
        )
        self.node = node if node is not None else _acme_vhost_output(_ACME_NODE_VHOST_LINES)
        self.cover = cover if cover is not None else (
            "9:    server_name reality2.testbed.internal testbed.internal "
            "www.testbed.internal;\n"
            "12:    ssl_certificate /etc/letsencrypt/live/reality2.testbed.internal/"
            "fullchain.pem;\n"
        )
        self.change_returncode = change_returncode
        self.reapply_returncode = reapply_returncode
        self.changed = False
        self.scripts = []

    def panel_tree(self):
        return self.panel_after if self.changed else self.panel

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        self.scripts.append((container, script))
        if "node reapply" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], self.reapply_returncode,
                "", "state.json node 'node-1' is missing address.\n"
                if self.reapply_returncode else "")
        if "domain-change" in script:
            if self.change_returncode == 0:
                self.changed = True
            return subprocess.CompletedProcess(["bash", "-lc"], self.change_returncode, "", "")
        if "acme-challenge" in script and "sha256sum" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                f"challenge\t/var/www/gowave-acme\t{_ACME_TOKEN_SHA}\n", "")
        if "sites-enabled" in script:
            output = self.panel_tree() if container == "aio-panel" else self.node
            return subprocess.CompletedProcess(["bash", "-lc"], 0, output, "")
        if "mapraw" in script:
            if container == "node-01":
                map_lines = _COVER_ROUTE_NODE_MAP
                lineages = _COVER_ROUTE_NODE_LINEAGES
                bound = {"443": ["0.0.0.0"], "9443": ["127.0.0.1"]}
            else:
                map_lines = _ACME_POST_CHANGE_PANEL_MAP
                lineages = _ACME_POST_CHANGE_LINEAGES
                bound = {"443": ["0.0.0.0", "[::]"], "9443": ["127.0.0.1"]}
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                _cover_route_output(map_lines, lineages=lineages, bound=bound), "")
        if "ssl_certificate" in script:
            return subprocess.CompletedProcess(["bash", "-lc"], 0, self.cover, "")
        return subprocess.CompletedProcess(["bash", "-lc"], 0, "", "")

    def exec(self, container, argv, check=True, input_text=None, timeout=120):
        raise AssertionError(f"unexpected python probe in {container}: {argv}")


class _Acme80Host:
    """The two roles, their names, and the re-provision the case asks for."""

    target_name = "aio-panel"
    panel_domain = topology.PANEL_DOMAIN
    reality_domain = topology.REALITY_DOMAIN
    node_name = "node-01"
    node_node_name = topology.NODE_NODE_NAME
    node_domain = "node.testbed.internal"
    node_reality_domain = "node-reality.testbed.internal"

    def __init__(self, status=None):
        self.status = status or {}
        self.zone_writes = []
        self.plan = type("Plan", (), {"target_ip": "10.89.0.10", "node_ip": "10.89.0.11"})()
        self._zone = {"ttl": 60, "records": {}, "behavior": {"mode": "answer"}}

    def client_http(self, url, timeout=30, **kwargs):
        name = url.split("://", 1)[1].split("/", 1)[0]
        status = self.status.get(name, 200)
        payload = multi_node.ACME_CHALLENGE_TOKEN.encode("utf-8")
        probe = {
            "url": url,
            "method": "GET",
            "status": status,
            "headers": {"content-type": "text/plain"},
            "body_length": len(payload),
            "body_sha256": hashlib.sha256(payload).hexdigest(),
            "body_snippet": payload.decode(),
            "peer": {"san": [], "tls_version": ""},
        }
        return {"url": url, "returncode": 0, "stdout": json.dumps(probe),
                "stderr": "", "probe": probe}

    def zone(self):
        return json.loads(json.dumps(self._zone))

    def write_dns_zone(self, data):
        self.zone_writes.append(data)


class _Acme80Product:
    def __init__(self, podman, host):
        self.podman = podman
        self.host = host

    def require_node(self):
        return self.host


class TestAcme80Case(unittest.TestCase):
    """NGX-NODE-ACME80: port 80 keeps renewing across a re-provision."""

    def run_case(self, podman=None, host=None):
        podman = podman if podman is not None else _Acme80Podman()
        host = host if host is not None else _Acme80Host()
        return multi_node.case_acme80(_Acme80Product(podman, host))

    def test_the_vhost_parser_reads_every_directive_it_checks(self):
        facts = multi_node.parse_acme_vhost(_acme_vhost_output(_ACME_PANEL_VHOST_LINES))
        self.assertTrue(facts["present"])
        self.assertEqual(facts["listen"], ["80 default_server", "[::]:80"])
        self.assertIn("panel.testbed.internal", facts["server_name"])
        self.assertEqual(facts["root"], "/var/www/gowave-acme")
        self.assertTrue(facts["webroot"])
        self.assertEqual(facts["enabled"], ["gowave"])

    def test_a_vhost_that_does_not_listen_on_80_is_rejected(self):
        facts = multi_node.parse_acme_vhost(_acme_vhost_output(_ACME_PANEL_VHOST_LINES))
        facts["listen"] = ["443 ssl"]
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_acme_vhost("NGX-NODE-ACME80", "the Panel", facts,
                                          ["panel.testbed.internal"], True)
        self.assertIn("does not listen on 80", str(caught.exception))

    def test_a_panel_vhost_without_default_server_is_rejected(self):
        lines = tuple(line.replace(" default_server", "")
                      for line in _ACME_PANEL_VHOST_LINES)
        facts = multi_node.parse_acme_vhost(_acme_vhost_output(lines))
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_acme_vhost("NGX-NODE-ACME80", "the Panel", facts,
                                          ["panel.testbed.internal"], True)
        self.assertIn("default-server role is missing", str(caught.exception))

    def test_a_vhost_that_does_not_name_the_installed_domain_is_rejected(self):
        facts = multi_node.parse_acme_vhost(_acme_vhost_output(_ACME_PANEL_VHOST_LINES))
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_acme_vhost("NGX-NODE-ACME80", "the Panel", facts,
                                          ["panel2.testbed.internal"], True)
        self.assertIn("does not answer for ['panel2.testbed.internal']",
                      str(caught.exception))

    def test_a_vhost_serving_another_root_is_rejected(self):
        lines = tuple(line.replace("/var/www/gowave-acme", "/var/www/html")
                      for line in _ACME_PANEL_VHOST_LINES)
        facts = multi_node.parse_acme_vhost(_acme_vhost_output(lines))
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_acme_vhost("NGX-NODE-ACME80", "the Panel", facts,
                                          ["panel.testbed.internal"], True)
        self.assertIn("/var/www/html", str(caught.exception))

    def test_a_challenge_that_answers_with_a_redirect_is_rejected(self):
        host = _Acme80Host(status={topology.PANEL_DOMAIN: 301})
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("instead of serving the challenge", str(caught.exception))

    def test_both_roles_serve_the_token_before_and_after_a_re_provision(self):
        podman = _Acme80Podman()
        host = _Acme80Host()
        evidence = self.run_case(podman=podman, host=host)
        reapply = [script for container, script in podman.scripts
                   if container == "aio-panel" and "node reapply" in script]
        self.assertEqual(len(reapply), 1)
        self.assertIn("gowave-auto.sh node reapply", reapply[0])
        self.assertEqual(evidence["reapply"]["returncode"], 0)
        for role in ("panel", "node"):
            with self.subTest(role=role):
                self.assertEqual(evidence["roles"][role]["challenge"]["status"], 200)
                self.assertEqual(evidence["roles"][role]["challenge"]["body_sha256"],
                                 _ACME_TOKEN_SHA)
                self.assertEqual(
                    evidence["roles"][role]["after_reconfigure"]["challenge"]["status"], 200)
        self.assertTrue(evidence["roles"]["node"]["routes_unchanged"])

    def test_a_re_apply_that_fails_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_Acme80Podman(reapply_returncode=1))
        self.assertIn("node reapply` exited 1", str(caught.exception))
        self.assertIn("is missing address", str(caught.exception))

    def test_it_re_applies_the_registered_node_rather_than_the_container(self):
        podman = _Acme80Podman()
        host = _Acme80Host()
        self.run_case(podman=podman, host=host)
        reapply = [script for container, script in podman.scripts if "node reapply" in script]
        self.assertEqual(len(reapply), 1)
        self.assertIn(f"node reapply {host.node_node_name}", reapply[0])
        self.assertNotIn(host.node_name, reapply[0])

    def test_a_re_provision_that_moves_the_nodes_routes_is_rejected(self):
        class MovingPodman(_Acme80Podman):
            calls = 0

            def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
                if container == "node-01" and "mapraw" in script:
                    type(self).calls += 1
                    map_lines = (_COVER_ROUTE_NODE_MAP if type(self).calls == 1 else (
                        "map $ssl_preread_server_name $node_dest {",
                        "    node.testbed.internal 127.0.0.1:7443;",
                        "    node-reality.testbed.internal 127.0.0.1:8443;",
                        "    testbed.internal 127.0.0.1:9443;",
                        "    default 127.0.0.1:8443;",
                        "}",
                    ))
                    return subprocess.CompletedProcess(
                        ["bash", "-lc"], 0,
                        _cover_route_output(map_lines,
                                            lineages=_COVER_ROUTE_NODE_LINEAGES,
                                            bound={"443": ["0.0.0.0"], "9443": ["127.0.0.1"]}),
                        "")
                return super().exec_bash(container, script, check=check,
                                         input_text=input_text, timeout=timeout)

        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=MovingPodman())
        self.assertIn("reconfiguration changed a tree", str(caught.exception))

    def test_the_domain_change_re_renders_the_cover_and_drops_the_old_name(self):
        podman = _Acme80Podman()
        host = _Acme80Host()
        evidence = self.run_case(podman=podman, host=host)
        self.assertEqual(host.zone_writes[-1]["records"][multi_node.ACME_NEW_PANEL_DOMAIN],
                         {"A": ["10.89.0.10"]})
        self.assertEqual(evidence["domain_change"]["panel"],
                         multi_node.ACME_NEW_PANEL_DOMAIN)
        self.assertIn(multi_node.ACME_NEW_REALITY_DOMAIN,
                      evidence["after_domain_change"]["server_name"])
        self.assertEqual(evidence["after_domain_change"]["challenge"]["status"], 200)
        self.assertEqual(evidence["cover"]["certificate"],
                         "/etc/letsencrypt/live/reality2.testbed.internal/fullchain.pem")
        self.assertIn("reality2.testbed.internal", evidence["cover"]["server_lines"][0])

    def test_a_stale_sites_enabled_entry_is_rejected(self):
        podman = _Acme80Podman(panel_after=_acme_vhost_output(
            _ACME_POST_CHANGE_PANEL_VHOST_LINES,
            enabled=("gowave", "old-panel"),
            stale=("/etc/nginx/sites-available/old-panel",),
        ))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("kept a stale entry", str(caught.exception))

    def test_a_failed_domain_change_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_Acme80Podman(change_returncode=1))
        self.assertIn("domain-change` exited 1", str(caught.exception))

    def test_the_scripts_name_the_shipped_vhosts_and_the_operator_command(self):
        podman = _Acme80Podman()
        host = _Acme80Host()
        self.run_case(podman=podman, host=host)
        scripts = {container: [script for target, script in podman.scripts
                               if target == container] for container in
                   ("aio-panel", "node-01")}
        self.assertTrue(any(multi_node.ACME_PANEL_VHOST in script
                            for script in scripts["aio-panel"]))
        self.assertTrue(any(multi_node.ACME_NODE_VHOST in script
                            for script in scripts["node-01"]))
        self.assertTrue(any(multi_node.ACME_CHALLENGE_TOKEN in script
                            for script in scripts["node-01"]))
        change = [script for script in scripts["aio-panel"] if "domain-change" in script]
        self.assertEqual(len(change), 1)
        self.assertIn("gowave-auto.sh domain-change", change[0])
        self.assertIn(multi_node.ACME_NEW_PANEL_DOMAIN, change[0])


_BACKUP_PANEL_ARCHIVE = "/var/backups/gowave/gowave-backup-panel-1763078400.tar.gz"
_BACKUP_NODE_ARCHIVE = "/var/backups/gowave/gowave-backup-node-1763078401.tar.gz"
_BACKUP_SECRET_SENTINEL = "s3cr3t-value-that-must-never-be-evidenced"


def _backup_facts(path, backup_type, paths, *, declared=None, mode="0o600",
                  env_keys=None, private_keys=(), sqlite_header=None):
    """One archive as `backup_probe_script` reports it back."""
    paths = tuple(paths)
    return {
        "path": path,
        "mode": mode,
        "size": 20480,
        "sha256": hashlib.sha256(path.encode("utf-8")).hexdigest(),
        "format_version": 1,
        "type": backup_type,
        "paths": sorted(paths),
        "declared": sorted(paths if declared is None else declared),
        "env_keys": {} if env_keys is None else env_keys,
        "private_key_members": sorted(private_keys),
        "sqlite_header": ("opt/gowave/gowave.db" in paths
                          if sqlite_header is None else sqlite_header),
    }


_BACKUP_PANEL_PATHS = (
    "etc/letsencrypt/archive/panel.testbed.internal/cert1.pem",
    "etc/letsencrypt/archive/panel.testbed.internal/privkey1.pem",
    "etc/letsencrypt/live/panel.testbed.internal/fullchain.pem",
    "etc/letsencrypt/renewal/panel.testbed.internal.conf",
    "etc/nginx/conf.d/gowave-panel.conf",
    "etc/nginx/stream-enabled/gowave-stream.conf",
    "opt/gowave/.env",
    "opt/gowave/gowave.db",
    "var/lib/gowave-auto-nginx/state.json",
)
_BACKUP_NODE_PATHS = ("opt/gowave-node/.env",)


def _panel_facts(**overrides):
    facts = _backup_facts(
        _BACKUP_PANEL_ARCHIVE, "panel", _BACKUP_PANEL_PATHS,
        env_keys={"opt/gowave/.env": ["APP_SECRET", "GOWAVE_PROXY"]},
        private_keys=("etc/letsencrypt/archive/panel.testbed.internal/privkey1.pem",),
    )
    facts.update(overrides)
    return facts


def _node_facts(**overrides):
    facts = _backup_facts(
        _BACKUP_NODE_ARCHIVE, "node", _BACKUP_NODE_PATHS,
        env_keys={"opt/gowave-node/.env": ["NODE_PORT", "SECRET_KEY", "SNI_VERIFICATION"]},
        sqlite_header=False,
    )
    facts.update(overrides)
    return facts


def _write_backup_archive(directory, name, backup_type, members, *, mode=0o600,
                          format_version=1):
    """A real Format v1 archive: `members` is (relative path, payload) pairs."""
    path = os.path.join(directory, name)
    meta = json.dumps({
        "format_version": format_version,
        "backup_type": backup_type,
        "files": [{"path": rel, "sha256": hashlib.sha256(payload).hexdigest()}
                  for rel, payload in members],
    }).encode("utf-8")
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo("meta.json")
        info.size = len(meta)
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(meta))
        for rel, payload in members:
            info = tarfile.TarInfo(f"files/{rel}")
            info.size = len(payload)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(payload))
    os.chmod(path, mode)
    return path


class TestBackupProbeScript(unittest.TestCase):
    """`backup_probe_script` reads an archive without disclosing what it holds."""

    def probe(self, archive):
        script = multi_node.backup_probe_script(archive)
        result = subprocess.run(["bash", "-c", script], capture_output=True,
                                text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout, json.loads(result.stdout)

    def test_it_reports_the_inventory_and_never_a_secret_value(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = _write_backup_archive(directory, "panel.tar.gz", "panel", (
                ("opt/gowave/gowave.db", b"SQLite format 3\x00" + b"\x00" * 32),
                ("opt/gowave/.env",
                 f"APP_SECRET={_BACKUP_SECRET_SENTINEL}\nGOWAVE_PROXY=external\n".encode()),
                ("etc/letsencrypt/archive/panel.testbed.internal/privkey1.pem",
                 b"-----BEGIN PRIVATE KEY-----\n" + _BACKUP_SECRET_SENTINEL.encode() + b"\n"),
                ("etc/letsencrypt/archive/panel.testbed.internal/cert1.pem",
                 b"-----BEGIN CERTIFICATE-----\n"),
                ("etc/nginx/conf.d/gowave-panel.conf", b"server {}\n"),
            ))
            stdout, facts = self.probe(archive)

        self.assertNotIn(_BACKUP_SECRET_SENTINEL, stdout)
        self.assertEqual(facts["path"], archive)
        self.assertEqual(facts["mode"], "0o600")
        self.assertEqual(facts["format_version"], 1)
        self.assertEqual(facts["type"], "panel")
        self.assertEqual(facts["paths"], sorted([
            "etc/letsencrypt/archive/panel.testbed.internal/cert1.pem",
            "etc/letsencrypt/archive/panel.testbed.internal/privkey1.pem",
            "etc/nginx/conf.d/gowave-panel.conf",
            "opt/gowave/.env",
            "opt/gowave/gowave.db",
        ]))
        self.assertEqual(facts["declared"], facts["paths"])
        self.assertEqual(facts["env_keys"], {"opt/gowave/.env": ["APP_SECRET", "GOWAVE_PROXY"]})
        self.assertEqual(facts["private_key_members"],
                         ["etc/letsencrypt/archive/panel.testbed.internal/privkey1.pem"])
        self.assertIs(facts["sqlite_header"], True)
        self.assertGreater(facts["size"], 0)
        self.assertEqual(len(facts["sha256"]), 64)

    def test_a_symlinked_live_member_is_counted_but_never_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "panel.tar.gz")
            meta = json.dumps({
                "format_version": 1,
                "backup_type": "panel",
                "files": [{"path": "etc/letsencrypt/archive/a/privkey1.pem",
                           "sha256": "0" * 64}],
            }).encode()
            with tarfile.open(path, "w:gz") as tar:
                info = tarfile.TarInfo("meta.json")
                info.size = len(meta)
                tar.addfile(info, io.BytesIO(meta))
                info = tarfile.TarInfo("files/etc/letsencrypt/live/a/fullchain.pem")
                info.type = tarfile.SYMTYPE
                info.linkname = "../../archive/a/fullchain1.pem"
                tar.addfile(info)
            os.chmod(path, 0o600)
            _, facts = self.probe(path)

        self.assertEqual(facts["paths"], ["etc/letsencrypt/live/a/fullchain.pem"])
        self.assertEqual(facts["private_key_members"], [])
        self.assertIs(facts["sqlite_header"], False)

    def test_a_non_sqlite_database_is_reported_as_such(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = _write_backup_archive(directory, "panel.tar.gz", "panel", (
                ("opt/gowave/gowave.db", b"not a database"),
            ))
            _, facts = self.probe(archive)
        self.assertIs(facts["sqlite_header"], False)


class _BackupPodman:
    """Both roles' archive creation, the probe, and the product's validator."""

    ROLES = {"aio-panel": "panel", "node-01": "node"}

    def __init__(self, facts=None, backup_returncode=None, verify_returncode=None,
                 verify_stdout="15-point preflight archive validation PASSED.\n"):
        self.facts = {"panel": _panel_facts(), "node": _node_facts()}
        for type_name, replacement in (facts or {}).items():
            self.facts[type_name] = replacement
        self.backup_returncode = backup_returncode or {}
        self.verify_returncode = verify_returncode or {}
        self.verify_stdout = verify_stdout
        self.scripts = []

    @staticmethod
    def archive_path(type_name):
        return _BACKUP_PANEL_ARCHIVE if type_name == "panel" else _BACKUP_NODE_ARCHIVE

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        self.scripts.append((container, script))
        type_name = self.ROLES[container]
        if "tarfile" in script:
            return subprocess.CompletedProcess(["bash", "-lc"], 0,
                                               json.dumps(self.facts[type_name]) + "\n", "")
        if "gowave-backup.sh verify" in script:
            rc = self.verify_returncode.get(type_name, 0)
            return subprocess.CompletedProcess(
                ["bash", "-lc"], rc,
                self.verify_stdout if rc == 0 else "",
                "" if rc == 0 else "ERROR: archive member is outside strict allowlist\n")
        rc = self.backup_returncode.get(type_name, 0)
        label = "Panel" if type_name == "panel" else "Node"
        return subprocess.CompletedProcess(
            ["bash", "-lc"], rc,
            f"{label} backup created successfully: {self.archive_path(type_name)} "
            "(mode 0600).\n" if rc == 0 else "",
            "" if rc == 0 else f"ERROR: {label} backup root is missing\n")

    def exec(self, container, argv, check=True, input_text=None, timeout=120):
        raise AssertionError(f"unexpected python probe in {container}: {argv}")


class _BackupHost:
    target_name = "aio-panel"
    node_name = "node-01"


class _BackupProduct:
    def __init__(self, podman, host):
        self.podman = podman
        self.host = host

    def require_node(self):
        return self.host


class TestBackupCase(unittest.TestCase):
    """MN-BACKUP: both archive types come out of the operator's own interface."""

    def run_case(self, podman=None, host=None):
        return multi_node.case_backup_types(_BackupProduct(
            podman if podman is not None else _BackupPodman(),
            host if host is not None else _BackupHost()))

    def test_it_records_both_archives_and_only_their_inventory(self):
        podman = _BackupPodman()
        evidence = self.run_case(podman=podman)
        panel = evidence["roles"]["panel"]
        node = evidence["roles"]["node"]
        self.assertEqual(panel["type"], "panel")
        self.assertEqual(panel["path"], _BACKUP_PANEL_ARCHIVE)
        self.assertEqual(panel["mode"], "0o600")
        self.assertEqual(panel["members"], sorted(_BACKUP_PANEL_PATHS))
        self.assertEqual(panel["secret_keys"], {"opt/gowave/.env": ["APP_SECRET", "GOWAVE_PROXY"]})
        self.assertEqual([path.rsplit("/", 1)[-1] for path in panel["private_key_members"]],
                         ["privkey1.pem"])
        self.assertIn("PASSED", panel["validation"][0])
        self.assertEqual(node["type"], "node")
        self.assertEqual(node["members"], sorted(_BACKUP_NODE_PATHS))
        self.assertEqual(node["secret_keys"],
                         {"opt/gowave-node/.env": ["NODE_PORT", "SECRET_KEY", "SNI_VERIFICATION"]})
        self.assertNotIn(_BACKUP_SECRET_SENTINEL, json.dumps(evidence))

    def test_each_role_runs_the_archive_type_it_owns(self):
        podman = _BackupPodman()
        self.run_case(podman=podman)
        created = [(container, script) for container, script in podman.scripts
                   if "gowave-auto.sh backup" in script]
        self.assertEqual([container for container, _ in created],
                         ["aio-panel", "node-01"])
        self.assertIn("backup --type panel", created[0][1])
        self.assertIn("backup --type node", created[1][1])
        verified = [(container, script) for container, script in podman.scripts
                    if "gowave-backup.sh verify" in script]
        self.assertEqual([container for container, _ in verified],
                         ["aio-panel", "node-01"])
        self.assertIn(f"verify {_BACKUP_PANEL_ARCHIVE} panel", verified[0][1])
        self.assertIn(f"verify {_BACKUP_NODE_ARCHIVE} node", verified[1][1])

    def test_an_archive_that_is_not_root_only_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"panel": _panel_facts(mode="0o644")}))
        self.assertIn("not root-only", str(caught.exception))

    def test_a_panel_archive_without_a_required_member_fails_the_case(self):
        paths = tuple(path for path in _BACKUP_PANEL_PATHS
                      if path != "var/lib/gowave-auto-nginx/state.json")
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"panel": _panel_facts(paths=paths)}))
        self.assertIn("state.json", str(caught.exception))

    def test_a_panel_archive_without_a_lineage_half_fails_the_case(self):
        paths = tuple(path for path in _BACKUP_PANEL_PATHS
                      if not path.startswith("etc/letsencrypt/renewal/"))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"panel": _panel_facts(paths=paths)}))
        self.assertIn("etc/letsencrypt/renewal/", str(caught.exception))

    def test_a_panel_archive_without_a_usable_database_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(
                facts={"panel": _panel_facts(sqlite_header=False)}))
        self.assertIn("no usable database", str(caught.exception))

    def test_a_panel_archive_without_a_private_key_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(
                facts={"panel": _panel_facts(private_key_members=[])}))
        self.assertIn("could not restore a lineage", str(caught.exception))

    def test_a_panel_archive_that_sweeps_in_the_binary_fails_the_case(self):
        paths = _BACKUP_PANEL_PATHS + ("opt/gowave/gowave-server",)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"panel": _panel_facts(paths=paths)}))
        self.assertIn("forbids", str(caught.exception))

    def test_a_panel_archive_that_sweeps_in_the_node_fails_the_case(self):
        paths = _BACKUP_PANEL_PATHS + ("opt/gowave-node/.env",)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"panel": _panel_facts(paths=paths)}))
        self.assertIn("two role archives are mixed", str(caught.exception))

    def test_a_panel_archive_without_its_secret_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"panel": _panel_facts(
                env_keys={"opt/gowave/.env": ["GOWAVE_PROXY"]})}))
        self.assertIn("APP_SECRET", str(caught.exception))

    def test_a_node_archive_carrying_anything_else_fails_the_case(self):
        paths = _BACKUP_NODE_PATHS + ("opt/gowave-node/gowave-node",)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"node": _node_facts(paths=paths)}))
        self.assertIn("allowlist", str(caught.exception))

    def test_a_node_archive_with_allowlisted_geodata_and_manifest_passes(self):
        paths = _BACKUP_NODE_PATHS + (
            "opt/gowave-node/geosite.dat",
            "opt/gowave-node/geoip.dat",
            "opt/gowave-node/geodata-manifest.json",
        )
        evidence = self.run_case(podman=_BackupPodman(facts={"node": _node_facts(paths=paths)}))
        self.assertEqual(sorted(evidence["roles"]["node"]["members"]), sorted(paths))

    def test_a_node_archive_without_its_secret_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"node": _node_facts(
                env_keys={"opt/gowave-node/.env": ["NODE_PORT"]})}))
        self.assertIn("SECRET_KEY", str(caught.exception))

    def test_declared_checksums_for_absent_members_fail_the_case(self):
        declared = _BACKUP_PANEL_PATHS + ("opt/gowave/missing.conf",)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(
                facts={"panel": _panel_facts(declared=declared)}))
        self.assertIn("opt/gowave/missing.conf", str(caught.exception))

    def test_an_archive_of_the_wrong_type_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(facts={"node": _node_facts(type="panel")}))
        self.assertIn("wrong contract", str(caught.exception))

    def test_a_failed_creation_fails_the_case_with_the_product_error(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(backup_returncode={"panel": 1}))
        self.assertIn("could not create a panel archive", str(caught.exception))
        self.assertIn("backup root is missing", str(caught.exception))

    def test_a_creation_without_the_archives_path_fails_the_case(self):
        class SilentPodman(_BackupPodman):
            def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
                result = super().exec_bash(container, script, check=check,
                                           input_text=input_text, timeout=timeout)
                if "gowave-auto.sh backup" in script:
                    return subprocess.CompletedProcess(result.args, 0, "Done.\n", "")
                return result

        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=SilentPodman())
        self.assertIn("did not name the archive", str(caught.exception))

    def test_a_validator_that_refuses_the_archive_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(verify_returncode={"node": 1}))
        self.assertIn("own validator refused", str(caught.exception))
        self.assertIn("strict allowlist", str(caught.exception))

    def test_a_validator_that_does_not_report_its_verdict_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=_BackupPodman(verify_stdout=""))
        self.assertIn("own validator refused", str(caught.exception))

    def test_it_reads_the_archive_the_product_named_rather_than_a_default(self):
        class ElsewherePodman(_BackupPodman):
            def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
                result = super().exec_bash(container, script, check=check,
                                           input_text=input_text, timeout=timeout)
                if "gowave-auto.sh backup" in script and container == "aio-panel":
                    return subprocess.CompletedProcess(
                        result.args, 0,
                        "Panel backup created successfully: "
                        "/var/backups/gowave/custom-panel.tar.gz (mode 0600).\n", "")
                return result

        podman = ElsewherePodman(facts={"panel": _panel_facts(
            path="/var/backups/gowave/custom-panel.tar.gz")})
        evidence = self.run_case(podman=podman)
        probed = [script for container, script in podman.scripts
                  if container == "aio-panel" and "tarfile" in script]
        self.assertEqual(len(probed), 1)
        self.assertIn("/var/backups/gowave/custom-panel.tar.gz", probed[0])
        self.assertEqual(evidence["roles"]["panel"]["path"],
                         "/var/backups/gowave/custom-panel.tar.gz")

    def test_the_case_reads_its_archives_before_the_lifecycle_block(self):
        # Both archives carry install-time credentials and lineages of a role
        # the lifecycle cases revoke or stop, so this case reads them first.
        with tempfile.TemporaryDirectory() as directory:
            suite = multi_node.cases(_StubPodman(Path(directory)))
        ids = [case.id for case in suite]
        self.assertEqual(suite[ids.index(multi_node.BACKUP_CASE_ID)].topology, "multi-node")
        self.assertEqual(suite[ids.index(multi_node.BACKUP_CASE_ID)].timeout_seconds,
                         multi_node.BACKUP_TIMEOUT_SECONDS)
        self.assertLess(ids.index(multi_node.COVER_UNRESOLVED_CASE_ID),
                        ids.index(multi_node.BACKUP_CASE_ID))
        self.assertLess(ids.index(multi_node.BACKUP_CASE_ID),
                        ids.index(multi_node.REVOCATION_CASE_ID))


class TestBackupArchiveParsing(unittest.TestCase):
    """The archive path is the one line the product prints, and nothing else."""

    def test_the_last_created_line_names_the_archive(self):
        stdout = (
            "Preparing archive...\n"
            "Panel backup created successfully: /tmp/one.tar.gz (mode 0600).\n"
            "Node backup created successfully: /var/backups/two.tar.gz (mode 0600).\n"
        )
        self.assertEqual(multi_node.parse_backup_archive(stdout),
                         "/var/backups/two.tar.gz")

    def test_a_relative_or_absent_path_names_no_archive(self):
        self.assertEqual(multi_node.parse_backup_archive(
            "Panel backup created successfully: gowave-backup-panel-1.tar.gz"), "")
        self.assertEqual(multi_node.parse_backup_archive("Done.\n"), "")
        self.assertEqual(multi_node.parse_backup_archive(""), "")


_VOLUME_RUN_ID = "podman-multi-node-20260101T000000-deadbeef"
_VOLUME_SUFFIX = "deadbeef"
_VOLUME_PANEL_ARCHIVE = "gowave-backup-panel-1794600459.tar.gz"
_VOLUME_NODE_ARCHIVE = "gowave-backup-node-1794600460.tar.gz"


def _volume_probe_report(**overrides):
    facts = {
        "target_type": "ext4",
        "root_type": "overlay",
        "owner": "root",
        "mode": "700",
        "mounts": "1",
    }
    facts.update(overrides)
    return " ".join(f"{key}={value}" for key, value in facts.items()) + "\n"


class _VolumeContext:
    def __init__(self, artifact_dir):
        self.run_id = _VOLUME_RUN_ID
        self.topology = "multi-node"
        self.artifact_dir = str(artifact_dir)


class _VolumePodman:
    """The archive store as the container sees it, and the product's own writes."""

    ROLES = {"aio-panel": "panel", "node-01": "node"}
    LABELS = {"panel": "Panel", "node": "Node"}

    def __init__(self, context, mountpoints, labelled, probes=None,
                 backup_returncode=None, archive_override=None,
                 stored_mode=0o600, write_archive=True):
        self.context = context
        self.mountpoints = mountpoints
        self.labelled = labelled
        self.probes = probes or {}
        self.backup_returncode = backup_returncode or {}
        self.archive_override = archive_override or {}
        self.stored_mode = stored_mode
        self.write_archive = write_archive
        self.scripts = []

    @property
    def archives(self):
        return {
            "panel": f"{topology.BACKUP_STORE}/{_VOLUME_PANEL_ARCHIVE}",
            "node": f"{topology.BACKUP_STORE}/{_VOLUME_NODE_ARCHIVE}",
        }

    def labelled_volumes(self):
        return list(self.labelled)

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        self.scripts.append((container, script))
        role = self.ROLES[container]
        if "root_type=" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0, self.probes.get(role, _volume_probe_report()), "")
        returncode = self.backup_returncode.get(role, 0)
        if returncode != 0:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], returncode, "",
                f"ERROR: {self.LABELS[role]} backup root is missing\n")
        archive = self.archive_override.get(role, self.archives[role])
        if self.write_archive:
            stored = self.mountpoints[role] / Path(archive).name
            stored.write_bytes(b"archive")
            os.chmod(stored, self.stored_mode)
        return subprocess.CompletedProcess(
            ["bash", "-lc"], 0,
            f"{self.LABELS[role]} backup created successfully: {archive} (mode 0600).\n", "")


class _VolumeHost:
    target_name = "aio-panel"
    node_name = "node-01"

    def __init__(self, volumes):
        self.backup_volumes = volumes


class _VolumeProduct:
    def __init__(self, podman, host):
        self.podman = podman
        self.host = host

    def require_node(self):
        return self.host


class TestBackupVolumeProbe(unittest.TestCase):
    """What the container is asked about its archive store before anything is written."""

    def test_the_probe_asks_what_the_store_is_and_where_it_is_mounted(self):
        script = multi_node.backup_volume_probe_script()
        self.assertIn(topology.BACKUP_STORE, script)
        self.assertIn("stat -f -c '%T'", script)
        self.assertIn("/proc/self/mounts", script)
        for field in ("target_type", "root_type", "owner", "mode", "mounts"):
            self.assertIn(f"{field}=", script)

    def test_a_root_only_mount_of_its_own_is_accepted(self):
        multi_node.require_backup_volume("MN-BACKUP-VOL", "the Panel", {
            "target_type": "ext4", "root_type": "overlay",
            "owner": "root", "mode": "700", "mounts": "1",
        })

    def test_a_store_on_the_container_filesystem_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_backup_volume("MN-BACKUP-VOL", "the Panel", {
                "target_type": "overlay", "root_type": "overlay",
                "owner": "root", "mode": "700", "mounts": "1",
            })
        self.assertIn("container layer", str(caught.exception))

    def test_a_missing_store_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_backup_volume("MN-BACKUP-VOL", "the Panel", {
                "target_type": "missing", "root_type": "overlay",
                "owner": "missing", "mode": "missing", "mounts": "0",
            })
        self.assertIn("container layer", str(caught.exception))

    def test_a_store_readable_by_another_user_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_backup_volume("MN-BACKUP-VOL", "the Panel", {
                "target_type": "ext4", "root_type": "overlay",
                "owner": "root", "mode": "755", "mounts": "1",
            })
        self.assertIn("readable by another user", str(caught.exception))

    def test_a_store_owned_by_a_normal_user_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_backup_volume("MN-BACKUP-VOL", "the Panel", {
                "target_type": "ext4", "root_type": "overlay",
                "owner": "gowave", "mode": "700", "mounts": "1",
            })
        self.assertIn("owned by 'gowave'", str(caught.exception))

    def test_a_store_that_is_not_a_single_mount_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.require_backup_volume("MN-BACKUP-VOL", "the Panel", {
                "target_type": "ext4", "root_type": "overlay",
                "owner": "root", "mode": "700", "mounts": "0",
            })
        self.assertIn("mount entries", str(caught.exception))


class TestArtifactLeaks(unittest.TestCase):
    """The artifact tree is scanned by shape, never by trusting a file name alone."""

    def test_an_empty_tree_holds_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            leaks = multi_node.artifact_leaks(Path(directory), (_VOLUME_PANEL_ARCHIVE,))
        self.assertEqual(leaks["files"], 0)
        self.assertEqual(leaks["gzip_files"], [])
        self.assertEqual(leaks["archive_names"], [])
        self.assertEqual(leaks["archive_suffixes"], [])
        self.assertEqual(leaks["secret_markers"], [])

    def test_a_gzip_stream_is_found_whatever_it_is_called(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "payload.bin").write_bytes(b"\x1f\x8b\x08\x00rest")
            leaks = multi_node.artifact_leaks(Path(directory), ())
        self.assertEqual(leaks["gzip_files"], ["payload.bin"])

    def test_a_file_named_after_the_archive_is_found(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "nested").mkdir()
            (Path(directory) / "nested" / _VOLUME_PANEL_ARCHIVE).write_bytes(b"copy")
            leaks = multi_node.artifact_leaks(Path(directory), (_VOLUME_PANEL_ARCHIVE,))
        self.assertEqual(leaks["archive_names"], [f"nested/{_VOLUME_PANEL_ARCHIVE}"])

    def test_an_archive_suffix_is_found_even_under_another_name(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "state.tar.gz").write_bytes(b"copy")
            leaks = multi_node.artifact_leaks(Path(directory), ())
        self.assertEqual(leaks["archive_suffixes"], ["state.tar.gz"])

    def test_a_protected_value_written_by_a_probe_is_found(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "probe.log").write_text(
                "environment_sha256=0f\nAPP_SECRET=deadbeef\n", encoding="utf-8")
            leaks = multi_node.artifact_leaks(Path(directory), ())
        self.assertEqual(leaks["secret_markers"], ["probe.log:APP_SECRET="])

    def test_plain_text_is_not_an_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "result.json").write_text(
                json.dumps({"overall": "PASS"}), encoding="utf-8")
            leaks = multi_node.artifact_leaks(Path(directory), (_VOLUME_PANEL_ARCHIVE,))
        self.assertEqual(leaks["files"], 1)
        self.assertEqual(leaks["gzip_files"], [])
        self.assertEqual(leaks["archive_names"], [])
        self.assertEqual(leaks["secret_markers"], [])


class TestBackupVolumeCase(unittest.TestCase):
    """MN-BACKUP-VOL: the unencrypted archives never leave a run-owned volume."""

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.base = base
        self.artifact_dir = base / "artifacts"
        self.artifact_dir.mkdir()
        self.mountpoints = {}
        for role in ("panel", "node"):
            mountpoint = base / f"volume-{role}"
            mountpoint.mkdir()
            os.chmod(mountpoint, 0o700)
            self.mountpoints[role] = mountpoint
        self.names = {role: f"backups-{role}-{_VOLUME_SUFFIX}" for role in ("panel", "node")}

    def run_case(self, volumes=None, labelled=None, mountpoints=None, modes=None, **kwargs):
        mountpoints = mountpoints if mountpoints is not None else self.mountpoints
        for role, mode in (modes or {}).items():
            os.chmod(mountpoints[role], mode)
        if volumes is None:
            volumes = {
                role: {"name": self.names[role], "mountpoint": str(mountpoints[role])}
                for role in ("panel", "node")
            }
        podman = _VolumePodman(
            _VolumeContext(self.artifact_dir), mountpoints,
            labelled=list(self.names.values()) if labelled is None else labelled,
            **kwargs)
        evidence = multi_node.case_backup_volume(
            _VolumeProduct(podman, _VolumeHost(volumes)))
        return evidence, podman

    def test_it_proves_both_roles_store_their_archive_on_a_run_owned_volume(self):
        evidence, _ = self.run_case()
        panel = evidence["roles"]["panel"]
        node = evidence["roles"]["node"]
        self.assertEqual(panel["volume"], self.names["panel"])
        self.assertEqual(panel["filesystem"], "ext4")
        self.assertEqual(panel["root_filesystem"], "overlay")
        self.assertEqual(panel["owner"], "root")
        self.assertEqual(panel["directory_mode"], "700")
        self.assertEqual(panel["archive"], f"{topology.BACKUP_STORE}/{_VOLUME_PANEL_ARCHIVE}")
        self.assertTrue(panel["archive_on_volume"])
        self.assertEqual(node["archive"], f"{topology.BACKUP_STORE}/{_VOLUME_NODE_ARCHIVE}")
        self.assertEqual(evidence["artifacts"]["files"], 0)
        self.assertEqual(evidence["cleanup"]["labelled_volumes"], sorted(self.names.values()))

    def test_the_volume_is_inspected_before_the_product_writes_into_it(self):
        _, podman = self.run_case()
        panel = [script for container, script in podman.scripts
                  if container == "aio-panel"]
        self.assertEqual(len(panel), 2)
        self.assertIn("root_type=", panel[0])
        self.assertIn("gowave-auto.sh backup", panel[1])
        self.assertIn("backup --type panel", panel[1])
        node = [script for container, script in podman.scripts
                  if container == "node-01"]
        self.assertIn("backup --type node", node[1])

    def test_a_store_that_is_part_of_the_image_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(probes={"panel": _volume_probe_report(target_type="overlay")})
        self.assertIn("container layer", str(caught.exception))

    def test_a_store_readable_by_others_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(probes={"node": _volume_probe_report(mode="755")})
        self.assertIn("readable by another user", str(caught.exception))

    def test_a_volume_named_outside_this_run_fails_the_case(self):
        volumes = {
            role: {"name": f"backups-{role}", "mountpoint": str(self.mountpoints[role])}
            for role in ("panel", "node")
        }
        with self.assertRaises(AssertionError) as caught:
            self.run_case(volumes=volumes)
        self.assertIn("not scoped to this run", str(caught.exception))

    def test_a_volume_the_cleanup_would_not_reclaim_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(labelled=[])
        self.assertIn("cleanup would leave it behind", str(caught.exception))

    def test_a_host_mountpoint_readable_by_others_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(modes={"panel": 0o755})
        self.assertIn("not root-only", str(caught.exception))

    def test_a_role_without_an_archive_volume_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(volumes={"panel": {
                "name": self.names["panel"],
                "mountpoint": str(self.mountpoints["panel"]),
            }})
        self.assertIn("do not each carry an archive volume", str(caught.exception))

    def test_a_failed_creation_fails_the_case_with_the_product_error(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(backup_returncode={"node": 1})
        self.assertIn("could not write a node archive", str(caught.exception))
        self.assertIn("backup root is missing", str(caught.exception))

    def test_an_archive_outside_the_store_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(archive_override={"panel": "/tmp/panel.tar.gz"})
        self.assertIn("not inside the archive store", str(caught.exception))

    def test_an_archive_that_never_reached_the_volume_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(write_archive=False)
        self.assertIn("is not on the host volume", str(caught.exception))

    def test_an_archive_readable_by_others_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(stored_mode=0o644)
        self.assertIn("instead of 0o600", str(caught.exception))

    def test_a_gzip_file_in_the_artifact_tree_fails_the_case(self):
        (self.artifact_dir / "payload.bin").write_bytes(b"\x1f\x8b\x08\x00rest")
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("gzip files", str(caught.exception))

    def test_an_archive_copied_into_the_artifact_tree_fails_the_case(self):
        (self.artifact_dir / _VOLUME_PANEL_ARCHIVE).write_bytes(b"copy")
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("by name", str(caught.exception))

    def test_a_protected_value_in_the_artifact_tree_fails_the_case(self):
        (self.artifact_dir / "probe.log").write_text(
            "SECRET_KEY=deadbeef\n", encoding="utf-8")
        with self.assertRaises(AssertionError) as caught:
            self.run_case()
        self.assertIn("protected value", str(caught.exception))

    def test_the_case_runs_right_after_the_archive_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            suite = multi_node.cases(_StubPodman(Path(directory)))
        ids = [case.id for case in suite]
        case = suite[ids.index(multi_node.BACKUP_VOLUME_CASE_ID)]
        self.assertEqual(case.topology, "multi-node")
        self.assertEqual(case.timeout_seconds, multi_node.BACKUP_VOLUME_TIMEOUT_SECONDS)
        self.assertLess(ids.index(multi_node.BACKUP_CASE_ID),
                        ids.index(multi_node.BACKUP_VOLUME_CASE_ID))
        self.assertLess(ids.index(multi_node.BACKUP_VOLUME_CASE_ID),
                        ids.index(multi_node.RESTORE_CASE_ID))


_REJECT_PANEL_ARCHIVE = "gowave-backup-panel-1794603001.tar.gz"
_REJECT_NODE_ARCHIVE = "gowave-backup-node-1794603002.tar.gz"
_REJECT_MESSAGES = {
    "truncated": "Validation Error: Archive is not a readable Format v1 tar.gz: "
                 "unexpected end of data",
    "garbage": "Validation Error: Archive is not a readable Format v1 tar.gz: "
               "file could not be opened successfully",
    "checksum": "Validation Error: Checksum mismatch for member opt/gowave/.env: "
                "expected 0, got 1",
    "incomplete": "Validation Error: Missing archive member declared in meta.json: "
                  "opt/gowave/.env",
    "no-database": "Validation Error: Archive of type 'panel' is missing its required "
                   "member: opt/gowave/gowave.db",
    "wrong-type": "Validation Error: Backup type mismatch: expected panel, got node",
    # The refusal NEG-12 turns on: the archive passed every container check and
    # the product's own staged-copy check rejects the database it carries.
    "sqlite": "Pre-restore check failed: staged database integrity check returned: "
              "error: database disk image is malformed",
    "node-truncated": "Validation Error: Archive is not a readable Format v1 tar.gz: "
                      "unexpected end of data",
}


def _write_format_archive(path, type_name, members):
    """A real Format v1 archive: a manifest plus the members it declares."""
    entries = [{"path": rel, "sha256": hashlib.sha256(content).hexdigest()}
               for rel, content in members]
    with tarfile.open(path, "w:gz") as tar:
        blob = json.dumps({
            "format_version": 1,
            "backup_type": type_name,
            "files": entries,
        }).encode()
        info = tarfile.TarInfo("meta.json")
        info.size = len(blob)
        tar.addfile(info, io.BytesIO(blob))
        for rel, content in members:
            info = tarfile.TarInfo(f"files/{rel}")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    os.chmod(path, 0o600)
    return path


class _RejectPodman:
    """The product's archive verbs, with a configurable refusal per variant."""

    def __init__(self, store, node_store, state=None, node_state=None,
                 verify_returncode=0,
                 verify_stdout="15-point preflight archive validation PASSED.\n",
                 restore_returncode=None, restore_output=None, mutate_state=None,
                 node_digest_after=None):
        self.store = Path(store)
        self.node_store = Path(node_store)
        self.state = dict(state or {"unit": "active", "nginx": "active",
                                    "env": "a" * 64, "db": "b" * 64, "snapshots": "0"})
        self.node_state = dict(node_state or {"digest": "c" * 64, "sentinel": "0",
                                              "active": "active"})
        self.verify_returncode = verify_returncode
        self.verify_stdout = verify_stdout
        self.restore_returncode = restore_returncode or {}
        self.restore_output = restore_output or {}
        self.mutate_state = set(mutate_state or ())
        self.node_digest_after = node_digest_after
        self.scripts = []

    def arch(self, type_name):
        return (f"{topology.BACKUP_STORE}/{_REJECT_PANEL_ARCHIVE}"
                if type_name == "panel" else
                f"{topology.BACKUP_STORE}/{_REJECT_NODE_ARCHIVE}")

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        self.scripts.append((container, script))
        if "gowave-auto.sh backup" in script:
            type_name = "panel" if "--type panel" in script else "node"
            label = "Panel" if type_name == "panel" else "Node"
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                f"{label} backup created successfully: {self.arch(type_name)} "
                "(mode 0600).\n", "")
        if "gowave-backup.sh verify" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], self.verify_returncode,
                self.verify_stdout if self.verify_returncode == 0 else "",
                "" if self.verify_returncode == 0 else "Validation Error: refused\n")
        if "gowave-auto.sh restore" in script:
            archive = script.split(" restore ", 1)[1].split()[0].strip("'\"")
            name = Path(archive).name
            returncode = self.restore_returncode.get(name, 1)
            if name in self.mutate_state:
                self.state["db"] = "d" * 64
            if self.node_digest_after and "--type node" in script:
                self.node_state["digest"] = self.node_digest_after
            if name in self.restore_output:
                return subprocess.CompletedProcess(
                    ["bash", "-lc"], returncode, self.restore_output[name], "")
            if returncode == 0:
                return subprocess.CompletedProcess(
                    ["bash", "-lc"], 0,
                    "Restore completed and verified successfully.\n", "")
            variant = name[len("rejected-"):-len(".tar.gz")]
            return subprocess.CompletedProcess(
                ["bash", "-lc"], returncode, "", _REJECT_MESSAGES.get(variant, "") + "\n")
        if "snapshots=" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                " ".join(f"{key}={value}" for key, value in self.state.items()) + "\n", "")
        if "sentinel=" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                " ".join(f"{key}={value}" for key, value in self.node_state.items()) + "\n", "")
        raise AssertionError(f"unexpected script in {container}: {script[:120]}")


class TestBackupRejectCase(unittest.TestCase):
    """MN-BACKUP-BAD: a restore refuses what it cannot honour, and touches nothing."""

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.base = base
        self.store = base / "volume-panel"
        self.node_store = base / "volume-node"
        self.store.mkdir()
        self.node_store.mkdir()
        os.chmod(self.store, 0o700)
        os.chmod(self.node_store, 0o700)
        self.panel = _write_format_archive(
            self.store / _REJECT_PANEL_ARCHIVE, "panel", (
                ("opt/gowave/gowave.db", b"SQLite format 3\x00" + b"\x00" * 512),
                ("opt/gowave/.env", b"APP_SECRET=original\n"),
                ("var/lib/gowave-auto-nginx/state.json", b'{"version": 1}\n'),
            ))
        self.node = _write_format_archive(
            self.node_store / _REJECT_NODE_ARCHIVE, "node", (
                ("opt/gowave-node/.env", b"SECRET_KEY=original\nNODE_PORT=2096\n"),
            ))
        self.volumes = {
            "panel": {"name": "backups-panel-deadbeef", "mountpoint": str(self.store)},
            "node": {"name": "backups-node-deadbeef", "mountpoint": str(self.node_store)},
        }

    def run_case(self, **kwargs):
        podman = _RejectPodman(self.store, self.node_store, **kwargs)
        evidence = multi_node.case_backup_rejected(
            _VolumeProduct(podman, _VolumeHost(self.volumes)))
        return evidence, podman

    def test_it_refuses_every_variant_and_leaves_the_panel_untouched(self):
        evidence, _ = self.run_case()
        refused = {entry["variant"]: entry for entry in evidence["refused"]}
        self.assertEqual(sorted(refused), sorted(name for name, _ in multi_node.REJECT_VARIANTS))
        for name, entry in refused.items():
            self.assertNotEqual(entry["returncode"], 0)
            # Every variant but the database one is refused by the archive
            # validator; that one reaches the product's own integrity check.
            self.assertRegex(entry["message"], "Validation Error:|Pre-restore check failed:")
            self.assertEqual(entry["state"]["db"], "b" * 64)
        self.assertIn("required member: opt/gowave/gowave.db", refused["no-database"]["message"])
        self.assertIn("Checksum mismatch", refused["checksum"]["message"])
        self.assertIn("database integrity check", refused["sqlite"]["message"])
        self.assertEqual(evidence["panel_state"]["snapshots"], "0")
        self.assertEqual(evidence["node_refused"]["returncode"], 1)
        self.assertEqual(evidence["control"]["panel"],
                         f"{topology.BACKUP_STORE}/{_REJECT_PANEL_ARCHIVE}")

    def test_each_variant_breaks_exactly_one_promise_of_the_format(self):
        self.run_case()
        original = self.panel.read_bytes()

        truncated = (self.store / "rejected-truncated.tar.gz").read_bytes()
        self.assertLess(len(truncated), len(original))
        self.assertEqual((self.store / "rejected-garbage.tar.gz").read_bytes(),
                         b"not a Format v1 archive\n")
        self.assertEqual(
            (self.store / "rejected-wrong-type.tar.gz").read_bytes(),
            self.node.read_bytes())

        with tarfile.open(self.store / "rejected-checksum.tar.gz", "r:gz") as tar:
            manifest = json.loads(tar.extractfile("meta.json").read())
            self.assertEqual(tar.extractfile("files/opt/gowave/.env").read(),
                             b"APP_SECRET=replaced-by-the-case\n")
            self.assertIn("opt/gowave/.env", [entry["path"] for entry in manifest["files"]])
            self.assertNotEqual(
                next(entry["sha256"] for entry in manifest["files"]
                     if entry["path"] == "opt/gowave/.env"),
                hashlib.sha256(b"APP_SECRET=replaced-by-the-case\n").hexdigest())

        with tarfile.open(self.store / "rejected-incomplete.tar.gz", "r:gz") as tar:
            names = tar.getnames()
            manifest = json.loads(tar.extractfile("meta.json").read())
        self.assertNotIn("files/opt/gowave/.env", names)
        self.assertIn("opt/gowave/.env", [entry["path"] for entry in manifest["files"]])

        with tarfile.open(self.store / "rejected-no-database.tar.gz", "r:gz") as tar:
            names = tar.getnames()
            manifest = json.loads(tar.extractfile("meta.json").read())
        self.assertNotIn("files/opt/gowave/gowave.db", names)
        self.assertNotIn("opt/gowave/gowave.db", [entry["path"] for entry in manifest["files"]])

    def test_the_database_variant_passes_every_container_check(self):
        """The corruption has to be in the bytes, not in the archive around them."""
        self.run_case()
        with tarfile.open(self.store / "rejected-sqlite.tar.gz", "r:gz") as tar:
            names = tar.getnames()
            manifest = json.loads(tar.extractfile("meta.json").read())
            carried = tar.extractfile(multi_node.REJECT_DATABASE_MEMBER).read()
        with tarfile.open(self.panel, "r:gz") as tar:
            original = tar.extractfile(multi_node.REJECT_DATABASE_MEMBER).read()
        self.assertIn(multi_node.REJECT_DATABASE_MEMBER, names)
        self.assertIn("meta.json", names)
        self.assertLess(len(carried), len(original))
        # Still a SQLite file by its own header, so the product reads it as a
        # database and refuses it as a malformed one rather than as not-a-database.
        self.assertTrue(carried.startswith(b"SQLite format 3\x00"))
        declared = next(entry["sha256"] for entry in manifest["files"]
                        if entry["path"] == multi_node.REJECT_DATABASE_PATH)
        self.assertEqual(declared, hashlib.sha256(carried).hexdigest())

    def test_an_archive_the_product_applies_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(restore_returncode={"rejected-incomplete.tar.gz": 0})
        self.assertIn("was not refused", str(caught.exception))

    def test_a_rejection_that_still_reports_success_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(restore_output={
                "rejected-garbage.tar.gz":
                    "Validation Error: Archive is not a readable Format v1 tar.gz: x\n"
                    "Restore completed and verified successfully.\n",
            })
        self.assertIn("still reported success", str(caught.exception))

    def test_a_rejection_for_another_reason_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(restore_output={"rejected-checksum.tar.gz": "boom\n"})
        self.assertIn("refused for another reason", str(caught.exception))

    def test_a_traceback_instead_of_a_rejection_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(restore_output={
                "rejected-truncated.tar.gz":
                    "Traceback (most recent call last):\n"
                    "Validation Error: Archive is not a readable Format v1 tar.gz: x\n",
            })
        self.assertIn("crashed the validator", str(caught.exception))

    def test_a_refusal_that_changes_the_panel_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(mutate_state={"rejected-checksum.tar.gz"})
        self.assertIn("changed the Panel", str(caught.exception))

    def test_an_archive_the_product_refuses_before_the_case_corrupts_it_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(verify_returncode=1)
        self.assertIn("would prove nothing", str(caught.exception))

    def test_a_panel_that_is_not_running_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(state={"unit": "inactive", "nginx": "active", "env": "a" * 64,
                                 "db": "b" * 64, "snapshots": "0"})
        self.assertIn("a service that stays up afterwards would prove nothing",
                      str(caught.exception))

    def test_a_node_that_stops_answering_after_a_refusal_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(node_digest_after="e" * 64)
        self.assertIn("after a refused Node restore", str(caught.exception))

    def test_the_case_runs_between_the_volume_proof_and_the_restore(self):
        with tempfile.TemporaryDirectory() as directory:
            suite = multi_node.cases(_StubPodman(Path(directory)))
        ids = [case.id for case in suite]
        case = suite[ids.index(multi_node.REJECT_CASE_ID)]
        self.assertEqual(case.topology, "multi-node")
        self.assertEqual(case.timeout_seconds, multi_node.REJECT_CASE_TIMEOUT_SECONDS)
        self.assertLess(ids.index(multi_node.BACKUP_VOLUME_CASE_ID),
                        ids.index(multi_node.REJECT_CASE_ID))
        self.assertLess(ids.index(multi_node.REJECT_CASE_ID),
                        ids.index(multi_node.RESTORE_CASE_ID))


_DUPLICATE_STATE = {
    "state_digest": "1" * 64,
    "journal_digest": "2" * 64,
    "journal_state": "NODE_ADD_COMMITTED",
    "journal_node_name": topology.NODE_NODE_NAME,
    "state_nodes": ["local-node", topology.NODE_NODE_NAME],
    "state_addresses": ["10.0.0.1", "10.0.0.2"],
}

_DUPLICATE_SURFACE = {
    "nodes": {
        "count": 2,
        "connected_count": 2,
        "inbound_count": 6,
        "inbound_digest": "d" * 64,
        "names": ["local-node", topology.NODE_NODE_NAME],
        "endpoints": ["10.0.0.1:3002", "10.0.0.2:3002"],
        "connected": {"local-node": True, topology.NODE_NODE_NAME: True},
    },
    "profiles": {"count": 2, "inbound_digest": "e" * 64},
    "squads": {"count": 1, "mvp_inbound_digest": "f" * 64},
    "hosts": {"count": 7, "inbound_digest": "a" * 64, "fingerprints": ["chrome"]},
    "tokens": {"count": 1},
}


class _DuplicatePodman:
    """The Panel's registration record, its known_hosts and the operator's second `node add`."""

    def __init__(self, record=None, returncode=1,
                 output=f"{multi_node.DUPLICATE_ADD_REFUSAL} {topology.NODE_NODE_NAME} "
                        f"for the node at 10.0.0.2; choose another name or remove that "
                        f"entry first.\n",
                 mutate=None, on_attempt=None):
        self.record = dict(record or _DUPLICATE_STATE)
        self.returncode = returncode
        self.output = output
        self.mutate = mutate
        self.on_attempt = on_attempt
        self.attempts = []
        self.known_hosts = "10.0.0.2 ssh-ed25519 AAAArecorded\n"

    def exec(self, container, argv, check=True, input_text=None, timeout=120):
        if argv[:2] == ["cat", "/root/.ssh/known_hosts"]:
            return subprocess.CompletedProcess(argv, 0, self.known_hosts, "")
        if argv[:2] == ["bash", "-c"] and "/root/.ssh/known_hosts" in argv[2]:
            self.known_hosts = input_text
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(f"unexpected command in {container}: {argv}")

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        if "state_digest" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0, json.dumps(self.record), "")
        if "gowave-auto.sh node add" in script:
            self.attempts.append((container, script))
            if self.mutate == "state":
                self.record["state_digest"] = "9" * 64
            elif self.mutate == "journal":
                self.record["journal_digest"] = "9" * 64
            if self.on_attempt is not None:
                self.on_attempt()
            return subprocess.CompletedProcess(
                ["bash", "-lc"], self.returncode, self.output, "")
        raise AssertionError(f"unexpected script in {container}: {script[:120]}")


class _DuplicatePlan:
    node_ip = "10.0.0.2"
    second_node_ip = "10.0.0.9"


class _DuplicateHost:
    target_name = "aio-panel"
    plan = _DuplicatePlan()

    def __init__(self):
        self.pinned = []

    def node_add_script(self, name=None, address=None):
        name = name or topology.NODE_NODE_NAME
        address = address or self.plan.node_ip
        return (
            f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node add "
            f"'{name}' '{address}' "
            "'node.testbed.internal' 'reality.testbed.internal'"
        )

    def pin_node_address(self, address):
        entry = f"{address} ssh-ed25519 AAAApinned"
        self.pinned.append(entry)
        return entry


class _DuplicateProduct:
    def __init__(self, podman, surface):
        self.podman = podman
        self.surface = surface
        self.host = _DuplicateHost()

    def require_node(self):
        return self.host

    def panel_surface(self, case_id):
        return {"surface": self.surface}


class TestDuplicateAddCase(unittest.TestCase):
    """MN-DUP-ADD: the second registration is refused before anything is mutated."""

    def setUp(self):
        self.surface = copy.deepcopy(_DUPLICATE_SURFACE)

    def run_case(self, record=None, **kwargs):
        podman = _DuplicatePodman(
            record=dict(record or copy.deepcopy(_DUPLICATE_STATE)), **kwargs)
        return multi_node.case_duplicate_add(_DuplicateProduct(podman, self.surface)), podman

    def test_it_refuses_the_operator_command_and_reads_both_sides(self):
        evidence, podman = self.run_case()
        self.assertEqual(len(podman.attempts), 1)
        container, script = podman.attempts[0]
        self.assertEqual(container, _DuplicateHost.target_name)
        self.assertIn("gowave-auto.sh node add", script)
        self.assertIn(topology.NODE_NODE_NAME, script)
        self.assertEqual(evidence["refusal"], multi_node.DUPLICATE_ADD_REFUSAL)
        self.assertEqual(evidence["journal_state"], "NODE_ADD_COMMITTED")
        self.assertTrue(evidence["state_unchanged"])
        self.assertTrue(evidence["journal_unchanged"])
        self.assertTrue(evidence["inventory_unchanged"])

    def test_the_attempt_claims_the_name_at_a_second_address(self):
        # The same name at the same address is the retry of a known identity,
        # which the product accepts on purpose; only another address makes it a
        # duplicate.
        evidence, podman = self.run_case()
        _container, script = podman.attempts[0]
        self.assertIn(f"'{_DuplicatePlan.second_node_ip}'", script)
        self.assertNotIn(f"'{_DuplicatePlan.node_ip}'", script)
        self.assertEqual(evidence["second_address"], _DuplicatePlan.second_node_ip)
        self.assertEqual(evidence["recorded_address"], _DuplicatePlan.node_ip)

    def test_the_second_address_is_pinned_and_the_pin_taken_out_again(self):
        evidence, podman = self.run_case()
        self.assertIn(_DuplicatePlan.second_node_ip, evidence["address_pinned"])
        self.assertEqual(podman.known_hosts, "10.0.0.2 ssh-ed25519 AAAArecorded\n")
        self.assertTrue(evidence["known_hosts_restored"])

    def test_a_refusal_that_does_not_name_the_recorded_address_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(output=f"{multi_node.DUPLICATE_ADD_REFUSAL} "
                                 f"{topology.NODE_NODE_NAME} for the node at 10.0.0.9\n")
        self.assertIn("does not name the address the record holds", str(caught.exception))

    def test_the_record_probe_reads_the_product_own_files(self):
        script = multi_node.duplicate_add_state_command()
        self.assertIn(multi_node.NODE_ADD_STATE, script)
        self.assertIn(multi_node.NODE_ADD_JOURNAL, script)
        for field in ("state_digest", "journal_digest", "journal_state", "state_nodes"):
            self.assertIn(field, script)

    def test_the_inventory_leaves_out_the_connection_flag(self):
        inventory = multi_node.panel_inventory(_DUPLICATE_SURFACE)
        self.assertEqual(inventory["node_count"], 2)
        self.assertNotIn("connected", inventory)
        self.assertNotIn("connected_count", inventory)
        flapped = copy.deepcopy(_DUPLICATE_SURFACE)
        flapped["nodes"]["connected"][topology.NODE_NODE_NAME] = False
        flapped["nodes"]["connected_count"] = 1
        self.assertEqual(multi_node.panel_inventory(flapped), inventory)

    def test_a_duplicate_that_is_accepted_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(returncode=0, output="Node 'node-1' successfully added and deployed.\n")
        self.assertIn("exited 0", str(caught.exception))

    def test_a_refusal_without_the_existing_name_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(output="Error: could not resolve the Panel address.\n")
        self.assertIn("without naming the existing record", str(caught.exception))

    def test_a_traceback_instead_of_the_refusal_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(output=f"{multi_node.DUPLICATE_ADD_REFUSAL}: "
                                 f"{topology.NODE_NODE_NAME} for the node at 10.0.0.2\n"
                                 "Traceback (most recent call last):\n"
                                 "KeyError: 'nodes'\n")
        self.assertIn("crashed instead of being refused", str(caught.exception))

    def test_a_refusal_that_rewrites_state_json_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(mutate="state")
        self.assertIn("rewrote state.json", str(caught.exception))

    def test_a_refusal_that_rewrites_the_journal_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(mutate="journal")
        self.assertIn("rewrote the recovery journal", str(caught.exception))

    def test_a_refusal_that_creates_a_panel_record_fails_the_case(self):
        def add_a_node():
            self.surface["nodes"]["count"] = 3

        with self.assertRaises(AssertionError) as caught:
            self.run_case(on_attempt=add_a_node)
        self.assertIn("changed the Panel inventory", str(caught.exception))

    def test_a_pair_without_a_committed_journal_fails_the_case(self):
        record = dict(_DUPLICATE_STATE, journal_state="NODE_ADD_VERIFYING")
        with self.assertRaises(AssertionError) as caught:
            self.run_case(record=record)
        self.assertIn("no completed registration", str(caught.exception))

    def test_a_journal_naming_another_node_fails_the_case(self):
        record = dict(_DUPLICATE_STATE, journal_node_name="node-9")
        with self.assertRaises(AssertionError) as caught:
            self.run_case(record=record)
        self.assertIn("instead of", str(caught.exception))

    def test_a_state_file_without_the_node_fails_the_case(self):
        record = dict(_DUPLICATE_STATE, state_nodes=["local-node"])
        with self.assertRaises(AssertionError) as caught:
            self.run_case(record=record)
        self.assertIn("refused for the wrong reason", str(caught.exception))

    def test_the_case_runs_after_the_observer_and_before_the_locks(self):
        with tempfile.TemporaryDirectory() as directory:
            suite = multi_node.cases(_StubPodman(Path(directory)))
        ids = [case.id for case in suite]
        case = suite[ids.index(multi_node.DUPLICATE_ADD_CASE_ID)]
        self.assertEqual(case.topology, "multi-node")
        self.assertEqual(case.timeout_seconds, multi_node.DUPLICATE_ADD_CASE_TIMEOUT_SECONDS)
        self.assertLess(ids.index(multi_node.ARGV_OBSERVER_CASE_ID),
                        ids.index(multi_node.DUPLICATE_ADD_CASE_ID))
        self.assertLess(ids.index(multi_node.DUPLICATE_ADD_CASE_ID),
                        ids.index(lock_cases.LOCK_CASE_ID))


_RESTORE_REPRESENTATIONS = ("base64", "xray-json", "mihomo", "clash", "singbox")
_RESTORE_SUFFIXES = {
    "": "base64",
    "/v2ray-json": "xray-json",
    "/mihomo": "mihomo",
    "/clash": "clash",
    "/singbox": "singbox",
}


class _RestorePanelStub:
    """A Panel with a client list, a representation per client, and a delete verb.

    The served body is a function of the client row, so handing the same row back
    is what makes the bytes reappear — which is exactly what the restore has to
    reproduce, and what a rotated row must fail to reproduce.
    """

    def __init__(self):
        self.users = {}
        self.next_id = 100
        self.salt = "captured"
        self.password = "restore-password-do-not-print"
        self.token = "restore-token-do-not-print"

    def add(self, user_id=7, username="podman-e2e-restore-aaaa",
            short_uuid="11111111-2222-3333-4444-555555555555"):
        self.users[str(user_id)] = {
            "id": user_id, "username": username, "shortUuid": short_uuid,
            "status": "ACTIVE",
        }
        return self.users[str(user_id)]

    def by_short_uuid(self, short_uuid):
        return next((user for user in self.users.values()
                     if user["shortUuid"] == short_uuid), None)

    def body(self, name, user):
        return f"{name} {user['shortUuid']} {user['username']} {self.salt}".encode()


class TestRestoreScope(unittest.TestCase):
    """The probe's restore steps, driven through the HTTP the Panel really serves."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.payloads = Path(self.tmp.name) / "payloads"
        self.payloads.mkdir(mode=0o700)
        self.stub = _RestorePanelStub()
        self.credentials = Path(self.tmp.name) / "credentials"
        self.credentials.write_text(
            f"ADMIN_USERNAME=admin\nADMIN_PASSWORD={self.stub.password}\n", encoding="utf-8"
        )
        self.credentials.chmod(0o600)
        self.server = self._serve()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def _serve(self):
        stub = self.stub

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _authorised(self):
                return self.headers.get("Authorization") == f"Bearer {stub.token}"

            def _send(self, status, body=None, raw=None,
                      content_type="application/json; charset=utf-8"):
                self.send_response(status)
                payload_bytes = raw if raw is not None else (
                    json.dumps(body).encode() if body is not None else b"")
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload_bytes)))
                self.end_headers()
                self.wfile.write(payload_bytes)

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                # The subscription routes are what a client dials, so the Panel
                # serves them without a bearer token.
                if path.startswith("/api/sub/"):
                    remainder = path[len("/api/sub/"):]
                    short_uuid, _, suffix = remainder.partition("/")
                    name = _RESTORE_SUFFIXES.get(f"/{suffix}" if suffix else "")
                    user = stub.by_short_uuid(short_uuid)
                    if name is None or user is None:
                        return self._send(404, {"message": "Subscription not found"})
                    return self._send(200, raw=stub.body(name, user),
                                      content_type="text/plain; charset=utf-8")
                if not self._authorised():
                    return self._send(401, {"error": "Unauthorized"})
                if path == "/api/users":
                    users = list(stub.users.values())
                    return self._send(200, {"response": {"users": users,
                                                         "total": len(users)}})
                if path.startswith("/api/users/"):
                    user = stub.users.get(path.rsplit("/", 1)[-1])
                    if user is None:
                        return self._send(404, {"message": "User not found"})
                    return self._send(200, {"response": user})
                if path == "/api/internal-squads":
                    return self._send(200, {"response": {"internalSquads": [
                        {"uuid": "squad-uuid", "name": "Default MVP Squad"},
                    ]}})
                return self._send(404, {"message": "not found"})

            def do_POST(self):
                if self.path == "/api/auth/login":
                    body = json.loads(self.rfile.read(
                        int(self.headers.get("Content-Length") or 0)) or b"{}")
                    if body.get("password") != stub.password:
                        return self._send(401, {"error": "Unauthorized"})
                    return self._send(200, {"response": {"accessToken": stub.token}})
                if self.path == "/api/users" and self._authorised():
                    body = json.loads(self.rfile.read(
                        int(self.headers.get("Content-Length") or 0)) or b"{}")
                    stub.next_id += 1
                    user = stub.add(
                        user_id=stub.next_id,
                        username=str(body.get("username") or "unnamed"),
                        short_uuid=f"{stub.next_id:08d}-0000-4000-8000-000000000000",
                    )
                    return self._send(201, {"response": user})
                return self._send(404, {"message": "not found"})

            def do_DELETE(self):
                if not self._authorised():
                    return self._send(401, {"error": "Unauthorized"})
                path = self.path.split("?", 1)[0]
                user = stub.users.pop(path.rsplit("/", 1)[-1], None)
                if user is None:
                    return self._send(404, {"message": "User not found"})
                return self._send(204)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server

    def _run(self, step, *extra):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = panel_surface.main([
                "--scope", "restore",
                "--step", step,
                "--panel-url", f"http://127.0.0.1:{self.port}",
                "--credentials", str(self.credentials),
                "--payload-dir", str(self.payloads),
                *extra,
            ])
        self.assertEqual(code, 0)
        output = stdout.getvalue()
        self.assertNotIn(self.stub.password, output)
        self.assertNotIn(self.stub.token, output)
        return json.loads(output)["restore"]

    def _state(self):
        return self.payloads / "backup-restore" / "state.json"

    def test_capture_records_the_inventory_and_every_served_representation(self):
        facts = self._run("capture")

        self.assertEqual(facts["users_in_archive"], 1)
        self.assertEqual(facts["create_status"], 201)
        self.assertGreater(facts["created_short_uuid_length"], 0)
        self.assertIs(facts["readback_username_matches"], True)
        self.assertEqual(sorted(facts["representations"]), sorted(_RESTORE_REPRESENTATIONS))
        self.assertTrue(all(entry["status"] == 200
                            for entry in facts["representations"].values()))

        state = json.loads(self._state().read_text(encoding="utf-8"))
        self.assertEqual(os.stat(self._state()).st_mode & 0o777, 0o600)
        self.assertTrue(state["username"].startswith("podman-e2e-restore-"))
        self.assertEqual(state["users_in_archive"], 1)
        self.assertEqual(sorted(state["representations"]), sorted(_RESTORE_REPRESENTATIONS))
        self.assertTrue(all(len(entry["sha256"]) == 64
                            for entry in state["representations"].values()))
        for name in _RESTORE_REPRESENTATIONS:
            payload = self.payloads / "backup-restore" / f"{name}.payload"
            self.assertTrue(payload.is_file(), name)
            self.assertEqual(os.stat(payload).st_mode & 0o777, 0o600, name)

    def test_mutate_deletes_the_captured_client_and_its_route(self):
        self._run("capture")
        facts = self._run("mutate")

        self.assertEqual(facts["delete_status"], 204)
        self.assertEqual(facts["after_delete_readback_status"], 404)
        self.assertIs(facts["user_present_after_delete"], False)
        self.assertEqual(facts["users_after_delete"], 0)
        self.assertNotEqual(facts["subscription_after_delete_status"], 200)

    def test_verify_accepts_only_the_client_and_the_bytes_the_archive_brought_back(self):
        captured = self._run("capture")
        self._run("mutate")
        state = json.loads(self._state().read_text(encoding="utf-8"))
        self.stub.add(user_id=state["user_id"], username=state["username"],
                      short_uuid=state["short_uuid"])

        facts = self._run("verify")

        self.assertEqual(facts["readback_status"], 200)
        self.assertIs(facts["username_restored"], True)
        self.assertIs(facts["short_uuid_restored"], True)
        self.assertIs(facts["inventory_restored"], True)
        self.assertEqual(facts["users_restored"], captured["users_in_archive"])
        self.assertEqual(sorted(facts["representations_identical"]),
                         sorted(_RESTORE_REPRESENTATIONS))
        self.assertTrue(all(facts["representations_identical"].values()))

    def test_verify_reports_a_client_that_did_not_come_back(self):
        self._run("capture")
        self._run("mutate")

        facts = self._run("verify")

        self.assertEqual(facts["readback_status"], 404)
        self.assertIs(facts["username_restored"], False)
        self.assertIs(facts["short_uuid_restored"], False)
        self.assertIs(facts["inventory_restored"], False)
        self.assertFalse(any(facts["representations_identical"].values()))

    def test_verify_reports_a_client_served_different_bytes(self):
        self._run("capture")
        self._run("mutate")
        state = json.loads(self._state().read_text(encoding="utf-8"))
        self.stub.add(user_id=state["user_id"], username=state["username"],
                      short_uuid=state["short_uuid"])
        self.stub.salt = "restored-from-another-archive"

        facts = self._run("verify")

        self.assertEqual(facts["readback_status"], 200)
        self.assertIs(facts["username_restored"], True)
        self.assertEqual(sorted(facts["representations_identical"]),
                         sorted(_RESTORE_REPRESENTATIONS))
        self.assertFalse(any(facts["representations_identical"].values()))

    def test_a_step_without_the_capture_state_names_the_step_to_run_first(self):
        with self.assertRaises(SystemExit) as caught:
            self._run("mutate")
        self.assertIn("--step capture", str(caught.exception))

    def test_the_scope_refuses_to_run_without_a_payload_directory(self):
        with self.assertRaises(SystemExit) as caught:
            panel_surface.main([
                "--scope", "restore", "--step", "capture",
                "--panel-url", f"http://127.0.0.1:{self.port}",
                "--credentials", str(self.credentials),
            ])
        self.assertIn("needs --payload-dir", str(caught.exception))

    def test_a_state_file_without_a_client_id_is_refused(self):
        self._run("capture")
        self._state().write_text(json.dumps({"username": "orphan"}), encoding="utf-8")
        with self.assertRaises(SystemExit) as caught:
            panel_surface.read_state(self._state(), "capture")
        self.assertIn("holds no client id", str(caught.exception))


_RESTORE_PANEL_ARCHIVE = "/var/backups/gowave/gowave-backup-panel-1763078500.tar.gz"
_RESTORE_NODE_ARCHIVE = "/var/backups/gowave/gowave-backup-node-1763078501.tar.gz"


def _restore_served(status=200, served=48):
    return {name: {"status": status, "bytes": served} for name in _RESTORE_REPRESENTATIONS}


def _restore_capture_facts(**overrides):
    facts = {
        "users_in_archive": 3,
        "create_status": 201,
        "created_short_uuid_length": 36,
        "readback_status": 200,
        "readback_username_matches": True,
        "representations": _restore_served(),
    }
    facts.update(overrides)
    return facts


def _restore_mutate_facts(**overrides):
    facts = {
        "delete_status": 204,
        "after_delete_readback_status": 404,
        "users_after_delete": 3,
        "user_present_after_delete": False,
        "subscription_after_delete_status": 404,
    }
    facts.update(overrides)
    return facts


def _restore_verify_facts(**overrides):
    facts = {
        "readback_status": 200,
        "username_restored": True,
        "short_uuid_restored": True,
        "users_restored": 4,
        "user_present_after_restore": True,
        "inventory_restored": True,
        "representations": _restore_served(),
        "representations_identical": {name: True for name in _RESTORE_REPRESENTATIONS},
    }
    facts.update(overrides)
    return facts


class _RestorePodman:
    """Both roles' backups and restores, the Panel steps, and a Node environment.

    The Node's environment file is modelled rather than scripted: the marker
    append changes its digest, and a successful node restore puts the captured
    bytes back, so a case that never restarted the Node cannot pass.
    """

    ENV_DIGEST = "a" * 64
    MARKED_DIGEST = "e" * 64
    SUCCESS = "Restore completed and verified successfully.\n"

    def __init__(self, capture=None, mutate=None, verify=None,
                 backup_returncode=None, restore_returncode=None, restore_stdout=None,
                 silent_archives=False, marker_returncode=0, marker_changes=True,
                 env_digest_restored=True, env_marker_cleared=True, unit="active"):
        self.capture = _restore_capture_facts() if capture is None else capture
        self.mutate = _restore_mutate_facts() if mutate is None else mutate
        self.verify = _restore_verify_facts() if verify is None else verify
        self.backup_returncode = backup_returncode or {}
        self.restore_returncode = restore_returncode or {}
        self.restore_stdout = restore_stdout or {}
        self.silent_archives = silent_archives
        self.marker_returncode = marker_returncode
        self.marker_changes = marker_changes
        self.env_digest_restored = env_digest_restored
        self.env_marker_cleared = env_marker_cleared
        self.unit = unit
        self.scripts = []
        self.env_digest = self.ENV_DIGEST
        self.env_sentinel = "0"
        self.captured_digest = self.ENV_DIGEST

    @staticmethod
    def archive_path(type_name):
        return _RESTORE_PANEL_ARCHIVE if type_name == "panel" else _RESTORE_NODE_ARCHIVE

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        self.scripts.append((container, script))
        if "--scope restore" in script:
            step = next(name for name in ("capture", "mutate", "verify")
                        if f"--step {name}" in script)
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                json.dumps({"restore": getattr(self, step)}) + "\n", "")
        if f"sha256sum {multi_node.RESTORE_NODE_ENV}" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                f"digest={self.env_digest} sentinel={self.env_sentinel} active={self.unit}\n", "")
        if ">> " in script and multi_node.RESTORE_SENTINEL_KEY in script:
            if self.marker_returncode == 0 and self.marker_changes:
                self.env_sentinel = "1"
                self.env_digest = self.MARKED_DIGEST
            return subprocess.CompletedProcess(
                ["bash", "-lc"], self.marker_returncode, "",
                "" if self.marker_returncode == 0 else "ERROR: read-only file system\n")
        if "gowave-auto.sh backup" in script:
            type_name = "panel" if "--type panel" in script else "node"
            rc = self.backup_returncode.get(type_name, 0)
            label = "Panel" if type_name == "panel" else "Node"
            stdout = "" if rc != 0 or self.silent_archives else (
                f"{label} backup created successfully: {self.archive_path(type_name)} "
                "(mode 0600).\n")
            return subprocess.CompletedProcess(
                ["bash", "-lc"], rc, stdout,
                "" if rc == 0 else f"ERROR: {label} backup root is missing\n")
        if "gowave-auto.sh restore" in script:
            type_name = "panel" if "--type panel" in script else "node"
            rc = self.restore_returncode.get(type_name, 0)
            if rc == 0 and type_name == "node":
                self.env_digest = (self.captured_digest if self.env_digest_restored
                                   else self.MARKED_DIGEST)
                self.env_sentinel = "0" if self.env_marker_cleared else "1"
            stdout = self.restore_stdout.get(type_name, self.SUCCESS)
            return subprocess.CompletedProcess(
                ["bash", "-lc"], rc,
                stdout if rc == 0 else "",
                "" if rc == 0 else "ERROR: archive validation failed\n")
        raise AssertionError(f"unexpected script in {container}: {script}")


class _RestorePanel:
    def __init__(self, delivered=None):
        self.delivered = delivered or {"base64": 1, "xray-json": 2}
        self.tunnel_calls = []
        self.payload_calls = []

    def subscription_payloads(self, case_id):
        self.payload_calls.append(case_id)
        return {"representations": {}}

    def wait_tunnel_ready(self, case_id, payload_dir=None):
        self.tunnel_calls.append((case_id, payload_dir))
        return {"delivered": dict(self.delivered)}


class _RestoreHost:
    target_name = "aio-panel"
    node_name = "node-01"


class _RestoreProduct:
    def __init__(self, podman, host=None, panel=None):
        self.podman = podman
        self.host = host if host is not None else _RestoreHost()
        self.panel = panel if panel is not None else _RestorePanel()
        self.waits = []

    def require_node(self):
        return self.host

    def wait_for_nodes(self, case_id, expected):
        self.waits.append((case_id, expected))
        return {"count": expected, "connected_count": expected}


class TestRestoreCase(unittest.TestCase):
    """MN-RESTORE: the product restores what its own archive captured, on both roles."""

    def run_case(self, **kwargs):
        podman = _RestorePodman(**kwargs)
        product = _RestoreProduct(podman)
        return multi_node.case_backup_restore(product), podman, product

    def refuse(self, **kwargs):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(**kwargs)
        return str(caught.exception)

    def test_it_records_both_roles_and_the_restored_panel_state(self):
        evidence, podman, product = self.run_case()

        panel = evidence["roles"]["panel"]
        self.assertEqual(panel["users_in_archive"], 3)
        self.assertEqual(panel["create_status"], 201)
        self.assertEqual(sorted(panel["representations"]), sorted(_RESTORE_REPRESENTATIONS))
        node = evidence["roles"]["node"]
        self.assertEqual(node["environment_sha256"], _RestorePodman.ENV_DIGEST)
        self.assertIs(node["environment_restored"], True)
        self.assertEqual(node["unit"], "active")
        self.assertEqual(sorted(evidence["restore"]), ["node", "panel"])
        self.assertEqual(evidence["restore"]["panel"]["type"], "panel")
        self.assertEqual(evidence["restore"]["panel"]["archive"], _RESTORE_PANEL_ARCHIVE)
        self.assertEqual(evidence["restore"]["node"]["type"], "node")
        self.assertIn("Restore completed and verified successfully.",
                      evidence["restore"]["node"]["tail"][-1])
        self.assertIs(evidence["panel"]["identity_restored"], True)
        self.assertEqual(evidence["panel"]["users_restored"], 4)
        self.assertTrue(all(evidence["panel"]["representations_identical"].values()))
        self.assertEqual(evidence["nodes"], {"count": 2, "connected_count": 2})
        self.assertEqual(evidence["data_plane"], {"base64": 1, "xray-json": 2})
        self.assertEqual(product.waits, [(multi_node.RESTORE_CASE_ID, 2)])
        self.assertEqual(product.panel.payload_calls, [multi_node.RESTORE_CASE_ID])
        self.assertEqual(product.panel.tunnel_calls, [(multi_node.RESTORE_CASE_ID, None)])
        self.assertEqual(podman.env_sentinel, "0")

    def test_it_captures_before_the_archive_and_verifies_after_the_restore(self):
        _, podman, _ = self.run_case()
        kinds = []
        for _, script in podman.scripts:
            for marker in ("--step capture", "--step mutate", "--step verify",
                           "gowave-auto.sh backup", "gowave-auto.sh restore",
                           ">> ", "sha256sum"):
                if marker in script:
                    kinds.append({
                        "--step capture": "capture", "--step mutate": "mutate",
                        "--step verify": "verify",
                        "gowave-auto.sh backup": "backup",
                        "gowave-auto.sh restore": "restore",
                        ">> ": "mark", "sha256sum": "probe",
                    }[marker])
                    break
        self.assertEqual(kinds, ["capture", "probe", "backup", "backup", "mutate",
                                 "mark", "probe", "restore", "restore", "verify", "probe"])

    def test_each_role_runs_the_archive_and_the_restore_type_it_owns(self):
        _, podman, _ = self.run_case()
        created = [(container, script) for container, script in podman.scripts
                   if "gowave-auto.sh backup" in script]
        self.assertEqual([container for container, _ in created], ["aio-panel", "node-01"])
        self.assertIn("backup --type panel", created[0][1])
        self.assertIn("backup --type node", created[1][1])
        restored = [(container, script) for container, script in podman.scripts
                    if "gowave-auto.sh restore" in script]
        self.assertEqual([container for container, _ in restored], ["aio-panel", "node-01"])
        self.assertIn(f"restore {_RESTORE_PANEL_ARCHIVE} --type panel", restored[0][1])
        self.assertIn(f"restore {_RESTORE_NODE_ARCHIVE} --type node", restored[1][1])

    def test_the_panel_steps_run_where_the_loopback_api_lives(self):
        script = multi_node.restore_step_script("verify")
        self.assertIn(aio.PANEL_SURFACE_SCRIPT, script)
        self.assertIn("--scope restore", script)
        self.assertIn("--step verify", script)
        self.assertIn(f"--payload-dir {topology.PAYLOAD_MOUNT}", script)

    def test_the_node_probe_reports_a_fingerprint_rather_than_the_file(self):
        script = multi_node.node_env_probe_script()
        self.assertIn(f"sha256sum {multi_node.RESTORE_NODE_ENV}", script)
        self.assertIn(f"grep -c '^{multi_node.RESTORE_SENTINEL_KEY}='", script)
        self.assertIn("systemctl is-active gowave-node.service", script)
        self.assertIn("printf 'digest=%s sentinel=%s active=%s", script)
        self.assertNotIn("cat ", script)

    def test_a_capture_that_did_not_create_the_client_fails_the_case(self):
        message = self.refuse(capture=_restore_capture_facts(create_status=400))
        self.assertIn("instead of 201", message)

    def test_a_capture_the_panel_did_not_read_back_fails_the_case(self):
        message = self.refuse(capture=_restore_capture_facts(readback_username_matches=False))
        self.assertIn("did not read back the client", message)

    def test_a_client_served_no_representation_fails_the_case(self):
        message = self.refuse(capture=_restore_capture_facts(
            representations=_restore_served(status=404)))
        self.assertIn("not served every representation", message)

    def test_a_delete_that_was_not_a_success_fails_the_case(self):
        message = self.refuse(mutate=_restore_mutate_facts(delete_status=500))
        self.assertIn("instead of 204", message)

    def test_a_client_the_panel_still_lists_after_the_delete_fails_the_case(self):
        message = self.refuse(mutate=_restore_mutate_facts(user_present_after_delete=True))
        self.assertIn("still lists the client", message)

    def test_a_subscription_that_survives_the_delete_fails_the_case(self):
        message = self.refuse(mutate=_restore_mutate_facts(
            subscription_after_delete_status=200))
        self.assertIn("still answered 200", message)

    def test_a_marker_that_could_not_be_written_fails_the_case(self):
        message = self.refuse(marker_returncode=1)
        self.assertIn("could not mark the Node environment", message)

    def test_a_marker_that_did_not_change_the_environment_fails_the_case(self):
        message = self.refuse(marker_changes=False)
        self.assertIn("did not change after the injected marker", message)

    def test_a_backup_that_failed_fails_the_case_before_anything_is_destroyed(self):
        message = self.refuse(backup_returncode={"panel": 1})
        self.assertIn("backup root is missing", message)

    def test_a_backup_that_named_no_archive_fails_the_case(self):
        message = self.refuse(silent_archives=True)
        self.assertIn("did not name the archive", message)

    def test_a_restore_that_exited_unsuccessfully_fails_the_case(self):
        message = self.refuse(restore_returncode={"node": 1})
        self.assertIn("archive validation failed", message)

    def test_a_restore_that_did_not_report_its_own_success_fails_the_case(self):
        message = self.refuse(restore_stdout={"panel": "Restoring...\n"})
        self.assertIn("did not report its own success", message)

    def test_a_client_that_did_not_come_back_fails_the_case(self):
        message = self.refuse(verify=_restore_verify_facts(readback_status=404))
        self.assertIn("did not come back", message)

    def test_a_restored_client_with_another_identity_fails_the_case(self):
        message = self.refuse(verify=_restore_verify_facts(short_uuid_restored=False))
        self.assertIn("rather than the captured identity", message)

    def test_an_inventory_that_was_not_restored_fails_the_case(self):
        message = self.refuse(verify=_restore_verify_facts(
            inventory_restored=False, users_restored=2))
        self.assertIn("instead of the inventory the archive captured", message)

    def test_bytes_that_differ_after_the_restore_fail_the_case(self):
        message = self.refuse(verify=_restore_verify_facts(
            representations_identical={"base64": True, "xray-json": False,
                                       "mihomo": True, "clash": True, "singbox": True}))
        self.assertIn("not served the bytes it was served before", message)

    def test_a_node_environment_that_was_not_restored_fails_the_case(self):
        message = self.refuse(env_digest_restored=False)
        self.assertIn("did not restore its credentials", message)

    def test_a_node_environment_still_carrying_the_marker_fails_the_case(self):
        message = self.refuse(env_marker_cleared=False)
        self.assertIn("still carries the injected", message)

    def test_a_node_that_is_not_active_after_the_restore_fails_the_case(self):
        message = self.refuse(unit="failed")
        self.assertIn("gowave-node.service is 'failed'", message)

    def test_the_case_is_registered_after_the_backup_it_depends_on(self):
        with tempfile.TemporaryDirectory() as directory:
            suite = multi_node.cases(_StubPodman(Path(directory)))
        ids = [case.id for case in suite]
        case = suite[ids.index(multi_node.RESTORE_CASE_ID)]
        self.assertEqual(case.topology, "multi-node")
        self.assertEqual(case.timeout_seconds, multi_node.RESTORE_CASE_TIMEOUT_SECONDS)
        self.assertLess(ids.index(multi_node.BACKUP_CASE_ID),
                        ids.index(multi_node.RESTORE_CASE_ID))


class TestNodeEnvProbe(unittest.TestCase):
    """The Node fingerprint is one line of key=value facts, and nothing else."""

    def test_it_reads_the_three_fields_the_probe_prints(self):
        facts = multi_node.parse_node_env_probe("digest=abc sentinel=0 active=active\n")
        self.assertEqual(facts, {"digest": "abc", "sentinel": "0", "active": "active"})

    def test_an_empty_or_noisy_report_is_read_field_by_field(self):
        self.assertEqual(multi_node.parse_node_env_probe(""), {})
        facts = multi_node.parse_node_env_probe(
            "warning: something\n\ndigest=abc sentinel=1 active=failed\n")
        self.assertEqual(facts, {"digest": "abc", "sentinel": "1", "active": "failed"})

    def test_a_restored_environment_that_matches_is_accepted(self):
        multi_node.require_node_env(
            "MN-RESTORE", "after the restore",
            {"digest": "a" * 64, "sentinel": "0", "active": "active"}, "a" * 64)

    def test_a_missing_or_different_fingerprint_is_refused(self):
        for facts, message in (
            ({"digest": "", "sentinel": "0", "active": "active"}, "did not restore its credentials"),
            ({"digest": "b" * 64, "sentinel": "0", "active": "active"},
             "did not restore its credentials"),
            ({"digest": "a" * 64, "sentinel": "1", "active": "active"},
             "still carries the injected"),
            ({"digest": "a" * 64, "sentinel": "0", "active": "unknown"},
             "gowave-node.service is 'unknown'"),
        ):
            with self.assertRaises(AssertionError) as caught:
                multi_node.require_node_env("MN-RESTORE", "after the restore", facts, "a" * 64)
            self.assertIn(message, str(caught.exception))


CLIENT_ADDRESS = "198.51.100.7"


class TestPacketWrongHostCase(unittest.TestCase):
    """MN-PKT-03: a correct Node payload judged as the Panel's has to fail.

    Everything the egress half of the live sentence asks for is right in this
    case — a 200, the right SNI, the Node's own address — so the only thing
    that can refuse it is the packet comparison. What this class holds is that
    the comparison is what decides, and that the case does not settle for
    computing FAIL without the harness actually refusing the case.
    """

    def product(self, *, panel_matched=0, node_matched=3, status=200, node_ip=True):
        product = _MatrixProduct()
        self.addCleanup(product.cleanup)
        product.panel.host = product.topology
        product.panel.outcome = topology.InstallOutcome(0, "", "", 1.0, "install")
        inbound = matrix.inbound(product.matrix, "REALITY")
        port = ingress.listener_port(inbound)
        egress = (
            str(product.topology.plan.data_node_ip) if node_ip
            else str(product.topology.plan.data_target_ip)
        )
        product.panel.transfer_facts = lambda *args, **kwargs: {
            "status": status, "source_ip": egress,
        }

        def bracket(request, inbound, node="", window=ingress.CAPTURE_WINDOW_SECONDS, *,
                    intended="", identity_port=ingress.IDENTITY_PORT,
                    probe_script=ingress.PROBE_SCRIPT, identity_engine=""):
            return ingress.Measurement(
                port=port, intended=intended or "panel", client=CLIENT_ADDRESS,
                captures={
                    "panel": {"captured": panel_matched,
                               "sources": {CLIENT_ADDRESS: panel_matched},
                               "stopped_by": "harness", "drops": 0},
                    "node": {"captured": node_matched,
                               "sources": {CLIENT_ADDRESS: node_matched},
                               "stopped_by": "harness", "drops": 0},
                },
                request=request(),
            )

        product.panel.bracket_request = bracket
        return product

    def test_a_node_payload_the_panel_did_not_carry_is_a_fail(self):
        evidence = multi_node.case_packet_wrong_host(self.product())
        self.assertEqual(evidence["verdict"], ingress.FAIL)
        self.assertEqual(evidence["intended_host"], "panel")
        self.assertEqual(evidence["capturing_host"], "node")
        self.assertEqual(evidence["intended_matched"], 0)
        self.assertEqual(evidence["capturing_matched"], 3)
        self.assertEqual(evidence["egress_source_ip"], evidence["egress_expected"])
        self.assertEqual(evidence["node_tuple"], "MN-DP-node-REALITY-xray")

    def test_a_payload_that_also_reached_the_panel_is_not_this_case(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_packet_wrong_host(self.product(panel_matched=2))
        self.assertIn("so the request was not the mislabelled one", str(caught.exception))

    def test_a_broken_transfer_is_refused_before_the_verdict(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_packet_wrong_host(self.product(status=502))
        self.assertIn("would be reporting a broken transfer", str(caught.exception))

    def test_an_egress_from_the_panel_does_not_meet_the_sentence(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_packet_wrong_host(self.product(node_ip=False))
        self.assertIn("the egress half of the sentence is not met", str(caught.exception))

    def test_no_capture_at_all_cannot_stand_in_for_a_wrong_host(self):
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_packet_wrong_host(self.product(node_matched=0))
        self.assertIn("instead of FAIL", str(caught.exception))

    def test_a_fail_that_was_not_raised_is_refused(self):
        """Computing FAIL is not the case: the harness has to stop the case.

        A bracket that returns FAIL while ``ingress.require`` lets it through
        would leave this case green with the misplaced request recorded as a
        pass, which is the one outcome the live sentence forbids.
        """
        with unittest.mock.patch.object(ingress, "require", lambda *args, **kwargs: None):
            with self.assertRaises(AssertionError) as caught:
                multi_node.case_packet_wrong_host(self.product())
        self.assertIn("would have been recorded as a pass", str(caught.exception))

    def test_the_case_is_registered_after_the_matrix_case(self):
        suite = stub_suite(self)
        cases = {case.id: case for case in suite}
        ids = [case.id for case in suite]
        self.assertIn(multi_node.PKT_WRONG_HOST_CASE_ID, cases)
        self.assertEqual(cases[multi_node.PKT_WRONG_HOST_CASE_ID].topology, "multi-node")
        self.assertEqual(
            cases[multi_node.PKT_WRONG_HOST_CASE_ID].timeout_seconds,
            multi_node.PKT_WRONG_HOST_TIMEOUT_SECONDS,
        )
        self.assertLess(ids.index(multi_node.MATRIX_CASE_ID),
                        ids.index(multi_node.PKT_WRONG_HOST_CASE_ID))


class _CompensationContext:
    """The run context the case hands its two attempt logs to."""

    def __init__(self, root):
        self.run_id = "podman-multi-node-test-00000000"
        self.secret_dir = Path(root)
        self.evidence = {}

    def evidence_text(self, name, text):
        self.evidence[name] = text
        return self.secret_dir / name


class _CompensationHost:
    """The Node the case addresses, with the fixture zone it steers."""

    def __init__(self, root):
        self.plan = topology.allocate_plan([])
        self.target_name = "panel-test"
        self.node_name = "node-test"
        self.dns_dir = Path(root) / "dns"
        self.dns_dir.mkdir(parents=True, exist_ok=True)
        self.dns_zone_file().write_text(
            json.dumps({"ttl": 300, "records": {}}), encoding="utf-8",
        )

    def dns_zone_file(self):
        return self.dns_dir / topology.DNS_ZONE_NAME

    def write_dns_zone(self, data):
        self.dns_zone_file().write_text(json.dumps(data, sort_keys=True), encoding="utf-8")

    def pin_node_address(self, address):
        self.pinned = address
        return f"{address} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInodekey"


def compensation_cluster(host):
    """A fresh Panel cluster: the Panel, the Node, and the node left behind."""
    return {
        "nodes": {
            "status": 200,
            "records": [
                {"name": multi_node.LOCAL_NODE_NAME, "address": "127.0.0.1",
                 "port": multi_node.NODE_PORT, "connected": True},
                {"name": topology.NODE_NODE_NAME, "address": str(host.plan.node_ip),
                 "port": multi_node.NODE_PORT, "connected": True},
                {"name": multi_node.SECOND_NODE_NODE_NAME,
                 "address": str(host.plan.second_node_ip), "port": multi_node.NODE_PORT,
                 "connected": True},
            ],
        },
        "hosts": {
            "status": 200,
            "records": [
                {"address": multi_node.SECOND_NODE_DOMAIN, "sni": ""},
                {"address": multi_node.SECOND_NODE_REALITY_DOMAIN,
                 "sni": multi_node.SECOND_NODE_REALITY_DOMAIN},
            ],
        },
    }


class _CompensationPodman:
    """Answers the probes the incomplete-compensation case makes, by marker.

    Each answer is replaceable, so a test damages exactly the field its guard
    reads: the resolver's reply, the watcher's start, the operator's output, the
    journal it left behind, or the Node's own aftermath.
    """

    def __init__(self, root, host):
        self.context = _CompensationContext(root)
        self.host = host
        self.scripts = []
        self.resolution = {
            multi_node.SECOND_NODE_DOMAIN: [str(host.plan.second_node_ip)],
            multi_node.SECOND_NODE_REALITY_DOMAIN: [str(host.plan.second_node_ip)],
            multi_node.SECOND_NODE_VISION_DOMAIN: ["gaierror"],
        }
        self.address = subprocess.CompletedProcess(
            ["bash"], 0,
            f"2: eth0    inet {host.plan.node_ip}/24 scope global eth0\n"
            f"2: eth0    inet {host.plan.second_node_ip}/24 scope global secondary eth0\n",
            "",
        )
        self.watcher_start = subprocess.CompletedProcess(["bash"], 0, "watcher_pid=4242\n", "")
        self.add = subprocess.CompletedProcess(
            ["bash"], 1, self.attempt_stdout(), self.attempt_stderr(),
        )
        self.facts = {
            "journal": {
                "op": "node_add",
                "state": "NODE_ADD_ROLLBACK_REQUIRED",
                "transaction_id": f"node_add_{multi_node.SECOND_NODE_NODE_NAME}",
                "node_name": multi_node.SECOND_NODE_NODE_NAME,
                "rollback_error": multi_node.LEDGER_REFUSAL,
                "entities": {},
            },
            "journal_present": True,
            "state_nodes": [multi_node.LOCAL_NODE_NAME, topology.NODE_NODE_NAME,
                            multi_node.SECOND_NODE_NODE_NAME],
            "watcher_log": f"emptied the ledger for {multi_node.SECOND_NODE_NODE_NAME}",
        }
        self.aftermath = (
            "service=inactive\ninstall_root=absent\nacme_vhost=absent\n"
            "node_vhost=absent\nstream_map=absent\nnginx_test=0\n"
        )

    @staticmethod
    def attempt_stdout():
        return (
            f"{multi_node.VISION_STAGE_LINE}\n"
            "[ROLLBACK] Remote node deployment failed (exit code: 1). Initiating "
            "automated compensating rollback...\n"
            "ACME certificate lineage rollback completed successfully.\n"
        )

    @staticmethod
    def attempt_stderr():
        return (
            f"{multi_node.REMOTE_FAILURE_LINE}\n"
            f"{multi_node.LEDGER_REFUSAL}\n"
            f"{multi_node.API_CRITICAL}\n"
            f"{multi_node.AGGREGATE_CRITICAL}\n"
        )

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        self.scripts.append((name, script))
        if "ip addr add" in script:
            return self.address
        if "getaddrinfo" in script:
            body = json.dumps(self.resolution)
        elif "setsid python3" in script:
            return self.watcher_start
        elif "gowave-auto.sh node add" in script:
            return self.add
        elif "journal_present" in script:
            body = json.dumps(self.facts)
        elif "printf 'service=" in script:
            body = self.aftermath
        else:  # pragma: no cover - a probe this case does not make
            body = "{}"
        return subprocess.CompletedProcess(["bash", "-lc", script], 0, body, "")


class _CompensationProduct:
    """The real case's product, with only the two host-facing reads replaced."""

    def __init__(self, podman, host, cluster=None):
        self.podman = podman
        self.context = podman.context
        self.host = host
        self.cluster = compensation_cluster(host) if cluster is None else cluster

    def require_node(self):
        return self.host

    def cluster_facts(self, case_id):
        return self.cluster


class TestVisionCompensationCase(unittest.TestCase):
    """VIS-06: an incomplete compensation is reported, not hidden.

    The case reads six answers -- the resolver, the watcher's start, the
    operator's output, the retained journal, the Panel and the Node -- so each
    guard is proven by damaging exactly the answer it reads, and the happy path
    proves that nothing else was needed to pass.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.host = _CompensationHost(self.tmp.name)
        self.podman = _CompensationPodman(self.tmp.name, self.host)

    def run_case(self, cluster=None):
        product = _CompensationProduct(self.podman, self.host, cluster=cluster)
        return multi_node.case_vision_incomplete_compensation(product), product

    def damage(self, fragment, cluster=None):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(cluster=cluster)
        self.assertIn(fragment, str(caught.exception))

    def test_the_failed_compensation_is_reported_and_the_journal_is_retained(self):
        evidence, product = self.run_case()
        self.assertEqual(evidence["attempt_returncode"], 1)
        self.assertEqual(evidence["node_name"], multi_node.SECOND_NODE_NODE_NAME)
        self.assertEqual(evidence["journal"]["state"], "NODE_ADD_ROLLBACK_REQUIRED")
        self.assertEqual(evidence["journal"]["rollback_error"], multi_node.LEDGER_REFUSAL)
        self.assertEqual(evidence["journal"]["entities"], {})
        self.assertEqual(evidence["panel"]["nodes"], sorted([
            multi_node.LOCAL_NODE_NAME, topology.NODE_NODE_NAME,
            multi_node.SECOND_NODE_NODE_NAME,
        ]))
        self.assertEqual(evidence["node_aftermath"]["service"], "inactive")
        self.assertEqual(evidence["watcher_log"],
                         f"emptied the ledger for {multi_node.SECOND_NODE_NODE_NAME}")
        # The attempt's own two streams are handed back as evidence, not summarised.
        self.assertEqual(
            sorted(product.context.evidence),
            ["mn-node-add-vision-incomplete.stderr.log",
             "mn-node-add-vision-incomplete.stdout.log"],
        )

    def test_the_case_asks_the_operator_for_a_second_node_on_the_node(self):
        _evidence, product = self.run_case()
        commands = [script for _name, script in product.podman.scripts
                    if "gowave-auto.sh node add" in script]
        self.assertEqual(len(commands), 1, "the case dispatched something else as well")
        self.assertIn(f"'{multi_node.SECOND_NODE_NODE_NAME}'", commands[0])
        self.assertIn(f"--vision-domain '{multi_node.SECOND_NODE_VISION_DOMAIN}'", commands[0])
        self.assertIn(f"'{self.host.plan.second_node_ip}'", commands[0])
        self.assertNotIn(f"'{self.host.plan.node_ip}'", commands[0])

    def test_the_second_record_reaches_the_node_through_its_own_address(self):
        evidence, product = self.run_case()
        address = str(self.host.plan.second_node_ip)
        aliases = [(name, script) for name, script in product.podman.scripts
                   if "ip addr add" in script]
        self.assertEqual(len(aliases), 1, "the case did not add exactly one address")
        name, script = aliases[0]
        self.assertEqual(name, self.host.node_name,
                         "the alias was added somewhere other than the Node")
        self.assertIn(f"'{address}'", script)
        # The prefix length comes from the interface that already carries the
        # Node, so the alias lands in the same subnet without being assumed.
        self.assertIn("ip -4 -o addr show scope global", script)
        self.assertIn("${cidr#*/}", script)
        self.assertEqual(self.host.pinned, address,
                         "the address the case asked the operator to trust was not pinned")
        self.assertEqual(evidence["node_address"], address)
        self.assertTrue(evidence["address_pinned"].startswith(address))

    def test_the_rendered_address_command_adds_the_alias_and_reports_it(self):
        """The script is run by bash against a stand-in ``ip``, not read as text.

        ``read`` under ``set -e`` is exactly the kind of line that looks right and
        ends the script early, so the rendered command is executed against a fake
        kernel tool and its own exit status and output are the assertion.
        """
        bin_dir = Path(self.tmp.name) / "bin"
        bin_dir.mkdir()
        log = Path(self.tmp.name) / "ip.log"
        alias = str(self.host.plan.second_node_ip)
        node = str(self.host.plan.node_ip)
        (bin_dir / "ip").write_text(
            "#!/usr/bin/env bash\n"
            f'printf \'%s\\n\' "$*" >> {log}\n'
            'case "$*" in\n'
            '  "-4 -o addr show scope global")\n'
            f'    printf \'2: eth0    inet {node}/24 scope global eth0\\n\'\n'
            "    printf '3: eth1    inet 203.0.114.11/24 scope global eth1\\n'\n"
            "    ;;\n"
            '  "addr add "*) ;;\n'
            '  "-4 -o addr show dev eth0")\n'
            f'    printf \'2: eth0    inet {node}/24 scope global eth0\\n\'\n'
            f'    printf \'2: eth0    inet {alias}/24 scope global secondary eth0\\n\'\n'
            "    ;;\n"
            "  *) exit 64 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "ip").chmod(0o755)
        completed = subprocess.run(
            ["bash", "-c", multi_node.second_node_address_script(alias)],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"},
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(f"addr add {alias}/24 dev eth0", log.read_text(encoding="utf-8"))
        self.assertIn(alias, completed.stdout)
        self.assertIn(node, completed.stdout)

    def test_the_zone_the_case_writes_answers_for_the_node_and_not_for_its_vision(self):
        self.run_case()
        zone = json.loads(self.host.dns_zone_file().read_text(encoding="utf-8"))
        records = zone["records"]
        self.assertEqual(records[multi_node.SECOND_NODE_DOMAIN]["A"],
                         [str(self.host.plan.second_node_ip)])
        self.assertNotIn(multi_node.SECOND_NODE_VISION_DOMAIN, records)

    def test_the_case_fails_when_the_node_does_not_hold_the_second_address(self):
        self.podman.address = subprocess.CompletedProcess(
            ["bash"], 0, f"2: eth0    inet {self.host.plan.node_ip}/24 scope global eth0\n",
            "",
        )
        self.damage("does not hold the second address")

    def test_the_case_fails_when_the_attempt_exits_zero(self):
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 0, self.podman.attempt_stdout(), self.podman.attempt_stderr(),
        )
        self.damage("exited 0")

    def test_the_case_fails_when_the_failure_came_from_another_stage(self):
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 1, "Fatal: upstream installer failed with exit code 1\n",
            f"{multi_node.REMOTE_FAILURE_LINE}\n",
        )
        self.damage("never reached the Vision certificate stage")

    def test_the_case_fails_when_the_remote_failure_is_not_reported(self):
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 1, self.podman.attempt_stdout(), "",
        )
        self.damage("did not report the remote failure")

    def test_the_case_fails_when_the_rollback_refusal_is_suppressed(self):
        stderr = self.podman.attempt_stderr().replace(
            f"{multi_node.LEDGER_REFUSAL}\n", "",
        )
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 1, self.podman.attempt_stdout(), stderr,
        )
        self.damage("was suppressed")

    def test_the_case_fails_when_the_incomplete_api_rollback_is_not_reported(self):
        stderr = self.podman.attempt_stderr().replace(f"{multi_node.API_CRITICAL}\n", "")
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 1, self.podman.attempt_stdout(), stderr,
        )
        self.damage("not reported as a CRITICAL result")

    def test_the_case_fails_when_the_remote_host_is_also_reported_as_failed(self):
        stderr = self.podman.attempt_stderr() + f"{multi_node.REMOTE_CRITICAL}\n"
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 1, self.podman.attempt_stdout(), stderr,
        )
        self.damage("cannot attribute the incomplete result")

    def test_the_case_fails_when_the_aggregate_result_is_missing(self):
        stderr = self.podman.attempt_stderr().replace(
            f"{multi_node.AGGREGATE_CRITICAL}\n", "",
        )
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 1, self.podman.attempt_stdout(), stderr,
        )
        self.damage("aggregate result of both rollbacks was not reported")

    def test_the_case_fails_when_the_product_calls_the_node_deployed(self):
        stderr = self.podman.attempt_stderr() + f"{multi_node.SUCCESS_LINE}\n"
        self.podman.add = subprocess.CompletedProcess(
            ["bash"], 1, self.podman.attempt_stdout(), stderr,
        )
        self.damage("reports the Node as added and deployed")

    def test_the_case_fails_when_the_journal_was_removed(self):
        self.podman.facts["journal_present"] = False
        self.damage("was removed, so the incomplete transaction is not retained")

    def test_the_case_fails_when_the_journal_does_not_ask_for_an_operator(self):
        self.podman.facts["journal"]["state"] = "NODE_ADD_ROLLED_BACK"
        self.damage("instead of NODE_ADD_ROLLBACK_REQUIRED")

    def test_the_case_fails_when_the_journal_names_no_reason(self):
        self.podman.facts["journal"]["rollback_error"] = ""
        self.damage("does not carry the refusal as its reason")

    def test_the_case_fails_when_the_journal_names_another_node(self):
        self.podman.facts["journal"]["node_name"] = topology.NODE_NODE_NAME
        self.damage("the retained journal names")

    def test_the_case_fails_when_the_ledger_it_emptied_is_back(self):
        self.podman.facts["journal"]["entities"] = [
            {"type": "node", "action": "created", "uuid": "uuid-digest"},
        ]
        self.damage("the ledger the watcher emptied is back")

    def test_the_case_fails_when_the_panel_no_longer_lists_the_node(self):
        cluster = compensation_cluster(self.host)
        cluster["nodes"]["records"] = [
            record for record in cluster["nodes"]["records"]
            if record["name"] != multi_node.SECOND_NODE_NODE_NAME
        ]
        self.damage("lists no node named", cluster=cluster)

    def test_the_case_fails_when_the_panel_lists_another_count(self):
        cluster = compensation_cluster(self.host)
        cluster["nodes"]["records"].append({
            "name": "node-3", "address": str(self.host.plan.node_ip),
            "port": multi_node.NODE_PORT, "connected": False,
        })
        self.damage("instead of the Panel, the Node", cluster=cluster)

    def test_the_case_fails_when_the_vision_name_resolves_to_the_node(self):
        self.podman.resolution[multi_node.SECOND_NODE_VISION_DOMAIN] = [
            str(self.host.plan.second_node_ip),
        ]
        self.damage("would have validated")

    def test_the_case_fails_when_the_watcher_never_started(self):
        self.podman.watcher_start = subprocess.CompletedProcess(
            ["bash"], 1, "", "setsid: not found",
        )
        self.damage("could not be started on the Panel")


PARTIAL_SUCCESS_UUID = "3d5c9a71-6f24-4b8e-9c07-2a1f5e8d4b63"

PARTIAL_SUCCESS_OUTPUT = f"""\
==> Onboarding node-1

Could not read the SSH host key of node-2.

=== Node Onboarding Summary ===
  node-1: registered and verified in the Panel (uuid {PARTIAL_SUCCESS_UUID})
  node-2: failed (phase: scan, reason: Could not read the SSH host key of node-2.)
  Registered and verified in the Panel: 1 of 2.
The Panel and the verified nodes stay as they are. Retry a failed node from the list below, or add one from the menu (option 3).

=== Retry Diagnostics for node-2 ===
No recovery journal found at /opt/gowave/recovery/journal.json
SSH reachability check...
SSH unreachable: node-2
VPS managed state check...
VPS not managed (no SSH key auth).
=== End Diagnostics ===

Some nodes failed. Select a node to retry, or skip:
  1) node-2
  2) Skip retry for all failed nodes
Choice: Retry skipped.
GOWAVE_ONBOARD_EXIT=2
"""

REFUSED_OUTPUT = """\
Nodes are added only from the Panel server: no Panel is installed on this server, so nothing was changed.
GOWAVE_WIZARD_EXIT=1
"""


class _WizardCaseTarget:
    target_name = "panel-test"
    # The address the deployment plan registered its Node under. The script
    # the wizard cases run is text, so the value only has to be an address the
    # identity marker can carry.
    plan = topology.NetworkPlan(subnet="10.99.1.0/24")


class _WizardCasePodman:
    """Answers one shell run with prepared bytes; the cases read nothing else from it."""

    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.scripts = []

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        self.scripts.append(script)
        return subprocess.CompletedProcess(
            ["bash", "-lc", script], self.returncode, self.stdout, self.stderr,
        )


class _WizardCaseProduct:
    """The product surface the wizard-orchestration cases use: a shell run and the Panel.

    Neither case provisions a role: both drive code inside the Panel and compare
    the Panel's node list around it, so a fake that answers the script once and
    hands back the recorded surfaces in order is the whole environment they need.
    """

    def __init__(self, stdout="", returncode=0, surfaces=(), stderr=""):
        self.podman = _WizardCasePodman(stdout, returncode, stderr)
        self._surfaces = list(surfaces)

    def require_installed(self):
        return _WizardCaseTarget()

    def panel_surface(self, case_id):
        if not self._surfaces:
            raise AssertionError(f"{case_id}: the case read more Panel surfaces than the fake holds")
        return self._surfaces.pop(0)


def panel_nodes(names, connected=None, uuids=None):
    return {
        "surface": {
            "nodes": {
                "status": 200,
                "names": list(names),
                "connected": dict(connected or {}),
                "uuids": dict(uuids if uuids is not None else {
                    name: PARTIAL_SUCCESS_UUID for name in names
                }),
            },
        },
    }


class TestPartialSuccessCase(unittest.TestCase):
    """MN-PARTIAL-SUCCESS: one Node fails, its sibling survives, the code says so."""

    def partial(self, *, stdout=PARTIAL_SUCCESS_OUTPUT, returncode=2,
                before=("node-1",), after=("node-1",),
                connected_before=None, connected_after=None, uuids=None):
        product = _WizardCaseProduct(
            stdout,
            returncode,
            surfaces=[
                panel_nodes(before, connected_before or {"node-1": True}, uuids),
                panel_nodes(after, connected_after or {"node-1": True}),
            ],
        )
        return multi_node.case_partial_success(product), product

    def test_a_partial_success_is_reported_with_its_phase_diagnostic_and_exit_code(self):
        facts, product = self.partial()
        self.assertEqual(facts.get("partial_success_exit_code"), 2)
        self.assertEqual(facts.get("successful_sibling"), topology.NODE_NODE_NAME)
        self.assertEqual(facts.get("failed_node"), "node-2")
        self.assertEqual(facts.get("failed_phase"), "scan")
        self.assertTrue(facts.get("selective_retry_named_only_the_failed_node"))
        self.assertIs(facts.get("successful_sibling_connected_before"), True)
        self.assertIs(facts.get("successful_sibling_connected_after"), True)
        script = product.podman.scripts[-1]
        self.assertIn("wizard_onboard_nodes", script)
        self.assertIn("ssh_bootstrap_onboard_one()", script)
        self.assertIn("GOWAVE_PLAN_NODE_NAMES=(", script)
        self.assertIn("NODE-IDENTITY:", script)
        self.assertNotIn(PARTIAL_SUCCESS_UUID, script,
                         "the case wrote the uuid it then requires, so the summary proves nothing")

    def test_a_clean_exit_code_for_a_partial_failure_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.partial(returncode=0)
        self.assertIn("partial-success code", str(caught.exception))

    def test_a_summary_without_the_failed_phase_fails_the_case(self):
        damaged = PARTIAL_SUCCESS_OUTPUT.replace(
            "node-2: failed (phase: scan, reason:", "node-2: failed (reason:",
        )
        with self.assertRaises(AssertionError) as caught:
            self.partial(stdout=damaged)
        self.assertIn("without the phase", str(caught.exception))

    def test_a_summary_that_calls_the_sibling_a_success_fails_the_case(self):
        damaged = PARTIAL_SUCCESS_OUTPUT.replace(
            f"node-1: registered and verified in the Panel (uuid {PARTIAL_SUCCESS_UUID})",
            "node-1: success",
        )
        with self.assertRaises(AssertionError) as caught:
            self.partial(stdout=damaged)
        self.assertIn("Panel's own uuid", str(caught.exception))

    def test_a_uuid_the_panel_did_not_answer_for_fails_the_case(self):
        damaged = PARTIAL_SUCCESS_OUTPUT.replace(
            PARTIAL_SUCCESS_UUID, "00000000-0000-4000-8000-000000000000",
        )
        with self.assertRaises(AssertionError) as caught:
            self.partial(stdout=damaged)
        self.assertIn("uuid the Panel did not answer", str(caught.exception))

    def test_a_summary_that_counts_the_failed_node_as_verified_fails_the_case(self):
        damaged = PARTIAL_SUCCESS_OUTPUT.replace(
            "Registered and verified in the Panel: 1 of 2.",
            "Registered and verified in the Panel: 2 of 2.",
        )
        with self.assertRaises(AssertionError) as caught:
            self.partial(stdout=damaged)
        self.assertIn("did not count one verified node", str(caught.exception))

    def test_a_panel_that_answers_no_uuid_leaves_nothing_to_compare(self):
        with self.assertRaises(AssertionError) as caught:
            self.partial(uuids={"node-1": ""})
        self.assertIn("reports no uuid", str(caught.exception))

    def test_a_retry_offer_that_names_the_successful_sibling_fails_the_case(self):
        damaged = PARTIAL_SUCCESS_OUTPUT.replace(
            "  1) node-2\n", "  1) node-2\n  2) node-1\n",
        )
        with self.assertRaises(AssertionError) as caught:
            self.partial(stdout=damaged)
        self.assertIn("that succeeded", str(caught.exception))

    def test_a_sibling_that_stopped_being_connected_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.partial(connected_after={"node-1": False})
        self.assertIn("stopped being connected", str(caught.exception))

    def test_the_case_needs_the_deployed_sibling_to_compare_against(self):
        with self.assertRaises(AssertionError) as caught:
            self.partial(before=(), after=())
        self.assertIn("absent before the partial run", str(caught.exception))


WIZARD_FLOW_UUID = "b41d7f0e-25c9-4a63-8e51-0c7d9a3b6f28"

WIZARD_FLOW_STDERR = """\
Select language / Выберите язык [en/ru]: Select deployment scheme (where will the Panel and the nodes run?)
1) Panel and one node on this server — for evaluation and personal use. Losing this server loses the Panel and its only node.
2) Panel here, nodes on separate servers — recommended for failure isolation. This server manages the nodes and carries no client traffic.
3) Panel and one node here, more nodes elsewhere — not recommended: losing this server takes out the Panel and one of the nodes.
> Panel domain (browser address; API, subscriptions, shared TLS transports, and local Hysteria2 over UDP/443): REALITY domain (SNI; unauthenticated probes receive the Cover site): Enable VLESS TLS Vision for panel.invalid? [y/N]: Email for Let's Encrypt notices (not the Panel login): How many remote nodes should be onboarded? Node 1 primary domain (XHTTP, WS and gRPC plus its cover site; no Panel runs here): Node 1 REALITY domain (the REALITY SNI): Enable VLESS TLS Vision for node-1.invalid? [y/N]: Node 2 primary domain (XHTTP, WS and gRPC plus its cover site; no Panel runs here): Node 2 REALITY domain (the REALITY SNI): node-2.invalid is already used by an answer you already gave in this card in this plan.
Node 2 REALITY domain (the REALITY SNI): cdn1.invalid is already used by node 1 REALITY domain in this plan.
Node 2 REALITY domain (the REALITY SNI): Enable VLESS TLS Vision for node-2.invalid? [y/N]: Do all servers share one registered domain? [y/N]: Choice: Retry onboarding for node-2.invalid now? [y/N]: Choice: Select option [0-9]: """

WIZARD_FLOW_OUTPUT = f"""\
PLAN-BEGIN
Installation plan:
  Panel: panel=panel.invalid reality=cdn.invalid Vision=none
  node 1: transport=node-1.invalid reality=cdn1.invalid Vision=none
  node 2: transport=node-2.invalid reality=cdn2.invalid Vision=none
Certificates this plan spends: 6
Exit country: asked of each node after it serves, so nothing here contacts a country service
Node names: asked of each node during its onboarding, after its exit country
Registered domain: one per server
Each server uses its own registered domain, so each server spends its own Let's Encrypt budget.

PLAN-END rc=0
PLAN-VARIANT\tmulti-node
PLAN-PANEL\tpanel.invalid\tcdn.invalid\tadmin@example.invalid
PLAN-COUNT\t2
PLAN-NODES\tnode-1.invalid node-2.invalid
PLAN-COVERS\tcdn1.invalid cdn2.invalid
ONBOARD-BEGIN

Could not read the SSH host key of node-2.invalid.

=== Node Onboarding Summary ===
  Panel installed: https://panel.invalid
  node-1.invalid: registered and verified in the Panel (uuid {WIZARD_FLOW_UUID})
  node-2.invalid: failed (phase: scan, reason: Could not read the SSH host key of node-2.invalid.)
  Registered and verified in the Panel: 1 of 2.
The Panel and the verified nodes stay as they are. Retry a failed node from the list below, or add one from the menu (option 3).

=== Retry Diagnostics for node-2.invalid ===
No recovery journal found at /tmp/wizard-flow/journal-absent.json
SSH reachability check...
SSH host key: node-2.invalid SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
VPS managed state check...
VPS not managed (no SSH key auth).
=== End Diagnostics ===

Some nodes failed. Select a node to retry, or skip:
  1) node-2.invalid
  2) Skip retry for all failed nodes
Retrying node-2.invalid...

Permission denied (publickey) on node-2.invalid.

=== Node Onboarding Summary ===
  Panel installed: https://panel.invalid
  node-1.invalid: registered and verified in the Panel (uuid {WIZARD_FLOW_UUID})
  node-2.invalid: failed (phase: authorise, reason: Permission denied (publickey) on node-2.invalid.)
  Registered and verified in the Panel: 1 of 2.
The Panel and the verified nodes stay as they are. Retry a failed node from the list below, or add one from the menu (option 3).

Some nodes failed. Select a node to retry, or skip:
  1) node-2.invalid
  2) Skip retry for all failed nodes
Retry skipped.

ONBOARD-END rc=2
CALLS-BEGIN
node-1.invalid\tscan add_node\tok
node-2.invalid\tscan\tfailed
node-2.invalid\tauthorise\tfailed
CALLS-END
MENU-BEGIN
GoWave Auto NGINX Manager

 1) Status
 2) New installation
 3) Add a node to an existing Panel
 0) Exit

MENU-END rc=0
"""


class _NodeNamePodman:
    """Answers each script the case runs with its own prepared bytes."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.scripts = []

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        self.scripts.append(script)
        stdout, returncode = self.answers.pop(0)
        return subprocess.CompletedProcess(
            ["bash", "-lc", script], returncode, stdout, "",
        )


class _NodeNameProduct:
    def __init__(self, answers, names=()):
        self.podman = _NodeNamePodman(answers)
        self.names = list(names)

    def require_installed(self):
        return _WizardCaseTarget()

    def require_node(self):
        return _WizardCaseTarget()

    def panel_surface(self, case_id):
        return {"surface": {"nodes": {"names": list(self.names)}}}


class TestNodeNameCase(unittest.TestCase):
    """MN-NODE-NAME: the proposal counts the Panel, the record keeps the country."""

    CREATE = (
        '{"created": true, "fixture_uuid": "uuid-fixture", "node_name": "node-1", '
        '"node_uuid": "uuid-node", "node_country": "XX"}'
    )
    FINISH = '{"after": "NL", "restored": "XX", "deleted": true}'
    DELETE = '{"deleted": true}'
    FIRST = "NAME\tNL 1\nHOLDER\t\n"
    SECOND = "NAME\tNL 2\nHOLDER\t\n"
    COLLISION = "NAME\tNL 1 1\nHOLDER\talready used by the Panel\n"

    def case(self, *, first=FIRST, second=SECOND, collision=COLLISION,
             finish=FINISH, names=("node-1",), reader_rc=0):
        product = _NodeNameProduct(
            [(first, reader_rc), (self.CREATE, 0), (second, 0), (collision, 0),
             (finish, 0), (self.DELETE, 0)],
            names=names,
        )
        return multi_node.case_node_name(product), product

    def test_the_reader_counts_the_panel_and_the_country_is_read_back(self):
        facts, product = self.case()
        self.assertEqual(facts["proposals"], ["NL 1", "NL 2"])
        self.assertEqual(facts["collision_reply"], "NL 1 1")
        self.assertIn("the Panel", facts["holder"])
        self.assertEqual(facts["country_written"], "NL")
        self.assertEqual(facts["country_read_back"], "NL")
        self.assertEqual(facts["country_restored"], "XX")
        self.assertTrue(facts["fixture_removed"])
        reader_script = product.podman.scripts[0]
        self.assertIn("wizard_read_node_name", reader_script)
        self.assertIn("'NL'", reader_script)
        self.assertNotIn("MN-NODE-NAME", reader_script,
                         "the case quoted its own id inside the script it ran")

    def test_a_proposal_that_ignores_the_inventory_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.case(second="NAME\tNL 1\nHOLDER\t\n")
        self.assertIn("proposed ['NL 1', 'NL 1']", str(caught.exception))

    def test_a_collision_that_does_not_name_the_panel_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.case(collision="NAME\tNL 1 1\nHOLDER\t\n")
        self.assertIn("did not name the Panel", str(caught.exception))

    def test_a_collision_that_is_not_reproposed_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.case(collision="NAME\tNL 2\nHOLDER\talready used by the Panel\n")
        self.assertIn("instead of the next number", str(caught.exception))

    def test_a_country_that_was_not_read_back_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.case(finish='{"after": "XX", "restored": "XX"}')
        self.assertIn("read back as 'XX'", str(caught.exception))

    def test_a_fixture_left_in_the_inventory_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.case(names=("node-1", "NL 1"))
        self.assertIn("still in the Panel inventory", str(caught.exception))

    def test_a_reader_that_failed_is_not_read_as_a_proposal(self):
        with self.assertRaises(AssertionError) as caught:
            self.case(first="Traceback (most recent call last):\n", reader_rc=1)
        self.assertIn("name reader failed", str(caught.exception))

    def test_a_failed_assertion_still_removes_the_throwaway_record(self):
        product = _NodeNameProduct(
            [(self.FIRST, 0), (self.CREATE, 0), ("NAME\tNL 9\nHOLDER\t\n", 0),
             (self.COLLISION, 0), (self.FINISH, 0), (self.DELETE, 0)],
            names=("node-1",),
        )
        with self.assertRaises(AssertionError):
            multi_node.case_node_name(product)
        self.assertIn("'delete'", product.podman.scripts[-1],
                      "the case did not run its cleanup after a failed assertion")


class TestWizardFlowCase(unittest.TestCase):
    """MN-WIZARD-FLOW: one plan card, a mixed batch, one retry, the menu."""

    def flow(self, *, stdout=WIZARD_FLOW_OUTPUT, stderr=WIZARD_FLOW_STDERR,
             returncode=2, before=("node-1",), after=("node-1",), uuids=None):
        product = _WizardCaseProduct(
            stdout,
            returncode,
            stderr=stderr,
            surfaces=[
                panel_nodes(before, {"node-1": True},
                            uuids if uuids is not None else {"node-1": WIZARD_FLOW_UUID}),
                panel_nodes(after, {"node-1": True}),
            ],
        )
        return multi_node.case_wizard_flow(product), product

    def test_the_flow_corrects_one_field_registers_one_node_and_retries_one(self):
        facts, product = self.flow()
        self.assertEqual(facts.get("plan_variant"), "multi-node")
        self.assertEqual(facts.get("plan_nodes"), ["node-1.invalid", "node-2.invalid"])
        self.assertEqual(facts.get("plan_cover_domains"), ["cdn1.invalid", "cdn2.invalid"])
        self.assertEqual(facts.get("registered_uuid"), WIZARD_FLOW_UUID)
        self.assertEqual(facts.get("failed_node"), "node-2.invalid")
        self.assertEqual(facts.get("retry_attempted_only_for"), "node-2.invalid")
        self.assertEqual(facts.get("final_verified_count"), "1 of 2")
        self.assertEqual(facts.get("menu_returncode"), 0)
        self.assertEqual(facts.get("panel_node_names_after"), ["node-1"])
        self.assertEqual(
            facts.get("onboarding_calls"),
            ["node-1.invalid\tscan add_node\tok",
             "node-2.invalid\tscan\tfailed",
             "node-2.invalid\tauthorise\tfailed"],
        )
        script = product.podman.scripts[-1]
        self.assertIn("wizard_collect_plan", script)
        self.assertIn("wizard_onboard_nodes", script)
        self.assertIn("cmd_interactive", script)
        self.assertIn("ssh_bootstrap_onboard_one()", script)
        self.assertIn("NODE-IDENTITY:", script)
        self.assertNotIn(WIZARD_FLOW_UUID, script,
                         "the case wrote the uuid it then requires, so the summary proves nothing")

    def test_the_card_carries_the_two_duplicate_cover_answers_then_the_correction(self):
        _facts, product = self.flow()
        script = product.podman.scripts[-1]
        self.assertIn(
            "\nnode-2.invalid\nnode-2.invalid\ncdn1.invalid\ncdn2.invalid\n", script,
            "the card has to enter node 2's own domain as its cover answer and node 1's cover "
            "domain before the corrected one",
        )

    def test_a_refusal_that_repeats_the_whole_card_fails_the_case(self):
        damaged = WIZARD_FLOW_STDERR.replace(
            "Panel domain (browser address; API, subscriptions, shared TLS transports, and local Hysteria2 over UDP/443): ",
            "Panel domain (browser address; API, subscriptions, shared TLS transports, and local Hysteria2 over UDP/443): "
            "Panel domain (browser address; API, subscriptions, shared TLS transports, and local Hysteria2 over UDP/443): ",
        )
        with self.assertRaises(AssertionError) as caught:
            self.flow(stderr=damaged)
        self.assertIn("instead of 1", str(caught.exception))

    def test_a_refusal_that_does_not_name_the_colliding_role_fails_the_case(self):
        damaged = WIZARD_FLOW_STDERR.replace(
            "cdn1.invalid is already used by node 1 REALITY domain in this plan.", "",
        )
        with self.assertRaises(AssertionError) as caught:
            self.flow(stderr=damaged)
        self.assertIn("did not name the role", str(caught.exception))

    def test_a_plan_that_kept_the_duplicate_cover_fails_the_case(self):
        damaged = WIZARD_FLOW_OUTPUT.replace(
            "PLAN-COVERS\tcdn1.invalid cdn2.invalid",
            "PLAN-COVERS\tcdn1.invalid node-2.invalid",
        )
        with self.assertRaises(AssertionError) as caught:
            self.flow(stdout=damaged)
        self.assertIn("PLAN-COVERS", str(caught.exception))

    def test_a_batch_that_ends_at_a_clean_exit_code_fails_the_case(self):
        damaged = WIZARD_FLOW_OUTPUT.replace("ONBOARD-END rc=2", "ONBOARD-END rc=0")
        with self.assertRaises(AssertionError) as caught:
            self.flow(stdout=damaged)
        self.assertIn("partial-success code 2", str(caught.exception))

    def test_a_retry_that_onboards_the_successful_node_again_fails_the_case(self):
        damaged = WIZARD_FLOW_OUTPUT.replace(
            "node-1.invalid\tscan add_node\tok\n"
            "node-2.invalid\tscan\tfailed\n",
            "node-1.invalid\tscan add_node\tok\n"
            "node-1.invalid\tscan add_node\tok\n"
            "node-2.invalid\tscan\tfailed\n",
        )
        with self.assertRaises(AssertionError) as caught:
            self.flow(stdout=damaged)
        self.assertIn("re-enter only the failed one", str(caught.exception))

    def test_a_summary_that_quotes_a_uuid_the_panel_did_not_answer_fails_the_case(self):
        damaged = WIZARD_FLOW_OUTPUT.replace(
            WIZARD_FLOW_UUID, "00000000-0000-4000-8000-000000000000",
        )
        with self.assertRaises(AssertionError) as caught:
            self.flow(stdout=damaged)
        self.assertIn("Panel's own uuid", str(caught.exception))

    def test_a_retry_offer_that_names_the_registered_node_fails_the_case(self):
        damaged = WIZARD_FLOW_OUTPUT.replace(
            "  1) node-2.invalid\n",
            "  1) node-2.invalid\n  1) node-1.invalid\n",
        )
        with self.assertRaises(AssertionError) as caught:
            self.flow(stdout=damaged)
        self.assertIn("named a node other than the failed one", str(caught.exception))

    def test_a_flow_that_does_not_return_to_the_menu_fails_the_case(self):
        damaged = WIZARD_FLOW_OUTPUT.replace("MENU-END rc=0", "MENU-END rc=1")
        with self.assertRaises(AssertionError) as caught:
            self.flow(stdout=damaged)
        self.assertIn("returned to a menu", str(caught.exception))

    def test_a_plan_that_was_applied_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.flow(after=("node-1", "node-2.invalid"))
        self.assertIn("applied the plan", str(caught.exception))

    def test_a_panel_that_answers_no_uuid_leaves_nothing_to_compare(self):
        with self.assertRaises(AssertionError) as caught:
            self.flow(uuids={"node-1": ""})
        self.assertIn("reports no uuid", str(caught.exception))

    def test_a_node_absent_before_the_flow_blocks_with_its_name(self):
        with self.assertRaises(AssertionError) as caught:
            self.flow(before=("local-node",))
        self.assertIn("is absent before the flow", str(caught.exception))


def stub_suite(case):
    """The suite the product builds, over an artifact root the case owns.

    A bare `tempfile.mkdtemp()` here left one directory per test in /tmp: the
    caller never learned the path, so nothing could remove it.
    """
    directory = tempfile.TemporaryDirectory()
    case.addCleanup(directory.cleanup)
    return multi_node.cases(_StubPodman(Path(directory.name)))


class TestAddNodeRefusedCase(unittest.TestCase):
    """MN-ADD-NODE-REFUSED: refused before any Node mutation."""

    def refused(self, *, stdout=REFUSED_OUTPUT, returncode=1,
                before=("node-1",), after=("node-1",)):
        product = _WizardCaseProduct(
            stdout,
            returncode,
            surfaces=[
                panel_nodes(before, {"node-1": True}),
                panel_nodes(after, {"node-1": True}),
            ],
        )
        return multi_node.case_add_node_refused(product), product

    @staticmethod
    def wizard_script(product):
        matches = [s for s in product.podman.scripts if "wizard_add_node_to_panel" in s]
        if len(matches) != 1:
            raise AssertionError(f"the case ran {len(matches)} wizard scripts, not one")
        return matches[0]

    def test_a_refused_attempt_names_the_missing_panel_and_leaves_it_alone(self):
        facts, product = self.refused()
        self.assertTrue(facts.get("refusal_reported"))
        self.assertEqual(facts.get("wizard_returncode"), 1)
        self.assertFalse(facts.get("mutation_boundary_reached"))
        self.assertEqual(facts.get("panel_node_names_before"), ["node-1"])
        self.assertEqual(facts.get("panel_node_names_after"), ["node-1"])
        self.assertNotIn("node add", self.wizard_script(product))

    def test_the_case_feeds_empty_input_and_stubs_only_the_detection(self):
        _facts, product = self.refused()
        script = self.wizard_script(product)
        self.assertIn("detect_local_panel() { return 1; }", script)
        self.assertIn("< /dev/null", script,
                      "the flow must be refused by its own sentence, not by a missing answer")
        self.assertEqual(
            len([s for s in product.podman.scripts if "wizard_add_node_to_panel" in s]), 1,
            "the case ran a second probe instead of reading the refusal itself",
        )

    def test_a_reached_mutation_boundary_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.refused(stdout=REFUSED_OUTPUT + "GOWAVE_CMD_NODE_CALLED\n")
        self.assertIn("mutation began", str(caught.exception))

    def test_a_refusal_without_its_sentence_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.refused(stdout="GOWAVE_WIZARD_EXIT=1\n")
        self.assertIn("did not name the missing Panel", str(caught.exception))

    def test_a_wizard_that_accepts_the_request_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.refused(returncode=0)
        self.assertIn("accepted an add-node request where no Panel is managed", str(caught.exception))

    def test_a_changed_panel_node_list_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.refused(after=("node-1", "node-invalid"))
        self.assertIn("changed the Panel's node list", str(caught.exception))


ENV_CONTRACT_KNOWN_HOSTS = "/root/.ssh/known_hosts"
ENV_CONTRACT_ADDRESS = "192.0.2.12"
ENV_CONTRACT_BEFORE_STATE = json.dumps({
    "nodes": [
        {"name": "local-node", "address": "192.0.2.10"},
        {"name": "node-1", "address": "192.0.2.11"},
    ],
})
ENV_CONTRACT_BEFORE_JOURNAL = json.dumps({
    "op": "node_add",
    "state": "NODE_ADD_COMMITTED",
    "node_name": "node-1",
    "entities": [{"action": "created", "type": "node", "uuid": "node-1"}],
})
ENV_CONTRACT_BEFORE_ZONE = {
    "records": {
        "panel.example": {"A": ["192.0.2.10"]},
        "node.example": {"A": ["192.0.2.11"]},
        "reality.example": {"A": ["192.0.2.11"]},
    },
}


class _EnvContractContext:
    """The run context the case writes the operator's own logs into."""

    def __init__(self):
        self.evidence = {}

    def evidence_text(self, name, text):
        self.evidence[name] = text


class _EnvContractHost:
    """The pair as the case addresses it: the record files and a spare host."""

    target_name = "panel-test"

    def __init__(self, product):
        self.product = product
        self.plan = type("Plan", (), {
            "node_ip": "192.0.2.11",
            "second_node_ip": ENV_CONTRACT_ADDRESS,
        })()
        self.context = type("Context", (), {
            "resource_name": staticmethod(lambda prefix: f"{prefix}-test"),
        })()

    def dns_zone_file(self):
        return self.product.zone_path

    def write_dns_zone(self, data):
        self.product.zone_writes.append(copy.deepcopy(data))
        self.zone_path = self.product.zone_path
        self.zone_path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")

    def start_secondary_node(self, container, address, domains):
        self.product.podman.containers.append(container)
        return {
            "container": container,
            "address": address,
            "domains": sorted(domains),
            "systemd": "ready",
        }

    def pin_secondary_trust(self, container, address):
        # The real pin appends the host's key under the address, which is what the
        # case has to take back out; a fake that returned a dict alone would leave
        # the restore assertion with nothing to restore.
        self.product.podman.files[ENV_CONTRACT_KNOWN_HOSTS] += f"{address} ssh-ed25519 AAAAcase\n"
        return {"container": container, "address": address}


class _EnvContractPodman:
    """The Panel's shell, answering what this case's runs actually ask for.

    Three answers come back over one connection — the record probe, the resolver's
    answer and the product's own compensation report — and the record files change
    under the case between them, so a fake that returned fixed bytes could not show
    a restore that did not land.
    """

    def __init__(self, product):
        self.product = product
        self.files = {
            multi_node.NODE_ADD_STATE: ENV_CONTRACT_BEFORE_STATE,
            multi_node.NODE_ADD_JOURNAL: ENV_CONTRACT_BEFORE_JOURNAL,
            ENV_CONTRACT_KNOWN_HOSTS: "192.0.2.11 ssh-ed25519 AAAAnode\n",
        }
        self.before = dict(self.files)
        self.scripts = []
        self.containers = ["panel-test", "node-test"]
        self.stopped = []
        self.removed = []

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        self.scripts.append(script)
        if "gowave-auto.sh node add" in script:
            return self._result(script, self.product.add(self.files))
        if "rollback_provisioning" in script:
            return self._result(script, self.product.compensate(self))
        if "sha256" in script:
            return self._result(script, (0, self._records()))
        if "getaddrinfo" in script:
            return self._result(script, (0, json.dumps(self.product.resolution())))
        raise AssertionError(f"the case ran a script this fake does not answer: {script[:200]}")

    def exec(self, name, argv, check=True, input_text=None, timeout=300):
        self.scripts.append(" ".join(argv))
        if argv[:1] == ["cat"]:
            return self._result(argv, (0, self.files.get(argv[1], "")))
        if argv[:2] == ["bash", "-c"] and "cat > " in argv[2]:
            path = argv[2].rsplit("cat > ", 1)[1].strip()
            if self.product.restore:
                self.files[path] = input_text or ""
            return self._result(argv, (0, ""))
        raise AssertionError(f"the case ran an argv this fake does not answer: {argv}")

    def stop(self, name, timeout_seconds=30):
        self.stopped.append(name)
        return 0

    def remove(self, name):
        self.removed.append(name)
        if name in self.containers:
            self.containers.remove(name)
        return 0

    def run_containers(self):
        return [{"name": name, "state": "running", "status": ""} for name in self.containers]

    def _records(self):
        """The shipped probe's own answer: sha256 of the bytes, plus the node list."""
        state = json.loads(self.files[multi_node.NODE_ADD_STATE])
        journal = json.loads(self.files[multi_node.NODE_ADD_JOURNAL])
        nodes = [node for node in (state.get("nodes") or []) if isinstance(node, dict)]
        return json.dumps({
            "state_digest": hashlib.sha256(
                self.files[multi_node.NODE_ADD_STATE].encode("utf-8"),
            ).hexdigest(),
            "journal_digest": hashlib.sha256(
                self.files[multi_node.NODE_ADD_JOURNAL].encode("utf-8"),
            ).hexdigest(),
            "journal_state": journal.get("state"),
            "journal_node_name": journal.get("node_name"),
            "state_nodes": sorted(str(node.get("name") or "") for node in nodes),
            "state_addresses": sorted(str(node.get("address") or "") for node in nodes),
        }, sort_keys=True)

    @staticmethod
    def _result(argv, answer):
        returncode, stdout = answer
        command = [str(part) for part in argv] if isinstance(argv, (list, tuple)) else ["bash", "-lc", argv]
        return subprocess.CompletedProcess(command, returncode, stdout, "")


class _EnvContractProduct:
    """The Panel's Panel and the product's own answers around one registration."""

    def __init__(self, *, zone_path, add_returncode=0, registered_name="node-env", resolves=True,
                 connected=None, undo_refusal=False, restore=True):
        self.context = _EnvContractContext()
        self.podman = _EnvContractPodman(self)
        self.host = _EnvContractHost(self)
        self.zone_path = Path(zone_path)
        self.zone_writes = []
        self.nodes = [
            {"name": "local-node", "address": "192.0.2.10"},
            {"name": "node-1", "address": "192.0.2.11"},
        ]
        self.add_returncode = add_returncode
        self.registered_name = registered_name
        self.resolves = resolves
        self.connected = dict(connected or {})
        self.undo_refusal = undo_refusal
        self.restore = restore
        self.compensations = 0

    def require_installed(self):
        return self.host

    def wait_for_nodes(self, case_id, expected):
        names = [node["name"] for node in self.nodes]
        if len(names) != expected:
            raise AssertionError(
                f"{case_id}: the Panel reports {len(names)} nodes, not {expected}: {names}"
            )
        return {"nodes": {"names": names, "connected": self._connected(names)}}

    def panel_surface(self, case_id):
        names = [node["name"] for node in self.nodes]
        return {
            "surface": {
                "nodes": {
                    "status": 200,
                    "count": len(names),
                    "names": names,
                    "endpoints": [
                        f"{node['address']}:{multi_node.NODE_PORT}" for node in self.nodes
                    ],
                    "connected": self._connected(names),
                },
                "hosts": {"count": len(names) + 1},
                "profiles": {"count": len(names)},
                "squads": {"count": 1},
                "tokens": {"count": 1},
                "unauthenticated_nodes_status": 401,
            },
        }

    def add(self, files):
        """The product's own registration: the record files and the Panel both move."""
        if self.add_returncode == 0:
            journal = json.loads(files[multi_node.NODE_ADD_JOURNAL])
            journal.update({"state": "NODE_ADD_COMMITTED", "node_name": self.registered_name})
            files[multi_node.NODE_ADD_JOURNAL] = json.dumps(journal)
            state = json.loads(files[multi_node.NODE_ADD_STATE])
            state["nodes"].append({"name": self.registered_name, "address": ENV_CONTRACT_ADDRESS})
            files[multi_node.NODE_ADD_STATE] = json.dumps(state)
            self.nodes.append({"name": self.registered_name, "address": ENV_CONTRACT_ADDRESS})
        return self.add_returncode, ""

    def compensate(self, podman):
        """``rollback_provisioning`` as the Panel runs it: both records move back."""
        self.compensations += 1
        if self.undo_refusal:
            return 3, json.dumps({
                "refused": True,
                "state": "NODE_ADD_COMMITTED",
                "node_name": "node-1",
            })
        journal = json.loads(podman.files[multi_node.NODE_ADD_JOURNAL])
        journal["state"] = "NODE_ADD_ROLLED_BACK"
        podman.files[multi_node.NODE_ADD_JOURNAL] = json.dumps(journal)
        state = json.loads(podman.files[multi_node.NODE_ADD_STATE])
        state["nodes"] = [
            node for node in state["nodes"] if node.get("name") != self.registered_name
        ]
        podman.files[multi_node.NODE_ADD_STATE] = json.dumps(state)
        self.nodes = [node for node in self.nodes if node["name"] != self.registered_name]
        return 0, json.dumps({
            "refused": False,
            "rolled_back": True,
            "state_after": "NODE_ADD_ROLLED_BACK",
        })

    def resolution(self):
        address = ENV_CONTRACT_ADDRESS if self.resolves else "192.0.2.99"
        return {
            multi_node.SECOND_NODE_DOMAIN: [address],
            multi_node.SECOND_NODE_REALITY_DOMAIN: [address],
            multi_node.SECOND_NODE_VISION_DOMAIN: ["NXDOMAIN"],
        }

    def _connected(self, names):
        return {name: self.connected.get(name, True) for name in names}


class TestEnvContractCase(unittest.TestCase):
    """MN-ENV-CONTRACT: the case body itself runs, not only its assertions.

    The case had no unit test at all, so a name it referenced but never resolved
    (`REPO_IN_CONTAINER` without its `topology.` qualifier) survived every change
    and only surfaced as a `NameError` inside a 19-minute rootful run. Driving the
    body with a fake product is the cheap check that reaches that failure — and,
    now that the case registers a host of its own, that the pair is put back.
    """

    def setUp(self):
        # The zone the fixture serves is a real file the case rewrites and puts
        # back, so it lives in a directory this test owns and removes.
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.zone_path = Path(directory.name) / "zone.json"
        self.zone_path.write_text(
            json.dumps(ENV_CONTRACT_BEFORE_ZONE, sort_keys=True), encoding="utf-8",
        )

    def run_case(self, **kwargs):
        product = _EnvContractProduct(zone_path=self.zone_path, **kwargs)
        return multi_node.case_env_contract(product), product

    def run_failing(self, **kwargs):
        product = _EnvContractProduct(zone_path=self.zone_path, **kwargs)
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_env_contract(product)
        return product, caught.exception

    def add_script(self, product):
        return next(
            script for script in product.podman.scripts if "gowave-auto.sh node add" in script
        )

    def test_the_environment_contract_is_what_node_add_receives(self):
        facts, product = self.run_case()
        script = self.add_script(product)
        self.assertIn(f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node add", script)
        for export in (
            "GOWAVE_NODE_NAME='node-env'",
            f"GOWAVE_NODE_IP='{ENV_CONTRACT_ADDRESS}'",
            f"GOWAVE_NODE_DOMAIN='{multi_node.SECOND_NODE_DOMAIN}'",
            f"GOWAVE_REALITY_DOMAIN='{multi_node.SECOND_NODE_REALITY_DOMAIN}'",
            "GOWAVE_SSH_USER='root'",
            "GOWAVE_SSH_PORT='22'",
            "GOWAVE_VISION_DOMAIN=''",
        ):
            self.assertIn(export, script)
        self.assertTrue(facts.get("environment_contract_used"))
        self.assertEqual(facts.get("node_add_returncode"), 0)
        self.assertEqual(facts.get("env_node_name"), "node-env")
        self.assertEqual(facts.get("env_node_address"), ENV_CONTRACT_ADDRESS)
        self.assertEqual(facts.get("node_endpoint"), f"{ENV_CONTRACT_ADDRESS}:{multi_node.NODE_PORT}")
        self.assertIn(
            f"{ENV_CONTRACT_ADDRESS}:{multi_node.NODE_PORT}",
            facts.get("panel_node_endpoints") or [],
        )
        self.assertIs(facts.get("panel_node_connected", {}).get("node-env"), True)

    def test_the_registration_does_not_borrow_the_nodes_own_address(self):
        # The Panel keys a node by its address, so registering the Node's address
        # again is refused — the refusal `MN-DUP-ADD` owns, not this case.
        facts, product = self.run_case()
        self.assertEqual(product.host.plan.second_node_ip, facts["env_node_address"])
        self.assertNotEqual(facts["env_node_address"], product.host.plan.node_ip)

    def test_a_disabled_vision_domain_is_exported_empty_not_as_none(self):
        # The second Node publishes no Vision inbound: its zone carries no record
        # for the Vision name, so asking for one would make this host compete with
        # the Node for a certificate that name already answers for.
        facts, product = self.run_case()
        script = self.add_script(product)
        self.assertIn("GOWAVE_VISION_DOMAIN=''", script)
        self.assertNotIn("None", script)
        self.assertNotIn(
            multi_node.SECOND_NODE_VISION_DOMAIN,
            product.zone_writes[0].get("records") or {},
        )
        self.assertTrue(facts.get("environment_contract_used"))

    def test_the_second_node_is_its_own_host_for_its_own_names(self):
        facts, product = self.run_case()
        second = facts["second_node"]
        self.assertEqual(second["address"], ENV_CONTRACT_ADDRESS)
        self.assertEqual(
            second["domains"],
            sorted([multi_node.SECOND_NODE_DOMAIN, multi_node.SECOND_NODE_REALITY_DOMAIN]),
        )
        self.assertEqual(second["resolved"][multi_node.SECOND_NODE_DOMAIN], [ENV_CONTRACT_ADDRESS])
        self.assertGreaterEqual(facts["panel_hosts"]["count"], 3)

    def test_the_case_puts_the_pair_back_the_way_it_found_it(self):
        facts, product = self.run_case()
        self.assertEqual(product.podman.files, product.podman.before)
        self.assertIn("node-env-test", product.podman.removed)
        self.assertEqual(product.zone_writes[-1], ENV_CONTRACT_BEFORE_ZONE)
        cleanup = facts["cleanup"]
        self.assertTrue(cleanup["container_removed"])
        self.assertTrue(cleanup["state_digest_restored"])
        self.assertTrue(cleanup["journal_digest_restored"])
        self.assertTrue(cleanup["known_hosts_restored"])
        self.assertEqual(cleanup["undo"]["state_after"], "NODE_ADD_ROLLED_BACK")
        self.assertEqual(sorted(cleanup["nodes_after"]["names"]), ["local-node", "node-1"])
        self.assertEqual(facts["panel_inventory_after"], facts["panel_inventory_before"])

    def test_a_failed_node_add_fails_the_case_after_undoing_what_it_left(self):
        product, error = self.run_failing(add_returncode=1)
        self.assertIn("exit 1", str(error))
        self.assertEqual(product.compensations, 1)
        self.assertIn("node-env-test", product.podman.removed)
        self.assertEqual(product.podman.files, product.podman.before)
        self.assertEqual(product.zone_writes[-1], ENV_CONTRACT_BEFORE_ZONE)

    def test_a_panel_that_does_not_register_the_node_fails_the_case(self):
        product, error = self.run_failing(registered_name="node-2")
        self.assertIn("none of them is", str(error))

    def test_a_node_that_is_not_connected_fails_the_case(self):
        product, error = self.run_failing(connected={"node-env": False})
        self.assertIn("rather than connected", str(error))

    def test_the_second_address_must_answer_for_the_second_names(self):
        product, error = self.run_failing(resolves=False)
        self.assertIn("does not answer with", str(error))

    def test_a_compensation_that_refuses_the_undo_fails_the_case(self):
        product, error = self.run_failing(undo_refusal=True)
        self.assertIn("did not undo the registration", str(error))

    def test_a_record_the_case_could_not_restore_fails_the_case(self):
        # A write that never landed leaves the product's own ROLLED_BACK label in
        # the journal; the case has to read that back rather than trust its undo.
        product, error = self.run_failing(restore=False)
        self.assertIn("is not the one this case started with", str(error))


_NODE_EDGE_DOMAIN = "node.testbed.internal"
_NODE_EDGE_REALITY = "node-reality.testbed.internal"
_NODE_EDGE_INDEX = (
    b'<html><head><title>Node cover | Testbed</title>'
    b'<link rel="stylesheet" href="/static/css/site.css"></head>'
    b'<body><img src="/static/svg/logo.svg"></body></html>'
)
_NODE_EDGE_404 = b"<html><title>Not found | Testbed</title></html>"
_NODE_EDGE_INDEX_SHA = hashlib.sha256(_NODE_EDGE_INDEX).hexdigest()
_NODE_EDGE_404_SHA = hashlib.sha256(_NODE_EDGE_404).hexdigest()
_NODE_EDGE_ASSETS = {
    "static/css/site.css": b"body{font-family:serif}",
    "static/svg/logo.svg": b'<svg xmlns="http://www.w3.org/2000/svg"></svg>',
}
_NODE_EDGE_TYPES = {
    "static/css/site.css": "text/css",
    "static/svg/logo.svg": "image/svg+xml",
}
_NODE_EDGE_HTTPS_VHOST = """# Managed by GoWave Auto NGINX: Node Edge HTTPS
server {
    listen 127.0.0.1:7443 ssl proxy_protocol;
    http2 on;
    server_name node.testbed.internal;
    server_tokens off;

    root /var/www/gowave-auto-nginx/cover-reality;
    index index.html;
    error_page 404 /404.html;

    location ^~ /api/ {
        access_log /var/log/nginx/gowave-http-refusal.log gowave_node_refusal;
        return 444;
    }

    location ^~ /xhttp-down/ {
        grpc_pass grpc://127.0.0.1:10001;
    }

    location = /ws {
        proxy_pass http://127.0.0.1:10002;
    }

    location /trojan-grpc {
        grpc_pass grpc://127.0.0.1:10003;
    }

    location / {
        try_files $uri $uri/ =404;
    }
}
"""
_NODE_EDGE_COVER_VHOST = """# Managed by GoWave Auto NGINX: Node Edge Cover
server {
    listen 127.0.0.1:9443 ssl proxy_protocol;
    server_name node-reality.testbed.internal;
    ssl_protocols TLSv1.3;
    root /var/www/gowave-auto-nginx/cover-reality;
    index index.html;
    error_page 404 /404.html;
}
"""
_NODE_EDGE_VISION_VHOST = """# Managed by GoWave Auto NGINX: Node Edge Vision Fallback Cover
server {
    listen 127.0.0.1:9444 proxy_protocol;
    server_name vision.testbed.internal;
    root /var/www/gowave-auto-nginx/cover-reality;
    index index.html;
}
"""
_NODE_EDGE_PREVIEW = (
    "Edge migration preview for Node node-1:\n"
    "  Primary name (XHTTP/WS/gRPC + Cover site): node.testbed.internal -> 127.0.0.1:7443\n"
    "  Cover name (REALITY SNI):              "
    "node-reality.testbed.internal -> 127.0.0.1:8443\n"
    "  Management and subscription paths are refused; Node API stays on 3002.\n"
)
_NODE_EDGE_REFUSAL = (
    "Error: re-applying a Node rewrites its edge configuration, and there is no terminal "
    "to confirm it on.\n"
    "Rerun `gowave-auto.sh node reapply <name>` from a terminal, or pass "
    "GOWAVE_MIGRATE_EXISTING=yes to confirm; either way the Node is left unchanged until then.\n"
)
# The port 80 vhost a Node carries, and the token its webroot answers with: the
# renewal path is read through both, so a migration that takes it away is visible.
_NODE_EDGE_ACME_CHALLENGE_SHA = hashlib.sha256(
    multi_node.ACME_CHALLENGE_TOKEN.encode("utf-8")).hexdigest()
_NODE_EDGE_ACME_VHOST = (
    "present\t1\n"
    "line\t1:    listen 80 default_server;\n"
    f"line\t2:    server_name {_NODE_EDGE_DOMAIN} {_NODE_EDGE_REALITY};\n"
    f"line\t3:    root {multi_node.ACME_WEBROOT};\n"
    "webroot\t1\n"
    "enabled\tgowave\n"
)


def _node_edge_stream(routes=None):
    """The stream map the payload renders, with the routes the caller asks for."""
    routes = dict(routes or {
        _NODE_EDGE_DOMAIN: "127.0.0.1:7443",
        _NODE_EDGE_REALITY: "127.0.0.1:8443",
        "default": "127.0.0.1:8443",
    })
    lines = ["# Managed by GoWave Auto NGINX: Node Edge Stream",
             "map $ssl_preread_server_name $node_dest {"]
    lines += [f"    {name} {backend};" for name, backend in routes.items()]
    lines += [
        "}", "", "server {", "    listen 443 so_keepalive=on;",
        "    ssl_preread on;", "    proxy_protocol on;",
        "    proxy_pass $node_dest;", "}",
    ]
    return "\n".join(lines) + "\n"


def _node_edge_routes_from_text(text):
    """The map's entries, read the way the case's own parser reads them."""
    return {
        match.group(1): match.group(2)
        for match in re.finditer(r"^\s*(\S+)\s+(127\.0\.0\.1:\d+);", text, re.MULTILINE)
    }


def _node_edge_facts_output(https=None, cover_vhost=None, vision=None, stream=None,
                            routes=None, cover=None, bodies=None, assets=None):
    """One Node edge read, in the shape the facts script prints it."""
    https = _NODE_EDGE_HTTPS_VHOST if https is None else https
    cover_vhost = _NODE_EDGE_COVER_VHOST if cover_vhost is None else cover_vhost
    stream = _node_edge_stream(routes) if stream is None else stream
    cover = cover if cover is not None else {
        "index.html": hashlib.sha256(_NODE_EDGE_INDEX).hexdigest(),
        "404.html": hashlib.sha256(_NODE_EDGE_404).hexdigest(),
    }
    bodies = bodies if bodies is not None else {
        "index.html": _NODE_EDGE_INDEX, "404.html": _NODE_EDGE_404,
    }
    assets = assets if assets is not None else dict(_NODE_EDGE_ASSETS)
    lines = []
    for key, text in (("https", https), ("cover", cover_vhost), ("vision", vision)):
        if text is None:
            lines.append(f"vhost\t{key}\t0")
            continue
        raw = text.encode("utf-8")
        lines.append(f"vhost\t{key}\t1")
        lines.append(f"sha\t{key}\t{hashlib.sha256(raw).hexdigest()}")
        lines.append(f"text\t{key}\t{base64.b64encode(raw).decode('ascii')}")
    raw = stream.encode("utf-8")
    lines.append(
        f"stream\tgowave-node-stream.conf\t{base64.b64encode(raw).decode('ascii')}")
    lines.append(f"sha\tstream\t{hashlib.sha256(raw).hexdigest()}")
    for document, digest in cover.items():
        lines.append(f"cover\t{document}\t{digest}")
    for document, payload in bodies.items():
        lines.append(f"body\t{document}\t{base64.b64encode(payload).decode('ascii')}")
    for name, payload in sorted(assets.items()):
        lines.append(f"asset\t{name}\t{hashlib.sha256(payload).hexdigest()}")
    for name, backend in _node_edge_routes_from_text(stream).items():
        lines.append(f"sni\t{name}\t{backend}")
    return "\n".join(lines) + "\n"


class _NodeEdgePodman:
    """The Node's own edge files, the client's sockets, and the operator's re-apply.

    The map write is applied to the fake host's state instead of being echoed, so
    the read that follows a write reports what was written: a case that never
    installed the legacy identity would fail on its own next assertion rather
    than passing on a fixture that answered for it.
    """

    ROLES = {"aio-panel": "panel", "node-01": "node"}

    def __init__(self, facts=None, routes=None, refused_returncode=1, preview=None,
                 refusal=None, extra_output="", confirmed_returncode=0,
                 confirmed_stream=None, outcomes=None, replies=None, writes=None,
                 acme_dropped=False):
        self.stream_text = (_node_edge_stream(routes) if routes is not None
                            else _node_edge_stream())
        self.facts = facts
        self.acme_dropped = acme_dropped
        self.refused_returncode = refused_returncode
        self.preview = _NODE_EDGE_PREVIEW if preview is None else preview
        self.refusal = _NODE_EDGE_REFUSAL if refusal is None else refusal
        self.extra_output = extra_output
        self.confirmed_returncode = confirmed_returncode
        self.confirmed_stream = confirmed_stream
        self.outcomes = outcomes or {}
        self.replies = replies or {}
        self.writes = [] if writes is None else writes
        self.refusals = []
        self.confirmations = []

    def primary_on_cover(self):
        routes = _node_edge_routes_from_text(self.stream_text)
        return routes.get(_NODE_EDGE_DOMAIN) == f"127.0.0.1:{multi_node.COVER_LISTENER_PORT}"

    def exec_bash(self, container, script, check=True, input_text=None, timeout=120):
        if multi_node.NODE_EDGE_FACTS.strip() == script.strip():
            if self.facts is not None:
                return subprocess.CompletedProcess(["bash", "-lc"], 0, self.facts, "")
            return subprocess.CompletedProcess(["bash", "-lc"], 0, _node_edge_facts_output(
                stream=self.stream_text,
            ), "")
        if "base64 -d >" in script:
            payload = re.search(r"printf '%s' (\S+) \| base64 -d", script).group(1)
            self.stream_text = base64.b64decode(payload).decode("utf-8")
            self.writes.append(self.stream_text)
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                f"written\t{hashlib.sha256(self.stream_text.encode()).hexdigest()}\n", "")
        if "acme-challenge" in script and "sha256sum" in script:
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0,
                f"challenge\t{multi_node.ACME_WEBROOT}\t{_NODE_EDGE_ACME_CHALLENGE_SHA}\n", "")
        if "sites-enabled" in script:
            # A migration is allowed to rewrite the edge; taking the renewal
            # vhost with it is a defect, so the fake can be told to lose it.
            if self.acme_dropped and self.confirmations:
                return subprocess.CompletedProcess(["bash", "-lc"], 0, "present\t0\n", "")
            return subprocess.CompletedProcess(
                ["bash", "-lc"], 0, _NODE_EDGE_ACME_VHOST, "")
        if "node reapply" in script:
            if "GOWAVE_MIGRATE_EXISTING=yes" in script:
                self.confirmations.append(script)
                if self.confirmed_returncode:
                    return subprocess.CompletedProcess(
                        ["bash", "-lc"], self.confirmed_returncode, "", "re-apply failed\n")
                self.stream_text = (
                    _node_edge_stream() if self.confirmed_stream is None
                    else self.confirmed_stream)
                return subprocess.CompletedProcess(
                    ["bash", "-lc"], 0, "Node 'node-1' re-applied.\n", "")
            self.refusals.append(script)
            return subprocess.CompletedProcess(
                ["bash", "-lc"], self.refused_returncode,
                self.preview + self.extra_output, self.refusal)
        raise AssertionError(f"unexpected script on {container}: {script[:120]}")

    def exec(self, container, argv, check=True, input_text=None, timeout=120):
        attempts = json.loads(argv[3])
        entries = []
        for attempt in attempts:
            entry = {
                "label": attempt["label"],
                "address": attempt["address"],
                "port": attempt["port"],
                "outcome": self.outcomes.get(
                    attempt["label"],
                    "CONNECTED" if attempt["port"] == 443 else "REFUSED",
                ),
            }
            if attempt.get("payload_b64"):
                entry["sent_bytes"] = len(base64.b64decode(attempt["payload_b64"]))
            if attempt.get("read_reply"):
                reply, closed, timed_out = self.replies.get(attempt["label"], (b"", True, False))
                entry["reply_bytes"] = len(reply)
                entry["reply_preview"] = reply.decode("latin-1", "replace").strip()[:200]
                entry["reply_closed"] = closed
                entry["reply_timeout"] = timed_out
            entries.append(entry)
        return subprocess.CompletedProcess(argv, 0, json.dumps(entries), "")


class _NodeEdgeHost:
    """The client role, both addresses, and the fixture zone the case steers."""

    target_name = "aio-panel"
    panel_domain = topology.PANEL_DOMAIN
    reality_domain = topology.REALITY_DOMAIN
    vision_domain = None
    node_name = "node-01"
    node_domain = _NODE_EDGE_DOMAIN
    node_reality_domain = _NODE_EDGE_REALITY
    node_vision_domain = ""
    node_node_name = "node-1"
    client_name = "client-01"
    untrusted_name = "untrusted-01"

    def __init__(self, podman=None, management_open=False, absent_sni="served",
                 unmapped_lineage=None, scanner_body=None, overrides=None):
        self.podman = podman
        self.management_open = management_open
        self.absent_sni = absent_sni
        self.unmapped_lineage = unmapped_lineage
        self.scanner_body = scanner_body
        self.overrides = overrides or {}
        self.insecure = []
        self.zone_writes = []
        self._zone = {"records": {topology.PANEL_DOMAIN: {"A": ["10.89.0.10"]}}}
        self.plan = type("Plan", (), {"target_ip": "10.89.0.10", "node_ip": "10.89.0.11"})()

    def zone(self):
        return copy.deepcopy(self._zone)

    def write_dns_zone(self, zone):
        self._zone = copy.deepcopy(zone)
        self.zone_writes.append(copy.deepcopy(zone))

    def client_http(self, url, timeout=30, **kwargs):
        if kwargs.get("insecure"):
            self.insecure.append(url)
        name, _, path = url.split("://", 1)[1].partition("/")
        path = f"/{path}"
        hosts = [str(header) for header in kwargs.get("headers") or ()]
        if name == str(self.plan.node_ip):
            if self.absent_sni == "closed":
                return self._closed(url, "ConnectionResetError: [Errno 104]")
            return self._answer(url, 200, _NODE_EDGE_INDEX, self._lineage(_NODE_EDGE_REALITY))
        if name.split(".")[0] == "probe-node":
            sans = self.unmapped_lineage or self._lineage(_NODE_EDGE_REALITY)
            return self._answer(url, 200, _NODE_EDGE_INDEX, sans)
        if path.startswith(multi_node.ACME_CHALLENGE_DIR + "/"):
            token = path.rsplit("/", 1)[-1].encode("utf-8")
            return self._answer(url, 200, token, self._lineage(_NODE_EDGE_DOMAIN),
                                content_type="text/plain")
        legacy = self.podman is not None and self.podman.primary_on_cover()
        if path in self.overrides:
            return self._answer(url, 200, self.overrides[path], self._lineage(
                _NODE_EDGE_DOMAIN))
        if path.lstrip("/") in _NODE_EDGE_ASSETS and path != "/":
            asset = path.lstrip("/")
            return self._answer(
                url, 200, _NODE_EDGE_ASSETS[asset], self._lineage(_NODE_EDGE_DOMAIN),
                content_type=_NODE_EDGE_TYPES[asset],
            )
        if path == "/":
            return self._answer(url, 200, _NODE_EDGE_INDEX, self._lineage(_NODE_EDGE_DOMAIN))
        if path.startswith("/api/"):
            if legacy or self.management_open:
                return self._answer(
                    url, 404, _NODE_EDGE_404, self._lineage(_NODE_EDGE_REALITY),
                )
            return self._closed(url, "ConnectionResetError: [Errno 104] Connection reset")
        if path in multi_node.NODE_EDGE_SCANNER_PATHS and self.scanner_body is not None:
            return self._answer(
                url, 404, self.scanner_body, self._lineage(_NODE_EDGE_DOMAIN))
        return self._answer(url, 404, _NODE_EDGE_404, self._lineage(_NODE_EDGE_DOMAIN))

    @staticmethod
    def _lineage(name):
        # Both lineages of this fixture name the primary and cover names, so
        # a SAN list alone cannot tell the two listeners apart; what separates
        # them is where the request landed, which is what the body and the
        # closure are read for.
        return [_NODE_EDGE_DOMAIN, _NODE_EDGE_REALITY]

    def _answer(self, url, status, payload, sans, content_type="text/html"):
        probe = {
            "url": url,
            "method": "GET",
            "status": status,
            "headers": {"content-type": content_type},
            "body_length": len(payload),
            "body_sha256": hashlib.sha256(payload).hexdigest(),
            "body_snippet": payload[:300].decode("utf-8", "replace"),
            "peer": {"san": list(sans), "tls_version": "TLSv1.3"},
        }
        return {"url": url, "returncode": 0, "stdout": json.dumps(probe),
                "stderr": "", "probe": probe}

    def _closed(self, url, error):
        probe = {"url": url, "tls_pins": {"min": "", "max": ""}, "error": error}
        return {"url": url, "returncode": 1, "stdout": json.dumps(probe),
                "stderr": "", "probe": probe}


class _NodeEdgeProduct:
    """The Node the case reads, its Panel inventory, and the connection it waits on."""

    def __init__(self, podman, host, cluster=None, clusters=None, connected=True):
        self.podman = podman
        self.host = host
        self.cluster = cluster if cluster is not None else _node_edge_cluster()
        self.clusters = list(clusters or [])
        self.cluster_reads = 0
        self.connected = connected
        self.waits = []

    def require_node(self):
        return self.host

    def cluster_facts(self, case_id):
        self.cluster_reads += 1
        if self.clusters:
            return self.clusters[min(self.cluster_reads - 1, len(self.clusters) - 1)]
        return self.cluster

    def wait_for_node_connection(self, case_id, expected, timeout_seconds):
        """The real poll refuses when the Panel still reports the other state."""
        self.waits.append((case_id, expected, timeout_seconds))
        if bool(self.connected) is not expected:
            raise AssertionError(
                f"{case_id}: the Panel still reports {topology.NODE_NODE_NAME!r} as "
                f"{self.connected!r} after {timeout_seconds}s, expected "
                f"{'connected' if expected else 'offline'}"
            )
        return {"connected": bool(self.connected)}


def _node_edge_cluster(node_uuid="d-node-node", node_profile="d-prof-node"):
    return {
        "nodes": {"status": 200, "records": [
            {"name": "local-node", "uuid": "d-node-local", "profile": "d-prof-local",
             "inbounds": ["d-in-1"], "connected": True},
            {"name": topology.NODE_NODE_NAME, "uuid": node_uuid,
             "profile": node_profile, "inbounds": ["d-in-2"], "connected": True},
        ]},
        "hosts": {"status": 200, "records": [
            {"uuid": "d-host-1", "remark": "node-reality", "sni": _NODE_EDGE_REALITY,
             "inbound": "d-in-2", "nodes": [node_uuid]},
            {"uuid": "d-host-0", "remark": "local", "sni": topology.REALITY_DOMAIN,
             "inbound": "d-in-1", "nodes": ["d-node-local"]},
        ]},
    }


class TestNodeEdgeCase(unittest.TestCase):
    """MN-NODE-EDGE: the Node's public 443 is what a scanning client meets."""

    def run_case(self, podman=None, host=None):
        podman = podman if podman is not None else _NodeEdgePodman()
        if host is None:
            host = _NodeEdgeHost(podman=podman)
        return multi_node.case_node_edge(_NodeEdgeProduct(podman, host))

    def test_the_client_meets_the_site_the_refusals_and_the_fallback(self):
        evidence = self.run_case()
        self.assertEqual(evidence["routes"][_NODE_EDGE_DOMAIN], "127.0.0.1:7443")
        self.assertEqual(evidence["routes"][_NODE_EDGE_REALITY], "127.0.0.1:8443")
        self.assertNotIn(f"127.0.0.1:{multi_node.COVER_LISTENER_PORT}",
                         evidence["routes"].values())
        self.assertEqual(evidence["site"]["root"]["status"], 200)
        self.assertEqual(evidence["site"]["root"]["body_sha256"], _NODE_EDGE_INDEX_SHA)
        self.assertIn(_NODE_EDGE_DOMAIN, evidence["site"]["root"]["san"])
        self.assertEqual(evidence["assets"]["/static/css/site.css"]["content_type"], "text/css")
        self.assertEqual(evidence["assets"]["/static/svg/logo.svg"]["content_type"],
                         "image/svg+xml")
        self.assertEqual(evidence["unknown_path"]["body_sha256"], _NODE_EDGE_404_SHA)
        for path in multi_node.NODE_EDGE_MANAGEMENT_PATHS:
            with self.subTest(path=path):
                self.assertTrue(evidence["management"][path]["closed"])
        for path in multi_node.NODE_EDGE_SCANNER_PATHS:
            with self.subTest(path=path):
                self.assertEqual(evidence["scanners"][path]["status"], 404)
                self.assertEqual(evidence["scanners"][path]["body_sha256"],
                                 _NODE_EDGE_404_SHA)
        self.assertEqual(evidence["mismatch"]["host_header"], topology.PANEL_DOMAIN)
        self.assertNotIn(topology.PANEL_DOMAIN, evidence["mismatch"]["site"]["san"])
        self.assertTrue(evidence["mismatch"]["management"]["closed"])
        self.assertEqual(evidence["absent_sni"]["status"], 200)
        self.assertIn(_NODE_EDGE_REALITY, evidence["absent_sni"]["san"])
        self.assertEqual(evidence["unmapped_sni"]["name"],
                         multi_node.NODE_EDGE_UNMAPPED_SNI)
        self.assertIn(_NODE_EDGE_REALITY, evidence["unmapped_sni"]["san"])
        self.assertTrue(evidence["paths"]["malformed"]["reply_closed"])
        self.assertEqual(evidence["paths"][str(multi_node.COVER_LISTENER_PORT)]["outcome"],
                         "REFUSED")
        self.assertEqual(evidence["still_serving"]["status"], 200)

    def test_the_probe_name_is_written_into_the_zone_and_put_back(self):
        podman = _NodeEdgePodman()
        host = _NodeEdgeHost(podman=podman)
        self.run_case(podman=podman, host=host)
        self.assertIn(multi_node.NODE_EDGE_UNMAPPED_SNI, host.zone_writes[0]["records"])
        self.assertNotIn(multi_node.NODE_EDGE_UNMAPPED_SNI, host.zone_writes[-1]["records"])
        self.assertEqual(host.zone_writes[-1]["records"][topology.PANEL_DOMAIN],
                         {"A": ["10.89.0.10"]})

    def test_a_management_path_that_answers_instead_of_closing_is_rejected(self):
        host = _NodeEdgeHost(management_open=True)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("instead of closing the connection", str(caught.exception))
        self.assertIn("/api/", str(caught.exception))

    def test_a_scanner_path_answered_by_a_server_default_is_rejected(self):
        host = _NodeEdgeHost(scanner_body=b"<html>nginx</html>")
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("instead of the cover site's own 404.html", str(caught.exception))
        self.assertIn("/metrics", str(caught.exception))

    def test_a_vhost_with_a_second_management_block_is_rejected(self):
        https = _NODE_EDGE_HTTPS_VHOST.replace(
            "    location / {",
            "    location ^~ /api/sub/ {\n        return 444;\n    }\n\n    location / {",
        )
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_NodeEdgePodman(facts=_node_edge_facts_output(https=https)))
        self.assertIn("declares 2 `location ^~ /api/` block(s)", str(caught.exception))

    def test_a_cover_vhost_with_a_location_is_rejected(self):
        cover = _NODE_EDGE_COVER_VHOST.replace(
            "    error_page 404 /404.html;",
            "    error_page 404 /404.html;\n    location = /healthz { return 200; }",
        )
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_NodeEdgePodman(facts=_node_edge_facts_output(cover_vhost=cover)))
        self.assertIn("publishes routes it owes no handler for", str(caught.exception))

    def test_a_name_routed_straight_to_the_cover_listener_is_rejected(self):
        # A Node owns no route to 9443: REALITY reaches that site on its own.
        routes = {
            _NODE_EDGE_DOMAIN: "127.0.0.1:7443",
            _NODE_EDGE_REALITY: "127.0.0.1:8443",
            "www.node.testbed.internal": f"127.0.0.1:{multi_node.COVER_LISTENER_PORT}",
            "default": "127.0.0.1:8443",
        }
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_NodeEdgePodman(routes=routes))
        self.assertIn("straight to the cover listener", str(caught.exception))

    def test_a_vision_vhost_without_a_vision_name_is_rejected(self):
        facts = _node_edge_facts_output(vision=_NODE_EDGE_VISION_VHOST)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(_NodeEdgePodman(facts=facts))
        self.assertIn("although this deployment has no Vision name", str(caught.exception))

    def test_a_vision_name_without_its_vhost_is_rejected(self):
        host = _NodeEdgeHost()
        host.node_vision_domain = "vision.testbed.internal"
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("has no /etc/nginx/conf.d/gowave-node-vision-fallback.conf",
                      str(caught.exception))

    def test_a_malformed_handshake_answered_with_http_is_rejected(self):
        podman = _NodeEdgePodman(replies={
            "node-443-malformed": (b"HTTP/1.1 400 Bad Request\r\n", True, False),
        })
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("was answered with an HTTP response", str(caught.exception))

    def test_an_unconfigured_name_served_by_another_lineage_is_rejected(self):
        host = _NodeEdgeHost(unmapped_lineage=["panel.testbed.internal"])
        with self.assertRaises(AssertionError) as caught:
            self.run_case(host=host)
        self.assertIn("the fallback did not reach the cover", str(caught.exception))


class TestNodeMigrationCase(unittest.TestCase):
    """MN-MIGRATE: a legacy Node edge is rewritten only on the operator's word."""

    def run_case(self, podman=None, host=None, clusters=None, connected=True):
        podman = podman if podman is not None else _NodeEdgePodman()
        if host is None:
            host = _NodeEdgeHost(podman=podman)
        product = _NodeEdgeProduct(
            podman, host, clusters=clusters, connected=connected,
        )
        return multi_node.case_node_migration(product), product

    def test_the_legacy_edge_is_read_and_only_the_confirmed_run_adopts_it(self):
        podman = _NodeEdgePodman()
        evidence, product = self.run_case(podman=podman)
        self.assertEqual(
            evidence["legacy"]["routes"][_NODE_EDGE_DOMAIN],
            f"127.0.0.1:{multi_node.COVER_LISTENER_PORT}",
        )
        self.assertEqual(evidence["legacy"]["management_path"]["status"], 404)
        self.assertEqual(evidence["legacy"]["management_path"]["body_sha256"],
                         _NODE_EDGE_404_SHA)
        self.assertEqual(evidence["refused"]["returncode"], 1)
        self.assertEqual(len(podman.refusals), 1)
        self.assertNotIn("GOWAVE_MIGRATE_EXISTING=yes", podman.refusals[0])
        self.assertEqual(len(podman.confirmations), 1)
        self.assertIn("GOWAVE_MIGRATE_EXISTING=yes", podman.confirmations[0])
        self.assertEqual(evidence["adopted"]["routes"][_NODE_EDGE_DOMAIN], "127.0.0.1:7443")
        self.assertTrue(evidence["adopted"]["management"]["closed"])
        self.assertEqual(evidence["renewal"]["challenge"]["status"], 200)
        self.assertEqual(evidence["renewal"]["challenge"]["body_sha256"],
                         _NODE_EDGE_ACME_CHALLENGE_SHA)
        self.assertTrue(evidence["renewal_unchanged"])
        self.assertTrue(evidence["identity_unchanged"])
        self.assertTrue(evidence["connected"])
        self.assertEqual(podman.writes, [
            multi_node.legacy_map_text(
                multi_node.NODE_MIGRATION_CASE_ID, _node_edge_stream(), _NODE_EDGE_DOMAIN,
            ),
        ])
        self.assertEqual(product.waits, [(multi_node.NODE_MIGRATION_CASE_ID, True,
                                          multi_node.RESTART_TIMEOUT_SECONDS)])

    def test_a_refused_reapply_that_streams_the_payload_is_rejected(self):
        podman = _NodeEdgePodman(
            extra_output="Re-applying the Node payload to 'node-1' (10.89.0.11:22)...\n",
        )
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("streamed the payload anyway", str(caught.exception))

    def test_a_refusal_without_the_promised_route_is_rejected(self):
        podman = _NodeEdgePodman(preview=(
            "Edge migration preview for Node node-1:\n"
            "  Cover name (REALITY SNI): "
            "node-reality.testbed.internal -> 127.0.0.1:8443\n"
        ))
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("the identity this run would serve", str(caught.exception))

    def test_a_confirmed_run_that_changes_the_registration_is_rejected(self):
        clusters = [
            _node_edge_cluster(),
            _node_edge_cluster(node_uuid="d-node-recreated"),
        ]
        with self.assertRaises(AssertionError) as caught:
            self.run_case(clusters=clusters)
        self.assertIn("changed what the Panel publishes about it", str(caught.exception))

    def test_a_node_that_does_not_reconnect_fails_the_case(self):
        with self.assertRaises(AssertionError) as caught:
            self.run_case(connected=False)
        self.assertIn("still reports 'node-1' as False", str(caught.exception))

    def test_a_failed_confirmed_run_restores_the_map_it_replaced(self):
        podman = _NodeEdgePodman(confirmed_returncode=1)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("the confirmed `node reapply` exited 1", str(caught.exception))
        self.assertEqual(podman.stream_text, _node_edge_stream())
        self.assertEqual(len(podman.writes), 2)
        self.assertEqual(podman.writes[-1], _node_edge_stream())

    def test_a_map_without_the_primary_line_is_refused_before_it_is_rewritten(self):
        routes = {
            _NODE_EDGE_REALITY: "127.0.0.1:8443",
            "default": "127.0.0.1:8443",
        }
        with self.assertRaises(AssertionError) as caught:
            multi_node.legacy_map_text(
                multi_node.NODE_MIGRATION_CASE_ID, _node_edge_stream(routes),
                _NODE_EDGE_DOMAIN,
            )
        self.assertIn("instead of exactly one", str(caught.exception))

    def test_a_migration_that_drops_the_renewal_vhost_is_rejected(self):
        podman = _NodeEdgePodman(acme_dropped=True)
        with self.assertRaises(AssertionError) as caught:
            self.run_case(podman=podman)
        self.assertIn("no port 80 ACME vhost", str(caught.exception))

    def test_both_new_cases_run_once_in_their_own_windows(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        suite = multi_node.cases(_StubPodman(Path(tmp.name)))
        ids = [case.id for case in suite]
        self.assertEqual(ids.count(multi_node.NODE_EDGE_CASE_ID), 1)
        self.assertEqual(ids.count(multi_node.NODE_MIGRATION_CASE_ID), 1)
        self.assertLess(ids.index(multi_node.COVER_ROUTE_CASE_ID),
                        ids.index(multi_node.NODE_EDGE_CASE_ID))
        self.assertLess(ids.index(multi_node.NODE_EDGE_CASE_ID),
                        ids.index(multi_node.NODE_MIGRATION_CASE_ID))
        self.assertLess(ids.index(multi_node.NODE_MIGRATION_CASE_ID),
                        ids.index(multi_node.ACME80_CASE_ID))
        cases = {case.id: case for case in suite}
        self.assertEqual(cases[multi_node.NODE_EDGE_CASE_ID].timeout_seconds,
                         multi_node.NODE_EDGE_TIMEOUT_SECONDS)
        self.assertEqual(cases[multi_node.NODE_MIGRATION_CASE_ID].timeout_seconds,
                         multi_node.NODE_MIGRATION_TIMEOUT_SECONDS)
        self.assertEqual(cases[multi_node.NODE_EDGE_CASE_ID].topology, "multi-node")


class TestInsecurePeerSan(unittest.TestCase):
    """The independent probe reports SAN even when it does not verify the peer.

    The no-SNI and unmapped-SNI reads run with verification off, and CPython's
    `getpeercert()` returns an empty mapping under CERT_NONE. Reading that as "the
    certificate names nothing" failed MN-NODE-EDGE while the Node served its
    cover lineage: the names are on the wire in the DER, so the probe
    decodes them instead.
    """

    def test_a_peer_certificate_is_decoded_when_verification_is_off(self):
        from tools.podman_e2e import http_probe
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "key.pem"
            certificate = Path(directory) / "cert.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(key), "-out", str(certificate), "-days", "1",
                 "-subj", "/CN=",
                 "-addext", "subjectAltName=DNS:node-reality.testbed.internal"],
                check=True, capture_output=True,
            )
            der = ssl.PEM_cert_to_DER_cert(certificate.read_text(encoding="ascii"))

        class UnverifiedPeer:
            def getpeercert(self, binary_form=False):
                return der if binary_form else {}

            def version(self):
                return "TLSv1.3"

        report = http_probe.peer_report(UnverifiedPeer())
        self.assertIn("node-reality.testbed.internal", report.get("san") or [])


class TestNodeResumeAndComposedMixedCase(unittest.TestCase):
    """MN-NODE-RESUME and MN-COMPOSED-MIXED are declared once, in their windows.

    Both observe a healthy cluster, so they must run after the edge is adopted
    (migration) and before the lifecycle cases that revoke a client and fault the
    Node's own unit — no case observing a healthy cluster may run after those.
    """

    def _suite(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return multi_node.cases(_StubPodman(Path(tmp.name)))

    def test_both_cases_run_once_in_their_own_windows(self):
        suite = self._suite()
        ids = [case.id for case in suite]
        self.assertEqual(ids.count(multi_node.NODE_RESUME_CASE_ID), 1)
        self.assertEqual(ids.count(multi_node.COMPOSED_MIXED_CASE_ID), 1)
        self.assertLess(ids.index(multi_node.NODE_MIGRATION_CASE_ID),
                        ids.index(multi_node.NODE_RESUME_CASE_ID))
        self.assertLess(ids.index(multi_node.NODE_RESUME_CASE_ID),
                        ids.index(multi_node.COMPOSED_MIXED_CASE_ID))
        self.assertLess(ids.index(multi_node.COMPOSED_MIXED_CASE_ID),
                        ids.index(multi_node.REVOCATION_CASE_ID))

    def test_each_case_keeps_its_topology_and_ceiling(self):
        cases = {case.id: case for case in self._suite()}
        resume = cases[multi_node.NODE_RESUME_CASE_ID]
        composed = cases[multi_node.COMPOSED_MIXED_CASE_ID]
        self.assertEqual(resume.topology, "multi-node")
        self.assertEqual(composed.topology, "multi-node")
        self.assertEqual(resume.timeout_seconds,
                         multi_node.NODE_RESUME_TIMEOUT_SECONDS)
        self.assertEqual(composed.timeout_seconds,
                         multi_node.COMPOSED_MIXED_TIMEOUT_SECONDS)
        self.assertGreater(resume.timeout_seconds, 0)
        self.assertGreater(composed.timeout_seconds, 0)

    # The interruption is the one claim the case cannot make from a container
    # alone: the signal has to reach the product, and the status it exited with
    # has to be the product's. These drive the launcher for real — a shell, a
    # session, a signal and a status file — instead of trusting the rendered text.

    def _launch(self, tmp: str, body: str) -> subprocess.Popen:
        script = multi_node.interruption_launcher_script(body, state_dir=tmp)
        process = subprocess.Popen(
            ["bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(lambda: process.poll() is None and process.kill())
        return process

    def _recorded_pid(self, tmp: str) -> int:
        path = Path(tmp) / "pid"
        for _ in range(200):
            try:
                return int(path.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                time.sleep(0.05)
        self.fail("the launcher recorded no product pid")

    def _process_group(self, pid: int) -> int:
        result = subprocess.run(
            ["ps", "-o", "pgid=", "-p", str(pid)], capture_output=True, text=True,
        )
        return int(result.stdout.strip() or 0)

    def test_the_signal_reaches_the_recorded_process_group_and_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            process = self._launch(tmp, "exec sleep 30")
            pid = self._recorded_pid(tmp)
            self.assertEqual(self._process_group(pid), pid,
                             "the product is not the leader of its own process group")
            subprocess.run(["kill", "-TERM", "--", f"-{pid}"], check=False)
            _out, err = process.communicate(timeout=60)
            self.assertEqual(process.returncode, 0,
                             f"the launcher's own exit is not the product's: {err!r}")
            status = int(Path(tmp, "status").read_text(encoding="utf-8").strip())
            self.assertEqual(status, 143)
            multi_node.require_interrupted_product(
                multi_node.COMPOSED_MIXED_CASE_ID, process, status,
            )

    def test_a_trapped_signal_is_refused_by_the_same_assertion(self):
        # The review's mutation: the product keeps a handler, so the signal no
        # longer terminates it. A green case here would be green for any outcome.
        with tempfile.TemporaryDirectory() as tmp:
            process = self._launch(tmp, multi_node.INTERRUPT_TRAPPED_RETRY)
            pid = self._recorded_pid(tmp)
            subprocess.run(["kill", "-TERM", "--", f"-{pid}"], check=False)
            process.communicate(timeout=60)
            status = int(Path(tmp, "status").read_text(encoding="utf-8").strip())
            self.assertEqual(status, 0)
            with self.assertRaisesRegex(AssertionError, "not terminated by SIGTERM"):
                multi_node.require_interrupted_product(
                    multi_node.COMPOSED_MIXED_CASE_ID, process, status,
                )

    def test_a_wrapper_death_is_not_evidence_of_a_kill(self):
        killed_wrapper = subprocess.CompletedProcess([], -15, "", "")
        with self.assertRaisesRegex(AssertionError, "launcher exited"):
            multi_node.require_interrupted_product(
                multi_node.COMPOSED_MIXED_CASE_ID, killed_wrapper, 143,
            )

    def test_a_missing_status_is_not_evidence_of_a_kill(self):
        completed = subprocess.CompletedProcess([], 0, "", "")
        with self.assertRaisesRegex(AssertionError, "recorded no product exit status"):
            multi_node.require_interrupted_product(
                multi_node.COMPOSED_MIXED_CASE_ID, completed, None,
            )

    def test_the_launcher_records_the_pid_before_the_product_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            process = self._launch(tmp, "exec sleep 30")
            pid = self._recorded_pid(tmp)
            # The pid file names a live process, so the case can address it while
            # the product is still working rather than after it already exited.
            self.assertEqual(subprocess.run(["kill", "-0", str(pid)]).returncode, 0)
            subprocess.run(["kill", "-TERM", "--", f"-{pid}"], check=False)
            process.communicate(timeout=60)

    def test_a_second_launch_does_not_read_the_first_launch_pid(self):
        # Measured in run podman-multi-node-20261129T221843-c3b62f19: the trapped
        # signal probe polled the directory the real retry had already written,
        # took that dead pid for its own, signalled nothing, and the case failed
        # with "the trapped-signal probe never exited". Each launch now owns a
        # directory, and this proves a stale pid in one is not read from another.
        with tempfile.TemporaryDirectory() as root:
            retry_dir = Path(root) / "retry"
            probe_dir = Path(root) / "probe"
            retry_dir.mkdir()
            probe_dir.mkdir()
            first = self._launch(str(retry_dir), "exec sleep 30")
            first_pid = self._recorded_pid(str(retry_dir))
            subprocess.run(["kill", "-TERM", "--", f"-{first_pid}"], check=False)
            first.communicate(timeout=60)
            self.assertTrue((retry_dir / "pid").is_file(),
                            "the stale pid file is the input this regression needs")

            class _Podman:
                def exec_bash(self, _container, _script, **_kwargs):
                    try:
                        text = (probe_dir / "pid").read_text(encoding="utf-8").strip()
                    except OSError:
                        text = ""
                    return subprocess.CompletedProcess([], 0, text, "")

            product = types.SimpleNamespace(podman=_Podman())
            second = self._launch(str(probe_dir), "exec sleep 30")
            second_pid = multi_node.wait_for_recorded_pid(
                product, "target", multi_node.COMPOSED_MIXED_CASE_ID,
                timeout=30, state_dir=str(probe_dir),
            )
            self.assertNotEqual(second_pid, first_pid,
                                "the second launch read the first launch's dead pid")
            self.assertEqual(self._process_group(second_pid), second_pid)
            subprocess.run(["kill", "-TERM", "--", f"-{second_pid}"], check=False)
            second.communicate(timeout=60)


class TestNginxPinCase(unittest.TestCase):
    """NGX-PIN reads the pin back from the hosts, not from the installer's word.

    The unit suite already proves the selection logic against a stubbed
    toolchain; this case is the one that proves an installed host carries the
    approved revision, the Stream SNI build and the downloaded origin.
    """

    STREAM = "configure arguments: --with-stream --with-stream_ssl_preread_module\n"
    HISTORY = "Commandline: apt-get install nginx_1.30.8-1~trixie_amd64.deb\n"

    def facts(self, *, package="nginx\t1.30.8-1~trixie\n", built=STREAM, history=HISTORY):
        answers = {
            "dpkg-query -W nginx": package,
            "nginx -V 2>&1": built,
            "cat /var/log/apt/history.log 2>/dev/null": history,
        }

        class Product:
            distribution = "debian-13"
            podman = types.SimpleNamespace(
                exec_bash=lambda container, command, **kwargs: subprocess.CompletedProcess(
                    command, 0, answers[command], ""),
            )

        return multi_node.nginx_pin_facts(Product(), "NGX-PIN", "panel", "aio-x", "trixie")

    def test_the_pinned_revision_stream_build_and_origin_are_read_back(self):
        self.assertEqual(self.facts(), {
            "version": "1.30.8-1~trixie",
            "stream": "static",
            "origin": "approved download",
        })

    def test_a_distribution_revision_is_refused(self):
        # `1.26.3-3+deb13u11` is what trixie's archive ships: a host left on it
        # is outside the pin, and the case must say so instead of accepting a
        # package that merely looks like nginx.
        with self.assertRaisesRegex(Exception, "expected 'nginx 1.30.8-1~trixie'"):
            self.facts(package="nginx\t1.26.3-3+deb13u11\n")

    def test_a_build_without_stream_sni_is_refused(self):
        with self.assertRaisesRegex(Exception, "does not report --with-stream_ssl_preread_module"):
            self.facts(built="configure arguments: --with-stream\n")

    def test_an_install_without_the_downloaded_package_is_refused(self):
        with self.assertRaisesRegex(Exception, "did not come from the approved download"):
            self.facts(history="Install: nginx:amd64 (1.30.8-1~trixie)\n")

    def test_a_distribution_without_an_approved_suite_is_refused(self):
        class Product:
            distribution = "alpine-3.22"

        with self.assertRaisesRegex(Exception, "has no approved NGINX suite"):
            multi_node.case_nginx_pin(Product())


class TestLogSafeBothNodes(unittest.TestCase):
    """MN-LOG-SAFE: neither role's records carry the text its listeners received."""

    def facts(self):
        files = (
            "access.log", "error.log", "gowave-http-refusal.log",
            "gowave-cover-access.log", "gowave-edge-access.log",
        )
        counts = {name: {"marker": 0, "refusal": 0, "lines": 0} for name in files}
        counts["gowave-http-refusal.log"] = {"marker": 0, "refusal": 1, "lines": 1}
        counts["gowave-cover-access.log"] = {"marker": 0, "refusal": 0, "lines": 1}
        counts["gowave-edge-access.log"] = {"marker": 0, "refusal": 0, "lines": 1}
        return {
            "requests": {
                "port_80": {"status": 301},
                "primary_https": {"status": 200},
                "refusal": {"status": 0},
                "parser_error": {"status": 400},
            },
            "windows": {name: {"complete": True, "bytes": 0} for name in files},
            "counts": counts,
            "journal": {"complete": True, "bytes": 0, "marker": 0},
        }

    def product(self, panel=None, node=None):
        class Podman:
            def __init__(self):
                self.calls = []

            def exec_bash(self, container, script, check=False, timeout=0):
                self.calls.append((container, script))
                body = panel if container == "panel-1" else node
                return subprocess.CompletedProcess(
                    ["bash", "-lc", script], 0, json.dumps(body), "",
                )

        host = types.SimpleNamespace(
            target_name="panel-1",
            node_name="node-1",
            panel_domain="panel.testbed.internal",
            reality_domain="reality.testbed.internal",
            vision_domain=multi_node.topology.VISION_DOMAIN,
            node_domain=multi_node.topology.NODE_DOMAIN,
            node_reality_domain=multi_node.topology.NODE_REALITY_DOMAIN,
            node_vision_domain=None,
        )
        panel_product = types.SimpleNamespace(dashboard_path=lambda: "/pfx/")
        product = types.SimpleNamespace(
            podman=Podman(), require_node=lambda: host, panel=panel_product,
        )
        return product

    def test_both_roles_are_probed_with_their_own_names(self):
        product = self.product(self.facts(), self.facts())
        evidence = multi_node.case_log_safe_both_nodes(product)
        self.assertEqual(evidence["panel_marker_occurrences"], 0)
        self.assertEqual(evidence["node_marker_occurrences"], 0)
        self.assertTrue(evidence["panel_vision_exercised"])
        self.assertFalse(evidence["node_vision_exercised"])
        commands = {container: script for container, script in product.podman.calls}
        self.assertIn("--name panel.testbed.internal", commands["panel-1"])
        self.assertIn("--cover reality.testbed.internal", commands["panel-1"])
        self.assertIn("--vision vision.testbed.internal", commands["panel-1"])
        self.assertIn("--name node.testbed.internal", commands["node-1"])
        self.assertIn("--cover node-reality.testbed.internal", commands["node-1"])
        self.assertIn("--insecure", commands["node-1"])
        self.assertNotIn("--vision", commands["node-1"])
        self.assertIn("--ca ", commands["panel-1"])
        self.assertNotIn("--insecure", commands["panel-1"])

    def test_a_marker_in_the_node_records_names_the_node(self):
        node = self.facts()
        node["counts"]["access.log"] = {"marker": 2, "refusal": 0, "lines": 2}
        product = self.product(self.facts(), node)
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_log_safe_both_nodes(product)
        self.assertIn("node:", str(caught.exception))
        self.assertIn("carry the plant marker", str(caught.exception))

    def test_a_marker_in_the_panel_records_names_the_panel(self):
        panel = self.facts()
        panel["counts"]["error.log"] = {"marker": 1, "refusal": 0, "lines": 1}
        product = self.product(panel, self.facts())
        with self.assertRaises(AssertionError) as caught:
            multi_node.case_log_safe_both_nodes(product)
        self.assertIn("panel:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
