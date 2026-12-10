#!/usr/bin/env python3
"""Suite nonroot: the subscription a Multi-Node cluster hands its client.

5.6 is the first case that reads the Panel's *public* output for a cluster
rather than for a single node. What a case can get wrong here is not the YAML
Mihomo parses — the shared subscription cases already cover that — but the
wiring around it: which names the served list must dial, which SNI it must
present, whether the client engines can resolve the Node at all, and whether
the inventory the Panel publishes is really both nodes' rather than the
one-node default. Each of those turns a Working cluster into a subscription a
client cannot use, so each is held here.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tests.test_podman_subscriptions import (  # noqa: E402
    SHORT_UUID, StubEngineHost, engine_representations, engine_result,
    engine_share_links, installed_product, panel_result, served_facts,
)
from tests.test_podman_topology import FakePodman  # noqa: E402
from tests.test_podman_traffic import StubIngress  # noqa: E402
from tools.podman_e2e import aio, matrix, multi_node, topology, traffic_probe  # noqa: E402


class TestSubscriptionDomains(unittest.TestCase):
    """A subscription is complete only when every node appears on the right side."""

    def _aio(self, vision_domain=None):
        return topology.AioTopology(
            FakePodman(), egress_resolvers=["192.0.2.53"], vision_domain=vision_domain,
        )

    def _cluster(self, node_vision_domain=None):
        return topology.MultiNodeTopology(
            FakePodman(), egress_resolvers=["192.0.2.53"],
            node_vision_domain=node_vision_domain,
        )

    def test_the_single_node_dials_its_own_name_and_presents_its_reality_sni(self):
        domains = self._aio().subscription_domains()
        self.assertEqual(domains["allowed"], {topology.PANEL_DOMAIN, topology.REALITY_DOMAIN})
        self.assertEqual(domains["required_hosts"], {topology.PANEL_DOMAIN})
        self.assertEqual(domains["required_snis"], {topology.REALITY_DOMAIN},
                         "a REALITY inbound is dialled by the node name and presents its own SNI")

    def test_the_single_node_vision_name_is_required_on_both_sides(self):
        domains = self._aio(topology.VISION_DOMAIN).subscription_domains()
        self.assertIn(topology.VISION_DOMAIN, domains["required_hosts"])
        self.assertIn(topology.VISION_DOMAIN, domains["required_snis"])

    def test_the_cluster_requires_the_node_beside_the_panel(self):
        domains = self._cluster().subscription_domains()
        self.assertEqual(domains["required_hosts"],
                         {topology.PANEL_DOMAIN, topology.NODE_DOMAIN})
        self.assertEqual(domains["required_snis"],
                         {topology.REALITY_DOMAIN, topology.NODE_REALITY_DOMAIN})
        self.assertEqual(domains["allowed"], {
            topology.PANEL_DOMAIN, topology.REALITY_DOMAIN,
            topology.NODE_DOMAIN, topology.NODE_REALITY_DOMAIN,
        })

    def test_the_node_vision_name_is_required_on_both_sides(self):
        domains = self._cluster(topology.NODE_VISION_DOMAIN).subscription_domains()
        self.assertIn(topology.NODE_VISION_DOMAIN, domains["required_hosts"])
        self.assertIn(topology.NODE_VISION_DOMAIN, domains["required_snis"])
        self.assertIn(topology.NODE_VISION_DOMAIN, domains["allowed"])

    def test_every_name_a_subscription_may_dial_is_pinned_in_the_client_engines(self):
        for host in (self._aio(), self._aio(topology.VISION_DOMAIN),
                     self._cluster(), self._cluster(topology.NODE_VISION_DOMAIN)):
            self.assertEqual(set(host.engine_hosts()), host.subscription_domains()["allowed"])

    def test_the_node_names_resolve_to_the_node_not_the_panel(self):
        host = self._cluster(topology.NODE_VISION_DOMAIN)
        hosts = host.engine_hosts()
        for name in host.node_domains():
            self.assertEqual(hosts[name], str(host.plan.node_ip),
                             f"{name} pinned to the Panel would make the client dial the wrong node")
        for name in set(hosts) - host.node_domains():
            self.assertEqual(hosts[name], str(host.plan.target_ip))
        self.assertNotEqual(host.plan.node_ip, host.plan.target_ip)


class TestClusterSubscriptionInventory(unittest.TestCase):
    """The Panel publishes the squad's inbounds, so both nodes' profiles are served."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _product(self, vision=False, node_vision=False):
        return multi_node.MultiNodeProduct(
            FakePodman(), vision=vision, node_vision=node_vision,
        )

    def test_the_published_inventory_is_both_nodes_in_matrix_order(self):
        data = matrix.load()
        expected = [str(inbound["id"]) for inbound in matrix.inbounds(data, vision=False)] * 2
        product = self._product()
        self.assertEqual(
            [str(inbound["id"]) for inbound in product.panel.subscription_inbounds()],
            expected,
        )

    def test_the_published_inventory_matches_the_cluster_inbound_total(self):
        for flags in ((False, False), (True, False), (False, True), (True, True)):
            product = self._product(*flags)
            self.assertEqual(product.panel.subscription_inbound_count,
                             product.expected_inbound_total, flags)

    def test_the_protocol_split_follows_the_per_node_configuration(self):
        expected = {
            (False, False): {"vless": 6, "trojan": 2, "hysteria2": 2},
            (True, False): {"vless": 7, "trojan": 2, "hysteria2": 2},
            (False, True): {"vless": 7, "trojan": 2, "hysteria2": 2},
            (True, True): {"vless": 8, "trojan": 2, "hysteria2": 2},
        }
        for flags, counts in expected.items():
            product = self._product(*flags)
            self.assertEqual(aio.subscription_protocol_counts(product.panel), counts, flags)

    def test_the_single_node_product_keeps_its_own_inventory(self):
        product = aio.AioProduct(FakePodman())
        self.assertIsNone(product.subscription_inbounds_override)
        self.assertEqual(product.subscription_inbound_count, 5)
        self.assertEqual(aio.subscription_protocol_counts(product),
                         {"vless": 3, "trojan": 1, "hysteria2": 1})


class _ClusterHost(StubEngineHost):
    """The Multi-Node host interface a subscription case reads, without containers.

    The domains are written out rather than recomputed: what a cluster must
    publish is the topology's rule, and it is covered above. What this double
    answers is only "the case asked the host, and the host named the Node".
    """

    def subscription_domains(self):
        return {
            "allowed": {
                topology.PANEL_DOMAIN, topology.REALITY_DOMAIN,
                topology.NODE_DOMAIN, topology.NODE_REALITY_DOMAIN,
            },
            "required_hosts": {topology.PANEL_DOMAIN, topology.NODE_DOMAIN},
            "required_snis": {topology.REALITY_DOMAIN, topology.NODE_REALITY_DOMAIN},
        }


class TestNodeSubscriptionCases(unittest.TestCase):
    """SUB-SERVED and SUB-B64 refuse a subscription that leaves the Node out."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.context = type("_Context", (), {"topology_name": "multi-node"})()

    def _product(self, engine, served=None):
        product, _ = installed_product(
            self.context,
            host_scripts=[panel_result({"subscriptions": served or served_facts()})],
        )
        product.host = _ClusterHost([engine_result(engine)])
        return product

    def test_the_share_link_list_must_dial_the_node(self):
        product = self._product(engine_share_links())
        with self.assertRaises(AssertionError) as caught:
            aio.case_share_links(product)
        self.assertIn(topology.NODE_DOMAIN, str(caught.exception))
        self.assertIn("no link dials", str(caught.exception))

    def test_the_share_link_list_must_present_the_node_sni(self):
        product = self._product(engine_share_links({
            "hosts": [topology.PANEL_DOMAIN, topology.NODE_DOMAIN],
        }))
        with self.assertRaises(AssertionError) as caught:
            aio.case_share_links(product)
        self.assertIn(topology.NODE_REALITY_DOMAIN, str(caught.exception))
        self.assertIn("SNI", str(caught.exception))

    def test_a_list_dialling_both_nodes_is_accepted(self):
        product = self._product(engine_share_links({
            "hosts": [topology.PANEL_DOMAIN, topology.NODE_DOMAIN],
            "snis": [topology.REALITY_DOMAIN, topology.NODE_REALITY_DOMAIN],
        }))
        evidence = aio.case_share_links(product)
        self.assertIn(topology.NODE_DOMAIN, evidence["hosts"])

    def test_the_mihomo_yaml_must_address_the_node(self):
        product = self._product(engine_representations())
        with self.assertRaises(AssertionError) as caught:
            aio.case_subscriptions(product)
        self.assertIn(topology.NODE_DOMAIN, str(caught.exception))
        self.assertIn("Mihomo", str(caught.exception))

    def test_a_yaml_addressing_both_nodes_is_accepted(self):
        engine = engine_representations()
        engine["mihomo"]["proxy_endpoints"] = [
            {"name": "REALITY", "type": "vless", "server": topology.PANEL_DOMAIN},
            {"name": "XHTTP", "type": "vless", "server": topology.PANEL_DOMAIN},
            {"name": "WS", "type": "vless", "server": topology.NODE_DOMAIN},
            {"name": "TROJAN", "type": "trojan", "server": topology.NODE_DOMAIN},
        ]
        product = self._product(engine)
        evidence = aio.case_subscriptions(product)
        self.assertEqual(evidence["mihomo_servers"],
                         f"{topology.NODE_DOMAIN},{topology.PANEL_DOMAIN}")
        self.assertEqual(evidence["short_uuid_length"], len(SHORT_UUID))

    def test_the_clash_subset_grows_with_the_cluster(self):
        # GenerateClash keeps only the trojan subset, and each node issues one, so
        # a two-node Panel serves two Clash proxies. A single-node expectation
        # here failed the live run podman-multi-node-20261112T205435-fb78f4c3 with
        # "the clash YAML declares 2 proxies, expected 1" while the Panel was right.
        data = matrix.load()
        cluster = (matrix.inbounds(data, vision=False) * 2)
        dials = engine_representations()["xray_json"]["dials"]
        node_dials = [dict(dial) for dial in dials]
        for dial in node_dials:
            dial["tag"] = f"{dial['tag']}-node"
            dial["address"] = topology.NODE_DOMAIN
            dial["sni"] = (topology.NODE_REALITY_DOMAIN
                           if dial["sni"] == topology.REALITY_DOMAIN else topology.NODE_DOMAIN)
        records = [dict(record) for record in served_facts()["hosts"]["records"]]
        node_records = [dict(record) for record in records]
        for record in node_records:
            record["remark"] = record["remark"].replace("@local-node", "@node-1")
            record["address"] = topology.NODE_DOMAIN
            record["sni"] = (topology.NODE_REALITY_DOMAIN
                             if record["sni"] == topology.REALITY_DOMAIN else topology.NODE_DOMAIN)
        engine = engine_representations({
            "base64.link_count": 10,
            "xray_json.entries": 10,
            "xray_json.dials": dials + node_dials,
            "mihomo.proxies": 10,
            "mihomo.proxy_endpoints": [
                {"name": "REALITY", "type": "vless", "server": topology.PANEL_DOMAIN},
                {"name": "XHTTP", "type": "vless", "server": topology.PANEL_DOMAIN},
                {"name": "WS", "type": "vless", "server": topology.PANEL_DOMAIN},
                {"name": "TROJAN", "type": "trojan", "server": topology.PANEL_DOMAIN},
                {"name": "HYSTERIA2", "type": "hysteria2", "server": topology.PANEL_DOMAIN},
                {"name": "REALITY-node", "type": "vless", "server": topology.NODE_DOMAIN},
                {"name": "XHTTP-node", "type": "vless", "server": topology.NODE_DOMAIN},
                {"name": "WS-node", "type": "vless", "server": topology.NODE_DOMAIN},
                {"name": "TROJAN-node", "type": "trojan", "server": topology.NODE_DOMAIN},
                {"name": "HYSTERIA2-node", "type": "hysteria2", "server": topology.NODE_DOMAIN},
            ],
            "clash.proxies": 2,
            "singbox.outbounds": 10,
        })
        product = self._product(
            engine, served_facts({"hosts.records": records + node_records}),
        )
        product.subscription_inbounds_override = cluster
        evidence = aio.case_subscriptions(product)
        self.assertEqual(evidence["clash_proxies"], 2)
        self.assertEqual(evidence["mihomo_proxies"], 10)
        self.assertEqual(evidence["host_records"], 10)
        self.assertEqual(evidence["host_record_mismatches"], 0)


# The network the data-plane doubles hand out, so both nodes' egress addresses
# exist without starting a single container.
DATA_PLAN = topology.NetworkPlan(subnet="203.0.114.0/24")


class TestNodeNames(unittest.TestCase):
    """Each node answers with its own names and its own egress address.

    A cluster serves the same transport/security pairs on both nodes, so these
    three facts are the only thing that tells a Node tuple from a Panel one.
    """

    def _aio(self, vision_domain=None):
        return topology.AioTopology(
            FakePodman(), egress_resolvers=["192.0.2.53"], vision_domain=vision_domain,
        )

    def _cluster(self, node_vision_domain=None):
        return topology.MultiNodeTopology(
            FakePodman(), egress_resolvers=["192.0.2.53"],
            node_vision_domain=node_vision_domain,
        )

    def test_the_single_node_answers_with_its_own_names(self):
        host = self._aio()
        for node in ("", "local"):
            self.assertEqual(
                host.node_names(node),
                {"dial": topology.PANEL_DOMAIN, "reality": topology.REALITY_DOMAIN, "vision": ""},
            )
            self.assertEqual(host.node_data_ip(node), str(host.plan.data_target_ip))

    def test_the_single_node_refuses_to_stand_in_for_a_node(self):
        with self.assertRaises(topology.TopologyError) as caught:
            self._aio().node_names("node")
        self.assertIn("has one node, not 'node'", str(caught.exception))
        with self.assertRaises(topology.TopologyError):
            self._aio().node_data_ip("node")

    def test_each_cluster_node_is_dialled_by_its_own_name(self):
        host = self._cluster()
        self.assertEqual(host.node_names("panel")["dial"], topology.PANEL_DOMAIN)
        self.assertEqual(host.node_names("node")["dial"], topology.NODE_DOMAIN)
        self.assertEqual(host.node_names("node")["reality"], topology.NODE_REALITY_DOMAIN)
        self.assertEqual(host.node_names("")["dial"], topology.PANEL_DOMAIN,
                         "an unnamed node is the Panel, the one the Panel runs on")
        with self.assertRaises(topology.TopologyError):
            host.node_names("edge")

    def test_each_cluster_node_leaves_from_its_own_address(self):
        host = self._cluster()
        self.assertEqual(host.node_data_ip("panel"), str(host.plan.data_target_ip))
        self.assertEqual(host.node_data_ip("node"), str(host.plan.data_node_ip))
        self.assertNotEqual(host.node_data_ip("panel"), host.node_data_ip("node"))
        with self.assertRaises(topology.TopologyError):
            host.node_data_ip("edge")

    def test_the_node_vision_name_belongs_to_the_node(self):
        host = self._cluster(topology.NODE_VISION_DOMAIN)
        self.assertEqual(host.node_names("node")["vision"], topology.NODE_VISION_DOMAIN)
        self.assertEqual(host.node_names("panel")["vision"], "")


class TestMatrixExpectations(unittest.TestCase):
    """What a tuple's case has to assert: the dial name, the SNI, the egress address."""

    def _product(self, host):
        product = aio.AioProduct(FakePodman())
        product.host = host
        product.outcome = topology.InstallOutcome(0, "", "", 1.0, "install")
        return product

    def _cluster(self, vision_domain=None, node_vision_domain=None):
        return topology.MultiNodeTopology(
            FakePodman(), egress_resolvers=["192.0.2.53"],
            vision_domain=vision_domain, node_vision_domain=node_vision_domain,
        )

    def test_the_panel_reality_tuple_is_dialled_by_the_panel_name(self):
        host = self._cluster()
        expectations = aio.matrix_expectations(
            self._product(host), matrix.inbound(matrix.load(), "REALITY"), node="panel",
        )
        self.assertEqual(expectations, {
            "server": topology.PANEL_DOMAIN,
            "sni": topology.REALITY_DOMAIN,
            "source_ip": str(host.plan.data_target_ip),
        })

    def test_the_node_reality_tuple_is_dialled_by_the_node_name(self):
        host = self._cluster()
        expectations = aio.matrix_expectations(
            self._product(host), matrix.inbound(matrix.load(), "REALITY"), node="node",
        )
        self.assertEqual(expectations, {
            "server": topology.NODE_DOMAIN,
            "sni": topology.NODE_REALITY_DOMAIN,
            "source_ip": str(host.plan.data_node_ip),
        })

    def test_a_tls_tuple_presents_the_name_it_dials(self):
        host = self._cluster()
        expectations = aio.matrix_expectations(
            self._product(host), matrix.inbound(matrix.load(), "XHTTP"), node="node",
        )
        self.assertEqual(expectations["server"], topology.NODE_DOMAIN)
        self.assertEqual(expectations["sni"], topology.NODE_DOMAIN)

    def test_the_vision_tuple_carries_its_own_name_on_both_sides(self):
        host = self._cluster(node_vision_domain=topology.NODE_VISION_DOMAIN)
        expectations = aio.matrix_expectations(
            self._product(host), matrix.inbound(matrix.load(), "VISION"), node="node",
        )
        self.assertEqual(expectations["server"], topology.NODE_VISION_DOMAIN)
        self.assertEqual(expectations["sni"], topology.NODE_VISION_DOMAIN)


class _NodeHost(StubEngineHost):
    """The installed cluster as one matrix case sees it: names, address, and a tuple."""

    def __init__(self, results=(), vision_domain=None, transfer=None):
        super().__init__(results, vision_domain=vision_domain)
        self.plan = DATA_PLAN
        self.transfers = []
        self.transfer = transfer or {}

    def node_names(self, node=""):
        if node == "node":
            return {"dial": topology.NODE_DOMAIN, "reality": topology.NODE_REALITY_DOMAIN,
                    "vision": ""}
        if node in ("", "panel"):
            return {"dial": self.panel_domain, "reality": self.reality_domain, "vision": ""}
        raise topology.TopologyError(f"the test cluster has no node {node!r}")

    def node_data_ip(self, node=""):
        return str(self.plan.data_node_ip if node == "node" else self.plan.data_target_ip)

    def transfer_facts(self, engine, network, security, timeout=300, host="", expect_refusal=False):
        self.transfers.append((engine, network, security, host))
        return subprocess.CompletedProcess(
            ["python3", "traffic_probe.py"], 0, json.dumps(self.transfer), "",
        )


class TestNodeDataPlaneCase(unittest.TestCase):
    """MN-DP-<node>-<inbound>-<client>: the payload has to traverse that node."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.context = type("_Context", (), {"topology_name": "multi-node"})()

    def _product(self, node_host):
        product, _ = installed_product(
            self.context,
            host_scripts=[panel_result({"subscriptions": served_facts()})],
        )
        product.case_topology = matrix.MULTI_NODE
        product.host = node_host
        # The packet bracket is held by `tests/test_podman_ingress.py`; here it
        # only has to run the request and answer PASS, which is what the stub does.
        product.bracket_request = StubIngress.bracket
        return product

    def _host(self, **overrides):
        return _NodeHost(
            [engine_result(engine_representations())],
            transfer=self._node_facts(**overrides),
        )

    def _node_facts(self, **overrides):
        facts = {
            "outbounds": 1,
            "engine": "xray",
            "tag": "proxy",
            "server": topology.NODE_DOMAIN,
            "network": "tcp",
            "security": "reality",
            "sni": topology.NODE_REALITY_DOMAIN,
            "status": 200,
            "delivered": True,
            "request_id_match": True,
            "body_match": True,
            "source_ip": str(DATA_PLAN.data_node_ip),
            "connect_budget_seconds": traffic_probe.connect_budget_seconds(),
            "transfer_budget_seconds": traffic_probe.REQUEST_TIMEOUT_SECONDS,
            "reason": "",
        }
        facts.update(overrides)
        return facts

    def test_the_node_tuple_is_dialled_named_and_attributed_to_the_node(self):
        host = self._host()
        product = self._product(host)
        evidence = aio.case_data_plane(
            product, matrix.inbound(matrix.load(), "REALITY"), "xray", node="node",
        )
        self.assertEqual(host.transfers, [("xray", "tcp", "reality", topology.NODE_DOMAIN)])
        self.assertEqual(evidence["node"], "node")
        self.assertEqual(evidence["server"], topology.NODE_DOMAIN)
        self.assertEqual(evidence["sni"], topology.NODE_REALITY_DOMAIN)
        self.assertEqual(evidence["source_ip"], str(host.plan.data_node_ip))

    def test_the_node_case_id_names_the_node(self):
        host = self._host()
        product = self._product(host)
        aio._data_plane_case(
            product, matrix.inbound(matrix.load(), "REALITY"), "xray", node="node",
        )
        self.assertEqual(
            list(product.data_plane_results), ["MN-DP-node-REALITY-xray"],
        )
        self.assertEqual(product.data_plane_results["MN-DP-node-REALITY-xray"], "PASS")

    def test_a_node_tuple_that_left_from_the_panel_is_rejected(self):
        host = self._host(source_ip=str(DATA_PLAN.data_target_ip))
        product = self._product(host)
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(
                product, matrix.inbound(matrix.load(), "REALITY"), "xray", node="node",
            )
        self.assertIn("did not traverse the product", str(caught.exception))

    def test_a_node_tuple_served_under_the_panel_sni_is_rejected(self):
        host = self._host(sni=topology.REALITY_DOMAIN)
        product = self._product(host)
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(
                product, matrix.inbound(matrix.load(), "REALITY"), "xray", node="node",
            )
        self.assertIn(topology.NODE_REALITY_DOMAIN, str(caught.exception))

    def test_a_node_tuple_the_probe_ran_on_the_panel_outbound_is_rejected(self):
        host = self._host(server=topology.PANEL_DOMAIN)
        product = self._product(host)
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(
                product, matrix.inbound(matrix.load(), "REALITY"), "xray", node="node",
            )
        self.assertIn(f"dials {topology.PANEL_DOMAIN!r}", str(caught.exception))


if __name__ == "__main__":
    unittest.main()