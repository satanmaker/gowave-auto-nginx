#!/usr/bin/env python3
"""Suite nonroot: the role policy is in force before anything starts a listener.

The All-in-One used to enable UFW at step 9, after the upstream Node installer
had already opened its API port, so a `ufw deny` written in between reported
success and protected nothing. The policy is applied and enabled right after the
firewall baseline, before the certificate step, and the Node step refuses to
start unless the running ruleset denies its port.

These cases read the call sites: an order that a test cannot observe is an order
a later edit can swap without any case noticing.
"""
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GOWAVE_AUTO = REPO_ROOT / "gowave-auto.sh"
GOWAVE_NODE_AUTO = REPO_ROOT / "gowave-node-auto.sh"
NODE = REPO_ROOT / "modules" / "node.sh"


def install_block() -> str:
    text = GOWAVE_AUTO.read_text(encoding="utf-8")
    start = text.index("cmd_install() {")
    end = text.index("\ncmd_node() {", start)
    block = text[start:end]
    assert block.strip(), "cmd_install is empty"
    return block


class TestThePolicyIsLiveBeforeTheNode(unittest.TestCase):
    def test_the_policy_is_applied_before_the_certificate_step(self):
        block = install_block()
        policy = block.index('configure_ufw false "" "$policy_node_port"')
        certificates = block.index('CURRENT_STEP="install: certificates"')
        self.assertLess(policy, certificates,
                        "the policy is applied after the certificate step again")

    def test_the_policy_is_applied_after_the_baseline_is_captured(self):
        block = install_block()
        self.assertLess(block.index("firewall_begin_transaction"),
                        block.index('configure_ufw false "" "$policy_node_port"'),
                        "a policy applied before the baseline cannot be rolled back")

    def test_the_early_call_fails_closed(self):
        block = install_block()
        line = next(row for row in block.splitlines()
                    if row.strip().startswith('configure_ufw false ""'))
        self.assertIn("|| return 1", line,
                      "a policy that cannot be applied must stop the install")

    def test_the_node_step_asserts_the_port_is_denied(self):
        text = NODE.read_text(encoding="utf-8")
        body = text[text.index("install_local_node() {"):]
        self.assertIn("assert_node_port_denied", body)
        self.assertLess(body.index("assert_node_port_denied"), body.index("run_node_installer_with_retry"),
                        "the installer runs before the port is proven isolated")
        self.assertNotIn('ufw deny "${node_port}/tcp"', body,
                         "the Node step writes an inert deny again instead of asserting the policy")

    def test_the_assertion_names_inactive_ufw_and_a_missing_rule(self):
        text = NODE.read_text(encoding="utf-8")
        block = text[text.index("assert_node_port_denied() {"):]
        block = block[:block.index("\n}\n") + 3]
        self.assertIn("*active*", block, "an inactive UFW would pass")
        self.assertIn("DENY", block, "a port without a deny would pass")


class TestThePanelOnlyPathCreatesNoNode(unittest.TestCase):
    def test_the_panel_only_branch_never_installs_a_local_node(self):
        block = install_block()
        self.assertEqual(block.count("install_local_node"), 1,
                         "the Panel-only host grew a local Node")
        start = block.index('if [[ "$install_mode" == "all-in-one" ]]')
        branch = block[start:block.index("\n    else\n", start)]
        self.assertIn("install_local_node", branch,
                      "the local Node is installed outside the All-in-One branch")
        self.assertIn("all-in-one) policy_node_port=3002 ;;", block,
                      "the policy port is not decided by the install mode")
        self.assertIn('configure_ufw false "" "$policy_node_port" || return 1', block,
                      "the early policy call does not fail closed")


class TestTheWorkerAppliesItsPolicyFirst(unittest.TestCase):
    def test_the_worker_configures_the_firewall_before_the_installer(self):
        text = GOWAVE_NODE_AUTO.read_text(encoding="utf-8")
        configure = text.index("    configure_firewall </dev/null")
        installer = text.index("run_upstream_node_installer </dev/null", configure)
        self.assertLess(configure, installer,
                        "the Worker starts its installer before the policy is applied")
        between = text[configure:installer]
        self.assertNotIn("run_upstream_node_installer", between)


if __name__ == "__main__":
    unittest.main()
