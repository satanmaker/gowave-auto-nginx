#!/usr/bin/env python3
"""Suite nonroot: the corrected spec statements stay corrected.

Each case reads the main spec the change repaired and refuses the sentence that
was wrong, then requires the sentence that replaced it. The second half of every
counter guard asserts a non-empty match set: a regex that finds nothing must not
pass as a clean result.
"""
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def requirement(text: str, heading: str) -> str:
    start = text.index(heading)
    try:
        end = text.index("\n### Requirement:", start + len(heading)) + 1
    except ValueError:
        end = len(text)
    block = text[start:end]
    assert block.strip(), f"{heading} is empty"
    return block


class TestCorrectedSpecStatements(unittest.TestCase):
    def spec(self, capability):
        return (REPO_ROOT / "openspec" / "specs" / capability / "spec.md").read_text(
            encoding="utf-8")

    def test_the_operator_entrypoint_requires_two_domains_per_host(self):
        text = self.spec("live-vps-e2e")
        block = requirement(text, "### Requirement: Local interactive operator entrypoint")
        self.assertNotIn("three required Master domains", text)
        matches = re.findall(r"Exactly two Master domains and two Worker domains", block)
        self.assertEqual(len(matches), 1, "the rule is not stated once")
        self.assertIn("independently optional", block)

    def test_live_scenario_parity_restates_no_classification_count(self):
        block = requirement(self.spec("podman-e2e"), "### Requirement: Live scenario parity")
        self.assertNotIn("115 are container-reproducible", block)
        counts = re.findall(r"\b\d+\s+(?:are\s+)?(?:container|partial|live-only)", block)
        self.assertEqual(counts, [], f"the requirement quotes a count: {counts}")
        self.assertIn("MUST NOT restate a count", block)

    def test_the_association_requires_every_inbound_of_the_profile(self):
        text = self.spec("panel-node-integration")
        block = requirement(
            text, "### Requirement: Exact Node Config Profile and Inbound Association Payload")
        self.assertNotIn("exactly 4 inbounds", text)
        self.assertIn("all active inbounds assigned to the Node belong to that single active Config Profile",
                      block)

    def test_the_testbed_gate_names_no_scaffold_exit_code(self):
        text = self.spec("panel-node-integration")
        self.assertNotIn("exit code 77", text)
        block = requirement(
            text, "### Requirement: Multi-Node Distributed Edge Podman Verification Gate")
        self.assertIn("multi-node data-plane cases", block)

    def test_swap_names_dd_on_xfs_and_fallocate_elsewhere(self):
        text = self.spec("vps-security")
        block = requirement(text, "### Requirement: Optional Swap Space Management")
        self.assertNotIn("strictly avoiding", text)
        self.assertIn("`dd if=/dev/zero` on XFS", block)
        self.assertIn("`fallocate` with a `dd` fallback", block)

    def test_reachability_is_icmp_before_install_and_https_after(self):
        """The archived proposal promised DNS and TCP diagnostics.

        The provider offers DNS, ICMP and HTTP(S) but no raw TCP connect to an
        arbitrary port, so the flow probes ICMP before installation and HTTPS on
        443 afterwards. The proposal was the only place that still said TCP.
        """
        block = requirement(
            self.spec("install-preflight"),
            "### Requirement: External checks cover DNS and served ports only, from a selected country",
        )
        self.assertIn("Before installation it SHALL probe reachability with ICMP echo only", block)
        self.assertIn("it SHALL probe HTTPS on 443", block)
        archived = (REPO_ROOT / "openspec" / "changes" / "archive" /
                    "2026-11-29-operator-feedback" / "proposal.md").read_text(encoding="utf-8")
        self.assertNotIn("DNS and TCP", archived)
        self.assertIn("DNS, ICMP and HTTPS", archived)


if __name__ == "__main__":
    unittest.main()
