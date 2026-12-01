#!/usr/bin/env python3
"""Suite nonroot: the hosts-block report is JSON whatever the address holds.

``hosts_block_script`` emits a one-line report the harness parses as evidence.
Its ``address`` field was printed raw while ``host`` and ``resolution`` went
through ``json_string``, so an address with a quote — or a newline, which the
helper did not escape either — produced a document that does not parse, and the
case's evidence was lost instead of failing.

The rendered script is what runs here, with its documented ``hosts_file``
parameter pointed at a temporary file: the finding is about the report, and the
hosts file is the one thing a container would mount differently anyway.
"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import hosts_block  # noqa: E402

CASE_ID = "TEST-HOSTS-REPORT"


class TestHostsBlockReportIsJSON(unittest.TestCase):
    HOST = "blocked.example"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.hosts = self.root / "hosts"
        self.hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    def probe(self, address):
        script = hosts_block.hosts_block_script(
            "install", self.HOST, address, hosts_file=str(self.hosts), port=9,
        )
        finished = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=60,
        )
        return finished, hosts_block.probe_json(CASE_ID, "the report", finished)

    def test_a_quoted_address_still_parses_and_is_carried_verbatim(self):
        address = '10.0.0.1"quoted'
        finished, facts = self.probe(address)
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual(facts["address"], address, facts)
        self.assertEqual(facts["host"], self.HOST)

    def test_a_newline_and_a_backslash_are_escaped_not_emitted_raw(self):
        address = "10.0.0.2\\second\nline"
        finished, facts = self.probe(address)
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual(facts["address"], address, facts)
        # The report is one line: a raw newline would have split it.
        json.dumps({"address": facts["address"]})


if __name__ == "__main__":
    unittest.main()
