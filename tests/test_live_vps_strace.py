#!/usr/bin/env python3
"""Suite nonroot: the two strace argv parsers agree on an escaped quote.

Two parsers read the same strace text — the local ``parse_strace_argv_output``
and the script streamed to the Master. The streamed one lives inside a raw
string, so an escaping written for ordinary source stays doubled when the text
reaches the host: `ch == "\\\\\\\\"` compared one character against two, the escape
branch never ran, and an escaped quote closed the argument early. A secret that
sat after such a quote was then read as outside the argv — a leak reported as
clean.
"""
import ast
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.live_vps import deployment  # noqa: E402

DEPLOYMENT = REPO_ROOT / "tools" / "live_vps" / "deployment.py"
TRACE_PATH = "/run/live_vps_strace/worker_dispatch.trace"
LEAK = "GOWAVE-LEAK"

#: The escaped quote closes the first argument, and the secret is in the second:
#: a parser that ends the string at the escaped quote stops at the `]` inside the
#: first argument and never reaches the secret at all.
ESCAPED_QUOTE_TRACE = (
    'execve("/bin/bash", ["a\\"b]", "GOWAVE-LEAK"], 0x1 /* 3 vars */) = 0\n'
)


def streamed_script() -> str:
    """The parse script exactly as the file holds it inside its raw string."""
    source = DEPLOYMENT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "parse_script":
                    return node.value.value
    raise AssertionError("deployment.py no longer builds `parse_script`")


class TestStreamedParserAgreesWithTheLocalOne(unittest.TestCase):
    def run_streamed(self, trace_text: str, secret: str = LEAK):
        script = streamed_script()
        self.assertEqual(
            script.count(TRACE_PATH), 1, "the trace path is not where this test expects"
        )
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "dispatch.trace"
            trace.write_text(trace_text, encoding="utf-8")
            prepared = script.replace(TRACE_PATH, str(trace))
            finished = subprocess.run(
                [sys.executable, "-c", prepared],
                capture_output=True, text=True, timeout=60, input=f"{secret}\n",
            )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        return json.loads(finished.stdout)

    def test_the_streamed_comparison_is_one_backslash(self):
        # In a raw string `"\\\\"` stays two characters when the text reaches the
        # host, so the escape branch compared one character against two. The
        # pattern is anchored to the comparison rather than searched as a prefix.
        match = re.search(r'elif ch == "(\\\\*)"', streamed_script())
        self.assertIsNotNone(match, "the streamed parser no longer compares an escape")
        self.assertEqual(match.group(1), "\\\\",
                         "the emitted comparison is not a single backslash")

    def test_a_secret_after_an_escaped_quote_is_found_by_both(self):
        streamed = self.run_streamed(ESCAPED_QUOTE_TRACE)
        local = deployment.parse_strace_argv_output(ESCAPED_QUOTE_TRACE, [LEAK])
        self.assertTrue(local["secret_found"], "the local parser lost the secret")
        self.assertTrue(
            streamed["secret_found"],
            "the streamed parser read the escaped quote as the end of the argument",
        )
        self.assertEqual(streamed["status"], local["status"])
        self.assertEqual(local["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
