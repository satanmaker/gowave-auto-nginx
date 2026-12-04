#!/usr/bin/env python3
"""Suite nonroot: a short secret is still scanned in its encoded forms.

``secret_forms`` built the base64 and base64url forms only for secrets of at
least sixteen bytes, so a fifteen-byte secret written into an argv in encoded
form was scanned as absent — the scan reported a clean trace about a leak it
never looked for. The floor decided which leaks were invisible; it is gone.
"""
import base64
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import argv_probe  # noqa: E402


class TestShortSecretEncodingsAreScanned(unittest.TestCase):
    SECRET = "abcd-efghij-kl"  # fifteen bytes: one below the old floor
    TRACE = 'execve("/bin/bash", ["bash", "-c", "curl PLACEHOLDER"], 0x0) = 0\n'

    def trace_with(self, token):
        return self.TRACE.replace("PLACEHOLDER", token)

    def test_the_raw_secret_is_still_found(self):
        facts = argv_probe.scan_trace_text(self.trace_with(self.SECRET), [self.SECRET])
        self.assertTrue(facts["secret_found"], facts)

    def test_the_base64_form_of_a_fifteen_byte_secret_is_found(self):
        encoded = base64.b64encode(self.SECRET.encode()).decode()
        facts = argv_probe.scan_trace_text(self.trace_with(encoded), [self.SECRET])
        self.assertTrue(facts["secret_found"], f"{encoded} was not recognised: {facts}")

    def test_the_base64url_form_without_padding_is_found(self):
        encoded = base64.urlsafe_b64encode(self.SECRET.encode()).decode().rstrip("=")
        facts = argv_probe.scan_trace_text(self.trace_with(encoded), [self.SECRET])
        self.assertTrue(facts["secret_found"], f"{encoded} was not recognised: {facts}")

    def test_an_absent_secret_is_not_reported(self):
        facts = argv_probe.scan_trace_text(self.trace_with("nothing-here"), [self.SECRET])
        self.assertFalse(facts["secret_found"], facts)


if __name__ == "__main__":
    unittest.main()
