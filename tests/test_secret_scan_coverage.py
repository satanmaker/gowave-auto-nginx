#!/usr/bin/env python3
"""Suite nonroot: a short administrator password is scanned, and a skip is counted.

The subscription scan dropped every value shorter than eight characters, the
administrator's password among them, and reported nothing about the drop: a
six-character password was never a needle, while ``secret_needles >= 2`` still
held on the Panel's and the Node's keys. The floor belongs to the values read
out of the product's environment files, where a short string is ordinary prose;
a password the operator chose is a secret at whatever length it has.
"""
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import panel_surface  # noqa: E402


class TestShortPasswordIsScanned(unittest.TestCase):
    PASSWORD = "abc123"

    def test_a_six_character_password_is_a_needle(self):
        self.assertEqual(
            panel_surface.server_secret_values(self.PASSWORD, env_files=()),
            [self.PASSWORD],
        )

    def test_a_subscription_carrying_the_password_reports_a_hit(self):
        values = panel_surface.server_secret_values(self.PASSWORD, env_files=())
        payload = f"vless://uuid@host:443?path=/x&password={self.PASSWORD}".encode()
        self.assertGreaterEqual(panel_surface.scan_payload_for_secrets(payload, values), 1)
        self.assertEqual(
            panel_surface.scan_payload_for_secrets(b"vless://uuid@host:443", values), 0,
        )

    def test_a_short_environment_value_is_counted_instead_of_dropped_silently(self):
        with tempfile.TemporaryDirectory() as directory:
            env = Path(directory) / "panel.env"
            env.write_text(
                "APP_SECRET=short\nSECRET_KEY=a-long-enough-key\n",
                encoding="utf-8",
            )
            values, skipped = panel_surface.server_secret_values_and_skips(
                self.PASSWORD, env_files=[str(env)],
            )
        self.assertEqual(values, [self.PASSWORD, "a-long-enough-key"])
        self.assertEqual(skipped, 1, "a value the floor dropped was not reported")

    def test_a_long_password_is_scanned_once_and_nothing_is_skipped(self):
        values, skipped = panel_surface.server_secret_values_and_skips(
            "a-long-password", env_files=(),
        )
        self.assertEqual(values, ["a-long-password"])
        self.assertEqual(skipped, 0)


if __name__ == "__main__":
    unittest.main()
