#!/usr/bin/env python3
"""Suite nonroot: a path this transaction created is removable before its post-image.

``worker_targets_image restore`` may remove a path whose before-image says
``absent`` only while the ownership record proves this transaction wrote it —
and that record used to be written at the *end* of ``main``, after every
mutation. A run that died between creating the ACME bootstrap vhost and that
final write therefore kept the vhost: the failed install's challenge block stayed
active on a Worker that never finished.

The record is now written before the first mutation, naming every inventoried
path the transaction may create. The case drives the shipped ``capture`` and
``restore`` actions against a fixture root: with the early record the vhost is
removed and a bystander file is untouched; without it the vhost is preserved and
the cleanup reports itself incomplete, which is the defect.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = f'source "{REPO_ROOT / "gowave-node-auto.sh"}"\n'

BOOTSTRAP = "/etc/nginx/conf.d/00-bootstrap-worker-acme.conf"
BYSTANDER = "/etc/nginx/conf.d/operator-own.conf"


class TestIntentRecordLetsCompensationRemoveACreatedPath(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        self.image = Path(self.tmp.name) / "image"
        (self.root / "etc/nginx/conf.d").mkdir(parents=True)
        # The capture refuses an existing image directory, so it is not created here.
        (self.root / BYSTANDER.lstrip("/")).write_text("operator\n", encoding="utf-8")

    def run_bash(self, script):
        return subprocess.run(
            ["bash", "-c", SOURCE + script],
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "GOWAVE_SSH_LANG": "en"},
        )

    def capture(self, script_after=""):
        return self.run_bash(
            f"root={self.root}\nimage={self.image}\n"
            "worker_targets_image capture \"$root\" \"$image\"\n"
            + script_after
        )

    def test_the_bootstrap_vhost_is_removed_when_the_intent_record_exists(self):
        finished = self.capture(
            # The record is written first, as main does before the first
            # mutation; the vhost appears afterwards, which is the window the
            # finding is about.
            "record=$(worker_ownership_record \"$root\")\n"
            "record_worker_mutation_targets \"$root\" \"$record\"\n"
            f"printf 'server {{}}\\n' > \"$root{BOOTSTRAP}\"\n"
            "worker_targets_image restore \"$root\" \"$image\"\n"
            "printf 'RC=%s\\n' \"$?\"\n"
            "printf 'VHOST=%s\\n' \"$(test -e \"$root" + BOOTSTRAP + "\" && echo present || echo removed)\"\n"
            "printf 'BYSTANDER=%s\\n' \"$(cat \"$root" + BYSTANDER + "\")\"\n"
        )
        output = finished.stdout + finished.stderr
        self.assertIn("RC=0", output, output[-4000:])
        self.assertIn("VHOST=removed", output, output[-4000:])
        self.assertIn("BYSTANDER=operator", output, output[-4000:])

    def test_without_the_record_the_vhost_is_preserved_and_reported(self):
        """The pre-fix shape: no ownership record exists when the run dies."""
        finished = self.capture(
            f"printf 'server {{}}\\n' > \"$root{BOOTSTRAP}\"\n"
            "set +e\n"
            "worker_targets_image restore \"$root\" \"$image\"\n"
            "printf 'RC=%s\\n' \"$?\"\n"
            "printf 'VHOST=%s\\n' \"$(test -e \"$root" + BOOTSTRAP + "\" && echo present || echo removed)\"\n"
        )
        output = finished.stdout + finished.stderr
        self.assertIn("RC=1", output, output[-4000:])
        self.assertIn("VHOST=present", output, output[-4000:])
        self.assertIn("no ownership record proves this transaction wrote it", output)

    def test_the_record_names_a_path_that_does_not_exist_yet(self):
        finished = self.capture(
            "record=$(worker_ownership_record \"$root\")\n"
            "record_worker_mutation_targets \"$root\" \"$record\"\n"
            "python3 - \"$record\" <<'PY'\n"
            "import json, sys\n"
            "data = json.load(open(sys.argv[1], encoding='utf-8'))\n"
            "print(json.dumps(data['targets'].get('" + BOOTSTRAP + "')))\n"
            "PY\n"
        )
        output = finished.stdout + finished.stderr
        self.assertIn('{"kind": "absent_at_capture"}', output, output[-4000:])


if __name__ == "__main__":
    unittest.main()
