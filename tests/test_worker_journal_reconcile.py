#!/usr/bin/env python3
"""Suite nonroot: reconcile refuses a transaction whose residue no image covers.

A `started` journal used to be closed by restoring the Worker-targets and
firewall before-images alone and then deleting the transaction directory — with
`packages-before.txt` inside it — while printing ``Reconciled … from its
before-images``. The journal is written before ``setup_system_prereqs`` and
``configure_host_security``, so a run that died there had changed the package set,
sysctl/swap/fstab, the DoT drop-in and the fail2ban jail, and the reconcile
reported a Worker it had not put back.

The case drives the shipped ``reconcile_worker_transaction_journals`` against a
fixture state root: a transaction that got past the package baseline is named and
retained, and a transaction with nothing but the journal is reconciled and pruned.
"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = f'source "{REPO_ROOT / "gowave-node-auto.sh"}"\n'
TRANSACTION = "worker_install_case1"


class TestReconcileRefusesAnUncoveredTransaction(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "state"
        self.host = Path(self.tmp.name) / "host"
        self.transaction_dir = self.state / "recovery" / TRANSACTION
        self.transaction_dir.mkdir(parents=True)
        self.host.mkdir()
        (self.transaction_dir / "transaction-journal.json").write_text(
            json.dumps({
                "schema": 1,
                "transaction": TRANSACTION,
                "state": "started",
                "recorded_at": "2026-12-02T00:00:00Z",
            }),
            encoding="utf-8",
        )

    def reconcile(self, script_before=""):
        return subprocess.run(
            ["bash", "-c",
             SOURCE + script_before
             + f"rc=0\nreconcile_worker_transaction_journals '' {self.state} {self.host} || rc=$?\n"
             + 'printf "RC=%s\\n" "$rc"\n'],
            capture_output=True, text=True, timeout=120,
        )

    def test_a_transaction_past_the_package_baseline_is_named_and_kept(self):
        baseline = self.transaction_dir / "packages-before.txt"
        baseline.write_text("nginx amd64 1.24.0\n", encoding="utf-8")
        finished = self.reconcile()
        output = finished.stdout + finished.stderr
        # A retry has to be able to proceed: the journal is released and the
        # baseline stays, but nothing claims the Worker was reconciled.
        self.assertIn("RC=0", output, output[-4000:])
        self.assertIn("stages no before-image covers (packages, host security)", output,
                      "the uncovered stages were not named")
        self.assertNotIn("Reconciled uncommitted Worker transaction", output,
                         "an uncovered transaction was reported as reconciled")
        self.assertTrue(baseline.exists(), "the package baseline was deleted")
        self.assertFalse((self.transaction_dir / "transaction-journal.json").exists(),
                         "the journal was not released, so a retry would be refused")

    def test_a_fully_imaged_transaction_is_reconciled_and_pruned(self):
        # A crash before the package baseline left only the journal and the
        # images: there is nothing the images cannot put back.
        capture = (
            f"worker_targets_image capture {self.host} "
            f"{self.transaction_dir}/worker-targets-before-image\n"
        )
        finished = self.reconcile(capture)
        output = finished.stdout + finished.stderr
        self.assertIn("RC=0", output, output[-4000:])
        self.assertIn(f"Reconciled uncommitted Worker transaction {TRANSACTION}", output)
        self.assertFalse((self.transaction_dir / "transaction-journal.json").exists(),
                         "the journal was not released")
        self.assertFalse(self.transaction_dir.exists(), "the transaction directory was not pruned")


if __name__ == "__main__":
    unittest.main()
