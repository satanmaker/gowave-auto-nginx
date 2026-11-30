"""Suite systemd: the QEMU guest runner reports a killed guest instead of exiting 124.

`timeout 15m qemu ... | tee` returns 124 under `pipefail`, so errexit used to
leave `boot_single_distro` before the diagnostic and before the work-directory
cleanup: the operator saw a bare 124 and a `/tmp/gowave-qemu-*` left behind.
These cases run the shipped script with the engine, the kernel lookup and the
timer stubbed, and read what it printed and what it left on disk.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BOOT = REPO_ROOT / "tests" / "systemd" / "boot.sh"

TIMEOUT_STUB = """#!/usr/bin/env bash
# The first argument is the duration; the rest is the guest, which prints what
# it managed before the kill. The status is 124 either way, exactly as the real
# timer reports it.
shift
"$@" || true
exit "${FAKE_TIMEOUT_RC:-124}"
"""

QEMU_STUB = """#!/usr/bin/env bash
printf 'guest line one\\n'
printf 'guest line two\\n'
"""

FIND_STUB = """#!/usr/bin/env bash
# Only the kernel lookup under /boot is answered: the same binary builds the
# initramfs listing, and hijacking that would leave the guest with no files.
for arg in "$@"; do
  if [ "$arg" = "/boot" ]; then
    printf '%s\\n' "$FAKE_KERNEL"
    exit 0
  fi
done
exec /usr/bin/find "$@"
"""

ENGINE_STUB = """#!/usr/bin/env bash
# `build`, `create`, `export -o <path>`, `rm`, `rmi`.
case "$1" in
  build) exit 0 ;;
  create) printf 'fake-container-id\\n'; exit 0 ;;
  export)
    for arg in "$@"; do
      case "$arg" in
        -o) next=1 ;;
        *) if [ "${next:-0}" = 1 ]; then cp "$FAKE_ROOTFS_TAR" "$arg"; next=0; fi ;;
      esac
    done
    exit 0 ;;
  *) exit 0 ;;
esac
"""


class TestBootReportsAKilledGuest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

        self.repo = self.root / "repo"
        (self.repo / "tests").mkdir(parents=True)
        (self.repo / "tests" / "run_ci.py").write_text("", encoding="utf-8")

        rootfs = self.root / "rootfs"
        (rootfs / "sbin").mkdir(parents=True)
        # The script writes its unit and wants link into these directories, so
        # a rootfs without them stops before the boot it is here to observe.
        (rootfs / "etc" / "systemd" / "system").mkdir(parents=True)
        init = rootfs / "sbin" / "init"
        init.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        init.chmod(0o755)
        self.rootfs_tar = self.root / "rootfs.tar"
        subprocess.run(
            ["tar", "-cf", str(self.rootfs_tar), "-C", str(rootfs), "."], check=True,
        )
        self.kernel = self.root / "vmlinuz-fake"
        self.kernel.write_text("kernel", encoding="utf-8")

        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, body in (
            ("timeout", TIMEOUT_STUB),
            ("qemu-system-x86_64", QEMU_STUB),
            ("find", FIND_STUB),
            ("docker", ENGINE_STUB),
            ("podman", ENGINE_STUB),
        ):
            path = self.bin / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)

    def runs(self):
        return set(Path("/tmp").glob("gowave-qemu-*"))

    def run_boot(self, timeout_rc="124"):
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "REPO_DIR": str(self.repo),
            "FAKE_KERNEL": str(self.kernel),
            "FAKE_ROOTFS_TAR": str(self.rootfs_tar),
            "FAKE_TIMEOUT_RC": timeout_rc,
        }
        env.pop("WORK_DIR", None)
        return subprocess.run(
            ["bash", str(BOOT), "debian:12"],
            capture_output=True, text=True, timeout=300, env=env,
        )

    def test_a_killed_guest_prints_the_diagnostic_and_cleans_up(self):
        before = self.runs()
        finished = self.run_boot()
        output = finished.stdout + finished.stderr
        self.assertEqual(finished.returncode, 1, output[-2000:])
        self.assertIn("did not finish within 15m", output)
        self.assertIn("timeout killed it", output)
        self.assertIn("guest line one", output, "the last guest lines were not shown")
        self.assertEqual(self.runs() - before, set(), "a killed run left its work directory")


class TestBootMatrixUsesOneRootfsPerDistribution(TestBootReportsAKilledGuest):
    """`all` boots each distribution from its own rootfs, not the first one twice."""

    def run_all(self):
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "REPO_DIR": str(self.repo),
            "FAKE_KERNEL": str(self.kernel),
            "FAKE_ROOTFS_TAR": str(self.rootfs_tar),
            "FAKE_TIMEOUT_RC": "0",
            "WORK_DIR": str(self.root / "matrix"),
            "FAKE_GUEST_LOG": str(self.root / "guests.log"),
        }
        return subprocess.run(
            ["bash", str(BOOT), "all"],
            capture_output=True, text=True, timeout=300, env=env,
        )

    def test_each_distribution_gets_its_own_rootfs_and_banner(self):
        (self.bin / "qemu-system-x86_64").write_text(
            "#!/usr/bin/env bash\n"
            "printf 'GOWAVE_SYSTEMD_TEST_PASS\\n'\n", encoding="utf-8",
        )
        (self.bin / "qemu-system-x86_64").chmod(0o755)
        finished = self.run_all()
        output = finished.stdout + finished.stderr
        for distro in ("ubuntu:24.04", "ubuntu:26.04", "debian:12", "debian:13"):
            self.assertIn(f"QEMU Cold Boot Acceptance: docker.io/library/{distro}", output)
        self.assertIn("ALL 4 DISTRIBUTIONS PASSED", output)
        matrix = self.root / "matrix"
        roots = sorted(path.name for path in matrix.iterdir() if path.is_dir())
        self.assertEqual(
            roots,
            ["docker.io-library-debian-12", "docker.io-library-debian-13",
             "docker.io-library-ubuntu-24.04", "docker.io-library-ubuntu-26.04"],
            "the matrix did not keep one directory per distribution",
        )


class TestBootSourceReportsTheKilledGuest(unittest.TestCase):
    """The pipeline's status is taken, not raised, before the diagnostic."""

    SOURCE = BOOT.read_text(encoding="utf-8")

    def test_the_pipeline_status_is_captured(self):
        body = self.SOURCE[self.SOURCE.index("boot_single_distro() {"):]
        pipeline = body.index("| tee \"${work_dir}/systemd.log\"")
        tail = body[pipeline:body.index("if (( qemu_rc == 124 ))", pipeline)]
        self.assertIn("|| qemu_rc=$?", tail,
                      "the pipeline's non-zero status would leave the function under errexit")
        self.assertLess(pipeline, body.index("if (( qemu_rc == 124 ))"),
                        "the timeout branch must follow the pipeline it inspects")


if __name__ == "__main__":
    unittest.main()
