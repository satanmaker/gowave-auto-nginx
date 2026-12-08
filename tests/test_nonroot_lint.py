#!/usr/bin/env python3
"""Suite nonroot: Linting, syntax compilation, OpenSpec validation, NGINX compilation, and archive rejection tests."""
import io
import os
from pathlib import Path
import py_compile
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestNonrootLint(unittest.TestCase):

    def test_shell_scripts_syntax(self):
        """All shell scripts in the repository must pass syntax check (bash -n)."""
        shell_scripts = [
            REPO_ROOT / "gowave-auto.sh",
            REPO_ROOT / "gowave-node-auto.sh",
            REPO_ROOT / "gowave-cleanup.sh",
            REPO_ROOT / "install.sh",
            REPO_ROOT / "assets" / "backup" / "gowave-backup.sh",
        ] + list((REPO_ROOT / "modules").glob("*.sh"))

        self.assertTrue(len(shell_scripts) >= 8, f"Found {len(shell_scripts)} shell scripts")
        for script in shell_scripts:
            self.assertTrue(script.is_file(), f"Script {script} does not exist")
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"Syntax error in {script.name}:\n{res.stderr}")

    def test_python_syntax_compilation(self):
        """All Python files in the repository must compile without SyntaxError."""
        py_files = list((REPO_ROOT / "modules").glob("*.py")) + \
                   list((REPO_ROOT / "assets").rglob("*.py")) + \
                   list((REPO_ROOT / "tests").glob("*.py"))
        self.assertTrue(len(py_files) >= 5, f"Found {len(py_files)} Python files")
        for py_file in py_files:
            try:
                py_compile.compile(str(py_file), doraise=True)
            except py_compile.PyCompileError as e:
                self.fail(f"Python syntax compilation failed for {py_file}: {e}")

    def test_openspec_validation(self):
        """OpenSpec validation command must pass across all specs."""
        if shutil.which("openspec") is None:
            self.skipTest("openspec CLI is not installed in the environment")
        res = subprocess.run(["openspec", "validate", "--all", "--strict"],
                             cwd=str(REPO_ROOT), capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"OpenSpec validation failed:\n{res.stdout}\n{res.stderr}")

    def test_nginx_version_detected_syntax_compilation(self):
        """Verify NGINX config generation handles legacy (listen ... ssl http2;) vs modern (http2 on;) syntax.

        The syntax is decided by `render_nginx_listen_ssl_http2` from the version
        `detect_nginx_version` reports, and `OVERRIDE_NGINX_VERSION` is the lever
        the modules read. Both branches are therefore exercised by executing the
        generator with that override; the previous version of this case built a
        third script nobody ran and set two environment names the modules never
        read.
        """
        with tempfile.TemporaryDirectory() as tmp_dir:
            conf_d = Path(tmp_dir) / "etc" / "nginx" / "conf.d"
            conf_d.mkdir(parents=True)
            env = dict(os.environ)

            # Legacy test (< 1.25.1, e.g. Debian 12 1.22.1, Ubuntu 24.04 1.24.0)
            legacy_script = f"""
source "{REPO_ROOT}/modules/os.sh"
source "{REPO_ROOT}/modules/nginx.sh"
export OVERRIDE_NGINX_VERSION="1.24.0"
generate_panel_https_vhost "vpn.legacy.example" "{conf_d}/legacy-panel.conf"
generate_decoy_vhost "decoy.legacy.example" "{conf_d}/legacy-decoy.conf"
"""
            res = subprocess.run(["bash", "-c", legacy_script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            legacy_panel = (conf_d / "legacy-panel.conf").read_text()
            self.assertIn("listen 127.0.0.1:7443 ssl http2 proxy_protocol;", legacy_panel)
            self.assertNotIn("http2 on;", legacy_panel)

            # Modern test (>= 1.25.1, e.g. Debian 13 / Ubuntu 26.04)
            modern_script = f"""
source "{REPO_ROOT}/modules/os.sh"
source "{REPO_ROOT}/modules/nginx.sh"
export OVERRIDE_NGINX_VERSION="1.26.3"
generate_panel_https_vhost "vpn.modern.example" "{conf_d}/modern-panel.conf"
generate_decoy_vhost "decoy.modern.example" "{conf_d}/modern-decoy.conf"
"""
            res = subprocess.run(["bash", "-c", modern_script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            modern_panel = (conf_d / "modern-panel.conf").read_text()
            self.assertIn("listen 127.0.0.1:7443 ssl proxy_protocol;", modern_panel)
            self.assertIn("http2 on;", modern_panel)

    def test_the_nginx_syntax_case_executes_every_branch_it_names(self):
        # Both spellings the docstring promises are read from files a script
        # actually produced, and no environment name is set that the modules do
        # not read.
        source = Path(__file__).read_text(encoding="utf-8")
        body = source[source.index("def test_nginx_version_detected_syntax_compilation"):]
        body = body[: body.index("def test_malicious_archive_rejection")]
        self.assertNotIn("test_script", body)
        self.assertNotIn("PANEL_HTTPS_CONF", body)
        self.assertNotIn("REALITY_DECOY_CONF", body)
        self.assertNotIn("NGINX_HTTP2_DIRECTIVE", body)
        self.assertEqual(body.count("subprocess.run"), 2, "one executed script per syntax")
        self.assertIn('OVERRIDE_NGINX_VERSION="1.24.0"', body)
        self.assertIn('OVERRIDE_NGINX_VERSION="1.26.3"', body)

    def test_malicious_archive_rejection(self):
        """Preflight archive validator must reject traversal, absolute paths, and dangerous files."""
        backup_script = REPO_ROOT / "assets" / "backup" / "gowave-backup.sh"

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)

            # 1. Path traversal
            bad_traversal_tar = tmp / "traversal.tar.gz"
            with tarfile.open(bad_traversal_tar, "w:gz") as tar:
                meta = b'{"format_version": 1, "backup_type": "panel", "files": []}'
                ti_m = tarfile.TarInfo("meta.json")
                ti_m.size = len(meta)
                tar.addfile(ti_m, io.BytesIO(meta))

                data = b"malicious"
                ti = tarfile.TarInfo(name="files/opt/gowave/../../etc/shadow")
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))

            res = subprocess.run(["bash", str(backup_script), "verify", str(bad_traversal_tar), "panel"],
                                 capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Path traversal detected", res.stderr)

            # 2. Executable shell script inside archive
            bad_script_tar = tmp / "script.tar.gz"
            with tarfile.open(bad_script_tar, "w:gz") as tar:
                meta = b'{"format_version": 1, "backup_type": "panel", "files": []}'
                ti_m = tarfile.TarInfo("meta.json")
                ti_m.size = len(meta)
                tar.addfile(ti_m, io.BytesIO(meta))

                data = b"#!/bin/bash\necho evil"
                ti = tarfile.TarInfo(name="files/etc/letsencrypt/renewal-hooks/deploy/evil.sh")
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))

            res = subprocess.run(["bash", str(backup_script), "verify", str(bad_script_tar), "panel"],
                                 capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Forbidden", res.stderr)


class TestShellFailurePaths(unittest.TestCase):
    """Cleanup and deletion guards must hold on the path a failed run takes."""

    def _shell_scripts(self):
        return [
            REPO_ROOT / "gowave-auto.sh",
            REPO_ROOT / "gowave-node-auto.sh",
            REPO_ROOT / "gowave-cleanup.sh",
            REPO_ROOT / "install.sh",
            REPO_ROOT / "assets" / "backup" / "gowave-backup.sh",
        ] + sorted((REPO_ROOT / "modules").glob("*.sh"))

    STRICT_LINE = "set -Eeuo pipefail"

    def _assert_strict_mode(self, text, name):
        # The mode has to be the first statement: `assertIn` accepted the line even
        # when it was glued onto a header comment (`# checked against.set -Eeuo
        # pipefail`), where the module ran without errexit.
        self.assertNotIn("set -euo pipefail", text, f"{name} must use `set -Eeuo pipefail`")
        first_statement = ""
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            first_statement = stripped
            break
        self.assertEqual(
            first_statement, self.STRICT_LINE,
            f"{name} must open with `set -Eeuo pipefail`, not {first_statement!r}",
        )

    def test_errtrace_is_part_of_strict_mode(self):
        """Every script carries `set -Eeuo pipefail`; plain `-e` silences ERR traps in functions."""
        for script in self._shell_scripts():
            self._assert_strict_mode(script.read_text(), script.name)

    def test_the_strict_mode_check_rejects_a_line_glued_onto_a_comment(self):
        # `modules/xray_core.sh` carried `# checked against.set -Eeuo pipefail`:
        # present for a substring search, absent for the shell.
        glued = "#!/usr/bin/env bash\n# header.set -Eeuo pipefail\necho hi\n"
        with self.assertRaises(AssertionError) as caught:
            self._assert_strict_mode(glued, "xray_core.sh")
        self.assertIn("must open with", str(caught.exception))
        self._assert_strict_mode(
            "#!/usr/bin/env bash\n# header\nset -Eeuo pipefail\necho hi\n", "good.sh")

    def test_the_strict_mode_check_rejects_a_script_without_the_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.sh"
            missing.write_text("#!/usr/bin/env bash\necho hi\n", encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_strict_mode(missing.read_text(), missing.name)
            good = Path(tmp) / "good.sh"
            good.write_text(
                "#!/usr/bin/env bash\nset -Eeuo pipefail\necho hi\n", encoding="utf-8"
            )
            self._assert_strict_mode(good.read_text(), good.name)

    def test_cleanup_is_not_left_to_a_return_trap(self):
        """A RETURN trap never runs when errexit abandons a function, so it cannot clean up."""
        pattern = re.compile(r"trap\s+'[^']*'\s+RETURN")
        for script in self._shell_scripts():
            match = pattern.search(script.read_text())
            self.assertIsNone(match, f"{script.name} cleans up from a RETURN trap: {match.group(0) if match else ''}")

    def test_temp_dir_survives_an_aborted_function_only_through_the_exit_trap(self):
        """A command failing inside a function must still remove the tracked scratch directory."""
        script = """
set -Eeuo pipefail
source "$REPO/modules/tempdir.sh"
aborting() {
    local dir
    dir=$(mktemp -d /tmp/gowave-tempdir-probe.XXXXXX)
    track_temp_dir "$dir"
    printf '%s\\n' "$dir" > "$PROBE_OUT"
    false
}
aborting
printf 'unreachable\\n'
"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            probe = Path(tmp_dir) / "dir.txt"
            env = dict(os.environ, REPO=str(REPO_ROOT), PROBE_OUT=str(probe))
            res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, "the probe must abort under errexit")
            self.assertNotIn("unreachable", res.stdout, "the function body must not continue")
            self.assertTrue(probe.is_file(), f"probe did not record the directory: {res.stderr}")
            leaked = Path(probe.read_text().strip())
            self.assertFalse(leaked.exists(), f"tracked temp directory leaked: {leaked}")

    def test_release_temp_dir_removes_the_directory_before_exit(self):
        """The success path drops the directory early instead of waiting for exit."""
        script = """
set -Eeuo pipefail
source "$REPO/modules/tempdir.sh"
dir=$(mktemp -d /tmp/gowave-tempdir-probe.XXXXXX)
track_temp_dir "$dir"
release_temp_dir "$dir"
if [[ -d "$dir" ]]; then printf 'LEAK\\n'; else printf 'GONE\\n'; fi
"""
        env = dict(os.environ, REPO=str(REPO_ROOT))
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "GONE", "release_temp_dir left the directory behind")

    def test_caller_scratch_dir_survives_a_callee_that_tracks_its_own(self):
        """A child's EXIT trap must not delete the directory its caller is still reading.

        `wizard_onboard_nodes` captures the Worker's output through a tracked
        scratch directory and reads the stderr file afterwards. The callee that
        tracks a directory of its own installs an EXIT trap inside the command
        substitution, so an unscoped cleanup runs over the caller's entries and
        takes the Worker's diagnostic with it.
        """
        script = """
set -Eeuo pipefail
on_error() {
    local code=$?
    trap - ERR
    if [[ "${BASHPID:-$$}" != "$$" ]]; then
        exit "$code"
    fi
    exit "$code"
}
trap 'on_error' ERR
source "$REPO/modules/tempdir.sh"
callee() {
    local own
    own=$(mktemp -d /tmp/gowave-tempdir-child.XXXXXX)
    track_temp_dir "$own"
    printf 'PHASE:ssh\\n' >&2
    return 1
}
outer() {
    local dir="$1"
    local stderr_file="$1/stderr"
    : > "$stderr_file"
    track_temp_dir "$dir"
    local out=""
    out=$(callee 2>"$stderr_file")
    local rc=$?
    local captured
    captured=$(cat "$stderr_file" 2>/dev/null || true)
    : > "$stderr_file" || { printf 'BROKEN\\n'; return 1; }
    printf 'RC=%s ERR=[%s] OUT=[%s]\\n' "$rc" "$captured" "$out"
}
# cmd_install tests the status of the onboarding call, which is what keeps
# errexit from abandoning the body at the failing assignment.
outer "$1" || printf 'OUTER_RC=%s\\n' "$?"
"""
        env = dict(os.environ, REPO=str(REPO_ROOT))
        with tempfile.TemporaryDirectory() as tmp_dir:
            parent = Path(tmp_dir) / "scratch"
            parent.mkdir()
            res = subprocess.run(["bash", "-c", script, "probe", str(parent)],
                                 env=env, capture_output=True, text=True)
        self.assertNotIn("BROKEN", res.stdout,
                         f"the caller's scratch file was deleted: {res.stderr}")
        self.assertIn("RC=1", res.stdout, res.stdout)
        self.assertIn("ERR=[PHASE:ssh]", res.stdout,
                      f"the callee's stderr did not survive: {res.stdout}")

    def test_tree_guard_refuses_paths_outside_the_owned_root(self):
        """`realpath` guard rejects the cases `${var:?}` lets through."""
        text = (REPO_ROOT / "gowave-node-auto.sh").read_text()
        start = text.index("require_tree_under() {")
        end = text.index("\n}\n", start) + len("\n}\n")
        guard = text[start:end]

        script = guard + """
set -Eeuo pipefail
tmp=$(mktemp -d /tmp/gowave-guard-probe.XXXXXX)
mkdir -p "$tmp/live/example.test"
require_tree_under "$tmp/live/example.test" "$tmp/live" && printf 'ACCEPT-INSIDE\\n'
require_tree_under "$tmp/live" "$tmp/live" || printf 'REJECT-SELF\\n'
require_tree_under "/" "/" || printf 'REJECT-ROOT\\n'
require_tree_under "$tmp/live/../../escape" "$tmp/live" || printf 'REJECT-TRAVERSAL\\n'
require_tree_under "/etc/passwd" "$tmp/live" || printf 'REJECT-OUTSIDE\\n'
rm -rf "$tmp"
"""
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        for marker in ("ACCEPT-INSIDE", "REJECT-SELF", "REJECT-ROOT", "REJECT-TRAVERSAL", "REJECT-OUTSIDE"):
            self.assertIn(marker, res.stdout, f"guard verdict missing: {marker}\n{res.stdout}")


if __name__ == "__main__":
    unittest.main()
