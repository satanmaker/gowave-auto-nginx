#!/usr/bin/env python3
"""Suite root: Privileged host hardening, systemd drop-ins, Fail2ban syntax, Stream 443 SNI,
zero-leak secrets, strict umask 077 backups, journal schema validation, and sequential multi-node add.
Must run with EUID 0 (root).
"""
import json
import importlib.util
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent

from modules.recovery import load_journal_file, validate_journal, JournalValidationError
from modules.api_client import record_node_in_state


class TestRoot(unittest.TestCase):

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("Suite root requires root privileges (EUID 0)")

    def test_recovery_journal_loader_rejects_symlink_and_fifo(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            dangling = root / "journal.json"
            dangling.symlink_to(root / "missing.json")
            with self.assertRaises(OSError):
                load_journal_file(dangling)

            fifo = root / "journal.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(OSError):
                load_journal_file(fifo)

    def test_recovery_journal_cli_rejects_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            dangling = root / "journal.json"
            dangling.symlink_to(root / "missing.json")
            result = subprocess.run(
                ["python3", str(REPO_ROOT / "modules" / "recovery.py"), "--validate-journal", str(dangling)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)

    def test_boot_recovery_rejects_dangling_journal_symlink(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            journal = root / "journal.json"
            journal.symlink_to(root / "missing.json")
            env = os.environ.copy()
            env["JOURNAL_FILE"] = str(journal)
            env["RECOVERY_DIR"] = str(root / "recovery")
            env["MUTATION_LOCK_FILE"] = str(root / "mutation.lock")
            for function in ("recover_boot_files", "recover_boot_provision"):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        f'source "$1/modules/recovery.sh"; {function}',
                        "test",
                        str(REPO_ROOT),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0, function)
                self.assertIn("recovery journal is a symlink or non-regular file", result.stderr)
                self.assertTrue(journal.is_symlink())

    def test_euid_zero(self):
        """Assert current runner is EUID 0."""
        self.assertEqual(os.geteuid(), 0)

    def test_user_group_and_sticky_bit(self):
        """The shipped directory writer leaves the Panel directory at 1770.

        ``chown`` and user creation are stubbed out for the probe: this case is
        about the mode the product sets, and creating the service account on the
        machine running the suite is not part of it.
        """
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "gowave"
            target.mkdir()
            result = subprocess.run(
                ["bash", "-c",
                 'chown() { :; }; ensure_gowave_user() { :; }; '
                 f'source "{REPO_ROOT}/modules/panel.sh"; '
                 f'secure_panel_directory "{target}"'],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            st = target.stat()
            self.assertTrue(bool(st.st_mode & 0o1000), "Sticky bit not set on directory")
            self.assertEqual(oct(st.st_mode & 0o777), "0o770")
        # The group the product hands the directory to is part of the contract
        # even when chown itself is stubbed.
        source = (REPO_ROOT / "modules" / "panel.sh").read_text(encoding="utf-8")
        self.assertIn('chown -R root:gowave "$target_dir"', source)

    def test_zero_leak_secret_delivery(self):
        """The Worker secret reaches the remote side over stdin, never in argv.

        The product's own ``remote_payload`` is executed here with a fake ``ssh``
        that records its argv and its stdin. The old test ran ``cat`` and then
        checked the argv it had passed itself, so it could not fail on any
        product behaviour.
        """
        secret = "dGVzdC1jZXJ0LXNlY3JldA=="
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            argv_log = root / "ssh-argv"
            stdin_log = root / "ssh-stdin"
            (bin_dir / "ssh").write_text(
                "#!/usr/bin/env bash\n"
                f"printf '%s\\n' \"$*\" >> '{argv_log}'\n"
                f"cat >> '{stdin_log}'\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (bin_dir / "ssh-keygen").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            for stub in ("ssh", "ssh-keygen"):
                (bin_dir / stub).chmod(0o755)
            known_hosts = root / "known_hosts"
            known_hosts.write_text(
                "worker.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "SECRET_KEY": secret,
                "PANEL_IP": "10.0.0.1",
                "NODE_PORT": "3002",
                "SSH_KNOWN_HOSTS": str(known_hosts),
                "GOWAVE_ACME_SERVER": "",
                "GOWAVE_ACME_TEST_MODE": "0",
            }
            result = subprocess.run(
                [
                    "bash", str(REPO_ROOT / "gowave-node-auto.sh"), "remote_payload",
                    "10.0.0.2", "22", "worker.example", "reality.example", "root",
                ],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(REPO_ROOT),
                timeout=300,
            )
            ssh_argv = argv_log.read_text() if argv_log.exists() else ""
            ssh_stdin = stdin_log.read_text() if stdin_log.exists() else ""

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(ssh_stdin, "the payload never reached ssh's stdin")
        self.assertIn(f"_NODE_SECRET_KEY={secret}", ssh_stdin,
                      "the secret did not travel on the stdin stream")
        self.assertNotIn(secret, ssh_argv, "the Worker secret reached the ssh command line")

    def test_ipv6_disabled_stream(self):
        """When kernel IPv6 is disabled, generate_stream_config must NOT output [::]:443."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            fake_if_inet6 = tmp / "nonexistent_if_inet6"
            out_stream = tmp / "gowave-stream.conf"

            cmd = f"""
source "{REPO_ROOT}/modules/os.sh"
source "{REPO_ROOT}/modules/nginx.sh"
generate_stream_config "panel.example.com" "reality.example.com" "{out_stream}" "{fake_if_inet6}"
"""
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            content = out_stream.read_text()
            self.assertIn("listen 443 so_keepalive=on;", content)
            self.assertNotIn("[::]:443", content)

    def test_backup_strict_umask(self):
        """Backup creation under strict umask 077 must still produce mode 0600 archive."""
        backup_script = REPO_ROOT / "assets" / "backup" / "gowave-backup.sh"
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            gowave_dir = tmp / "gowave"
            gowave_dir.mkdir()
            (gowave_dir / ".env").write_text("APP_PORT=3000\n")
            # A Panel archive that cannot restore is refused before it is written,
            # so the fixture carries the member the preflight requires — a real
            # database, because the backup checkpoints it — and the subject here
            # stays the mode the archive is published with.
            with sqlite3.connect(gowave_dir / "gowave.db") as database:
                database.execute("create table nodes (id integer primary key)")
            # Running as root, the backup checkpoints the database through the
            # service account, which cannot open a directory the temporary root
            # left at 0700. Hand the tree to that account when this host has one.
            tmp.chmod(0o755)
            if subprocess.run(["id", "-u", "gowave"], capture_output=True).returncode == 0:
                subprocess.run(["chown", "-R", "gowave:gowave", str(tmp)], check=True)
            out_archive = tmp / "strict_backup.tar.gz"

            cmd = f"umask 077 && bash '{backup_script}' backup --type panel '{out_archive}' '{gowave_dir}'"
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(out_archive.exists())
            mode = oct(out_archive.stat().st_mode & 0o777)
            self.assertEqual(mode, "0o600")

    def test_gomemlimit_applied(self):
        """The shipped drop-in writer, read back from a temporary systemd root."""
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                ["bash", "-c",
                 f'source "{REPO_ROOT}/modules/security.sh"; write_gomemlimit_dropins "{tmp}"'],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for unit in ("gowave.service", "gowave-node.service"):
                dropin = Path(tmp) / "etc" / "systemd" / "system" / f"{unit}.d" / "20-gomemlimit.conf"
                self.assertTrue(dropin.is_file(), f"{unit} drop-in was not written")
                self.assertEqual(
                    dropin.read_text(),
                    '[Service]\nEnvironment="GOMEMLIMIT=250MiB"\n',
                    f"{unit} drop-in does not carry the ceiling",
                )

    def test_journal_schema_validation(self):
        """Strict JSON Schema validation for journal.json before recovery actions."""
        # Valid update journal
        valid_journal = {
            "transaction_id": "update-123456",
            "op": "update",
            "state": "PREPARED",
            "timestamp": "2026-11-08T00:00:00Z"
        }
        self.assertTrue(validate_journal(valid_journal))

        # Invalid operation
        invalid_op = {
            "transaction_id": "bad-op",
            "op": "invalid_operation_name",
            "state": "PREPARED",
            "timestamp": "2026-11-08T00:00:00Z"
        }
        with self.assertRaises(JournalValidationError):
            validate_journal(invalid_op)

        # Invalid state
        invalid_state = {
            "transaction_id": "bad-state",
            "op": "update",
            "state": "UNKNOWN_STATE",
            "timestamp": "2026-11-08T00:00:00Z"
        }
        with self.assertRaises(JournalValidationError):
            validate_journal(invalid_state)

        # Timestamps must be ISO-8601 with an explicit timezone.
        invalid_timestamp = {**valid_journal, "timestamp": "yesterday"}
        with self.assertRaises(JournalValidationError):
            validate_journal(invalid_timestamp)

        # Active file transactions require a durable recovery snapshot path.
        active_without_snapshot = {**valid_journal, "state": "APPLYING"}
        with self.assertRaises(JournalValidationError):
            validate_journal(active_without_snapshot)

        # Updated provisioning entities must include a before-image.
        invalid_entity_journal = {
            "transaction_id": "provision-invalid-entity",
            "op": "provision",
            "state": "PROVISION_APPLYING",
            "timestamp": "2026-11-08T00:00:00Z",
            "entities": [{"type": "profile", "uuid": "profile-1", "action": "updated"}],
        }
        with self.assertRaises(JournalValidationError):
            validate_journal(invalid_entity_journal)

    def test_sequential_multi_node_add(self):
        """The shipped state writer appends new nodes and merges a retry."""
        state = {
            "schemaVersion": 2,
            "installationMode": "all-in-one",
            "nodes": [
                {"name": "local-node", "address": "127.0.0.1", "port": 3002, "uuid": "node-1"}
            ],
        }
        record_node_in_state(
            state,
            {"name": "worker-1", "address": "10.89.0.20", "port": 3002, "uuid": "node-2"},
        )
        record_node_in_state(
            state,
            {"name": "worker-2", "address": "10.89.0.21", "port": 3002, "uuid": "node-3"},
        )
        self.assertEqual(
            [node["name"] for node in state["nodes"]],
            ["local-node", "worker-1", "worker-2"],
        )
        # A retry of worker-1 updates its record instead of adding a second one.
        record_node_in_state(
            state,
            {"name": "worker-1", "address": "10.89.0.20", "port": 3002,
             "uuid": "node-2", "country": "NL"},
            existing_index=1,
        )
        self.assertEqual(len(state["nodes"]), 3)
        self.assertEqual(state["nodes"][1]["country"], "NL")


class TestFail2banJailOnAHost(unittest.TestCase):
    """The jail is read from the daemon, not from the file this run wrote.

    These cases run where Fail2ban is a real package and sshd a real daemon: the
    privileged container installs both, so the jail's settings and ports are
    read back with `fail2ban-client`. A missing jail behind an active service
    must fail the step and undo the file; a pre-existing jail must come back
    byte for byte. Socket-activated discovery is proven with a disposable fake
    host in `tests/test_fail2ban.py`, because this host's sshd cannot be
    switched to socket activation without breaking the session running the
    suite.
    """

    JAIL = Path("/etc/fail2ban/jail.d/90-gowave-auto-nginx.local")
    MANAGED = REPO_ROOT / "assets" / "security" / "managed.py"

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("Suite root requires root privileges (EUID 0)")
        if shutil.which("fail2ban-client") is None:
            self.skipTest("Fail2ban is not installed on this host")
        self.previous = self.JAIL.read_bytes() if self.JAIL.is_file() else None
        self.addCleanup(self.restore)

    def restore(self):
        if self.previous is None:
            self.JAIL.unlink(missing_ok=True)
        else:
            self.JAIL.write_bytes(self.previous)
        subprocess.run(["systemctl", "restart", "fail2ban"], capture_output=True, check=False)

    def configure(self, client_dir=None):
        env = dict(os.environ)
        if client_dir is not None:
            env["PATH"] = f"{client_dir}:{env['PATH']}"
        return subprocess.run(
            ["python3", str(self.MANAGED), "--configure-fail2ban"],
            capture_output=True, text=True, env=env, timeout=600, check=False,
        )

    def failing_client(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        stub = directory / "fail2ban-client"
        stub.write_text("#!/bin/sh\nexit 255\n", encoding="utf-8")
        stub.chmod(0o755)
        return directory

    def test_the_active_jail_names_the_discovered_ports_and_settings(self):
        result = self.configure()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "configured")
        self.assertTrue(payload["ports"])
        dump = subprocess.run(["fail2ban-client", "-d"], capture_output=True, text=True,
                              check=False)
        self.assertEqual(dump.returncode, 0, dump.stderr)
        for port in payload["ports"]:
            self.assertIn(str(port), dump.stdout)
        # fail2ban renders the same fact two ways: `-d` prints the jail's
        # configuration as text on one release and as `['add', 'sshd',
        # 'systemd']` on another (1.0.2 on a bare runner). The case is about the
        # backend the jail runs with, not about which rendering answered.
        self.assertTrue(
            "backend = systemd" in dump.stdout or "'sshd', 'systemd'" in dump.stdout,
            "the sshd jail is not systemd-backed:\n" + dump.stdout[-400:],
        )
        self.assertIn("_COMM=sshd-session", dump.stdout)
        for key, value in (("maxretry", "5"), ("findtime", "1800"), ("bantime", "3600")):
            got = subprocess.run(["fail2ban-client", "get", "sshd", key],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(got.stdout.strip(), value, key)

    def test_an_active_service_without_the_jail_is_not_verified(self):
        result = self.configure(client_dir=self.failing_client())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "failed_rolled_back")
        self.assertIn("status sshd", json.dumps(payload))
        self.assertFalse(self.JAIL.exists())

    def test_a_failed_readback_restores_the_jail_that_was_there(self):
        previous = b"# Managed by GoWave Auto NGINX: VPS Security\n[sshd]\nenabled = true\n"
        self.JAIL.parent.mkdir(parents=True, exist_ok=True)
        self.JAIL.write_bytes(previous)
        result = self.configure(client_dir=self.failing_client())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.JAIL.read_bytes(), previous)


class TestChannelSwitchRollback(unittest.TestCase):
    """Tasks 7.4/7.5: a channel switch is a transaction whose failure is undone.

    The switch is driven with its real snapshot code against a throwaway
    installation, and the only thing stubbed is `systemctl`: the first restart
    fails the way a release that cannot start fails, and every later one
    succeeds, so the rollback's own restart can bring the installation back.
    """

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("Suite root requires root privileges (EUID 0)")
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        os.chmod(self.root, 0o700)

        self.stubs = self.root / "stubs"
        self.stubs.mkdir(mode=0o755)
        self.systemctl_log = self.root / "systemctl.log"
        self.write_stub(
            "systemctl",
            "#!/usr/bin/env bash\n"
            "set -u\n"
            'printf "%s\\n" "$*" >> "$STUB_LOG"\n'
            'if [[ "${1:-}" == "restart" && ! -e "$STUB_RESTART_OK" ]]; then\n'
            '    : > "$STUB_RESTART_OK"\n'
            "    exit 1\n"
            "fi\n"
            "exit 0\n",
        )
        self.write_stub("nginx", "#!/usr/bin/env bash\nexit 0\n")
        # The snapshot hands the staged database to the service user, which this
        # host does not have; the ownership hand-off is not what is under test.
        self.write_stub("chown", "#!/usr/bin/env bash\nexit 0\n")
        self.write_stub("runuser", '#!/usr/bin/env bash\nshift 3\nexec "$@"\n')

        # The rollback restores /etc/nginx and /etc/letsencrypt, so the switch runs
        # inside a private mount namespace where both name empty directories: the
        # code path is real and the host's own configuration is never a target.
        self.hidden_etc = {}
        for target in ("/etc/nginx", "/etc/letsencrypt"):
            empty = self.root / "empty" / target.strip("/").replace("/", "-")
            empty.mkdir(parents=True)
            self.hidden_etc[target] = empty
        probe = subprocess.run(
            ["unshare", "--mount", "--", "true"], capture_output=True, text=True,
        )
        if probe.returncode != 0:
            self.skipTest(f"a private mount namespace is required: {probe.stderr.strip()}")

        self.gowave = self.root / "opt" / "gowave"
        self.gowave.mkdir(parents=True)
        self.recovery = self.root / "recovery"
        self.recovery.mkdir(mode=0o700)
        self.state = self.root / "state.json"
        self.state.write_text('{"schemaVersion": 2}\n', encoding="utf-8")

        self.environment = dict(os.environ)
        self.environment.update({
            "PATH": f"{self.stubs}:{os.environ['PATH']}",
            "GOWAVE_DIR": str(self.gowave),
            "RECOVERY_DIR": str(self.recovery),
            "STATE_FILE": str(self.state),
            "JOURNAL_FILE": str(self.recovery / "journal.json"),
            "MUTATION_LOCK_FILE": str(self.root / "mutation.lock"),
            "CREDENTIALS_FILE": str(self.root / "credentials.txt"),
            "STUB_LOG": str(self.systemctl_log),
            "STUB_RESTART_OK": str(self.root / "restart-allowed"),
            "MOUNT_NGINX": str(self.hidden_etc["/etc/nginx"]),
            "MOUNT_LETSENCRYPT": str(self.hidden_etc["/etc/letsencrypt"]),
        })
        self.populate(self.gowave)

    def write_stub(self, name: str, body: str) -> None:
        stub = self.stubs / name
        stub.write_text(body, encoding="utf-8")
        os.chmod(stub, 0o755)

    def populate(self, directory: Path) -> None:
        database = sqlite3.connect(directory / "gowave.db")
        try:
            database.execute("create table users (id integer primary key, name text)")
            database.execute("insert into users (name) values ('alice')")
            database.commit()
        finally:
            database.close()
        (directory / ".env").write_text(
            "GOWAVE_CHANNEL=stable\nAPP_SECRET=keep-me\n", encoding="utf-8"
        )
        (directory / "gowave-server").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(directory / "gowave-server", 0o755)
        (directory / "frontend").mkdir()
        (directory / "frontend" / "index.html").write_text("<html>panel</html>\n", encoding="utf-8")
        (directory / "state.json").write_text('{"domain": "panel.test"}\n', encoding="utf-8")

    def run_function(self, call: str) -> subprocess.CompletedProcess:
        script = (
            "mount --make-rprivate /\n"
            "mount --bind \"$MOUNT_NGINX\" /etc/nginx\n"
            "mount --bind \"$MOUNT_LETSENCRYPT\" /etc/letsencrypt\n"
            f'source "$1/modules/recovery.sh"; {call}'
        )
        return subprocess.run(
            [
                "unshare",
                "--mount",
                "--",
                "bash",
                "-c",
                script,
                "test",
                str(REPO_ROOT),
            ],
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=300,
        )

    def function_body(self, name: str) -> str:
        text = (REPO_ROOT / "modules" / "recovery.sh").read_text(encoding="utf-8")
        start = text.index(f"{name}() {{")
        end = text.index("\n}\n", start)
        return text[start:end]

    def test_a_switch_whose_restart_fails_restores_the_snapshot(self):
        before = (self.state).read_text(encoding="utf-8")
        result = self.run_function("switch_channel dev")

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Channel switch failed: gowave.service did not become active", result.stderr)
        self.assertIn("File rollback completed and services verified.", result.stderr)
        self.assertIn("Channel switch rolled back to the pre-switch state.", result.stderr)

        self.assertEqual(
            (self.gowave / ".env").read_text(encoding="utf-8"),
            "GOWAVE_CHANNEL=stable\nAPP_SECRET=keep-me\n",
        )
        journal = json.loads((self.recovery / "journal.json").read_text(encoding="utf-8"))
        self.assertEqual(journal["state"], "ROLLED_BACK")
        self.assertEqual(journal["target_version"], "dev")
        snapshots = sorted(self.recovery.glob("update-*"))
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(journal["snapshot_dir"], str(snapshots[0]))
        self.assertEqual(
            (snapshots[0] / ".env").read_text(encoding="utf-8"),
            "GOWAVE_CHANNEL=stable\nAPP_SECRET=keep-me\n",
        )
        self.assertEqual((snapshots[0] / "state.json").read_text(encoding="utf-8"), before)
        restarts = [
            line for line in self.systemctl_log.read_text(encoding="utf-8").splitlines()
            if line.startswith("restart")
        ]
        self.assertEqual(len(restarts), 2, self.systemctl_log.read_text(encoding="utf-8"))

        database = sqlite3.connect(self.gowave / "gowave.db")
        try:
            names = [row[0] for row in database.execute("select name from users")]
        finally:
            database.close()
        self.assertEqual(names, ["alice"])

    def test_a_rollback_that_cannot_restore_the_database_is_not_reported_as_done(self):
        # A directory where the rollback stages its database makes the rename over
        # gowave.db fail after the copy has succeeded, which is the shape of a
        # cleanup step that cannot complete: the journal must stay uncommitted.
        blocking = self.gowave / ".gowave.db.rollback"
        blocking.mkdir()
        (blocking / "occupied").write_text("x", encoding="utf-8")

        result = self.run_function("switch_channel dev")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Rollback could not restore the database snapshot.", result.stderr)
        self.assertIn("CRITICAL: the rollback did not complete", result.stderr)
        self.assertNotIn("File rollback completed and services verified.", result.stderr)
        journal = json.loads((self.recovery / "journal.json").read_text(encoding="utf-8"))
        self.assertEqual(journal["state"], "ROLLBACK_REQUIRED")

    def test_the_rollback_restores_the_acme_state_before_it_validates_nginx(self):
        body = self.function_body("execute_file_rollback")
        code = "\n".join(
            line for line in body.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertLess(
            code.index("/etc/letsencrypt/."), code.index("nginx -t"),
            "the generated vhosts name certificates under /etc/letsencrypt/live, so a "
            "corrupted lineage has to be repaired before nginx -t reads it",
        )

    def test_every_rollback_step_checks_its_own_result(self):
        body = self.function_body("execute_file_rollback")
        for step in (
            'if ! systemctl stop --no-ask-password gowave.service',
            'if ! cp -p "$snap_dir/gowave.db" "$db_tmp"',
            'if ! install -m 0640 "$snap_dir/.env"',
            'if ! install -m 0755 "$snap_dir/gowave-server"',
            'if ! rm -rf "$GOWAVE_DIR/frontend"',
            'if ! install -m 0600 "$snap_dir/state.json"',
            '|| ! cp -a "$snap_dir/etc/letsencrypt/."',
            # The NGINX tree is restored by a compound step: the files the failed
            # transaction created are removed first, then the snapshot is laid
            # back. Both halves share one `if !`, so the guard names the copy the
            # same way it names the ACME one.
            '|| ! cp -a "$snap_dir/etc/nginx/." /etc/nginx/',
            'if ! nginx -t',
            'if ! systemctl restart --no-ask-password gowave.service',
        ):
            self.assertIn(step, body)

    def test_the_switch_restart_is_a_decision_point_and_not_an_exit(self):
        body = self.function_body("switch_channel")
        self.assertEqual(body.count("systemctl restart"), 1, body)
        self.assertIn("if ! systemctl restart --no-ask-password gowave.service", body)
        self.assertIn("rollback_channel_switch", body)


class TestDotPolicyOnAHost(unittest.TestCase):
    """Task 3.3: a rerun and an `off` switch over a root-owned document.

    `preflight` requires root-owned project configuration, which a nonroot fake
    host cannot fabricate, so the cases that start from an existing drop-in run
    in the privileged container. Policy parsing, mode verification, rollback and
    the shell wrapper are proven with a disposable fake host in
    `tests/test_dot_policy.py`; here the file is genuinely owned by root.
    """

    DROPIN = "etc/systemd/resolved.conf.d/90-gowave-auto-nginx.conf"
    SERVERS = ("1.1.1.1#one.one.one.one 1.0.0.1#one.one.one.one "
               "8.8.8.8#dns.google 8.8.4.4#dns.google")

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("Suite root requires root privileges (EUID 0)")
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        (self.root / "etc").mkdir()
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n', encoding="utf-8")
        self.resolv = self.root / "etc/resolv.conf"
        self.resolv.write_text('nameserver 192.0.2.53\n', encoding="utf-8")

    def managed(self):
        spec = importlib.util.spec_from_file_location(
            "managed_root_dot", str(REPO_ROOT / "assets" / "security" / "managed.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def fake_host(self, mode='s "opportunistic"'):
        calls = []

        def fake(*args, check=True):
            calls.append(args)
            name = args[0]
            if name == 'busctl':
                return mode
            if name == 'resolvectl':
                return f"Global: {self.SERVERS}\n" if args[1:2] == ('dns',) else ''
            if name in {'getent', 'apt-get'}:
                return ''
            if name == 'systemctl':
                if args[1:2] == ('is-active',):
                    return 'active' if '--quiet' not in args else 'inactive'
                return 'enabled' if args[1:2] == ('is-enabled',) else ''
            raise AssertionError(f"unexpected command: {args}")

        return fake, calls

    def prepare(self, managed, policy, host, state=None):
        with mock.patch.object(managed, "command", host):
            return managed.prepare_dns(root=self.root, state=state, policy=policy)

    def test_a_rerun_over_the_existing_document_and_package_succeeds(self):
        managed = self.managed()
        host, calls = self.fake_host()
        first = self.prepare(managed, 'best-effort', host)
        self.assertEqual(first['status'], 'configured', first)
        self.assertTrue((self.root / self.DROPIN).is_file())

        second = self.prepare(managed, 'best-effort', host)
        self.assertEqual(second['status'], 'configured', second)
        self.assertIn(('apt-get', '-o', 'DPkg::Lock::Timeout=300', '-o', 'Dpkg::Options::=--force-confdef',
                       '-o', 'Dpkg::Options::=--force-confold', '--no-remove',
                       '--no-install-recommends', '-y', 'install', 'systemd-resolved'), calls)

    def test_off_removes_the_previous_managed_document(self):
        managed = self.managed()
        host, calls = self.fake_host()
        self.assertEqual(self.prepare(managed, 'best-effort', host)['status'], 'configured')

        result = self.prepare(managed, 'off', host)
        self.assertEqual(result['status'], 'configured', result)
        self.assertEqual(result['dot'], 'off')
        self.assertFalse((self.root / self.DROPIN).exists())
        self.assertTrue(self.resolv.is_symlink())

    def test_the_checkpoint_accepts_a_document_written_under_another_policy(self):
        managed = self.managed()
        host, _ = self.fake_host()
        checkpoint = self.root / "checkpoint"
        self.assertEqual(self.prepare(managed, 'best-effort', host, state=checkpoint)['status'],
                         'configured')
        # A later run under a different policy rewrote the document; the
        # checkpoint must still recognise it as its own and restore the original.
        (self.root / self.DROPIN).write_text(managed.dot_content('required'), encoding="utf-8")

        with mock.patch.object(managed, "command", host):
            result = managed.rollback_dns_checkpoint(checkpoint, root=self.root)
        self.assertEqual(result['status'], 'failed_rolled_back', result)
        self.assertFalse((self.root / self.DROPIN).exists())
        self.assertFalse(self.resolv.is_symlink())
        self.assertEqual(self.resolv.read_text(encoding="utf-8"), 'nameserver 192.0.2.53\n')

    def test_the_checkpoint_accepts_an_off_run_that_left_no_document(self):
        managed = self.managed()
        host, _ = self.fake_host()
        dropin = self.root / self.DROPIN
        dropin.parent.mkdir(parents=True)
        dropin.write_text(managed.dot_content('best-effort'), encoding="utf-8")
        checkpoint = self.root / "checkpoint"
        self.assertEqual(self.prepare(managed, 'off', host, state=checkpoint)['status'], 'configured')
        self.assertFalse(dropin.exists())

        with mock.patch.object(managed, "command", host):
            result = managed.rollback_dns_checkpoint(checkpoint, root=self.root)
        self.assertEqual(result['status'], 'failed_rolled_back', result)
        self.assertIn('DNSOverTLS=opportunistic', dropin.read_text(encoding="utf-8"))
        self.assertEqual(self.resolv.read_text(encoding="utf-8"), 'nameserver 192.0.2.53\n')


class TestSwapAvoidsFallocateOnXfs(unittest.TestCase):
    """An XFS root gets its swapfile from dd, never from fallocate.

    `fallocate` writes unwritten extents: the file has no blocks until they are
    written, and `swapon` refuses such a swapfile on XFS. The module used
    `fallocate` on every non-Btrfs root and only fell back to `dd` when the call
    failed, which it does not — the failure surfaces later, at activation.
    """

    SOURCE = f'source "{REPO_ROOT / "modules" / "security.sh"}"\n'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.meminfo = self.root / "meminfo"
        self.meminfo.write_text("MemTotal:         524288 kB\n", encoding="utf-8")
        self.swapfile = self.root / "swapfile"
        self.fstab = self.root / "fstab"
        self.fstab.write_text("# fixture fstab\n", encoding="utf-8")
        self.log = self.root / "calls.log"
        binary = self.root / "bin"
        binary.mkdir()
        shims = {
            "systemd-detect-virt": "exit 1\n",
            "swapon": "exit 0\n",
            "findmnt": 'echo "${FS_TYPE:-xfs}"\n',
            "fallocate": 'printf \'fallocate %s\\n\' \"$*\" >> \"$CALL_LOG\"\n'
                         f'head -c 16 /dev/zero > "{self.swapfile}"\n',
            "dd": 'printf \'dd %s\\n\' \"$*\" >> \"$CALL_LOG\"\n'
                  f'head -c 16 /dev/zero > "{self.swapfile}"\n',
            "mkswap": 'printf \'mkswap %s\\n\' \"$*\" >> \"$CALL_LOG\"\n',
            # The function ends by writing a systemd drop-in for the swap unit;
            # that path is not the subject here, so it is neutralised.
            "mkdir": 'for a in "$@"; do case "$a" in /etc/*) exit 0;; esac; done\n'
                     'exec /usr/bin/mkdir "$@"\n',
            "systemctl": "exit 0\n",
        }
        for name, body in shims.items():
            path = binary / name
            path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
            path.chmod(0o755)
        self.binary = binary

    def swap(self, fs_type):
        return subprocess.run(
            ["bash", "-c",
             self.SOURCE
             + f'CALL_LOG={self.log}\n'
             + f'configure_swap "{self.meminfo}" "{self.swapfile}" "{self.fstab}"\n'
             + 'printf "RC=%s\\n" "$?"\n'],
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "PATH": f"{self.binary}:{os.environ['PATH']}",
                 "CALL_LOG": str(self.log), "FS_TYPE": fs_type},
        )

    def calls(self):
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def test_an_xfs_root_never_calls_fallocate(self):
        # The function ends by writing a unit drop-in under /etc, which a
        # non-root run cannot do; the allocation sequence is the subject, and it
        # completes before that write.
        self.swap("xfs")
        self.assertNotIn("fallocate", self.calls(), "fallocate ran on an XFS root")
        self.assertIn("dd if=/dev/zero", self.calls())
        self.assertIn("mkswap", self.calls())
        self.assertTrue(self.swapfile.exists())

    def test_another_filesystem_keeps_the_fast_path(self):
        self.swap("ext4")
        self.assertIn("fallocate -l 1G", self.calls())
        self.assertIn("mkswap", self.calls())


if __name__ == "__main__":
    unittest.main()
