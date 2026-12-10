#!/usr/bin/env python3
import hashlib
import http.server
import json
import os
import shlex
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PREFLIGHT_SH = REPO_ROOT / "modules" / "preflight.sh"
PANEL_SH = REPO_ROOT / "modules" / "panel.sh"


def verify_probe_script(directory: Path) -> Path:
    """The product's public TLS/SNI probe, lifted out of the entrypoint script.

    `gowave-auto.sh` routes on `$1` at the bottom, so a test cannot simply source
    it; slice the one function out instead, the way the domain-change journal
    test reads its body.
    """
    text = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
    body = text[text.index("verify_public_tls_sni() {"):text.index("acquire_lock() {")]
    script = Path(directory) / "verify_public_tls_sni.sh"
    # The probe registers its scratch directory with the temp-dir module, so the
    # slice has to carry that dependency to run as it does in the entrypoint.
    script.write_text(
        "#!/usr/bin/env bash\nset -Eeuo pipefail\n"
        f'source {shlex.quote(str(REPO_ROOT / "modules" / "tempdir.sh"))}\n' + body,
        encoding="utf-8",
    )
    return script


def issue_self_signed(directory: Path, name: str, san: str):
    """A self-signed certificate that doubles as its own trust anchor."""
    key = Path(directory) / f"{name}.key"
    cert = Path(directory) / f"{name}.crt"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "30",
        "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{san}",
    ], check=True, stderr=subprocess.DEVNULL)
    return cert, key


def run_public_tls_probe(script: Path, domain: str, address: str, attempts: int, ca_file: Path):
    env = os.environ.copy()
    env["GOWAVE_TLS_CA_FILE"] = str(ca_file)
    command = (
        f'source {shlex.quote(str(script))} && '
        f"verify_public_tls_sni {shlex.quote(domain)} {shlex.quote(address)} {attempts}"
    )
    return subprocess.run(
        ["bash", "-c", command], capture_output=True, text=True, env=env, timeout=120,
    )


def build_panel_release_artifacts(tmp: Path) -> dict:
    """A mock Panel release: binary, dashboard archive and SHA256SUMS.

    The dashboard is packed the way the release workflow packs it
    (`tar -czf gowave-frontend.tar.gz -C dist .`), so its entries sit at the
    archive root instead of under a `dist/` prefix.
    """
    art_dir = tmp / "artifacts"
    art_dir.mkdir()

    mock_bin = art_dir / "gowave-server"
    mock_bin.write_text("#!/bin/sh\necho mock gowave\n")

    dashboard = tmp / "dashboard"
    dashboard.mkdir()
    (dashboard / "index.html").write_text("<html>GoWave UI</html>")

    frontend_tar = art_dir / "gowave-frontend.tar.gz"
    with tarfile.open(frontend_tar, "w:gz") as tar:
        tar.add(dashboard, arcname=".")

    arch_res = subprocess.run(
        ["bash", "-c", f'source "{PANEL_SH}" && detect_arch'], capture_output=True, text=True,
    )
    arch = arch_res.stdout.strip()

    bin_sha = hashlib.sha256(mock_bin.read_bytes()).hexdigest()
    front_sha = hashlib.sha256(frontend_tar.read_bytes()).hexdigest()
    sums_file = art_dir / "SHA256SUMS"
    sums_file.write_text(f"{bin_sha}  gowave-linux-{arch}\n{front_sha}  gowave-frontend.tar.gz\n")

    return {
        "arch": arch,
        "art_dir": art_dir,
        "env": {
            "GOWAVE_PANEL_BINARY": str(mock_bin),
            "GOWAVE_FRONTEND_ARCHIVE": str(frontend_tar),
            "GOWAVE_SHA256SUMS": str(sums_file),
        },
    }


class TlsListener:
    """Answer each connection with the next certificate in the list.

    A reload leaves the previous nginx generation answering for a moment with the
    certificate the change replaced, and this models exactly that: the first
    connection gets one certificate, every later one the next in line.
    """

    def __init__(self, chains):
        self._contexts = []
        for cert, key in chains:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=str(cert), keyfile=str(key))
            self._contexts.append(context)
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.address = f"127.0.0.1:{self._sock.getsockname()[1]}"
        self.connections = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                raw, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            index = min(self.connections, len(self._contexts) - 1)
            self.connections += 1
            try:
                with self._contexts[index].wrap_socket(raw, server_side=True) as tls:
                    tls.recv(1024)
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    raw.close()
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()


class TestPanelDeployment(unittest.TestCase):
    def test_preflight_port_conflicts(self):
        # Bind a socket to a random port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            occupied_port = s.getsockname()[1]

            # Test check_port_availability detects occupied port
            cmd = f'source "{PREFLIGHT_SH}" && check_port_availability {occupied_port}'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(f"Port {occupied_port} is in use", res.stderr)

    def test_preflight_managed_unit_ports_are_not_conflicts(self):
        # A repeated install finds the product itself listening on its ports.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            port = s.getsockname()[1]

            with tempfile.TemporaryDirectory() as tmpdir:
                entry = Path(tmpdir) / str(os.getpid())
                entry.mkdir()
                (entry / "cgroup").write_text("0::/system.slice/gowave.service\n")

                env = os.environ.copy()
                env["PREFLIGHT_PROC_ROOT"] = tmpdir
                cmd = f'source "{PREFLIGHT_SH}" && check_port_availability {port}'
                res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertNotIn("is in use", res.stderr)

    def test_preflight_pid_classification(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            proc_root = Path(tmpdir)
            cases = {
                # (pid, cgroup contents): True when the listener belongs to a managed unit
                11: ("0::/system.slice/gowave.service\n", True),
                12: ("1:name=systemd:/system.slice/gowave-node.service\n", True),
                13: ("0::/system.slice/nginx.service\n", True),
                14: ("0::/system.slice/other.service\n", False),
                15: ("0::/user.slice/user-1000.slice/session-2.scope\n", False),
            }
            for pid, (cgroup, _) in cases.items():
                entry = proc_root / str(pid)
                entry.mkdir()
                (entry / "cgroup").write_text(cgroup)

            env = os.environ.copy()
            env["PREFLIGHT_PROC_ROOT"] = str(proc_root)
            for pid, (_, managed) in cases.items():
                res = subprocess.run(
                    ["bash", "-c", f'source "{PREFLIGHT_SH}" && preflight_pid_is_managed {pid}'],
                    capture_output=True,
                    text=True,
                    env=env,
                )
                self.assertEqual(res.returncode == 0, managed, f"pid {pid}: {res.stderr}")

            missing = subprocess.run(
                ["bash", "-c", f'source "{PREFLIGHT_SH}" && preflight_pid_is_managed 999999'],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(missing.returncode, 0)

    def test_preflight_nginx_443_conflicts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nginx_dir = Path(tmpdir)

            # 1. Clean nginx directory
            cmd = f'source "{PREFLIGHT_SH}" && check_nginx_443_conflicts "{nginx_dir}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)

            # 2. Managed files (gowave-*.conf) should NOT trigger conflict
            (nginx_dir / "gowave-stream.conf").write_text("listen 443 so_keepalive=on;\n")
            (nginx_dir / "gowave-panel.conf").write_text("listen 127.0.0.1:7443 ssl;\n")
            cmd = f'source "{PREFLIGHT_SH}" && check_nginx_443_conflicts "{nginx_dir}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)

            # 3. Commented line should NOT trigger conflict
            (nginx_dir / "other.conf").write_text("# listen 443 ssl;\n")
            cmd = f'source "{PREFLIGHT_SH}" && check_nginx_443_conflicts "{nginx_dir}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)

            # 4. Unmanaged active listen 443 MUST trigger conflict
            (nginx_dir / "unmanaged.conf").write_text("server {\n    listen 443 ssl;\n    server_name example.com;\n}\n")
            cmd = f'source "{PREFLIGHT_SH}" && check_nginx_443_conflicts "{nginx_dir}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Unmanaged NGINX port 443 configuration detected", res.stderr)

    def test_generate_panel_env(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir)
            cmd = f'source "{PANEL_SH}" && generate_panel_env "{target_dir}" "panel.example.com" "panel.example.com/api/sub" 3000 3001 stable'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)

            env_file = target_dir / ".env"
            self.assertTrue(env_file.exists())
            mode = oct(env_file.stat().st_mode & 0o777)
            self.assertEqual(mode, "0o640")

            content = env_file.read_text()
            self.assertIn("APP_HOST=127.0.0.1", content)
            self.assertIn("APP_PORT=3000", content)
            self.assertIn("METRICS_PORT=3001", content)
            self.assertIn("DB_DRIVER=sqlite", content)
            self.assertIn("DATABASE_URL=gowave.db", content)
            self.assertIn("GOWAVE_PROXY=external", content)
            self.assertIn("GOWAVE_CHANNEL=stable", content)
            self.assertIn("PANEL_DOMAIN=panel.example.com", content)
            self.assertIn("SUB_PUBLIC_DOMAIN=panel.example.com/api/sub", content)

            # Check APP_SECRET length: 64 hex chars
            for line in content.splitlines():
                if line.startswith("APP_SECRET="):
                    secret = line.split("=", 1)[1]
                    self.assertEqual(len(secret), 64)

    def test_repeated_install_keeps_the_app_secret(self):
        # APP_SECRET is the key the Panel encrypts stored credentials with, so a
        # repeat install that rotates it makes every row the Panel wrote unreadable.
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir)
            command = (
                f'source "{PANEL_SH}" && generate_panel_env "{target_dir}" '
                '"panel.example.com" "panel.example.com/api/sub" 3000 3001 stable'
            )
            first = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            env_file = target_dir / ".env"
            secret = next(
                line.split("=", 1)[1]
                for line in env_file.read_text().splitlines()
                if line.startswith("APP_SECRET=")
            )

            second = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
            self.assertEqual(second.returncode, 0, second.stderr)
            kept = next(
                line.split("=", 1)[1]
                for line in env_file.read_text().splitlines()
                if line.startswith("APP_SECRET=")
            )
            self.assertEqual(kept, secret)
            mode = oct(env_file.stat().st_mode & 0o777)
            self.assertEqual(mode, "0o640")

    @staticmethod
    def _env_value(env_file: Path, name: str) -> str:
        return next(
            (
                line.split("=", 1)[1]
                for line in env_file.read_text().splitlines()
                if line.startswith(f"{name}=")
            ),
            "",
        )

    def test_fresh_install_gets_an_unguessable_dashboard_prefix(self):
        command = (
            'source "{panel}" && generate_panel_env "{target}" '
            '"panel.example.com" "panel.example.com/api/sub" 3000 3001 stable'
        )
        prefixes = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmpdir:
                target = Path(tmpdir)
                result = subprocess.run(
                    ["bash", "-c", command.format(panel=PANEL_SH, target=target)],
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                prefix = self._env_value(target / ".env", "PANEL_BASE_PATH")
                self.assertRegex(prefix, r"^/[A-Za-z0-9]{16,}/?$")
                prefixes.append(prefix)
        self.assertNotEqual(*prefixes)

    def test_repeat_install_keeps_the_dashboard_prefix(self):
        command = (
            'source "{panel}" && generate_panel_env "{target}" '
            '"panel.example.com" "panel.example.com/api/sub" 3000 3001 stable'
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            first = subprocess.run(
                ["bash", "-c", command.format(panel=PANEL_SH, target=target)],
                capture_output=True, text=True,
            )
            self.assertEqual(first.returncode, 0, first.stderr)
            prefix = self._env_value(target / ".env", "PANEL_BASE_PATH")
            second = subprocess.run(
                ["bash", "-c", command.format(panel=PANEL_SH, target=target)],
                capture_output=True, text=True,
            )
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(self._env_value(target / ".env", "PANEL_BASE_PATH"), prefix)

    def test_a_legacy_environment_file_keeps_its_standard_path(self):
        # A deployment installed before the prefix existed must not acquire one
        # on an ordinary update: its operators have a working bookmark.
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            (target / ".env").write_text(
                "APP_SECRET=" + "a" * 64 + "\nPANEL_DOMAIN=panel.example.com\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                ["bash", "-c",
                 f'source "{PANEL_SH}" && generate_panel_env "{target}" '
                 '"panel.example.com" "panel.example.com/api/sub" 3000 3001 stable'],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            content = (target / ".env").read_text()
            self.assertNotIn("PANEL_BASE_PATH=", content)
            self.assertIn("APP_SECRET=" + "a" * 64, content)

    def test_an_unusable_dashboard_prefix_is_refused(self):
        for candidate in ("/short", "/" + "a" * 15, "/" + "a" * 16 + "+", "/api/" + "a" * 16):
            with self.subTest(candidate=candidate), tempfile.TemporaryDirectory() as tmpdir:
                target = Path(tmpdir)
                result = subprocess.run(
                    ["bash", "-c",
                     f'source "{PANEL_SH}" && generate_panel_env "{target}" '
                     f'"panel.example.com" "panel.example.com/api/sub" 3000 3001 stable "{candidate}"'],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("dashboard prefix", result.stderr)
                self.assertFalse((target / ".env").exists())

    def test_panel_login_url_keeps_the_api_origin_separate(self):
        command = (
            f'source "{PANEL_SH}" && panel_login_url "$1" "$2"'
        )
        legacy = subprocess.run(
            ["bash", "-c", command, "-", "panel.example.com", ""],
            capture_output=True, text=True,
        )
        self.assertEqual(legacy.stdout.strip(), "https://panel.example.com")
        prefixed = subprocess.run(
            ["bash", "-c", command, "-", "panel.example.com", "/" + "a" * 32],
            capture_output=True, text=True,
        )
        self.assertEqual(prefixed.stdout.strip(), "https://panel.example.com/" + "a" * 32 + "/")

    def test_panel_keeps_ownership_of_its_database(self):        # The release install chowns the install directory to root; the database
        # the Panel writes has to come back to the panel account, or the running
        # Panel answers every write with "attempt to write a readonly database".
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            target_dir = tmp / "opt_gowave"
            target_dir.mkdir()
            for name in ("gowave.db", "gowave.db-wal", "gowave.db-shm"):
                (target_dir / name).write_text("", encoding="utf-8")
            (target_dir / "gowave-server").write_text("", encoding="utf-8")

            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            calls = tmp / "calls.log"
            for tool in ("chown", "chmod"):
                script = bin_dir / tool
                script.write_text(
                    f'#!/bin/sh\nprintf "%s %s\\n" "{tool}" "$*" >> "{calls}"\n',
                    encoding="utf-8",
                )
                script.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"
            res = subprocess.run(
                ["bash", "-c", f'source "{PANEL_SH}" && retain_panel_data_ownership "{target_dir}"'],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            recorded = calls.read_text()
            for name in ("gowave.db", "gowave.db-wal", "gowave.db-shm"):
                self.assertIn(f"chown gowave:gowave {target_dir / name}", recorded)
                self.assertIn(f"chmod 0600 {target_dir / name}", recorded)
            self.assertNotIn("gowave-server", recorded)

    def test_download_panel_release_with_checksum(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            target_dir = tmp / "opt_gowave"
            release = build_panel_release_artifacts(tmp)
            arch = release["arch"]

            # 1. Successful download with matching checksums
            env = os.environ.copy()
            env.update(release["env"])

            cmd = f'source "{PANEL_SH}" && download_panel_release "{target_dir}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((target_dir / "gowave-server").exists())
            self.assertTrue((target_dir / "frontend" / "dist" / "index.html").exists())
            self.assertFalse((target_dir / "dist").exists())
            self.assertFalse((target_dir / "frontend" / "index.html").exists())

            # 2. Corrupt checksum detection
            sums_corrupt = release["art_dir"] / "SHA256SUMS.bad"
            sums_corrupt.write_text(
                f"0000000000000000000000000000000000000000000000000000000000000000  gowave-linux-{arch}\n"
                "0000000000000000000000000000000000000000000000000000000000000000  gowave-frontend.tar.gz\n"
            )
            env["GOWAVE_SHA256SUMS"] = str(sums_corrupt)
            res_bad = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env)
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertIn("Checksum mismatch", res_bad.stderr)

    def test_download_panel_release_migrates_legacy_dist(self):
        """A reinstall drops the old dist symlink and leaves a real dist path alone."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            target_dir = tmp / "opt_gowave"
            (target_dir / "frontend").mkdir(parents=True)
            (target_dir / "dist").symlink_to(target_dir / "frontend")
            self.assertTrue((target_dir / "dist").is_symlink())

            env = os.environ.copy()
            env.update(build_panel_release_artifacts(tmp)["env"])
            cmd = f'source "{PANEL_SH}" && download_panel_release "{target_dir}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse((target_dir / "dist").is_symlink())
            self.assertFalse((target_dir / "dist").exists())
            self.assertTrue((target_dir / "frontend" / "dist" / "index.html").exists())

            # A real directory or file at that path is not ours to remove.
            (target_dir / "dist").mkdir()
            (target_dir / "dist" / "keep.txt").write_text("operator data\n")
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((target_dir / "dist" / "keep.txt").exists())

    def test_verify_panel_startup(self):
        # Start a local mock HTTP server on a random port
        class MockHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')

            def log_message(self, format, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever)
        t.daemon = True
        t.start()

        try:
            cmd = f'source "{PANEL_SH}" && verify_panel_startup 127.0.0.1 {port} 3'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertIn(f"listening on http://127.0.0.1:{port}", res.stdout)
        finally:
            server.shutdown()
            server.server_close()

    def test_public_tls_probe_accepts_the_certificate_the_listener_serves(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            script = verify_probe_script(tmp)
            cert, key = issue_self_signed(tmp, "panel", "panel.testbed.internal")

            with TlsListener([(cert, key)]) as listener:
                res = run_public_tls_probe(
                    script, "panel.testbed.internal", listener.address, 1, cert,
                )

            self.assertEqual(res.returncode, 0, res.stderr)

    def test_public_tls_probe_fails_closed_on_a_foreign_name(self):
        # The listener answers with a perfectly valid certificate for another
        # host, which is what a half-applied reload looks like. The probe must
        # name the certificate it actually got instead of failing silently.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            script = verify_probe_script(tmp)
            good, good_key = issue_self_signed(tmp, "panel", "panel.testbed.internal")
            foreign, foreign_key = issue_self_signed(tmp, "other", "other.testbed.internal")

            with TlsListener([(foreign, foreign_key)]) as listener:
                res = run_public_tls_probe(
                    script, "panel.testbed.internal", listener.address, 1, good,
                )

            self.assertNotEqual(res.returncode, 0)
            self.assertIn("did not prove TLS for panel.testbed.internal", res.stderr)
            self.assertIn("wrong certificate", res.stderr)
            self.assertIn("DNS:other.testbed.internal", res.stderr)

    def test_public_tls_probe_fails_closed_on_an_untrusted_chain(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            script = verify_probe_script(tmp)
            served, served_key = issue_self_signed(tmp, "panel", "panel.testbed.internal")
            stranger, _ = issue_self_signed(tmp, "stranger", "panel.testbed.internal")

            with TlsListener([(served, served_key)]) as listener:
                res = run_public_tls_probe(
                    script, "panel.testbed.internal", listener.address, 1, stranger,
                )

            self.assertNotEqual(res.returncode, 0)
            self.assertIn("did not prove TLS for panel.testbed.internal", res.stderr)

    def test_public_tls_probe_waits_for_a_reload_to_settle(self):
        """A reload only signals the NGINX master process; the old worker processes answer for a moment.

        The first handshake therefore still gets the previous certificate, and a
        single-shot probe would abort a domain change whose listener is already
        correct. The probe has to judge the settled listener, while a listener
        that never settles still fails (the two tests above).
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            script = verify_probe_script(tmp)
            old, old_key = issue_self_signed(tmp, "old", "panel1.testbed.internal")
            new, new_key = issue_self_signed(tmp, "new", "panel.testbed.internal")

            with TlsListener([(old, old_key), (new, new_key)]) as listener:
                settled = run_public_tls_probe(
                    script, "panel.testbed.internal", listener.address, 3, new,
                )
                self.assertEqual(settled.returncode, 0, settled.stderr)
                self.assertGreaterEqual(listener.connections, 2)

            with TlsListener([(old, old_key)]) as stale:
                single = run_public_tls_probe(
                    script, "panel.testbed.internal", stale.address, 1, new,
                )
                self.assertNotEqual(single.returncode, 0)

    def test_save_credentials_bash(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            creds_file = Path(tmpdir) / "gowave-credentials.txt"
            cmd = f'source "{PANEL_SH}" && save_credentials admin mysecretpass123 https://panel.example.com tok-abc "{creds_file}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertTrue(creds_file.exists())
            mode = oct(creds_file.stat().st_mode & 0o777)
            self.assertEqual(mode, "0o600")
            content = creds_file.read_text()
            self.assertIn("PANEL_URL=https://panel.example.com", content)
            self.assertIn("ADMIN_USERNAME=admin", content)
            self.assertIn("ADMIN_PASSWORD=mysecretpass123", content)
            self.assertIn("SCOPED_API_TOKEN=tok-abc", content)

    def test_a_release_without_the_setting_is_detected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            older = Path(tmpdir) / "older"
            older.write_bytes(b"\x7fELF without the setting")
            newer = Path(tmpdir) / "newer"
            newer.write_bytes(b"\x7fELF PANEL_BASE_PATH")
            script = (
                f'source "{PANEL_SH}"; '
                f'panel_artifact_supports_base_path "{older}" || echo OLD_REFUSED; '
                f'panel_artifact_supports_base_path "{newer}" && echo NEW_ACCEPTED'
            )
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.split(), ["OLD_REFUSED", "NEW_ACCEPTED"])

    def test_prefix_mount_probe_requires_404_outside_and_200_inside(self):
        segment = "a" * 32

        def serve(always_ok: bool):
            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler contract
                    ok = always_ok or self.path.startswith(f"/{segment}/")
                    self.send_response(200 if ok else 404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *args):
                    pass

            server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            return server.server_address[1]

        good = serve(always_ok=False)
        accepted = subprocess.run(
            ["bash", "-c",
             f'source "{PANEL_SH}"; verify_panel_prefix_mount {good} "/{segment}" 127.0.0.1 && echo OK'],
            capture_output=True, text=True,
        )
        self.assertEqual(accepted.stdout.strip(), "OK", accepted.stderr)

        ignores_prefix = serve(always_ok=True)
        refused = subprocess.run(
            ["bash", "-c",
             f'source "{PANEL_SH}"; verify_panel_prefix_mount {ignores_prefix} "/{segment}" 127.0.0.1'],
            capture_output=True, text=True,
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("not honoured", refused.stderr)

    def test_install_summary_offers_the_prefixed_login_url(self):
        # A prefixed Panel answers 404 on the bare origin, so a summary that
        # printed it would hand the operator a dead link in the one place they
        # read after installation.
        text = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        self.assertEqual(text.count('echo "Panel Web UI:        $login_url"'), 2)
        self.assertNotIn('echo "Panel Web UI:        https://$panel_domain"', text)
        self.assertEqual(text.count('wizard_panel_installed_notice "$login_url"'), 1)
        # Onboarding still reaches the Panel API through the origin.
        self.assertEqual(text.count('wizard_onboard_nodes "https://$panel_domain"'), 1)

    def test_save_credentials_records_the_dashboard_login_url(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            creds_file = Path(tmpdir) / "gowave-credentials.txt"
            login_url = "https://panel.example.com/" + "b" * 32 + "/"
            cmd = (
                f'source "{PANEL_SH}" && save_credentials admin mysecretpass123 '
                f'https://panel.example.com tok-abc "{creds_file}" "{login_url}"'
            )
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            content = creds_file.read_text()
            self.assertIn(f"PANEL_LOGIN_URL={login_url}", content)
            self.assertIn("PANEL_URL=https://panel.example.com", content)
            self.assertEqual(oct(creds_file.stat().st_mode & 0o777), "0o600")

    def test_every_domain_change_journal_update_can_import_the_modules(self):
        """The journal rewrites go through `modules.recovery`, so PYTHONPATH must be set.

        `domain-change` runs from whatever directory the operator happens to be in,
        including a bare container shell, so a bare `python3 -` cannot import the
        repository's `modules` package and the change dies mid-transaction.
        """
        text = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        start = text.index("cmd_domain_change() {")
        body = text[start:text.index("\"Domain change completed and verified successfully.\"", start)]
        lines = body.splitlines()

        checked = 0
        for index, line in enumerate(lines):
            if "python3" not in line:
                continue
            block = []
            for follower in lines[index + 1:]:
                block.append(follower)
                if follower.strip() == "PY":
                    break
            if not any("from modules" in entry for entry in block):
                continue
            checked += 1
            self.assertIn("PYTHONPATH=", line, f"journal update at line {index} cannot import modules: {line}")

        self.assertGreaterEqual(checked, 4, "the domain change lost its journal updates")


class TestCredentialRestore(unittest.TestCase):
    """The saved login URL rolls back with the configuration it describes.

    `prepare_update_snapshot` used to leave `/root/gowave-credentials.txt` out,
    so a domain change that rewrote the login URL and then failed restored `.env`
    to the old hostname while the file kept naming the new one.
    """

    def test_snapshot_carries_the_credentials_file_and_rollback_restores_it(self):
        old_prefix = "d" * 32
        new_prefix = "e" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            opt = root / "opt"
            opt.mkdir()
            (root / "recovery").mkdir()
            creds = root / "credentials.txt"
            creds.write_text(
                "PANEL_URL=https://old.example.com\n"
                f"PANEL_LOGIN_URL=https://old.example.com/{old_prefix}/\n",
                encoding="utf-8",
            )
            (opt / ".env").write_text("PANEL_DOMAIN=old.example.com\n", encoding="utf-8")
            environment = dict(
                os.environ,
                GOWAVE_DIR=str(opt),
                RECOVERY_DIR=str(root / "recovery"),
                STATE_FILE=str(root / "state.json"),
                CREDENTIALS_FILE=str(creds),
                JOURNAL_FILE=str(root / "journal.json"),
            )
            script = f"""set -Eeuo pipefail
source "{REPO_ROOT / 'modules' / 'recovery.sh'}"
take_preflight_db_snapshot() {{ :; }}
# The rollback hands the restored files to root:gowave, which only a privileged
# caller may do. The ownership itself is the container's to check; this case is
# about what the files contain, so the hand-off is stubbed rather than skipped:
# the branch still runs, and the case stops depending on who launched it.
id() {{ if [[ "${{1:-}}" == "-u" && "${{2:-}}" == "gowave" ]]; then printf '949\\n'; return 0; fi; command id "$@"; }}
chown() {{ :; }}
systemctl() {{ :; }}
snap=$(prepare_update_snapshot "test")
if [[ ! -f "$snap/credentials.txt" ]]; then echo SNAP_MISSING; exit 9; fi
printf 'PANEL_URL=https://new.example.com\\nPANEL_LOGIN_URL=https://new.example.com/{new_prefix}/\\n' > "$CREDENTIALS_FILE"
printf 'PANEL_DOMAIN=new.example.com\\n' > "$GOWAVE_DIR/.env"
execute_file_rollback "$snap"
echo AFTER
cat "$CREDENTIALS_FILE"
cat "$GOWAVE_DIR/.env"
"""
            result = subprocess.run(
                ["bash", "-c", script], env=environment, capture_output=True, text=True
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("AFTER", result.stdout)
            self.assertIn(f"https://old.example.com/{old_prefix}/", result.stdout)
            self.assertIn("PANEL_DOMAIN=old.example.com", result.stdout)
            self.assertNotIn("new.example.com", result.stdout)
            self.assertEqual(oct(creds.stat().st_mode & 0o777), "0o600")


class TestDomainChangeSnapshot(unittest.TestCase):
    """A domain-change snapshot carries the identity a rollback has to restore.

    `prepare_update_snapshot` copied NGINX, ACME, `.env` and the credentials
    file, but the deployment's identity is data inside `state.json`. The rename
    rewrites the domains and the node records that follow them, so the snapshot
    records those fields separately and the rollback puts them back — otherwise
    a failed rename restores the vhosts and leaves `user links` on the new
    address it just rolled back from.
    """

    def state_document(self):
        return {
            "schemaVersion": 2,
            "panelDomain": "old.example.com",
            "realityDomain": "oldcam.example.com",
            "profileUuid": "profile-local",
            "domainOwnership": {
                "role": "panel",
                "names": {"panel": "old.example.com", "reality": "oldcam.example.com"},
            },
            "nodes": [
                {
                    "name": "local-node",
                    "address": "127.0.0.1",
                    "port": 3002,
                    "uuid": "node-local",
                    "hostUuids": ["host-reality"],
                },
                {
                    "name": "edge",
                    "nodeDomain": "edge.example.com",
                    "realityDomain": "edgecam.example.com",
                    "uuid": "node-edge",
                    "hostUuids": ["host-edge"],
                },
            ],
        }

    def environment(self, root: Path):
        opt = root / "opt"
        opt.mkdir()
        (root / "recovery").mkdir()
        (opt / ".env").write_text("PANEL_DOMAIN=old.example.com\n", encoding="utf-8")
        state = root / "state.json"
        state.write_text(json.dumps(self.state_document()), encoding="utf-8")
        return dict(
            os.environ,
            GOWAVE_DIR=str(opt),
            RECOVERY_DIR=str(root / "recovery"),
            STATE_FILE=str(state),
            CREDENTIALS_FILE=str(root / "credentials.txt"),
            JOURNAL_FILE=str(root / "journal.json"),
        ), state

    def test_the_snapshot_records_the_identity_without_touching_the_served_tree(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            environment, state = self.environment(Path(tmpdir))
            script = f"""set -Eeuo pipefail
source "{REPO_ROOT / 'modules' / 'recovery.sh'}"
take_preflight_db_snapshot() {{ :; }}
# The rollback hands the restored files to root:gowave, which only a privileged
# caller may do. The ownership itself is the container's to check; this case is
# about what the files contain, so the hand-off is stubbed rather than skipped:
# the branch still runs, and the case stops depending on who launched it.
id() {{ if [[ "${{1:-}}" == "-u" && "${{2:-}}" == "gowave" ]]; then printf '949\\n'; return 0; fi; command id "$@"; }}
chown() {{ :; }}
snap=$(prepare_update_snapshot "domain-change")
if [[ ! -f "$snap/identity.json" ]]; then echo NO_IDENTITY; exit 9; fi
cat "$snap/identity.json"
"""
            result = subprocess.run(
                ["bash", "-c", script], env=environment, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads(result.stdout[result.stdout.index("{"):])
            self.assertEqual(
                document["previous"],
                {"panelDomain": "old.example.com", "realityDomain": "oldcam.example.com"},
            )
            self.assertEqual([entry["name"] for entry in document["nodes"]], ["local-node"])
            self.assertEqual(document["hostUuids"], ["host-reality"])
            self.assertEqual(document["profileUuids"], ["profile-local"])
            # The edge keeps its own records out of the rename's reach.
            self.assertNotIn("host-edge", json.dumps(document))
            self.assertEqual(
                oct((Path(tmpdir) / "recovery").glob("update-*/identity.json").__next__()
                    .stat().st_mode & 0o777),
                "0o600",
            )

    def test_an_update_snapshot_does_not_claim_a_domain_identity(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            environment, _state = self.environment(Path(tmpdir))
            script = f"""set -Eeuo pipefail
source "{REPO_ROOT / 'modules' / 'recovery.sh'}"
take_preflight_db_snapshot() {{ :; }}
# The rollback hands the restored files to root:gowave, which only a privileged
# caller may do. The ownership itself is the container's to check; this case is
# about what the files contain, so the hand-off is stubbed rather than skipped:
# the branch still runs, and the case stops depending on who launched it.
id() {{ if [[ "${{1:-}}" == "-u" && "${{2:-}}" == "gowave" ]]; then printf '949\\n'; return 0; fi; command id "$@"; }}
chown() {{ :; }}
snap=$(prepare_update_snapshot "stable")
if [[ -f "$snap/identity.json" ]]; then echo HAS_IDENTITY; exit 9; fi
echo ABSENT
"""
            result = subprocess.run(
                ["bash", "-c", script], env=environment, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("ABSENT", result.stdout)

    def test_a_failed_rename_restores_the_domains_and_the_node_records(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            environment, state = self.environment(Path(tmpdir))
            script = f"""set -Eeuo pipefail
source "{REPO_ROOT / 'modules' / 'recovery.sh'}"
take_preflight_db_snapshot() {{ :; }}
# The rollback hands the restored files to root:gowave, which only a privileged
# caller may do. The ownership itself is the container's to check; this case is
# about what the files contain, so the hand-off is stubbed rather than skipped:
# the branch still runs, and the case stops depending on who launched it.
id() {{ if [[ "${{1:-}}" == "-u" && "${{2:-}}" == "gowave" ]]; then printf '949\\n'; return 0; fi; command id "$@"; }}
chown() {{ :; }}
systemctl() {{ :; }}
snap=$(prepare_update_snapshot "domain-change")
PYTHONPATH="{REPO_ROOT}" python3 - "$STATE_FILE" "$snap/identity.json" <<'PY'
import json, sys
from modules.api_client import atomic_write_state, rewrite_state_identity
with open(sys.argv[1], encoding="utf-8") as handle:
    state = json.load(handle)
with open(sys.argv[2], encoding="utf-8") as handle:
    identity = json.load(handle)
previous = identity["previous"]
rewrite_state_identity(state, previous["panelDomain"], previous["realityDomain"],
                       "new.example.com", "newcam.example.com")
state["nodes"][0]["hostUuids"] = ["host-reality"]
atomic_write_state(state, sys.argv[1])
PY
# The whole-file restore is the primary path; remove it so the narrow identity
# record is what the rollback has to prove it can restore.
rm -f "$snap/state.json"
execute_file_rollback "$snap"
cat "$STATE_FILE"
"""
            result = subprocess.run(
                ["bash", "-c", script], env=environment, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads(result.stdout[result.stdout.index("{"):])
            self.assertEqual(document["panelDomain"], "old.example.com")
            self.assertEqual(document["realityDomain"], "oldcam.example.com")
            local = next(n for n in document["nodes"] if n["name"] == "local-node")
            self.assertEqual(local["address"], "127.0.0.1")
            self.assertNotIn("realityDomain", local)
            self.assertEqual(document["domainOwnership"]["names"]["panel"], "old.example.com")
            self.assertNotIn("new.example.com", result.stdout)

    def journal_writer(self, directory: Path) -> Path:
        """The journal write the command performs, rendered from its own heredoc.

        A test that re-wrote the journal itself would pass whatever the command
        wrote; this runs the block the command ships, so a renamed key or a
        dropped `snapshot_dir` fails here.
        """
        text = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        at = text.index('data["domain_change"] = {')
        start = text.rindex("<<'PY'\n", 0, at) + len("<<'PY'\n")
        end = text.index("\nPY\n", at)
        script = Path(directory) / "journal_writer.py"
        script.write_text(text[start:end] + "\n", encoding="utf-8")
        return script

    def test_the_command_records_the_identity_in_the_journal_before_it_writes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            environment, _state = self.environment(Path(tmpdir))
            journal = Path(tmpdir) / "journal.json"
            journal.write_text(json.dumps({
                "op": "update", "state": "PREPARED", "target_version": "domain-change",
                "timestamp": "2026-11-29T00:00:00Z",
            }), encoding="utf-8")
            writer = self.journal_writer(Path(tmpdir))
            result = subprocess.run(
                [sys.executable, str(writer), str(journal), str(Path(tmpdir) / "recovery" / "update-1"),
                 "old.example.com", "oldcam.example.com", "new.example.com", "newcam.example.com"],
                capture_output=True, text=True,
                env=dict(os.environ, PYTHONPATH=str(REPO_ROOT)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads(journal.read_text(encoding="utf-8"))
            self.assertEqual(document["state"], "APPLYING")
            self.assertEqual(document["snapshot_dir"], str(Path(tmpdir) / "recovery" / "update-1"))
            self.assertEqual(document["domain_change"], {
                "previous": {"panelDomain": "old.example.com",
                             "realityDomain": "oldcam.example.com"},
                "target": {"panelDomain": "new.example.com",
                           "realityDomain": "newcam.example.com"},
            })

    def test_boot_recovery_rolls_an_interrupted_rename_back_and_says_so(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            environment, state = self.environment(Path(tmpdir))
            journal = Path(tmpdir) / "journal.json"
            writer = self.journal_writer(Path(tmpdir))
            script = f"""set -Eeuo pipefail
source "{REPO_ROOT / 'modules' / 'recovery.sh'}"
take_preflight_db_snapshot() {{ :; }}
# The rollback hands the restored files to root:gowave, which only a privileged
# caller may do. The ownership itself is the container's to check; this case is
# about what the files contain, so the hand-off is stubbed rather than skipped:
# the branch still runs, and the case stops depending on who launched it.
id() {{ if [[ "${{1:-}}" == "-u" && "${{2:-}}" == "gowave" ]]; then printf '949\\n'; return 0; fi; command id "$@"; }}
chown() {{ :; }}
systemctl() {{ :; }}
acquire_mutation_lock() {{ :; }}
snap=$(prepare_update_snapshot "domain-change")
PYTHONPATH="{REPO_ROOT}" python3 - "$STATE_FILE" "$snap/identity.json" <<'PY'
import json, sys
from modules.api_client import atomic_write_state, rewrite_state_identity
with open(sys.argv[1], encoding="utf-8") as handle:
    state = json.load(handle)
with open(sys.argv[2], encoding="utf-8") as handle:
    identity = json.load(handle)
previous = identity["previous"]
rewrite_state_identity(state, previous["panelDomain"], previous["realityDomain"],
                       "new.example.com", "newcam.example.com")
atomic_write_state(state, sys.argv[1])
PY
PYTHONPATH="{REPO_ROOT}" {sys.executable} {writer} "$JOURNAL_FILE" "$snap" \\
    old.example.com oldcam.example.com new.example.com newcam.example.com
recover_boot_files
python3 - "$JOURNAL_FILE" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["state"])
PY
"""
            result = subprocess.run(
                ["bash", "-c", script], env=environment, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("was a domain change", result.stdout)
            self.assertIn("old.example.com / oldcam.example.com", result.stdout)
            self.assertIn("Interrupted transaction rolled back successfully.", result.stdout)
            self.assertIn("ROLLED_BACK", result.stdout)
            document = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(document["panelDomain"], "old.example.com")
            self.assertEqual(document["realityDomain"], "oldcam.example.com")
            self.assertNotIn("new.example.com", state.read_text(encoding="utf-8"))


class TestDomainChangeRefusesAnUndeterminedAddress(unittest.TestCase):
    """Both echo services failing is a refusal, not a comparison that is skipped.

    `resolve_panel_ipv4` swallowed the two `curl` failures, and the DNS check then
    ran only `if [[ -n "$srv_ip" ]]`: an unanswerable address read as a name that
    agreed with the server.
    """

    def run_domain_change(self, directory):
        # `require_root` is stubbed: this case is about the address preflight,
        # and the root contract has its own tests.
        script = f"""set -Eeuo pipefail
trap - ERR
source "{REPO_ROOT / 'gowave-auto.sh'}"
require_root() {{ return 0; }}
acquire_lock() {{ :; }}
resolve_panel_ipv4() {{ return 0; }}
resolve_panel_ipv6() {{ return 0; }}
check_acme_lineage() {{ touch "{directory}/acme-reached"; return 0; }}
validate_acme_server() {{ return 0; }}
cmd_domain_change "new.example.com" "newcam.example.com"
printf 'REACHED_END\\n'
"""
        return subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=120,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "GOWAVE_STATE_FILE": str(directory / "state.json")},
        )

    def test_an_unreadable_state_refuses_the_rename_before_any_config(self):
        """A state this release cannot read is a refusal, not `all-in-one`.

        The mode picked the stream config, and inventing one from a corrupt
        document rewrote the reality fallback at 127.0.0.1:8443.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            directory = Path(tmpdir)
            (directory / "state.json").write_text("{not json", encoding="utf-8")
            stream = directory / "gowave-stream.conf"
            stream.write_text("existing stream config\n", encoding="utf-8")
            finished = self.run_domain_change(directory)
            self.assertNotEqual(finished.returncode, 0, finished.stdout + finished.stderr)
            self.assertIn("installation mode cannot be read", finished.stderr)
            self.assertNotIn("REACHED_END", finished.stdout)
            self.assertEqual(stream.read_text(encoding="utf-8"), "existing stream config\n")

    def test_an_undetermined_public_ip_refuses_before_acme(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            directory = Path(tmpdir)
            (directory / "state.json").write_text(
                json.dumps({"schemaVersion": 2, "installationMode": "all-in-one",
                            "panelDomain": "old.example.com",
                            "realityDomain": "oldcam.example.com"}),
                encoding="utf-8",
            )
            finished = self.run_domain_change(directory)
            self.assertNotEqual(finished.returncode, 0, finished.stdout + finished.stderr)
            self.assertIn("could not be determined", finished.stderr)
            self.assertNotIn("REACHED_END", finished.stdout, "the change continued past the preflight")
            self.assertFalse((directory / "acme-reached").exists(), "ACME was reached")

class TestDomainChangeWiring(unittest.TestCase):
    """The command writes the Panel records, then state, then reads them back.

    The order is the claim: Panel records fail while the old state still
    describes the host, and the success sentence is printed only after every
    reference was read from the side that owns it. `user links` is the reader an
    operator actually uses, so it is exercised through the real CLI rather than
    grepped out of the script.
    """

    def command_body(self):
        # The function carries Python heredocs whose closing braces sit at column
        # zero, so the end is the first `}` after the success sentence, not the
        # first one after the header.
        text = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        start = text.index("cmd_domain_change() {")
        success = text.index('echo "Domain change completed and verified successfully."', start)
        return text[start:text.index("\n}\n", success)]

    def test_the_panel_records_are_written_before_state_and_read_back_before_success(self):
        body = self.command_body()
        rewrite_hosts = body.index("hosts = rename_host_domains(")
        rewrite_state = body.index("report = rewrite_state_identity(")
        read_back = body.index("report = verify_domain_change(")
        success = body.index('echo "Domain change completed and verified successfully."')
        self.assertLess(rewrite_hosts, rewrite_state,
                        "state.json must keep describing the host while the Panel write can fail")
        self.assertLess(rewrite_state, read_back, "the read-back must follow both writes")
        self.assertLess(read_back, success, "the success sentence is not gated on the read-back")

    def test_the_snapshot_identity_and_the_panel_records_are_captured_before_the_first_write(self):
        body = self.command_body()
        snapshot = body.index('snap_dir=$(prepare_update_snapshot "domain-change")')
        capture = body.index("captured = capture_domain_change_records(")
        journal = body.index('data["state"] = "APPLYING"')
        self.assertLess(snapshot, capture)
        self.assertLess(capture, journal,
                        "the journal must not announce a rename whose records were not captured")

    def test_the_rollback_restores_the_panel_records_as_well_as_the_files(self):
        body = self.command_body()
        file_rollback = body.index('if execute_file_rollback "$snap_dir"; then')
        panel_restore = body.index("restored = restore_domain_change_records(")
        self.assertLess(file_rollback, panel_restore)
        self.assertIn("CRITICAL: the Panel records this rename rewrote were not restored.",
                      body)

    def test_user_links_serves_the_domain_the_rename_persisted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "state.json"
            state = {
                "schemaVersion": 2,
                "panelDomain": "old.example.com",
                "realityDomain": "oldcam.example.com",
                "defaultUserShortUuid": "abc123token",
                "nodes": [{"name": "local-node", "address": "127.0.0.1", "uuid": "node-local"}],
            }
            sys.path.insert(0, str(REPO_ROOT))
            from modules.api_client import atomic_write_state, rewrite_state_identity

            rewrite_state_identity(
                state, "old.example.com", "oldcam.example.com",
                "new.example.com", "newcam.example.com",
            )
            atomic_write_state(state, str(state_path))
            environment = dict(os.environ, GOWAVE_STATE_FILE=str(state_path))
            result = subprocess.run(
                ["bash", str(REPO_ROOT / "gowave-auto.sh"), "user", "links"],
                capture_output=True, text=True, env=environment, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("https://new.example.com/api/sub/abc123token", result.stdout)
            self.assertNotIn("old.example.com", result.stdout)


if __name__ == "__main__":
    unittest.main()
