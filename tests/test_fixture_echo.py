#!/usr/bin/env python3
"""Suite nonroot: HTTP/HTTPS echo and egress fixture for the Podman E2E."""
import hashlib
import json
import socket
import subprocess
import ssl
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
ECHO_SERVER = REPO_ROOT / "tests" / "fixtures" / "echo_server.py"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


#: How many ports a start may try. `free_port` closes the socket it bound, so
#: another process can take the number before this fixture binds it; the retry
#: is what turns that race into a start rather than a red suite.
START_ATTEMPTS = 5


class EchoFixture:
    def __init__(self, allow_sources=()) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.control_path = root / "echo-control.json"
        self.log_path = root / "echo-requests.jsonl"
        for attempt in range(1, START_ATTEMPTS + 1):
            self.attempts = attempt
            self.port = free_port()
            self.process = subprocess.Popen(
                [
                    sys.executable, str(ECHO_SERVER),
                    "--listen", "127.0.0.1",
                    "--http-port", str(self.port),
                    "--control", str(self.control_path),
                    "--log", str(self.log_path),
                    *[option for source in allow_sources
                      for option in ("--allow-source", source)],
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self._wait_ready()
                return
            except RuntimeError as error:
                lost_the_port = "Address already in use" in str(error)
                if self.process.poll() is None:
                    self.process.kill()
                self.process.wait(timeout=10)
                if not lost_the_port or attempt == START_ATTEMPTS:
                    raise

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                self.get("/healthz", timeout=0.2)
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"echo fixture did not start: {self.process.stderr.read()[-2000:]}")

    def control(self, **values) -> None:
        current = {}
        if self.control_path.exists():
            current = json.loads(self.control_path.read_text(encoding="utf-8") or "{}")
        current.update(values)
        self.control_path.write_text(json.dumps(current), encoding="utf-8")
        time.sleep(0.02)

    def request(self, path="/probe", method="GET", body=None, headers=None, timeout=5):
        data = body.encode("utf-8") if isinstance(body, str) else body
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers=headers or {},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status, dict(response.headers), json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, dict(exc.headers or {}), json.loads(exc.read() or b"{}")
            finally:
                exc.close()

    def get(self, path, timeout=5, headers=None):
        return self.request(path, timeout=timeout, headers=headers)

    def events(self):
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text().splitlines() if line.strip()]

    def close(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.stderr:
            self.process.stderr.close()
        self.tmp.cleanup()


class TestEchoFixtureReportsTheSni(unittest.TestCase):
    """An HTTPS request logs the name it was addressed to, not null.

    The servername callback runs in the accepting thread and the request is
    served in a handler thread, so a thread-local written by the callback was never
    visible to the handler and every report carried `"sni": null`.
    """

    @staticmethod
    def certificate(directory):
        cert = Path(directory) / "echo.crt"
        key = Path(directory) / "echo.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=example.test", "-addext", "subjectAltName=DNS:example.test"],
            capture_output=True, check=True,
        )
        return cert, key

    def test_an_https_request_carries_its_own_server_name(self):
        with tempfile.TemporaryDirectory() as directory:
            cert, key = self.certificate(directory)
            https_port = free_port()
            process = subprocess.Popen(
                [
                    sys.executable, str(ECHO_SERVER),
                    "--listen", "127.0.0.1",
                    "--http-port", str(free_port()),
                    "--https-port", str(https_port),
                    "--cert", str(cert),
                    "--key", str(key),
                    "--control", str(Path(directory) / "echo-control.json"),
                    "--log", str(Path(directory) / "echo-requests.jsonl"),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.addCleanup(process.wait, 10)
            self.addCleanup(process.terminate)
            self.addCleanup(lambda: process.stdout and process.stdout.close())
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", https_port), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail(process.stderr.read()[-2000:])
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", https_port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname="example.test") as tls:
                    tls.sendall(
                        b"POST /traffic HTTP/1.1\r\nHost: example.test\r\n"
                        b"Content-Length: 2\r\nConnection: close\r\n\r\n{}"
                    )
                    # The body arrives in its own TLS record, so one `recv` is the
                    # headers alone.
                    payload = b""
                    while True:
                        chunk = tls.recv(65536)
                        if not chunk:
                            break
                        payload += chunk
                    body = payload.split(b"\r\n\r\n", 1)[-1]
        recorded = json.loads(body)
        self.assertEqual(recorded["tls"]["sni"], "example.test")
        self.assertIsNotNone(recorded["tls"]["version"])


class TestEchoFixture(unittest.TestCase):
    def fixture(self, **kwargs) -> EchoFixture:
        fixture = EchoFixture(**kwargs)
        self.addCleanup(fixture.close)
        return fixture

    def test_a_port_taken_between_the_probe_and_the_bind_is_retried(self):
        """The start survives the race `free_port` cannot close itself."""
        taken = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        self.addCleanup(taken.close)
        occupied = taken.getsockname()[1]
        ports = iter([occupied] + [free_port() for _ in range(START_ATTEMPTS)])

        with mock.patch.object(sys.modules[__name__], "free_port", lambda: next(ports)):
            fixture = self.fixture()
        self.assertNotEqual(fixture.port, occupied)
        self.assertEqual(fixture.attempts, 2, "the start did not retry a lost port")
        status, _headers, _body = fixture.request("/healthz")
        self.assertEqual(status, 200)

    def test_every_response_has_a_unique_request_id_and_source(self):
        fixture = self.fixture()
        first = fixture.get("/through/a")[2]
        second = fixture.get("/through/b")[2]
        self.assertNotEqual(first["request_id"], second["request_id"])
        self.assertEqual(first["method"], "GET")
        self.assertEqual(first["source_ip"], "127.0.0.1")
        self.assertEqual(first["path"], "/through/a")

    def test_caller_request_id_is_preserved(self):
        fixture = self.fixture()
        status, headers, payload = fixture.get("/probe", headers={"X-Request-Id": "case-123"})
        self.assertEqual(status, 200)
        self.assertEqual(payload["request_id"], "case-123")
        self.assertEqual(headers.get("X-Request-Id"), "case-123")

    def test_payload_digest_and_expectation_check(self):
        fixture = self.fixture()
        body = "payload-verified-through-the-tunnel"
        digest = hashlib.sha256(body.encode()).hexdigest()

        status, _, payload = fixture.request("/echo", method="POST", body=body, headers={"X-Expect-SHA256": digest})
        self.assertEqual(status, 200)
        self.assertTrue(payload["match"])
        self.assertEqual(payload["body_sha256"], digest)

        status, _, payload = fixture.request("/echo", method="POST", body=body, headers={"X-Expect-SHA256": "0" * 64})
        self.assertEqual(status, 409)
        self.assertFalse(payload["match"])
        self.assertEqual(payload["actual_sha256"], digest)

    def test_status_and_latency_fault_switches(self):
        fixture = self.fixture()
        fixture.control(status=503, delay_ms=250)
        started = time.monotonic()
        status, _, payload = fixture.request("/fault")
        self.assertEqual(status, 503)
        self.assertGreaterEqual(time.monotonic() - started, 0.2)
        self.assertIn("request_id", payload)

    def test_abrupt_close_fault_looks_like_unavailability(self):
        fixture = self.fixture()
        fixture.control(close=True)
        with self.assertRaises((urllib.error.URLError, ConnectionError, OSError)):
            fixture.request("/fault", timeout=3)

    def test_fault_switches_apply_without_a_restart(self):
        fixture = self.fixture()
        self.assertEqual(fixture.request("/flip")[0], 200)
        fixture.control(status=502)
        self.assertEqual(fixture.request("/flip")[0], 502)
        fixture.control(status=0)
        self.assertEqual(fixture.request("/flip")[0], 200)

    def test_diagnostics_exposes_recent_requests(self):
        fixture = self.fixture()
        fixture.get("/observed")
        status, _, payload = fixture.get("/diagnostics")
        self.assertEqual(status, 200)
        paths = [entry["path"] for entry in payload["requests"]]
        self.assertIn("/observed", paths)

    def test_request_log_records_source_path_and_digest(self):
        fixture = self.fixture()
        fixture.request("/logged", method="POST", body="abc")
        event = [entry for entry in fixture.events() if entry["path"] == "/logged"][-1]
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["body_sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(event["source_ip"], "127.0.0.1")


class TestEchoFixtureSourceAllowlist(unittest.TestCase):
    """Only a node identity may deliver a payload; every other source is refused."""

    def fixture(self, **kwargs) -> EchoFixture:
        fixture = EchoFixture(**kwargs)
        self.addCleanup(fixture.close)
        return fixture

    def test_a_payload_from_a_source_outside_the_allowlist_is_refused(self):
        fixture = self.fixture(allow_sources=("203.0.114.10",))
        status, _, payload = fixture.request(
            "/probe", method="POST", body="direct", headers={"X-Request-Id": "direct-1"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "source-not-allowed")
        self.assertEqual(payload["source_ip"], "127.0.0.1")
        self.assertEqual(payload["allowed_sources"], ["203.0.114.10"])
        self.assertEqual([entry["path"] for entry in fixture.events()], ["/probe"])
        self.assertTrue(fixture.events()[0]["denied"])

    def test_the_allowed_source_delivers_and_is_the_only_recorded_one(self):
        fixture = self.fixture(allow_sources=("127.0.0.1",))
        status, _, payload = fixture.request("/probe", method="POST", body="allowed")
        self.assertEqual(status, 200)
        self.assertEqual(payload["source_ip"], "127.0.0.1")
        self.assertNotIn("denied", fixture.events()[0])

    def test_diagnostics_stays_readable_and_reports_the_denial(self):
        fixture = self.fixture(allow_sources=("203.0.114.10",))
        fixture.request("/probe", method="POST", body="direct", headers={"X-Request-Id": "direct-2"})
        status, _, payload = fixture.get("/diagnostics")
        self.assertEqual(status, 200)
        self.assertEqual(payload["allowed_sources"], ["203.0.114.10"])
        self.assertEqual(payload["requests"], [])
        self.assertEqual([entry["request_id"] for entry in payload["denied"]], ["direct-2"])
        self.assertEqual(payload["denied"][0]["source_ip"], "127.0.0.1")

    def test_no_allowlist_means_every_source_is_accepted(self):
        fixture = self.fixture()
        status, _, payload = fixture.get("/probe")
        self.assertEqual(status, 200)
        self.assertEqual(payload["source_ip"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
