#!/usr/bin/env python3
"""Unit tests for modules/geodata_refresh.py (shared local executor & reload observer)."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta
import hashlib
import http.server
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest

import sys
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from modules.geodata_refresh import (
    GeodataHotReloadUnsupportedError,
    GeodataLegacyError,
    GeodataLockError,
    GeodataRefreshError,
    LOYALSOLDIER_SOURCE,
    acquire_local_lock,
    atomic_write_json,
    observe_geodata_reload_cycle,
    read_core_instance,
    read_local_status,
    recover_pending_rollback,
    render_systemd_service,
    render_systemd_timer,
    run_refresh,
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _FakeReleaseServer:
    def __init__(self, routes: dict[str, tuple[int, bytes]]):
        self.routes = routes
        self.requests: list[str] = []

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                outer.requests.append(self.path)
                status, body = outer.routes.get(self.path, (404, b'{"message":"not found"}'))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class _FakeUnixConfigServer:
    def __init__(self, runtime_dir: Path, config_doc: dict, token: str = "secret-unix-token"):
        sock_path = runtime_dir / "node.sock"
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(5)
        self._stop = False
        self._config_bytes = json.dumps(config_doc).encode("utf-8")
        self._token = token
        (runtime_dir / "connection.json").write_text(
            json.dumps({"socket": str(sock_path), "token": token, "pid": 1234}),
            encoding="utf-8",
        )
        (runtime_dir / "connection.json").chmod(0o600)

        def serve():
            self._sock.settimeout(0.2)
            while not self._stop:
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    req = conn.recv(4096).decode("utf-8", "replace")
                    if self._token in req and "/internal/get-config" in req:
                        hdr = (
                            "HTTP/1.1 200 OK\r\n"
                            f"Content-Length: {len(self._config_bytes)}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode("utf-8")
                        conn.sendall(hdr + self._config_bytes)
                    else:
                        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

        self._thread = threading.Thread(target=serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


class TestGeodataRefresh(unittest.TestCase):
    OLD_RELEASE = "202612142204"
    NEW_RELEASE = "202612152204"
    OLDER_RELEASE = "202612132204"

    def _setup_node_env(self, root: Path, *, cron: str = "@every 1m", loglevel: str = "info",
                        with_manifest: bool = True, env_text: str = "NODE_PORT=3002\n",
                        extra_geodata: dict | None = None):
        assets = root / "opt"
        runtime = root / "run"
        state = root / "state"
        lock = root / "node.lock"
        assets.mkdir()
        runtime.mkdir()
        state.mkdir()

        old_gs = b"OLD_GEOSITE_BYTES"
        old_gi = b"OLD_GEOIP_BYTES"
        (assets / "geosite.dat").write_bytes(old_gs)
        (assets / "geoip.dat").write_bytes(old_gi)
        (assets / "geosite.dat").chmod(0o644)
        (assets / "geoip.dat").chmod(0o644)
        (assets / ".env").write_text(env_text, encoding="utf-8")
        if with_manifest:
            atomic_write_json(
                assets / "geodata-manifest.json",
                {
                    "version": 1,
                    "source": LOYALSOLDIER_SOURCE,
                    "release": self.OLD_RELEASE,
                    "publishedAt": "2026-12-14T22:04:00Z",
                    "geositeSha256": _sha256(old_gs),
                    "geoipSha256": _sha256(old_gi),
                },
                mode=0o644,
            )

        core = assets / "rw-core"
        core.write_text(
            "#!/bin/sh\n"
            'if [ "${FAIL_CORE_TEST:-0}" = "1" ]; then echo "failed to check code CATEGORY-ADS-ALL" >&2; exit 23; fi\n'
            'echo "Configuration OK."\n',
            encoding="utf-8",
        )
        core.chmod(0o755)

        geodata_obj = {}
        if cron:
            geodata_obj["cron"] = cron
        if extra_geodata:
            geodata_obj.update(extra_geodata)
        live_cfg = {
            "log": {"access": "none", "loglevel": loglevel} if loglevel else {},
            "geodata": geodata_obj,
            "inbounds": [{"tag": "vless-reality-n1", "port": 8443, "protocol": "vless"}],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
            "routing": {"domainStrategy": "AsIs", "rules": []},
        }
        unix_srv = _FakeUnixConfigServer(runtime, live_cfg)
        return assets, runtime, state, lock, core, unix_srv, old_gs, old_gi

    def _release_server(self, *, release: str = NEW_RELEASE, gs_bytes: bytes = b"NEW_GS",
                        gi_bytes: bytes = b"NEW_GI", include_sha: bool = True,
                        bad_gs_sha: bool = False, source_url: str = LOYALSOLDIER_SOURCE):
        gs_sha = ("0" * 64) if bad_gs_sha else _sha256(gs_bytes)
        gi_sha = _sha256(gi_bytes)

        def asset(name, dl_path, sha):
            item = {"name": name, "browser_download_url": f"PLACEHOLDER{dl_path}"}
            if include_sha:
                item["digest"] = f"sha256:{sha}"
            return item

        meta = {
            "tag_name": release,
            "published_at": "2026-12-15T22:04:00Z",
            "draft": False,
            "prerelease": False,
            "html_url": f"https://github.com/{source_url}/releases/tag/{release}",
            "assets": [
                asset("geosite.dat", f"/dl/{release}/geosite.dat", gs_sha),
                asset("geoip.dat", f"/dl/{release}/geoip.dat", gi_sha),
            ],
        }
        routes = {
            f"/dl/{release}/geosite.dat": (200, gs_bytes),
            f"/dl/{release}/geoip.dat": (200, gi_bytes),
        }
        srv = _FakeReleaseServer(routes)
        for a in meta["assets"]:
            a["browser_download_url"] = a["browser_download_url"].replace("PLACEHOLDER", srv.base_url)
        encoded = json.dumps(meta).encode("utf-8")
        srv.routes["/api/releases/latest"] = (200, encoded)
        srv.routes[f"/api/releases/tags/{release}"] = (200, encoded)
        return srv

    def test_successful_refresh_updates_manifest_without_restart_and_ignores_stale_cycle(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            assets, runtime, state, lock, core, unix_srv, old_gs, old_gi = self._setup_node_env(root)
            new_gs, new_gi = b"NEW_GEOSITE_V2", b"NEW_GEOIP_V2"
            srv = self._release_server(gs_bytes=new_gs, gi_bytes=new_gi)
            base_ts = datetime(2026, 12, 15, 12, 0, 0)

            @contextmanager
            def stream_factory():
                lines = [
                    # Straddling cycle started BEFORE publish_ts -> must be ignored even though reloaded is >= publish_ts
                    "2026/12/15 11:59:59.000100 [Info] common/geodata: reloading GeoIP data for 1 IP matcher(s)\n",
                    "2026/12/15 12:00:01.000200 [Info] common/geodata: reloaded GeoIP data for 1 IP matcher(s)\n",
                    "2026/12/15 12:00:01.000300 [Info] common/geodata: reloading GeoSite data for 1 domain matcher(s)\n",
                    "2026/12/15 12:00:01.000400 [Info] common/geodata: reloaded GeoSite data for 1 domain matcher(s)\n",
                    # Clean full cycle started AFTER publish_ts with zero GeoIP matchers
                    "2026/12/15 12:01:00.000100 [Info] common/geodata: reloading GeoIP data for 0 IP matcher(s)\n",
                    "2026/12/15 12:01:00.010000 [Info] common/geodata: reloaded GeoIP data for 0 IP matcher(s)\n",
                    "2026/12/15 12:01:00.011000 [Info] common/geodata: reloading GeoSite data for 2 domain matcher(s)\n",
                    "2026/12/15 12:01:00.200000 [Info] common/geodata: reloaded GeoSite data for 2 domain matcher(s)\n",
                ]
                yield iter(lines)

            try:
                res = run_refresh(
                    assets_dir=assets,
                    runtime_dir=runtime,
                    state_dir=state,
                    lock_file=lock,
                    core_bin=core,
                    api_base=f"{srv.base_url}/api",
                    download_base=f"{srv.base_url}/dl",
                    stream_factory=stream_factory,
                    core_reader=lambda: (4242, "99999"),
                    now_fn=lambda: base_ts,
                    timeout_override=5.0,
                )
                self.assertEqual(res["status"], "updated")
                self.assertEqual(res["release"], self.NEW_RELEASE)
                self.assertEqual(res["geoipMatchers"], 0)
                self.assertEqual(res["geositeMatchers"], 2)
                self.assertEqual((assets / "geosite.dat").read_bytes(), new_gs)
                self.assertEqual((assets / "geoip.dat").read_bytes(), new_gi)
                self.assertEqual((assets / "geosite.dat").stat().st_mode & 0o777, 0o644)
                self.assertEqual((assets / "geoip.dat").stat().st_mode & 0o777, 0o644)
                manifest = json.loads((assets / "geodata-manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["release"], self.NEW_RELEASE)

                # Idempotency: immediate second run sees same release & SHA -> zero downloads
                srv.requests.clear()
                idem = run_refresh(
                    assets_dir=assets,
                    runtime_dir=runtime,
                    state_dir=state,
                    lock_file=lock,
                    core_bin=core,
                    api_base=f"{srv.base_url}/api",
                    download_base=f"{srv.base_url}/dl",
                    stream_factory=stream_factory,
                    core_reader=lambda: (4242, "99999"),
                )
                self.assertEqual(idem["status"], "up-to-date")
                self.assertEqual(srv.requests, ["/api/releases/latest"])
                self.assertNotEqual(old_gs, new_gs)
                self.assertNotEqual(old_gi, new_gi)
            finally:
                unix_srv.close()
                srv.close()

    def test_guards_refuse_before_any_mutation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # 1. Legacy node without manifest
            assets, runtime, state, lock, core, unix_srv, old_gs, _ = self._setup_node_env(
                root, with_manifest=False
            )
            srv = self._release_server()
            try:
                with self.assertRaises(GeodataLegacyError) as caught:
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                    )
                self.assertIn("node reapply", str(caught.exception))
            finally:
                unix_srv.close()
                srv.close()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # 2. External GEOIP_URL in .env + missing SHA-256 + unconfirmed loglevel + mismatch SHA
            assets, runtime, state, lock, core, unix_srv, old_gs, _ = self._setup_node_env(
                root, env_text="GEOIP_URL=https://evil.invalid/geoip.dat\n"
            )
            srv = self._release_server(include_sha=False)
            try:
                with self.assertRaises(GeodataRefreshError) as caught:
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                    )
                self.assertIn("GEOIP_URL", str(caught.exception))
                self.assertEqual((assets / "geosite.dat").read_bytes(), old_gs)
            finally:
                unix_srv.close()
                srv.close()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # 3. geodata.assets in live profile
            assets, runtime, state, lock, core, unix_srv, _, _ = self._setup_node_env(
                root, extra_geodata={"assets": [{"url": "https://example.test/x.dat", "file": "geosite.dat"}]}
            )
            srv = self._release_server()
            try:
                with self.assertRaises(GeodataRefreshError) as caught:
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                    )
                self.assertIn("geodata.assets", str(caught.exception))
            finally:
                unix_srv.close()
                srv.close()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # 4. Hot-reload not observable (loglevel=warning)
            assets, runtime, state, lock, core, unix_srv, _, _ = self._setup_node_env(root, loglevel="warning")
            srv = self._release_server()
            try:
                with self.assertRaises(GeodataHotReloadUnsupportedError):
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                    )
            finally:
                unix_srv.close()
                srv.close()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # 5. Missing SHA-256 in release metadata and bad download SHA
            assets, runtime, state, lock, core, unix_srv, old_gs, _ = self._setup_node_env(root)
            srv_no_sha = self._release_server(include_sha=False)
            srv_bad_sha = self._release_server(bad_gs_sha=True)
            try:
                with self.assertRaises(GeodataRefreshError):
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv_no_sha.base_url}/api",
                        download_base=f"{srv_no_sha.base_url}/dl",
                    )
                with self.assertRaises(GeodataRefreshError):
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv_bad_sha.base_url}/api",
                        download_base=f"{srv_bad_sha.base_url}/dl",
                    )
                self.assertEqual((assets / "geosite.dat").read_bytes(), old_gs)
            finally:
                unix_srv.close()
                srv_no_sha.close()
                srv_bad_sha.close()

    def test_partial_reload_failure_rolls_back_both_files_and_pending_blocks_new_release(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            assets, runtime, state, lock, core, unix_srv, old_gs, old_gi = self._setup_node_env(root)
            srv = self._release_server(gs_bytes=b"BAD_CANDIDATE_GS", gi_bytes=b"GOOD_CANDIDATE_GI")
            ts_seq = iter([
                datetime(2026, 12, 15, 13, 0, 0),
                datetime(2026, 12, 15, 13, 1, 0),
            ])

            @contextmanager
            def stream_partial_then_rollback():
                lines = [
                    # Candidate cycle: GeoIP ok, GeoSite error -> must rollback BOTH files
                    "2026/12/15 13:00:10.000100 [Info] common/geodata: reloading GeoIP data for 2 IP matcher(s)\n",
                    "2026/12/15 13:00:10.010000 [Info] common/geodata: reloaded GeoIP data for 2 IP matcher(s)\n",
                    "2026/12/15 13:00:10.011000 [Info] common/geodata: reloading GeoSite data for 1 domain matcher(s)\n",
                    "2026/12/15 13:00:10.020000 [Error] common/geodata: failed to reload GeoSite data for domain matcher 0 > EOF\n",
                    # Rollback confirmation cycle after _restore_backup_files
                    "2026/12/15 13:01:10.000100 [Info] common/geodata: reloading GeoIP data for 2 IP matcher(s)\n",
                    "2026/12/15 13:01:10.010000 [Info] common/geodata: reloaded GeoIP data for 2 IP matcher(s)\n",
                    "2026/12/15 13:01:10.011000 [Info] common/geodata: reloading GeoSite data for 1 domain matcher(s)\n",
                    "2026/12/15 13:01:10.020000 [Info] common/geodata: reloaded GeoSite data for 1 domain matcher(s)\n",
                ]
                yield iter(lines)

            try:
                with self.assertRaises(GeodataRefreshError) as caught:
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                        stream_factory=stream_partial_then_rollback,
                        core_reader=lambda: (4242, "99999"),
                        now_fn=lambda: next(ts_seq),
                        timeout_override=5.0,
                    )
                self.assertIn("restored previous release", str(caught.exception))
                self.assertEqual((assets / "geosite.dat").read_bytes(), old_gs)
                self.assertEqual((assets / "geoip.dat").read_bytes(), old_gi)
                status = read_local_status(assets_dir=assets, state_dir=state)
                self.assertEqual(status["journal"]["state"], "ROLLED_BACK")
                self.assertFalse(status["pendingRollback"])
            finally:
                unix_srv.close()
                srv.close()

        # Interrupted rollback (PID changed during rollback observation) stays ROLLBACK_PENDING and blocks new release,
        # then local recover completes it without SSH or Panel access.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            assets, runtime, state, lock, core, unix_srv, old_gs, old_gi = self._setup_node_env(root)
            srv = self._release_server(gs_bytes=b"CAND_GS", gi_bytes=b"CAND_GI")
            pids = iter([(4242, "100"), (4242, "100"), (9999, "200")])

            @contextmanager
            def stream_eof_then_ok():
                yield iter([
                    "2026/12/15 14:00:10.000100 [Info] common/geodata: reloading GeoIP data for 1 IP matcher(s)\n",
                ])

            @contextmanager
            def stream_recover_ok():
                yield iter([
                    "2026/12/15 14:05:10.000100 [Info] common/geodata: reloading GeoIP data for 1 IP matcher(s)\n",
                    "2026/12/15 14:05:10.010000 [Info] common/geodata: reloaded GeoIP data for 1 IP matcher(s)\n",
                    "2026/12/15 14:05:10.011000 [Info] common/geodata: reloading GeoSite data for 1 domain matcher(s)\n",
                    "2026/12/15 14:05:10.020000 [Info] common/geodata: reloaded GeoSite data for 1 domain matcher(s)\n",
                ])

            try:
                with self.assertRaises(GeodataRefreshError) as caught:
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                        stream_factory=stream_eof_then_ok,
                        core_reader=lambda: next(pids),
                        now_fn=lambda: datetime(2026, 12, 15, 14, 0, 0),
                        timeout_override=5.0,
                    )
                self.assertIn("rollback remains pending", str(caught.exception))
                status = read_local_status(assets_dir=assets, state_dir=state)
                self.assertTrue(status["pendingRollback"])
                self.assertEqual(status["journal"]["state"], "ROLLBACK_PENDING")

                # Subsequent refresh recovers rollback and refuses installing a new release in the same call.
                srv.requests.clear()
                with self.assertRaises(GeodataRefreshError) as rec_caught:
                    run_refresh(
                        assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                        core_bin=core, api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                        stream_factory=stream_recover_ok,
                        core_reader=lambda: (9999, "200"),
                        now_fn=lambda: datetime(2026, 12, 15, 14, 5, 0),
                        timeout_override=5.0,
                    )
                self.assertIn("Recovered pending rollback", str(rec_caught.exception))
                self.assertEqual(srv.requests, [])
                self.assertEqual((assets / "geosite.dat").read_bytes(), old_gs)
                self.assertEqual((assets / "geoip.dat").read_bytes(), old_gi)
                self.assertEqual(read_local_status(assets_dir=assets, state_dir=state)["journal"]["state"], "ROLLED_BACK")
            finally:
                unix_srv.close()
                srv.close()

    def test_timer_refuses_downgrade_manual_allows_tag_lock_contention_and_systemd_units(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            assets, runtime, state, lock, core, unix_srv, _, _ = self._setup_node_env(root)
            srv = self._release_server(release=self.OLDER_RELEASE, gs_bytes=b"OLDER_GS", gi_bytes=b"OLDER_GI")
            try:
                skipped = run_refresh(
                    assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                    core_bin=core, mode="timer",
                    api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                )
                self.assertEqual(skipped["status"], "skipped-downgrade")

                @contextmanager
                def stream_ok():
                    yield iter([
                        "2026/12/15 15:00:10.000100 [Info] common/geodata: reloading GeoIP data for 1 IP matcher(s)\n",
                        "2026/12/15 15:00:10.010000 [Info] common/geodata: reloaded GeoIP data for 1 IP matcher(s)\n",
                        "2026/12/15 15:00:10.011000 [Info] common/geodata: reloading GeoSite data for 1 domain matcher(s)\n",
                        "2026/12/15 15:00:10.020000 [Info] common/geodata: reloaded GeoSite data for 1 domain matcher(s)\n",
                    ])

                manual = run_refresh(
                    assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock,
                    core_bin=core, requested_release=self.OLDER_RELEASE, mode="manual",
                    api_base=f"{srv.base_url}/api", download_base=f"{srv.base_url}/dl",
                    stream_factory=stream_ok, core_reader=lambda: (555, "111"),
                    now_fn=lambda: datetime(2026, 12, 15, 15, 0, 0), timeout_override=5.0,
                )
                self.assertEqual(manual["status"], "updated")
                self.assertEqual(manual["release"], self.OLDER_RELEASE)

                with acquire_local_lock(lock):
                    with self.assertRaises(GeodataLockError):
                        run_refresh(assets_dir=assets, runtime_dir=runtime, state_dir=state, lock_file=lock)
            finally:
                unix_srv.close()
                srv.close()

        unit = render_systemd_service()
        timer = render_systemd_timer()
        self.assertIn("Type=oneshot", unit)
        self.assertIn("refresh --mode timer", unit)
        self.assertNotIn("SECRET", unit)
        self.assertIn("OnCalendar=daily", timer)
        self.assertIn("RandomizedDelaySec=1h", timer)
        self.assertIn("Persistent=true", timer)

    def test_ansi_colored_xray_logs_respect_publish_ts_cutoff(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            assets = Path(tmpdir)
            gs = b"ANSI_GS"
            gi = b"ANSI_GI"
            (assets / "geosite.dat").write_bytes(gs)
            (assets / "geoip.dat").write_bytes(gi)
            publish_ts = datetime(2026, 12, 15, 16, 0, 0)

            stale_ansi_lines = [
                "\x1b[31m2026/12/15 15:59:55.010000 [Error] common/geodata: failed to reload GeoSite data for domain matcher 0\x1b[0m\n",
                "\x1b[36m2026/12/15 16:00:05.000100 [Info] common/geodata: reloading GeoIP data for 1 IP matcher(s)\x1b[0m\n",
                "\x1b[36m2026/12/15 16:00:05.010000 [Info] common/geodata: reloaded GeoIP data for 1 IP matcher(s)\x1b[0m\n",
                "\x1b[36m2026/12/15 16:00:05.020000 [Info] common/geodata: reloading GeoSite data for 2 domain matcher(s)\x1b[0m\n",
                "\x1b[36m2026/12/15 16:00:05.030000 [Info] common/geodata: reloaded GeoSite data for 2 domain matcher(s)\x1b[0m\n",
            ]
            obs = observe_geodata_reload_cycle(
                iter(stale_ansi_lines),
                publish_ts=publish_ts,
                expected_core=(777, "222"),
                expected_hashes=(_sha256(gs), _sha256(gi)),
                assets_dir=assets,
                timeout_seconds=5.0,
                core_reader=lambda: (777, "222"),
            )
            self.assertEqual(obs, {"geoipMatchers": 1, "geositeMatchers": 2, "pid": 777})

            post_ansi_err = [
                "\x1b[31m2026/12/15 16:00:06.010000 [Error] common/geodata: failed to reload GeoSite data for domain matcher 0\x1b[0m\n",
            ]
            with self.assertRaises(GeodataRefreshError) as caught:
                observe_geodata_reload_cycle(
                    iter(post_ansi_err),
                    publish_ts=publish_ts,
                    expected_core=(777, "222"),
                    expected_hashes=(_sha256(gs), _sha256(gi)),
                    assets_dir=assets,
                    timeout_seconds=5.0,
                    core_reader=lambda: (777, "222"),
                )
            self.assertIn("failed to reload GeoSite", str(caught.exception))

    def test_read_core_instance_skips_zombie_processes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            proc_root = Path(tmpdir)
            for pid, state, start in (("101", "Z", "111"), ("102", "S", "222"), ("103", "X", "333")):
                p = proc_root / pid
                p.mkdir()
                (p / "comm").write_text("rw-core\n", encoding="utf-8")
                stat_tail = " ".join([state] + ["0"] * 18 + [start] + ["0"] * 5)
                (p / "stat").write_text(f"{pid} (rw-core) {stat_tail}\n", encoding="utf-8")
            self.assertEqual(read_core_instance(proc_root=proc_root), (102, "222"))


if __name__ == "__main__":
    unittest.main()
