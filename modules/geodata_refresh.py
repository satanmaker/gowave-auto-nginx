#!/usr/bin/env python3
"""Shared local Loyalsoldier geodata refresh executor, observer, and systemd unit renderer.

Runs standalone on each managed GoWave Node for both the daily systemd timer and
manual `routing refresh-data` invocations. Requires no GoWave Panel credentials,
no Panel API reachability, and no persistent SSH.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ASSETS_DIR = Path("/opt/gowave-node")
DEFAULT_RUNTIME_DIR = Path("/run/gowave-node")
DEFAULT_STATE_DIR = Path("/var/lib/gowave-node/geodata-refresh")
DEFAULT_LOCK_FILE = DEFAULT_STATE_DIR / "geodata.lock"
DEFAULT_CORE_BIN = Path("/opt/gowave-node/rw-core")
DEFAULT_NODE_BIN = Path("/opt/gowave-node/gowave-node")

LOYALSOLDIER_SOURCE = "Loyalsoldier/v2ray-rules-dat"
DEFAULT_API_BASE = f"https://api.github.com/repos/{LOYALSOLDIER_SOURCE}"
DEFAULT_DOWNLOAD_BASE = f"https://github.com/{LOYALSOLDIER_SOURCE}/releases/download"

REQUIRED_GEOSITE_CATEGORIES = ("category-ads-all", "category-ru", "cn", "category-ir")
REQUIRED_GEOIP_CATEGORIES = ("ru", "cn", "ir")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CRON_EVERY_RE = re.compile(r"^@every\s+(\d+)(s|m|h)$")
_XRAY_TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_RELOADING_GEOIP_RE = re.compile(r"common/geodata:\s+reloading GeoIP data for (\d+) IP matcher\(s\)")
_RELOADED_GEOIP_RE = re.compile(r"common/geodata:\s+reloaded GeoIP data for (\d+) IP matcher\(s\)")
_RELOADING_GEOSITE_RE = re.compile(r"common/geodata:\s+reloading GeoSite data for (\d+) domain matcher\(s\)")
_RELOADED_GEOSITE_RE = re.compile(r"common/geodata:\s+reloaded GeoSite data for (\d+) domain matcher\(s\)")
_GEODATA_ERR_MARKERS = (
    "[Error] common/geodata:",
    "[Error] app/geodata: scheduled geodata reload failed",
)


class GeodataRefreshError(RuntimeError):
    """Base error for geodata refresh validation, delivery, and reload failures."""


class CoreCountError(GeodataRefreshError):
    def __init__(self, comm_name: str, cores: list[dict]):
        super().__init__(f"Expected exactly 1 live {comm_name} process, found {len(cores)}")
        self.cores = cores


class GeodataLockError(GeodataRefreshError):
    """Raised when the local node geodata/mutation lock is already held."""


class GeodataLegacyError(GeodataRefreshError):
    """Raised when the node lacks a registered managed geodata manifest."""


class GeodataHotReloadUnsupportedError(GeodataRefreshError):
    """Raised when live Xray configuration does not support observable hot reload."""


def file_sha256(path: Path) -> str:
    """Return lowercase hex SHA-256 of a regular file, or '' if absent."""
    if not os.path.lexists(path):
        return ""
    if os.path.islink(path):
        raise GeodataRefreshError(f"Refusing symlinked geodata path: {path}")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GeodataRefreshError(f"Geodata path is not a regular file: {path}")
        stream = os.fdopen(fd, "rb")
        fd = -1
        with stream as handle:
            digest = hashlib.sha256()
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
            return digest.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def atomic_write_bytes(dest: Path, data: bytes, mode: int = 0o644) -> None:
    """Atomically write `dest` with `fsync` on file and parent directory."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        stream = os.fdopen(fd, "wb")
        fd = -1
        with stream as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    os.replace(tmp, dest)
    dir_fd = os.open(str(dest.parent), os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def atomic_write_json(dest: Path, payload: dict, mode: int = 0o600) -> None:
    """Atomically serialize JSON to `dest` with explicit permissions and fsync."""
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(dest, encoded, mode=mode)


def _read_regular_json(path: Path) -> dict | None:
    if not os.path.lexists(path):
        return None
    if os.path.islink(path):
        raise GeodataRefreshError(f"Refusing symlinked JSON file: {path}")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GeodataRefreshError(f"Path is not a regular file: {path}")
        stream = os.fdopen(fd, "r", encoding="utf-8")
        fd = -1
        with stream as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise GeodataRefreshError(f"Failed to read JSON from {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(data, dict):
        raise GeodataRefreshError(f"JSON root in {path} must be an object")
    return data


@contextmanager
def acquire_local_lock(lock_file: Path = DEFAULT_LOCK_FILE):
    """Acquire non-blocking exclusive local lock shared with backup/profile mutations."""
    lock_file = Path(lock_file)
    if os.path.islink(lock_file.parent):
        raise GeodataLockError(f"Lock directory {lock_file.parent} is a symlink")
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(lock_file):
        raise GeodataLockError(f"Lock file {lock_file} is a symlink")
    if os.path.exists(lock_file) and not os.path.isfile(lock_file):
        raise GeodataLockError(f"Lock file {lock_file} is not a regular file")

    fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise GeodataLockError(
                f"Another geodata refresh, backup, or profile operation holds {lock_file}"
            ) from exc
        yield lock_file
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_address: str, timeout: int = 15):
        super().__init__("localhost", timeout=timeout)
        self._socket_address = socket_address

    def connect(self) -> None:
        target = self._socket_address if self._socket_address.startswith("/") else "\0" + self._socket_address
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(target.encode("utf-8"))
        self.sock = sock


def read_node_internal_config(runtime_dir: Path = DEFAULT_RUNTIME_DIR) -> dict:
    """Read live applied Xray config via `/run/gowave-node/connection.json` + `/internal/get-config`."""
    discovery = _read_regular_json(Path(runtime_dir) / "connection.json")
    if discovery is None:
        raise GeodataHotReloadUnsupportedError(
            f"GoWave Node discovery file missing at {Path(runtime_dir) / 'connection.json'}"
        )
    sock_addr = str(discovery.get("socket") or "")
    token = str(discovery.get("token") or "")
    if not sock_addr or not token:
        raise GeodataHotReloadUnsupportedError("Node discovery file has no socket or token")

    conn = _UnixHTTPConnection(sock_addr, timeout=15)
    try:
        conn.request("GET", "/internal/get-config?" + urllib.parse.urlencode({"token": token}))
        resp = conn.getresponse()
        body = resp.read()
        status = resp.status
    except (OSError, http.client.HTTPException) as exc:
        raise GeodataHotReloadUnsupportedError(f"Failed to query node internal config: {type(exc).__name__}") from exc
    finally:
        conn.close()

    if status != 200:
        raise GeodataHotReloadUnsupportedError(f"Node internal config endpoint returned HTTP {status}")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GeodataHotReloadUnsupportedError(f"Node internal config is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GeodataHotReloadUnsupportedError("Node internal config root is not a JSON object")
    return parsed


def check_external_geodata_interference(assets_dir: Path, live_config: dict) -> None:
    """Refuse when upstream `GEOIP_URL`/`GEOSITE_URL` or `geodata.assets` could overwrite `.dat`."""
    env_file = Path(assets_dir) / ".env"
    if os.path.lexists(env_file):
        if os.path.islink(env_file) or not os.path.isfile(env_file):
            raise GeodataRefreshError(f"Node env file is unsafe: {env_file}")
        for raw_line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key in ("GEOIP_URL", "GEOSITE_URL") and val:
                raise GeodataRefreshError(
                    f"Refusing geodata refresh: external {key} is configured in {env_file}"
                )

    geodata = live_config.get("geodata")
    if isinstance(geodata, dict) and geodata.get("assets"):
        raise GeodataRefreshError(
            "Refusing geodata refresh: live Xray profile defines geodata.assets which can overwrite managed files"
        )


def parse_cron_interval_seconds(cron_expr: str) -> int:
    """Parse `@every <N>s|m|h` and enforce minimum 60-second Xray floor."""
    if not isinstance(cron_expr, str):
        raise GeodataHotReloadUnsupportedError("geodata.cron is missing or not a string")
    match = _CRON_EVERY_RE.fullmatch(cron_expr.strip())
    if not match:
        raise GeodataHotReloadUnsupportedError(f"Unsupported geodata.cron expression: {cron_expr!r}")
    amount = int(match.group(1))
    unit = match.group(2)
    seconds = amount * {"s": 1, "m": 60, "h": 3600}[unit]
    if seconds < 60:
        raise GeodataHotReloadUnsupportedError(
            f"geodata.cron interval must be at least 60 seconds, got {seconds}s"
        )
    return seconds


def load_managed_manifest(assets_dir: Path) -> dict:
    """Load and validate `$assets_dir/geodata-manifest.json`, raising `GeodataLegacyError` if absent."""
    manifest_path = Path(assets_dir) / "geodata-manifest.json"
    data = _read_regular_json(manifest_path)
    if data is None:
        raise GeodataLegacyError(
            "Node has no registered managed geodata manifest; migrate with 'node reapply' first"
        )
    if data.get("version") != 1 or data.get("source") != LOYALSOLDIER_SOURCE:
        raise GeodataLegacyError(
            "Node geodata manifest is missing managed Loyalsoldier metadata; run 'node reapply' first"
        )
    release = data.get("release")
    if not isinstance(release, str) or not release.strip():
        raise GeodataLegacyError("Node geodata manifest has no release tag; run 'node reapply' first")
    for field in ("geositeSha256", "geoipSha256"):
        digest = data.get(field)
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise GeodataLegacyError(f"Node geodata manifest has invalid {field}")
    return data


def check_hot_reload_ready(assets_dir: Path, live_config: dict) -> tuple[dict, int]:
    """Validate manifest, external interference absence, cron interval, and Xray log level."""
    manifest = load_managed_manifest(assets_dir)
    check_external_geodata_interference(assets_dir, live_config)
    cron_expr = (live_config.get("geodata") or {}).get("cron") if isinstance(live_config.get("geodata"), dict) else None
    interval_seconds = parse_cron_interval_seconds(cron_expr or "")
    loglevel = str(((live_config.get("log") or {}).get("loglevel")) or "").lower()
    if loglevel not in ("info", "debug"):
        raise GeodataHotReloadUnsupportedError(
            f"Live Xray log.loglevel is {loglevel or 'default'!r}; observable hot reload requires 'info' or 'debug'"
        )
    return manifest, interval_seconds


def read_core_instance(
    proc_root: Path = Path("/proc"), comm_name: str = "rw-core", *, require_settled: bool = False,
) -> tuple[int, str]:
    """Return `(pid, starttime_ticks)` for the running `rw-core` process."""
    matches = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            if comm != comm_name:
                continue
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            if rparen == -1:
                continue
            rest = stat_text[rparen + 2:].split()
            if not rest or rest[0] in ("Z", "X"):
                continue
            starttime = rest[19]
            matches.append(dict(pid=int(entry.name), start=int(starttime), state=rest[0],
                                parent=int(rest[1]), node_service=None, validating=None))
        except OSError:
            continue
    for core in matches:
        entry = proc_root / str(core['pid'])
        try:
            args = (entry / 'cmdline').read_bytes().split(b'\0')
            current = (entry / 'stat').read_bytes().rsplit(b')', 1)[1].split()
            if int(current[19]) != core['start'] or current[0] in (b'Z', b'X') or not any(args):
                continue
            core['validating'] = args[1:3] in ([b'run', b'-test'], [b'run', b'--test'])
            core['version_query'] = args[1:] == [b'version', b'']
            if len(matches) > 1:
                groups = (entry / 'cgroup').read_bytes().splitlines()
                core['node_service'] = any(b'gowave-node.service' in group.split(b'/') for group in groups)
        except (OSError, IndexError, ValueError):
            continue
    active_cores = [core for core in matches if not core['validating'] and not core.get('version_query')]
    if len(active_cores) != 1:
        raise CoreCountError(comm_name, active_cores)
    if require_settled and any(core['validating'] and core['node_service'] is not False for core in matches):
        raise GeodataRefreshError('Node is still validating a configuration')
    return active_cores[0]['pid'], str(active_cores[0]['start'])


def is_downgrade(current_release: str, target_release: str) -> bool:
    """Return True if `target_release` is older than `current_release`."""
    cur = current_release.strip().lstrip("vV")
    tgt = target_release.strip().lstrip("vV")
    if cur == tgt:
        return False
    if cur.isdigit() and tgt.isdigit():
        return int(tgt) < int(cur)
    cur_parts = [int(p) if p.isdigit() else p for p in re.split(r"[.\-_]", cur)]
    tgt_parts = [int(p) if p.isdigit() else p for p in re.split(r"[.\-_]", tgt)]
    try:
        return tgt_parts < cur_parts
    except TypeError:
        return tgt < cur


def _http_get_bytes(url: str, timeout: int = 30, accept: str = "*/*") -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "gowave-auto-nginx-geodata/1",
            "Accept": accept,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        raise GeodataRefreshError(f"Failed to fetch {url}: {exc}") from exc


def _parse_sha256sum(text: str, filename: str) -> str:
    for line in text.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        candidate = parts[0].lower()
        if _SHA256_RE.fullmatch(candidate):
            if len(parts) == 1 or parts[-1].lstrip("*") in (filename, f"./{filename}"):
                return candidate
    return ""


def resolve_release(
    api_base: str = DEFAULT_API_BASE,
    download_base: str = DEFAULT_DOWNLOAD_BASE,
    requested_release: str | None = None,
) -> dict:
    """Resolve Loyalsoldier release metadata and verify both files + SHA-256 digests are present."""
    api_base = api_base.rstrip("/")
    download_base = download_base.rstrip("/")
    if requested_release:
        tag = requested_release.strip()
        if not tag or any(ch.isspace() or ch in "/\\?" for ch in tag):
            raise GeodataRefreshError(f"Invalid Loyalsoldier release tag: {requested_release!r}")
        meta_url = f"{api_base}/releases/tags/{urllib.parse.quote(tag, safe='')}"
    else:
        meta_url = f"{api_base}/releases/latest"

    raw_meta = _http_get_bytes(meta_url, timeout=30, accept="application/vnd.github+json")
    try:
        release_doc = json.loads(raw_meta.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GeodataRefreshError(f"Release metadata from {meta_url} is not valid JSON: {exc}") from exc
    if not isinstance(release_doc, dict):
        raise GeodataRefreshError("Release metadata root is not a JSON object")

    html_url = str(release_doc.get("html_url") or "")
    if html_url and LOYALSOLDIER_SOURCE.lower() not in html_url.lower():
        raise GeodataRefreshError(f"Unexpected release source URL {html_url!r}; expected {LOYALSOLDIER_SOURCE}")
    if not requested_release and (release_doc.get("draft") or release_doc.get("prerelease")):
        raise GeodataRefreshError("Latest release is draft or prerelease; refusing unpromoted release")

    tag_name = str(release_doc.get("tag_name") or "").strip()
    if not tag_name:
        raise GeodataRefreshError("Release metadata has no tag_name")
    published_at = str(release_doc.get("published_at") or "")
    assets_list = release_doc.get("assets")
    if not isinstance(assets_list, list):
        raise GeodataRefreshError("Release metadata lists no assets")
    assets_by_name = {
        str(a.get("name")): a for a in assets_list if isinstance(a, dict) and a.get("name")
    }

    resolved_files = {}
    for fname in ("geosite.dat", "geoip.dat"):
        asset = assets_by_name.get(fname)
        if not asset:
            raise GeodataRefreshError(f"Release {tag_name} is missing required asset {fname}")
        dl_url = str(asset.get("browser_download_url") or f"{download_base}/{tag_name}/{fname}")
        digest = ""
        raw_digest = asset.get("digest")
        if isinstance(raw_digest, str) and raw_digest.lower().startswith("sha256:"):
            candidate = raw_digest.split(":", 1)[1].strip().lower()
            if _SHA256_RE.fullmatch(candidate):
                digest = candidate
        if not digest:
            sum_asset = assets_by_name.get(f"{fname}.sha256sum")
            if sum_asset and sum_asset.get("browser_download_url"):
                sum_bytes = _http_get_bytes(str(sum_asset["browser_download_url"]), timeout=20)
                digest = _parse_sha256sum(sum_bytes.decode("utf-8", errors="replace"), fname)
        if not _SHA256_RE.fullmatch(digest):
            raise GeodataRefreshError(
                f"Release {tag_name} has no valid SHA-256 digest for {fname}; refusing unverified dataset"
            )
        resolved_files[fname] = {"url": dl_url, "sha256": digest}

    return {
        "source": LOYALSOLDIER_SOURCE,
        "release": tag_name,
        "publishedAt": published_at,
        "files": resolved_files,
    }


def validate_candidate_with_core(core_bin: Path, staging_dir: Path, live_config: dict) -> None:
    """Verify candidate `.dat` pair loads all 7 required categories AND the live config via `rw-core -test`."""
    if not os.access(core_bin, os.X_OK):
        raise GeodataRefreshError(f"Xray core binary is not executable: {core_bin}")

    seven_cat_doc = {
        "inbounds": [
            {
                "tag": "verify-geodata-in",
                "port": 19998,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
            }
        ],
        "outbounds": [
            {"tag": "DIRECT", "protocol": "freedom"},
            {"tag": "BLOCK", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["verify-geodata-in"],
                    "domain": [f"geosite:{c}" for c in REQUIRED_GEOSITE_CATEGORIES],
                    "outboundTag": "DIRECT",
                },
                {
                    "type": "field",
                    "inboundTag": ["verify-geodata-in"],
                    "ip": [f"geoip:{c}" for c in REQUIRED_GEOIP_CATEGORIES],
                    "outboundTag": "DIRECT",
                },
            ],
        },
    }

    sanitized_live = {
        k: v for k, v in live_config.items() if k in ("log", "inbounds", "outbounds", "routing", "geodata")
    }
    if not sanitized_live.get("inbounds"):
        sanitized_live["inbounds"] = seven_cat_doc["inbounds"]
    if not sanitized_live.get("outbounds"):
        sanitized_live["outbounds"] = seven_cat_doc["outbounds"]

    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = str(staging_dir)

    with tempfile.TemporaryDirectory(prefix="gowave-geodata-test-") as tmpdir:
        tmp = Path(tmpdir)
        for label, doc in (("categories", seven_cat_doc), ("live", sanitized_live)):
            cfg_path = tmp / f"{label}.json"
            cfg_path.write_text(json.dumps(doc), encoding="utf-8")
            res = subprocess.run(
                [str(core_bin), "run", "-test", "-config", str(cfg_path)],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if res.returncode != 0:
                detail = (res.stderr or res.stdout or "").strip()
                raise GeodataRefreshError(
                    f"Candidate geodata failed rw-core {label} validation (exit {res.returncode}): {detail}"
                )


def _parse_xray_timestamp(line: str) -> datetime | None:
    cleaned = _ANSI_ESCAPE_RE.sub("", line)
    match = _XRAY_TS_RE.match(cleaned)
    if not match:
        return None
    raw = match.group(1)
    for fmt in ("%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return None


@contextmanager
def open_xlogs_stream(node_bin: Path):
    """Stream `gowave-node xlogs -f` starting prior to file publication."""
    proc = subprocess.Popen(
        [str(node_bin), "xlogs", "-f"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        yield proc.stdout
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def observe_geodata_reload_cycle(
    line_stream,
    *,
    publish_ts: datetime,
    expected_core: tuple[int, str],
    expected_hashes: tuple[str, str],
    assets_dir: Path,
    timeout_seconds: float,
    core_reader=read_core_instance,
) -> dict:
    """Verify one complete post-publish GeoIP + GeoSite reload cycle on the same live core."""
    deadline = time.monotonic() + timeout_seconds
    in_cycle = False
    cycle_valid = False
    seen_geoip_start = False
    seen_geosite_start = False
    geoip_ok = False
    geosite_ok = False
    geoip_matchers = None
    geosite_matchers = None

    for raw_line in line_stream:
        if time.monotonic() > deadline:
            raise GeodataRefreshError(
                f"Timed out after {timeout_seconds:.0f}s waiting for complete GeoIP/GeoSite reload cycle"
            )
        line = _ANSI_ESCAPE_RE.sub("", raw_line.rstrip("\r\n"))
        ts = _parse_xray_timestamp(line)

        if any(marker in line for marker in _GEODATA_ERR_MARKERS):
            if ts is None or ts >= publish_ts:
                raise GeodataRefreshError(f"Xray geodata reload error observed: {line}")
            in_cycle = False
            cycle_valid = False
            seen_geoip_start = False
            seen_geosite_start = False
            geoip_ok = False
            geosite_ok = False
            geoip_matchers = None
            geosite_matchers = None
            continue

        m_gi_start = _RELOADING_GEOIP_RE.search(line)
        m_gs_start = _RELOADING_GEOSITE_RE.search(line)
        if m_gi_start or m_gs_start:
            is_post_publish = ts is not None and ts >= publish_ts
            already_started_kind = (m_gi_start is not None and seen_geoip_start) or (
                m_gs_start is not None and seen_geosite_start
            )
            if not in_cycle or already_started_kind:
                in_cycle = True
                cycle_valid = is_post_publish
                seen_geoip_start = m_gi_start is not None
                seen_geosite_start = m_gs_start is not None
                geoip_ok = False
                geosite_ok = False
                geoip_matchers = None
                geosite_matchers = None
            else:
                if m_gi_start:
                    seen_geoip_start = True
                if m_gs_start:
                    seen_geosite_start = True
                if not is_post_publish:
                    cycle_valid = False
            continue

        m_gi_done = _RELOADED_GEOIP_RE.search(line)
        if m_gi_done and in_cycle and cycle_valid and ts is not None and ts >= publish_ts:
            geoip_ok = True
            geoip_matchers = int(m_gi_done.group(1))

        m_gs_done = _RELOADED_GEOSITE_RE.search(line)
        if m_gs_done and in_cycle and cycle_valid and ts is not None and ts >= publish_ts:
            geosite_ok = True
            geosite_matchers = int(m_gs_done.group(1))

        if in_cycle and cycle_valid and geoip_ok and geosite_ok:
            actual_core = core_reader()
            if actual_core != expected_core:
                raise GeodataRefreshError(
                    f"rw-core instance changed during reload observation: {expected_core} -> {actual_core}"
                )
            actual_hashes = (
                file_sha256(Path(assets_dir) / "geosite.dat"),
                file_sha256(Path(assets_dir) / "geoip.dat"),
            )
            if actual_hashes != expected_hashes:
                raise GeodataRefreshError(
                    "On-disk geodata SHA-256 drifted during reload observation"
                )
            return {
                "geoipMatchers": geoip_matchers,
                "geositeMatchers": geosite_matchers,
                "pid": actual_core[0],
            }

    if time.monotonic() > deadline:
        raise GeodataRefreshError(
            f"Timed out after {timeout_seconds:.0f}s waiting for complete GeoIP/GeoSite reload cycle"
        )
    raise GeodataRefreshError("Xray log stream ended before confirming a complete reload cycle")


def _backup_current_files(assets_dir: Path, backup_dir: Path) -> dict:
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    manifest = load_managed_manifest(assets_dir)
    for fname in ("geosite.dat", "geoip.dat", "geodata-manifest.json"):
        src = Path(assets_dir) / fname
        if not os.path.isfile(src) or os.path.islink(src):
            raise GeodataRefreshError(f"Cannot back up missing or unsafe file {src}")
        atomic_write_bytes(backup_dir / fname, src.read_bytes(), mode=0o644)
    return manifest


def _restore_backup_files(assets_dir: Path, backup_dir: Path) -> tuple[dict, tuple[str, str]]:
    manifest = _read_regular_json(backup_dir / "geodata-manifest.json")
    if manifest is None:
        raise GeodataRefreshError("Rollback backup manifest is missing")
    gs_bytes = (backup_dir / "geosite.dat").read_bytes()
    gi_bytes = (backup_dir / "geoip.dat").read_bytes()
    atomic_write_bytes(Path(assets_dir) / "geosite.dat", gs_bytes, mode=0o644)
    atomic_write_bytes(Path(assets_dir) / "geoip.dat", gi_bytes, mode=0o644)
    atomic_write_json(Path(assets_dir) / "geodata-manifest.json", manifest, mode=0o644)
    return manifest, (
        hashlib.sha256(gs_bytes).hexdigest(),
        hashlib.sha256(gi_bytes).hexdigest(),
    )


def recover_pending_rollback(
    *,
    assets_dir: Path,
    runtime_dir: Path,
    state_dir: Path,
    node_bin: Path,
    stream_factory=None,
    core_reader=read_core_instance,
    now_fn=datetime.now,
    timeout_override: float | None = None,
) -> dict:
    """Finish an interrupted or failed geodata rollback from the durable local journal."""
    journal_path = Path(state_dir) / "journal.json"
    journal = _read_regular_json(journal_path)
    if not journal or journal.get("state") not in ("PUBLISHED", "ROLLBACK_PENDING"):
        return {"status": "clean"}

    backup_dir = Path(state_dir) / "backup"
    live_config = read_node_internal_config(runtime_dir)
    cron_expr = (live_config.get("geodata") or {}).get("cron") if isinstance(live_config.get("geodata"), dict) else ""
    interval_seconds = parse_cron_interval_seconds(cron_expr or "")
    timeout_seconds = timeout_override if timeout_override is not None else (2 * interval_seconds + 30)
    expected_core = core_reader()

    stream_ctx = stream_factory() if stream_factory else open_xlogs_stream(node_bin)
    with stream_ctx as stream:
        manifest, expected_hashes = _restore_backup_files(assets_dir, backup_dir)
        publish_ts = now_fn()
        journal["state"] = "ROLLBACK_PENDING"
        journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        atomic_write_json(journal_path, journal, mode=0o600)

        try:
            obs = observe_geodata_reload_cycle(
                stream,
                publish_ts=publish_ts,
                expected_core=expected_core,
                expected_hashes=expected_hashes,
                assets_dir=assets_dir,
                timeout_seconds=timeout_seconds,
                core_reader=core_reader,
            )
        except Exception as exc:
            journal["lastError"] = str(exc)
            journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            atomic_write_json(journal_path, journal, mode=0o600)
            raise GeodataRefreshError(f"Geodata rollback incomplete (pending confirmation): {exc}") from exc

    journal["state"] = "ROLLED_BACK"
    journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    atomic_write_json(journal_path, journal, mode=0o600)
    return {"status": "rolled-back", "release": manifest.get("release"), **obs}


def run_refresh(
    *,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
    runtime_dir: Path = DEFAULT_RUNTIME_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    lock_file: Path = DEFAULT_LOCK_FILE,
    core_bin: Path = DEFAULT_CORE_BIN,
    node_bin: Path = DEFAULT_NODE_BIN,
    requested_release: str | None = None,
    mode: str = "manual",
    api_base: str = DEFAULT_API_BASE,
    download_base: str = DEFAULT_DOWNLOAD_BASE,
    stream_factory=None,
    core_reader=read_core_instance,
    now_fn=datetime.now,
    timeout_override: float | None = None,
) -> dict:
    """Execute one locked, journaled, zero-restart Loyalsoldier geodata refresh."""
    assets_dir = Path(assets_dir)
    runtime_dir = Path(runtime_dir)
    state_dir = Path(state_dir)
    core_bin = Path(core_bin)
    node_bin = Path(node_bin)
    journal_path = state_dir / "journal.json"
    backup_dir = state_dir / "backup"

    with acquire_local_lock(lock_file):
        existing_journal = _read_regular_json(journal_path)
        if existing_journal and existing_journal.get("state") in ("PUBLISHED", "ROLLBACK_PENDING"):
            rb = recover_pending_rollback(
                assets_dir=assets_dir,
                runtime_dir=runtime_dir,
                state_dir=state_dir,
                node_bin=node_bin,
                stream_factory=stream_factory,
                core_reader=core_reader,
                now_fn=now_fn,
                timeout_override=timeout_override,
            )
            raise GeodataRefreshError(
                f"Recovered pending rollback to {rb.get('release')}; refusing new refresh in the same run"
            )

        live_config = read_node_internal_config(runtime_dir)
        manifest, interval_seconds = check_hot_reload_ready(assets_dir, live_config)
        release_info = resolve_release(
            api_base=api_base,
            download_base=download_base,
            requested_release=requested_release,
        )
        target_release = release_info["release"]
        if mode == "timer" and is_downgrade(manifest["release"], target_release):
            return {
                "status": "skipped-downgrade",
                "currentRelease": manifest["release"],
                "targetRelease": target_release,
            }

        target_gs_sha = release_info["files"]["geosite.dat"]["sha256"]
        target_gi_sha = release_info["files"]["geoip.dat"]["sha256"]
        disk_gs_sha = file_sha256(assets_dir / "geosite.dat")
        disk_gi_sha = file_sha256(assets_dir / "geoip.dat")
        if (
            target_release == manifest["release"]
            and target_gs_sha == manifest["geositeSha256"] == disk_gs_sha
            and target_gi_sha == manifest["geoipSha256"] == disk_gi_sha
        ):
            return {
                "status": "up-to-date",
                "release": target_release,
                "geositeSha256": disk_gs_sha,
                "geoipSha256": disk_gi_sha,
            }

        with tempfile.TemporaryDirectory(prefix="gowave-geodata-dl-") as dl_tmp:
            dl_dir = Path(dl_tmp)
            os.chmod(dl_dir, 0o700)
            downloaded = {}
            for fname in ("geosite.dat", "geoip.dat"):
                meta = release_info["files"][fname]
                raw = _http_get_bytes(meta["url"], timeout=120)
                actual = hashlib.sha256(raw).hexdigest()
                if actual != meta["sha256"]:
                    raise GeodataRefreshError(
                        f"Downloaded {fname} SHA-256 mismatch: expected {meta['sha256']}, got {actual}"
                    )
                (dl_dir / fname).write_bytes(raw)
                downloaded[fname] = raw

            validate_candidate_with_core(core_bin, dl_dir, live_config)

        state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)
        _backup_current_files(assets_dir, backup_dir)
        initial_core = core_reader()

        journal = {
            "version": 1,
            "state": "PREPARED",
            "mode": mode,
            "previousRelease": manifest["release"],
            "targetRelease": target_release,
            "geositeSha256": target_gs_sha,
            "geoipSha256": target_gi_sha,
            "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        atomic_write_json(journal_path, journal, mode=0o600)

        timeout_seconds = timeout_override if timeout_override is not None else (2 * interval_seconds + 30)
        stream_ctx = stream_factory() if stream_factory else open_xlogs_stream(node_bin)
        with stream_ctx as stream:
            atomic_write_bytes(assets_dir / "geosite.dat", downloaded["geosite.dat"], mode=0o644)
            atomic_write_bytes(assets_dir / "geoip.dat", downloaded["geoip.dat"], mode=0o644)
            publish_ts = now_fn()
            journal["state"] = "PUBLISHED"
            journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            atomic_write_json(journal_path, journal, mode=0o600)

            try:
                obs = observe_geodata_reload_cycle(
                    stream,
                    publish_ts=publish_ts,
                    expected_core=initial_core,
                    expected_hashes=(target_gs_sha, target_gi_sha),
                    assets_dir=assets_dir,
                    timeout_seconds=timeout_seconds,
                    core_reader=core_reader,
                )
            except Exception as apply_exc:
                journal["state"] = "ROLLBACK_PENDING"
                journal["lastError"] = str(apply_exc)
                journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                atomic_write_json(journal_path, journal, mode=0o600)

                restored_manifest, restored_hashes = _restore_backup_files(assets_dir, backup_dir)
                rb_ts = now_fn()
                try:
                    observe_geodata_reload_cycle(
                        stream,
                        publish_ts=rb_ts,
                        expected_core=initial_core,
                        expected_hashes=restored_hashes,
                        assets_dir=assets_dir,
                        timeout_seconds=timeout_seconds,
                        core_reader=core_reader,
                    )
                except Exception as rb_exc:
                    journal["lastError"] = f"apply: {apply_exc}; rollback: {rb_exc}"
                    journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    atomic_write_json(journal_path, journal, mode=0o600)
                    raise GeodataRefreshError(
                        f"Geodata reload failed ({apply_exc}) and rollback remains pending ({rb_exc})"
                    ) from rb_exc

                journal["state"] = "ROLLED_BACK"
                journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                atomic_write_json(journal_path, journal, mode=0o600)
                raise GeodataRefreshError(
                    f"Geodata reload failed ({apply_exc}); restored previous release {restored_manifest['release']}"
                ) from apply_exc

        new_manifest = {
            "version": 1,
            "source": LOYALSOLDIER_SOURCE,
            "release": target_release,
            "publishedAt": release_info["publishedAt"],
            "geositeSha256": target_gs_sha,
            "geoipSha256": target_gi_sha,
        }
        atomic_write_json(assets_dir / "geodata-manifest.json", new_manifest, mode=0o644)
        journal["state"] = "COMMITTED"
        journal["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        atomic_write_json(journal_path, journal, mode=0o600)
        return {
            "status": "updated",
            "previousRelease": manifest["release"],
            "release": target_release,
            "publishedAt": release_info["publishedAt"],
            "geositeSha256": target_gs_sha,
            "geoipSha256": target_gi_sha,
            **obs,
        }


def read_local_status(*, assets_dir: Path = DEFAULT_ASSETS_DIR, state_dir: Path = DEFAULT_STATE_DIR) -> dict:
    """Return local geodata manifest, on-disk digests, and journal state without secrets."""
    assets_dir = Path(assets_dir)
    state_dir = Path(state_dir)
    manifest = _read_regular_json(assets_dir / "geodata-manifest.json")
    journal = _read_regular_json(state_dir / "journal.json")
    disk_gs = file_sha256(assets_dir / "geosite.dat")
    disk_gi = file_sha256(assets_dir / "geoip.dat")
    pending = bool(journal and journal.get("state") in ("PUBLISHED", "ROLLBACK_PENDING"))
    matches = bool(
        manifest
        and disk_gs
        and disk_gi
        and disk_gs == manifest.get("geositeSha256")
        and disk_gi == manifest.get("geoipSha256")
    )
    return {
        "managed": manifest is not None,
        "manifest": manifest,
        "diskGeositeSha256": disk_gs,
        "diskGeoipSha256": disk_gi,
        "diskMatchesManifest": matches,
        "pendingRollback": pending,
        "journal": journal,
    }


def render_systemd_service(executor_path: str = "/usr/local/lib/gowave-node/geodata_refresh.py") -> str:
    """Render the Node-local oneshot systemd service (no Panel secrets, no SSH)."""
    return (
        "[Unit]\n"
        "Description=GoWave Node Loyalsoldier geodata refresh\n"
        "After=network-online.target gowave-node.service\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart=/usr/bin/python3 {executor_path} refresh --mode timer\n"
    )


def render_systemd_timer() -> str:
    """Render the daily jittered persistent systemd timer for managed Nodes."""
    return (
        "[Unit]\n"
        "Description=Daily GoWave Node Loyalsoldier geodata refresh timer\n\n"
        "[Timer]\n"
        "OnCalendar=daily\n"
        "RandomizedDelaySec=1h\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GoWave Node local Loyalsoldier geodata refresh executor")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("refresh", "status", "recover"):
        sp = sub.add_parser(name)
        sp.add_argument("--assets-dir", type=Path, default=DEFAULT_ASSETS_DIR)
        sp.add_argument("--runtime-dir", type=Path, default=DEFAULT_RUNTIME_DIR)
        sp.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
        sp.add_argument("--lock-file", type=Path, default=DEFAULT_LOCK_FILE)
        sp.add_argument("--core-bin", type=Path, default=DEFAULT_CORE_BIN)
        sp.add_argument("--node-bin", type=Path, default=DEFAULT_NODE_BIN)
        sp.add_argument("--json", action="store_true")
        if name == "refresh":
            sp.add_argument("--release", default=None)
            sp.add_argument("--mode", choices=("manual", "timer"), default="manual")
            sp.add_argument("--api-base", default=DEFAULT_API_BASE)
            sp.add_argument("--download-base", default=DEFAULT_DOWNLOAD_BASE)

    args = parser.parse_args(argv)
    try:
        if args.command == "status":
            result = read_local_status(assets_dir=args.assets_dir, state_dir=args.state_dir)
        elif args.command == "recover":
            with acquire_local_lock(args.lock_file):
                result = recover_pending_rollback(
                    assets_dir=args.assets_dir,
                    runtime_dir=args.runtime_dir,
                    state_dir=args.state_dir,
                    node_bin=args.node_bin,
                )
        else:
            result = run_refresh(
                assets_dir=args.assets_dir,
                runtime_dir=args.runtime_dir,
                state_dir=args.state_dir,
                lock_file=args.lock_file,
                core_bin=args.core_bin,
                node_bin=args.node_bin,
                requested_release=args.release,
                mode=args.mode,
                api_base=args.api_base,
                download_base=args.download_base,
            )
    except GeodataRefreshError as exc:
        if args.json:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
