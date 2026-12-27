#!/usr/bin/env python3
"""Node geodata manifest and runtime inspection helpers.

Geodata downloads and daily reloads are performed by the pinned Xray core itself
through the profile's `geodata.cron`/`geodata.assets`. This module keeps only
read-only inspection helpers and manifest validation shared with the Panel
installer, routing status, backup preflight and acceptance probes.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import urllib.parse

DEFAULT_ASSETS_DIR = Path("/opt/gowave-node")
DEFAULT_RUNTIME_DIR = Path("/run/gowave-node")
DEFAULT_STATE_DIR = Path("/var/lib/gowave-node/geodata-refresh")
DEFAULT_LOCK_FILE = DEFAULT_STATE_DIR / "geodata.lock"
DEFAULT_CORE_BIN = Path("/opt/gowave-node/rw-core")
DEFAULT_NODE_BIN = Path("/opt/gowave-node/gowave-node")

LOYALSOLDIER_SOURCE = "Loyalsoldier/v2ray-rules-dat"
GEOIP_SOURCE = "XTLS/Xray-rules-dat"
GEOSITE_SOURCE = "Loyalsoldier/v2ray-rules-dat"
XRAY_GEODATA_PREFIX = b"\x12\x01\x00"

REQUIRED_GEOSITE_CATEGORIES = ("category-ads-all", "category-ru", "cn", "category-ir")
REQUIRED_GEOIP_CATEGORIES = ("private", "ru", "cn", "ir")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CRON_EVERY_RE = re.compile(r"^@every\s+(\d+)(s|m|h)$")
_CRON_FIELD_RE = re.compile(r"^(?:(?:CRON_TZ|TZ)=\S+\s+)?(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)$")
_XRAY_TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class GeodataRefreshError(RuntimeError):
    """Base error for geodata manifest, delivery, and reload validation."""


class CoreCountError(GeodataRefreshError):
    def __init__(self, comm_name: str, cores: list[dict]):
        super().__init__(f"Expected exactly 1 live {comm_name} process, found {len(cores)}")
        self.cores = cores


class GeodataLockError(GeodataRefreshError):
    """Raised when the local node geodata/mutation lock is already held."""


class GeodataLegacyError(GeodataRefreshError):
    """Raised when the node lacks a registered managed geodata manifest."""


class GeodataHotReloadUnsupportedError(GeodataRefreshError):
    """Raised when live Xray configuration does not expose observable geodata state."""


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


def parse_cron_interval_seconds(cron_expr: str) -> int:
    """Validate an Xray geodata.cron expression and return its nominal period.

    Both the legacy `@every <N>s|m|h` form and the daily `CRON_TZ=UTC <min> <hour> * * *`
    form are accepted; minimum period is the 60-second Xray floor.
    """
    if not isinstance(cron_expr, str) or not cron_expr.strip():
        raise GeodataHotReloadUnsupportedError("geodata.cron is missing or not a string")
    text = cron_expr.strip()
    match = _CRON_EVERY_RE.fullmatch(text)
    if match:
        amount = int(match.group(1))
        seconds = amount * {"s": 1, "m": 60, "h": 3600}[match.group(2)]
        if seconds < 60:
            raise GeodataHotReloadUnsupportedError(
                f"geodata.cron interval must be at least 60 seconds, got {seconds}s"
            )
        return seconds
    match = _CRON_FIELD_RE.fullmatch(text)
    if not match:
        raise GeodataHotReloadUnsupportedError(f"Unsupported geodata.cron expression: {cron_expr!r}")
    minute, hour, dom, month, dow = match.groups()
    if dom != "*" or month != "*" or dow != "*":
        raise GeodataHotReloadUnsupportedError(
            f"Unsupported geodata.cron expression (expected a daily minute/hour schedule): {cron_expr!r}"
        )
    if not re.fullmatch(r"\d{1,2}", minute) or not re.fullmatch(r"\d{1,2}", hour):
        raise GeodataHotReloadUnsupportedError(
            f"Unsupported geodata.cron expression (expected numeric minute and hour): {cron_expr!r}"
        )
    if int(minute) > 59 or int(hour) > 23:
        raise GeodataHotReloadUnsupportedError(f"geodata.cron value out of range: {cron_expr!r}")
    return 86400


def _normalize_manifest(data: dict) -> dict:
    """Validate a v1 or v2 `geodata-manifest.json` and add legacy aggregate fields."""
    if not isinstance(data, dict):
        raise GeodataLegacyError("Node geodata manifest must be a JSON object")
    if data.get("schemaVersion") == 2:
        expected = (
            ("geoip", GEOIP_SOURCE),
            ("geosite", GEOSITE_SOURCE),
        )
        for key, source in expected:
            entry = data.get(key)
            if not isinstance(entry, dict) or entry.get("source") != source:
                raise GeodataLegacyError(
                    f"Node geodata manifest is missing the {key} provider {source}"
                )
            rel = entry.get("release")
            if rel is not None and (not isinstance(rel, str) or not rel.strip()):
                raise GeodataLegacyError(f"Node geodata manifest has invalid {key}.release")
            digest = entry.get("sha256")
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                raise GeodataLegacyError(f"Node geodata manifest has invalid {key}.sha256")
        geoip, geosite = data["geoip"], data["geosite"]
        merged = dict(data)
        merged.update({
            "source": f"{geoip['source']} + {geosite['source']}",
            "release": f"{geoip.get('release') or 'unknown'}/{geosite.get('release') or 'unknown'}",
            "publishedAt": str(data.get("publishedAt") or ""),
            "geositeSha256": geosite["sha256"],
            "geoipSha256": geoip["sha256"],
        })
        return merged
    if data.get("version") == 1 and data.get("source") == LOYALSOLDIER_SOURCE:
        release = data.get("release")
        if not isinstance(release, str) or not release.strip():
            raise GeodataLegacyError("Node geodata manifest has no release tag; run 'node reapply' first")
        for field in ("geositeSha256", "geoipSha256"):
            digest = data.get(field)
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                raise GeodataLegacyError(f"Node geodata manifest has invalid {field}")
        return dict(data)
    raise GeodataLegacyError(
        "Node geodata manifest has an unknown schema; run 'node reapply' first"
    )


def load_managed_manifest(assets_dir: Path) -> dict:
    """Load and validate `$assets_dir/geodata-manifest.json` (v1 or v2)."""
    manifest_path = Path(assets_dir) / "geodata-manifest.json"
    data = _read_regular_json(manifest_path)
    if data is None:
        raise GeodataLegacyError(
            "Node has no registered managed geodata manifest; migrate with 'node reapply' first"
        )
    return _normalize_manifest(data)


def check_hot_reload_ready(assets_dir: Path, live_config: dict) -> tuple[dict, int]:
    """Validate manifest and live `geodata.cron`/log settings for observable reloads."""
    manifest = load_managed_manifest(assets_dir)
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
    """Return `(pid, starttime_ticks)` for the single running `rw-core` process."""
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


def read_local_status(*, assets_dir: Path = DEFAULT_ASSETS_DIR, state_dir: Path = DEFAULT_STATE_DIR) -> dict:
    """Return local geodata manifest, on-disk digests, and journal state without secrets."""
    assets_dir = Path(assets_dir)
    state_dir = Path(state_dir)
    raw_manifest = _read_regular_json(assets_dir / "geodata-manifest.json")
    manifest = _normalize_manifest(raw_manifest) if raw_manifest is not None else None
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
