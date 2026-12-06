"""Read managed HTTP logging where the records are emitted.

Every claim this module supports is about a file the installed host wrote:
the managed access and error logs, the fixed refusal and cover records, the
Stream edge log, and the service journal. It therefore runs inside the
disposable host, next to the real NGINX, and prints only counts and boundaries —
never a request line, a path, or the marker it planted.

The probe plants one marker and sends it through the listeners a client and a
scanner actually reach: port 80, the primary HTTPS vhost, the cover, the Vision
fallback when enabled, an intentional refusal, a request line the parser
rejects, a missing static resource, and — when asked — a request whose upstream
is down for the moment it takes to answer. Then it reads what each listener
appended and counts the marker.

A zero count only means something beside a positive control: the refusal record,
the cover audit and the Stream log have to have grown, or the listener never
wrote anything and silence proves nothing.

    python3 /repo/tools/podman_e2e/http_log_probe.py \
        --edge-base https://panel.testbed.internal --ca /fixtures/ca/acme-trust.pem \
        --name panel.testbed.internal --cover reality.testbed.internal
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Sequence, Tuple

WATCHED_FILES = (
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
    "/var/log/nginx/gowave-http-refusal.log",
    "/var/log/nginx/gowave-decoy-access.log",
    "/var/log/nginx/gowave-vision-fallback-access.log",
    "/var/log/nginx/gowave-edge-access.log",
)

#: One read is bounded, because a host that has been up for weeks has logs the
#: probe never asked about. A window larger than this is reported as truncated
#: instead of being half-read.
MAX_WINDOW_BYTES = 2 * 1024 * 1024

REQUEST_TIMEOUT_SECONDS = 10

MARKER_PREFIX = "GWMARK-"

#: The unit whose upstream the fault step takes away for one request.
PANEL_UNIT = "gowave.service"


def wait_for_log_growth(paths: Sequence[str], before: Dict[str, int],
                        timeout: float = 5.0) -> None:
    """Poll until every log that already existed has appended something.

    A sleep cannot prove a record was flushed; an NGINX worker that buffers its
    access log writes it later. The poll is bounded, and the read that follows
    treats a file that never grew as an empty window rather than a pass.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(os.stat(path).st_size > size
               for path, size in before.items() if os.path.exists(path)):
            return
        time.sleep(0.1)


def wait_for_panel(url: str, ca_file: Optional[str], insecure: bool = False,
                   timeout: float = 60.0) -> bool:
    """Poll until the host answers the path again, or the wait runs out.

    The unavailable-upstream step stops the service, so the host has to be
    proven healthy before the probe returns: a case that faults a unit and
    leaves it down would poison every case after it.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if int((_fetch(url, ca_file, insecure=insecure) or {}).get("status") or 0) == 200:
            return True
        time.sleep(0.5)
    return False


def _marker() -> str:
    return MARKER_PREFIX + secrets.token_hex(8)


def _snapshot() -> Dict[str, int]:
    """Sizes of the watched files that exist; a listener without one is absent."""
    sizes: Dict[str, int] = {}
    for name in WATCHED_FILES:
        try:
            sizes[name] = os.stat(name).st_size
        except OSError:
            continue
    return sizes


def _journal_cursor() -> str:
    """The cursor of the newest journal entry, so the delta has a start."""
    try:
        proc = subprocess.run(
            ["journalctl", "-q", "-n", "1", "-o", "json", "--no-pager"],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    try:
        return str(json.loads(proc.stdout.strip().splitlines()[-1]).get("__CURSOR") or "")
    except (ValueError, IndexError):
        return ""


def _journal_delta(cursor: str) -> Tuple[bool, bytes]:
    if not cursor:
        return False, b""
    try:
        proc = subprocess.run(
            ["journalctl", "-q", f"--after-cursor={cursor}", "--no-pager", "-o", "cat"],
            capture_output=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return False, b""
    if proc.returncode != 0:
        return False, b""
    text = proc.stdout or b""
    if len(text) > MAX_WINDOW_BYTES:
        return False, b""
    return True, text


def _window(name: str, before: int) -> Tuple[bool, bytes]:
    """Read what a file appended since ``before``."""
    if before < 0:
        return False, b""
    try:
        with open(name, "rb") as handle:
            handle.seek(before)
            data = handle.read(MAX_WINDOW_BYTES + 1)
    except OSError:
        return False, b""
    if len(data) > MAX_WINDOW_BYTES:
        return False, b""
    return True, data


def _count(data: bytes, needle: str) -> int:
    return data.count(needle.encode())


def _ssl_context(ca_file: Optional[str], insecure: bool = False) -> ssl.SSLContext:
    """The trust this probe verifies the edge against.

    A role that was never handed the fixture CA cannot be verified against it,
    and what this probe asks of that role is what it wrote down, not what it
    presented: with ``insecure`` the handshake completes and the certificate is
    recorded as unverified rather than failing the case.
    """
    if insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def _plain(host: str, port: int, request: bytes) -> int:
    """Send a request line verbatim and return the answer's status, or 0."""
    with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT_SECONDS) as raw:
        raw.sendall(request)
        raw.settimeout(REQUEST_TIMEOUT_SECONDS)
        try:
            head = raw.recv(64)
        except socket.timeout:
            return 0
    match = re.match(rb"HTTP/\d\.\d (\d{3})", head)
    return int(match.group(1)) if match else 0


def _tls(host: str, port: int, name: str, request: bytes, ca_file: Optional[str],
         insecure: bool = False) -> int:
    context = _ssl_context(ca_file, insecure)
    with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT_SECONDS) as raw:
        with context.wrap_socket(raw, server_hostname=name) as tls:
            tls.sendall(request)
            tls.settimeout(REQUEST_TIMEOUT_SECONDS)
            try:
                head = tls.recv(64)
            except socket.timeout:
                return 0
    match = re.match(rb"HTTP/\d\.\d (\d{3})", head)
    return int(match.group(1)) if match else 0


def _fetch(url: str, ca_file: Optional[str], headers: Sequence[Tuple[str, str]] = (),
           insecure: bool = False) -> Dict[str, Any]:
    request = urllib.request.Request(url, headers=dict(headers))
    context = _ssl_context(ca_file, insecure) if url.startswith("https") else None
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS, context=context) as answer:
            return {"status": answer.status, "bytes": len(answer.read(4096))}
    except urllib.error.HTTPError as error:
        return {"status": error.code, "bytes": 0}
    except (urllib.error.URLError, ssl.SSLError, OSError):
        return {"status": 0, "bytes": 0}


def _unavailable_upstream(url: str, ca_file: Optional[str], insecure: bool,
                          unit: str) -> Dict[str, Any]:
    """Stop the upstream unit, read the answer, and bring it back.

    Returns the status the listener produced while the upstream was down and
    whether the host answered again afterwards. Both are asserted by the case:
    a 502 with no marker is the evidence, and a unit that stays down is a
    failure of the probe rather than of the log policy.
    """
    stopped = subprocess.run(["systemctl", "stop", unit], capture_output=True,
                             timeout=60).returncode == 0
    answer: Dict[str, Any] = {"status": 0, "restored": False, "stopped": stopped}
    if not stopped:
        return answer
    try:
        answer["status"] = int((_fetch(url, ca_file, insecure=insecure) or {}).get("status") or 0)
    finally:
        subprocess.run(["systemctl", "start", unit], capture_output=True, timeout=60)
        answer["restored"] = wait_for_panel(url, ca_file, insecure=insecure)
    return answer


def http_log_confidentiality(
    edge_base: str,
    ca_file: Optional[str],
    name: str,
    cover: str = "",
    vision: str = "",
    path: str = "/",
    insecure: bool = False,
    fault_upstream: bool = False,
) -> Dict[str, Any]:
    """Plant one marker on every managed listener and count what was written."""
    marker = _marker()
    before = _snapshot()
    cursor = _journal_cursor()
    facts: Dict[str, Any] = {
        "marker_length": len(marker),
        "tls_verified": not insecure,
        "requests": {},
        "windows": {},
        "counts": {},
        "journal": {},
    }

    facts["requests"]["port_80"] = {
        "status": _plain(
            "127.0.0.1", 80,
            f"GET /{marker} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode(),
        )
    }
    facts["requests"]["primary_https"] = _fetch(
        f"{edge_base}{path}?{marker}=1", ca_file,
        headers=(("User-Agent", marker), ("Cookie", f"probe={marker}")),
        insecure=insecure,
    )
    facts["requests"]["cover"] = (
        {"status": _tls(
            "127.0.0.1", 443, cover,
            f"GET /{marker} HTTP/1.1\r\nHost: {cover}\r\nConnection: close\r\n\r\n".encode(),
            ca_file, insecure,
        )}
        if cover else {"status": None}
    )
    facts["requests"]["missing_resource"] = (
        {"status": _tls(
            "127.0.0.1", 443, cover,
            f"GET /{marker}.missing HTTP/1.1\r\nHost: {cover}\r\nConnection: close\r\n\r\n".encode(),
            ca_file, insecure,
        )}
        if cover else {"status": None}
    )
    facts["requests"]["vision"] = (
        {"status": _tls(
            "127.0.0.1", 443, vision,
            f"GET /{marker} HTTP/1.1\r\nHost: {vision}\r\nConnection: close\r\n\r\n".encode(),
            ca_file, insecure,
        )}
        if vision else {"status": None}
    )
    facts["requests"]["refusal"] = {
        "status": _tls(
            "127.0.0.1", 443, name,
            f"GET /api/sub/x/../{marker} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode(),
            ca_file, insecure,
        )
    }
    facts["requests"]["parser_error"] = {
        "status": _tls(
            "127.0.0.1", 443, name,
            (
                f"GET /{marker} HTTP/1.1\r\nHost: {name}\r\n"
                f"X-Probe: {marker}{'a' * 20000}\r\nConnection: close\r\n\r\n"
            ).encode(),
            ca_file, insecure,
        )
    }
    facts["requests"]["upstream_down"] = (
        _unavailable_upstream(f"{edge_base}{path}", ca_file, insecure, PANEL_UNIT)
        if fault_upstream else {"status": None, "restored": None, "stopped": None}
    )

    wait_for_log_growth(list(before), before)

    for log_path, size in before.items():
        complete, data = _window(log_path, size)
        key = os.path.basename(log_path)
        facts["windows"][key] = {"complete": complete, "bytes": len(data)}
        if complete:
            facts["counts"][key] = {
                "marker": _count(data, marker),
                "refusal": data.count(b"refusal 444"),
                "lines": len(data.splitlines()),
            }
        else:
            facts["counts"][key] = {"marker": -1, "refusal": -1, "lines": -1}

    journal_complete, journal = _journal_delta(cursor)
    facts["journal"] = {
        "complete": journal_complete,
        "bytes": len(journal),
        "marker": _count(journal, marker) if journal_complete else -1,
    }
    return facts


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Count a planted marker in the logs this host wrote")
    parser.add_argument("--edge-base", required=True)
    parser.add_argument("--ca", default="")
    parser.add_argument("--name", required=True, help="primary managed name, used as Host and SNI")
    parser.add_argument("--cover", default="", help="managed cover name, when the deployment has one")
    parser.add_argument("--vision", default="", help="Vision fallback name, when it is enabled")
    parser.add_argument(
        "--path", default="/",
        help="path the primary HTTPS vhost serves the Panel under (PANEL_BASE_PATH)",
    )
    parser.add_argument(
        "--insecure", action="store_true",
        help="complete the handshake without verifying: this role has no fixture CA",
    )
    parser.add_argument(
        "--fault-upstream", action="store_true",
        help="stop the Panel unit for one request to read an unavailable-upstream record",
    )
    args = parser.parse_args(argv)
    facts = http_log_confidentiality(
        args.edge_base, args.ca or None, args.name, cover=args.cover, vision=args.vision,
        path=args.path, insecure=args.insecure, fault_upstream=args.fault_upstream,
    )
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
