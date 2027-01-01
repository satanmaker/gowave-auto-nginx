#!/usr/bin/env python3
"""HTTP/HTTPS echo and egress fixture for the Podman product E2E.

Every response carries a unique request id, the observed source address, and a
digest of the received payload, so a case can prove which path the traffic took
and that the bytes arrived unmodified. Fault switches (status, latency, abrupt
close, custom body) are read from a control file on each request, which lets a
case inject a failure without restarting the fixture.

    python3 tests/fixtures/echo_server.py --http-port 18080 --https-port 18443 \
        --cert /fixtures/tls/echo.crt --key /fixtures/tls/echo.key
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, Optional, Sequence
from urllib.parse import parse_qs, urlparse

DEFAULT_CONTROL: Dict[str, Any] = {
    "status": 0,
    "delay_ms": 0,
    "close": False,
    "body": None,
}

RECENT: Deque[Dict[str, Any]] = deque(maxlen=1000)
RECENT_LOCK = threading.Lock()
RECENT_UDP: Deque[Dict[str, Any]] = deque(maxlen=1000)
UDP_LOCK = threading.Lock()
CONTROL_PATH: Optional[Path] = None
LOG_PATH: Optional[Path] = None
# The product's own egress identities. A payload is accepted only from one of
# these, so a delivery is never evidence of a client that reached the fixture
# without traversing a node. Reads of the record stay open to any source: the
# harness has to be able to ask the endpoint what it did *not* receive, and that
# vantage is deliberately outside the node-egress network.
ALLOWED_SOURCES: frozenset[str] = frozenset()


def source_allowed(source_ip: str) -> bool:
    return not ALLOWED_SOURCES or source_ip in ALLOWED_SOURCES


STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_SUCCESS = 0x0101
STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020


def stun_binding_response(data: bytes, source: tuple) -> Optional[bytes]:
    """Answer an RFC 5389 Binding Request with XOR-MAPPED-ADDRESS of the sender."""
    if len(data) < 20 or struct.unpack("!H", data[:2])[0] != STUN_BINDING_REQUEST:
        return None
    if struct.unpack("!I", data[4:8])[0] != STUN_MAGIC_COOKIE:
        return None
    txid = data[8:20]
    try:
        ip_int = struct.unpack("!I", socket.inet_aton(source[0]))[0]
    except OSError:
        return None
    xip = ip_int ^ STUN_MAGIC_COOKIE
    xport = int(source[1]) ^ (STUN_MAGIC_COOKIE >> 16)
    attribute = struct.pack("!HHBBHI", STUN_ATTR_XOR_MAPPED_ADDRESS, 8, 0, 0x01, xport, xip)
    header = struct.pack("!HHI", STUN_BINDING_SUCCESS, len(attribute), STUN_MAGIC_COOKIE)
    return header + txid + attribute


def load_control(path: Optional[Path]) -> Dict[str, Any]:
    if path is None:
        return dict(DEFAULT_CONTROL)
    try:
        raw = json.loads(path.read_text(encoding="utf-8") or "{}")
    except (FileNotFoundError, json.JSONDecodeError):
        return dict(DEFAULT_CONTROL)
    return {**DEFAULT_CONTROL, **raw}


def log_event(event: Dict[str, Any]) -> None:
    with RECENT_LOCK:
        RECENT.append(event)
    if LOG_PATH is None:
        return
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def log_udp_event(event: Dict[str, Any]) -> None:
    with UDP_LOCK:
        RECENT_UDP.append(event)
    if LOG_PATH is None:
        return
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


class EchoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return  # fixture diagnostics go through the JSONL log, not stderr

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if payload.get("request_id"):
            self.send_header("X-Request-Id", str(payload["request_id"]))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, method: str) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"ok": True})
            return
        if parsed.path == "/diagnostics":
            with RECENT_LOCK:
                recent = list(RECENT)
            with UDP_LOCK:
                recent_udp = list(RECENT_UDP)
            self._send_json(200, {
                "ok": True,
                "requests": [event for event in recent if not event.get("denied")],
                "denied": [event for event in recent if event.get("denied")],
                "stun_requests": [event for event in recent_udp if event.get("protocol") == "stun"],
                "udp_requests": [
                    event for event in recent_udp
                    if not event.get("denied") and event.get("protocol") != "stun"
                ],
                "udp_denied": [
                    event for event in recent_udp
                    if event.get("denied") and event.get("protocol") != "stun"
                ],
                "allowed_sources": sorted(ALLOWED_SOURCES),
                "control": load_control(CONTROL_PATH),
            })
            return

        source_ip = self.client_address[0]
        if not source_allowed(source_ip):
            request_id = self.headers.get("X-Request-Id") or uuid.uuid4().hex
            log_event({
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "request_id": request_id,
                "method": method,
                "path": parsed.path,
                "source_ip": source_ip,
                "source_port": self.client_address[1],
                "denied": True,
                "reason": "source-not-allowed",
            })
            self._send_json(403, {
                "error": "source-not-allowed",
                "request_id": request_id,
                "source_ip": source_ip,
                "allowed_sources": sorted(ALLOWED_SOURCES),
            })
            return

        control = load_control(CONTROL_PATH)
        if control.get("delay_ms"):
            time.sleep(min(int(control["delay_ms"]), 10000) / 1000.0)
        if control.get("close"):
            log_event({
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "request_id": self.headers.get("X-Request-Id") or "",
                "path": self.path,
                "fault": "close",
                "source_ip": self.client_address[0],
            })
            self.close_connection = True
            try:
                self.connection.close()
            except OSError:
                pass
            return

        body = self._read_body()
        request_id = self.headers.get("X-Request-Id") or uuid.uuid4().hex
        digest = hashlib.sha256(body).hexdigest()
        expected = self.headers.get("X-Expect-SHA256") or (parse_qs(parsed.query).get("expect") or [""])[0]
        tls_info = None
        if isinstance(self.connection, ssl.SSLSocket):
            tls_info = {
                "sni": getattr(self.connection, "gowave_sni", None),
                "version": self.connection.version(),
                "cipher": (self.connection.cipher() or ("",))[0],
            }

        event = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "request_id": request_id,
            "method": method,
            "path": parsed.path,
            "query": parsed.query,
            "source_ip": self.client_address[0],
            "source_port": self.client_address[1],
            "body_sha256": digest,
            "body_length": len(body),
            "expect_sha256": expected,
            "tls": tls_info,
        }
        echo_size = self.headers.get('X-Echo-Bytes')
        if echo_size is not None:
            if echo_size not in ('524288', '2097152', '16777216') or int(echo_size) != len(body):
                self._send_json(400, {'error': 'invalid-echo-size'})
                return
            response_body = (digest * ((len(body) + 63) // 64))[:len(body)]
            event['echo_length'] = len(response_body)
            event['echo_sha256'] = hashlib.sha256(response_body.encode('ascii')).hexdigest()
        log_event(event)

        if expected and expected != digest:
            self._send_json(409, {
                "request_id": request_id,
                "match": False,
                "expected_sha256": expected,
                "actual_sha256": digest,
                "body_length": len(body),
                "source_ip": self.client_address[0],
            })
            return

        status = int(control.get("status") or 200)
        payload: Dict[str, Any] = {
            **event,
            "match": True if expected else None,
            "headers": {key.lower(): value for key, value in self.headers.items()},
        }
        if echo_size is not None:
            payload['echo'] = response_body
        elif control.get("body") is not None:
            payload["echo"] = control["body"]
        echo_bytes = int(control.get("echo_bytes") or 0)
        if echo_bytes > 0:
            repeat = str(control.get("echo_repeat") or "G")[:128] or "G"
            echo_value = (repeat * ((echo_bytes + len(repeat) - 1) // len(repeat)))[:echo_bytes]
            payload["echo"] = echo_value
            payload["echo_length"] = len(echo_value.encode("utf-8"))
            payload["echo_sha256"] = hashlib.sha256(echo_value.encode("utf-8")).hexdigest()
        self._send_json(status, payload)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")


class DualStackServer:
    """HTTP server plus optional TLS and UDP echo listeners sharing the same allowlist."""

    def __init__(
        self,
        host: str,
        http_port: int,
        https_port: int,
        cert: Optional[Path],
        key: Optional[Path],
        udp_port: int = 0,
        probe_udp_port: int = 0,
    ) -> None:
        self.http = ThreadingHTTPServer((host, http_port), EchoHandler)
        self.https: Optional[ThreadingHTTPServer] = None
        self.udp_socks: list[socket.socket] = []
        self._udp_stop = threading.Event()
        if https_port and cert and key and cert.exists() and key.exists():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=str(cert), keyfile=str(key))

            def remember_sni(ssl_socket, server_name, _context):
                # The callback runs in the accepting thread and the request is
                # served in a handler thread, so a thread-local here was never visible to
                # the handler: every HTTPS report said `"sni": null`. The name is
                # put on the connection the handler receives.
                ssl_socket.gowave_sni = server_name
                return None

            context.set_servername_callback(remember_sni)
            self.https = ThreadingHTTPServer((host, https_port), EchoHandler)
            self.https.socket = context.wrap_socket(self.https.socket, server_side=True)
        for port in (udp_port, probe_udp_port):
            if port and port > 0:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(0.25)
                sock.bind((host, port))
                self.udp_socks.append(sock)

    def _serve_udp(self, sock: socket.socket) -> None:
        _, udp_port = sock.getsockname()
        while not self._udp_stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            source_ip, source_port = addr[0], addr[1]
            digest = hashlib.sha256(data).hexdigest()
            stun_reply = stun_binding_response(data, addr)
            if stun_reply is not None:
                # A STUN answer only identifies the endpoint as infrastructure
                # and reports the sender's mapped address, so it stays open to
                # every source: the direct reachability check comes from the
                # Panel host, which is not a node egress identity.
                log_udp_event({
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "protocol": "stun",
                    "port": udp_port,
                    "source_ip": source_ip,
                    "source_port": source_port,
                    "payload_sha256": digest,
                    "payload_length": len(data),
                    "denied": False,
                })
                try:
                    sock.sendto(stun_reply, addr)
                except OSError:
                    pass
                continue
            text = data.decode("utf-8", errors="replace")[:512]
            if not source_allowed(source_ip):
                log_udp_event({
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "protocol": "udp",
                    "port": udp_port,
                    "source_ip": source_ip,
                    "source_port": source_port,
                    "payload_sha256": digest,
                    "payload_length": len(data),
                    "denied": True,
                    "reason": "source-not-allowed",
                })
                continue
            event = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "protocol": "udp",
                "port": udp_port,
                "source_ip": source_ip,
                "source_port": source_port,
                "payload_text": text,
                "payload_sha256": digest,
                "payload_length": len(data),
                "denied": False,
            }
            log_udp_event(event)
            reply = json.dumps({
                "ok": True,
                "source_ip": source_ip,
                "marker": text,
                "sha256": digest,
            }, sort_keys=True).encode("utf-8")
            try:
                sock.sendto(reply, addr)
            except OSError:
                pass

    def start(self) -> None:
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        if self.https is not None:
            threading.Thread(target=self.https.serve_forever, daemon=True).start()
        for sock in self.udp_socks:
            threading.Thread(target=self._serve_udp, args=(sock,), daemon=True).start()

    def close(self) -> None:
        self._udp_stop.set()
        for sock in self.udp_socks:
            try:
                sock.close()
            except OSError:
                pass
        self.http.shutdown()
        self.http.server_close()
        if self.https is not None:
            self.https.shutdown()
            self.https.server_close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    global CONTROL_PATH, LOG_PATH, ALLOWED_SOURCES
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="0.0.0.0")
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--https-port", type=int, default=0)
    parser.add_argument("--udp-port", type=int, default=0)
    parser.add_argument("--probe-udp-port", type=int, default=0)
    parser.add_argument("--control", type=Path, default=Path("/fixtures/echo-control.json"))
    parser.add_argument("--log", type=Path, default=Path("/fixtures/echo-requests.jsonl"))
    parser.add_argument("--cert", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument(
        "--allow-source", action="append", default=[], metavar="ADDRESS",
        help="accept payloads only from this source address; repeat for each node identity",
    )
    args = parser.parse_args(argv)

    CONTROL_PATH = args.control
    LOG_PATH = args.log
    ALLOWED_SOURCES = frozenset(args.allow_source)
    args.log.parent.mkdir(parents=True, exist_ok=True)

    server = DualStackServer(
        args.listen,
        args.http_port,
        args.https_port,
        args.cert,
        args.key,
        udp_port=args.udp_port,
        probe_udp_port=args.probe_udp_port,
    )
    server.start()
    print(
        f"echo-fixture http={args.listen}:{args.http_port} "
        f"https={args.listen}:{args.https_port} udp={args.listen}:{args.udp_port} "
        f"probe-udp={args.listen}:{args.probe_udp_port} "
        f"control={args.control} allowed={','.join(sorted(ALLOWED_SOURCES)) or '*'}",
        flush=True,
    )

    stop = threading.Event()

    def shutdown(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    while not stop.is_set():
        time.sleep(0.2)
    server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
