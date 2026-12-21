#!/usr/bin/env python3
"""Bounded egress IPv4 detection shared by the Panel installer and Node payload.

The Panel records the outbound address it observes for the local node and for
every remote node (`localEgressIp`, `nodes[i].egressIp`). The Cascade probe uses
that address as the expected side egress when no controlled receiver is
configured. A failed lookup is never an error of its own: the callers warn and
leave the field unset, and the probe resolves the side by another source.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import ssl
import sys
import urllib.parse

DEFAULT_IP_ECHO_URLS = (
    "https://1.1.1.1/cdn-cgi/trace",
    "https://api.ipify.org?format=json",
    "https://checkip.amazonaws.com",
    "https://ifconfig.me/ip",
)
CONNECT_TIMEOUT = 3.0
REQUEST_TIMEOUT = 5.0
MAX_BODY_BYTES = 65536
MAX_ECHO_URLS = 16
NODE_RESULT_PREFIX = "GOWAVE_NODE_RESULT "


def parse_echo_urls(raw: str | None) -> list[str]:
    """Split `GOWAVE_IP_ECHO_URLS` into ordered absolute HTTPS URLs."""
    text = str(raw or "").strip()
    if not text:
        return list(DEFAULT_IP_ECHO_URLS)
    urls: list[str] = []
    for part in text.replace(",", " ").split():
        parsed = urllib.parse.urlsplit(part)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError(
                f"GOWAVE_IP_ECHO_URLS entries must be absolute HTTPS URLs: {part!r}"
            )
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError(
                f"GOWAVE_IP_ECHO_URLS entry has an invalid port: {part!r}"
            ) from exc
        if part not in urls:
            urls.append(part)
    if not urls:
        return list(DEFAULT_IP_ECHO_URLS)
    if len(urls) > MAX_ECHO_URLS:
        raise ValueError(f"GOWAVE_IP_ECHO_URLS holds more than {MAX_ECHO_URLS} entries")
    return urls


def resolve_ca_file(env=None) -> str | None:
    """Return the explicit CA file, preferring the probe variable."""
    environ = os.environ if env is None else env
    return (
        (environ.get("GOWAVE_PROBE_CA_FILE") or "").strip()
        or (environ.get("GOWAVE_TLS_CA_FILE") or "").strip()
        or None
    )


def build_ssl_context(ca_file: str | None) -> ssl.SSLContext:
    """Trust the system roots and add the explicit CA file on top of them."""
    context = ssl.create_default_context()
    if ca_file:
        if os.path.islink(ca_file) or not os.path.isfile(ca_file):
            raise OSError(
                f"explicit CA file must be a regular file, not a symlink: {ca_file}"
            )
        context.load_verify_locations(cafile=ca_file)
    return context


def normalize_echo_ipv4(value: str) -> str | None:
    """Canonical IPv4 accepted as an observed egress address, or None."""
    try:
        address = ipaddress.IPv4Address(str(value).strip())
    except ipaddress.AddressValueError:
        return None
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
    ):
        return None
    return str(address)


def parse_echo_body(body: str) -> str | None:
    """Parse one IP-echo answer: JSON `ip`/`source_ip`, `key=value` `ip=`, or bare IPv4."""
    text = (body or "").strip()
    if not text:
        return None
    candidate = None
    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(payload, dict):
            return None
        for key in ("ip", "source_ip"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                candidate = value.strip()
                break
        if candidate is None:
            return None
    elif "=" in text or "\n" in text:
        for line in text.splitlines():
            key, separator, value = line.partition("=")
            if separator and key.strip() == "ip":
                candidate = value.strip()
                break
        if candidate is None:
            if len(text.splitlines()) != 1:
                return None
            candidate = text
    else:
        candidate = text
    return normalize_echo_ipv4(candidate)


def _fetch_https(url: str, context: ssl.SSLContext) -> tuple[int, str]:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        raise ValueError(f"IP echo URL has no host: {url!r}")
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    connection = http.client.HTTPSConnection(
        host, port, timeout=CONNECT_TIMEOUT, context=context
    )
    try:
        connection.connect()
        if connection.sock is not None:
            connection.sock.settimeout(REQUEST_TIMEOUT)
        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": "gowave-auto-nginx-egress/1",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        body = response.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
        return response.status, body
    finally:
        connection.close()


def measure_egress_ipv4(env=None, *, fetcher=None) -> str | None:
    """Return the first valid observed IPv4 from the configured echo services."""
    environ = os.environ if env is None else env
    try:
        urls = parse_echo_urls(environ.get("GOWAVE_IP_ECHO_URLS"))
    except ValueError:
        return None
    try:
        context = build_ssl_context(resolve_ca_file(environ))
    except (OSError, ssl.SSLError):
        return None
    fetch = fetcher or _fetch_https
    for url in urls:
        try:
            status, body = fetch(url, context)
        except Exception:
            continue
        if status != 200:
            continue
        address = parse_echo_body(body)
        if address:
            return address
    return None


def format_node_result(egress_ip: str) -> str:
    """Render the machine-readable result marker printed by the Node payload."""
    payload = json.dumps({"egressIp": egress_ip}, separators=(",", ":"))
    return f"{NODE_RESULT_PREFIX}{payload}"


def parse_node_result(text: str) -> str | None:
    """Extract the last valid `GOWAVE_NODE_RESULT` marker from captured output."""
    result = None
    for line in str(text or "").splitlines():
        line = line.rstrip("\r")
        if not line.startswith(NODE_RESULT_PREFIX):
            continue
        raw = line[len(NODE_RESULT_PREFIX):].strip()
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        value = payload.get("egressIp")
        if isinstance(value, str):
            normalized = normalize_echo_ipv4(value)
            if normalized:
                result = normalized
    return result


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["node-result"]:
        address = measure_egress_ipv4()
        if address:
            print(format_node_result(address))
        return 0
    print("Usage: python3 -m modules.egress node-result", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
