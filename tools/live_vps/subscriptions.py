"""Subscription delivery and User-Agent enforcement module.
Fetches and validates Xray JSON and Mihomo YAML subscriptions with zero secret leaks.
"""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import urllib.request
import urllib.error
import ssl
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from modules.api_client import REALITY_DEFAULT_FINGERPRINT

from .panel_api import E2EPanelClient
from .redaction import register_secret

# The pinned Panel answers 403 for a missing and for an explicitly blank
# User-Agent (`internal/subscription/serve.go`, whose own test asserts it), and
# that is the code the container contour requires. A range here would excuse a
# Panel that started answering 400, which is a weaker claim about one product.
SUBSCRIPTION_UA_REFUSAL_STATUS = 403


#: Core endpoints a traffic node delivers by protocol pack. The basic packs 1
#: and 2 carry REALITY, XHTTP and Hysteria2 (three); the compatibility packs 3
#: and 4 add WebSocket and Trojan gRPC (five). Each Vision domain adds one on
#: top of its node.
CORE_ENDPOINTS_BY_PACK = {1: 3, 2: 3, 3: 5, 4: 5}


def expected_proxy_count(
    has_vision: bool = False,
    vision_count: Optional[int] = None,
    node_count: int = 2,
    packs: Optional[Tuple[int, ...]] = None,
) -> int:
    """Return the expected number of core plus independently configured Vision proxies.

    A Panel-only install deploys no traffic plane on the Panel, so its
    subscription carries the Node's endpoints only. ``packs`` names the protocol
    pack of each traffic node (Panel first, then Node); a caller that omits it
    asks for the full compatibility matrix (pack 3), which is the matrix the
    suites were written against before protocol packs were selectable. A base
    pair passes packs 1 and 2 explicitly.
    """
    if type(node_count) is not int or node_count not in (1, 2):
        raise ValueError("node_count must be an integer 1 or 2")
    if vision_count is None:
        vision_count = node_count if has_vision else 0
    if type(vision_count) is not int or vision_count not in (0, 1, 2):
        raise ValueError("vision_count must be an integer from 0 through 2")
    if vision_count > node_count:
        raise ValueError("vision_count cannot exceed node_count")
    if packs is None:
        packs = (3,) * node_count
    packs = tuple(packs)
    if len(packs) != node_count:
        raise ValueError(f"packs names {len(packs)} node(s), node_count is {node_count}")
    if any(pack not in CORE_ENDPOINTS_BY_PACK for pack in packs):
        raise ValueError(f"packs must be protocol packs 1-4, got {packs!r}")
    core = sum(CORE_ENDPOINTS_BY_PACK[pack] for pack in packs)
    return core + vision_count


#: Core endpoints a single traffic node delivers for the default basic pack.
CORE_ENDPOINTS_PER_NODE = CORE_ENDPOINTS_BY_PACK[1]


def config_packs(config: Any) -> Tuple[int, ...]:
    """The protocol pack of each installed traffic node, from a live config.

    The Panel's pack is omitted in Panel-only mode, where the Panel deploys no
    traffic plane and the subscription carries the Node's endpoints only.
    """
    if str(config.INSTALL_MODE) == "panel-only":
        return (int(config.NODE_PROTOCOL_PACK),)
    return (int(config.PANEL_PROTOCOL_PACK), int(config.NODE_PROTOCOL_PACK))


def installed_node_count(install_mode: str) -> int:
    """Number of traffic planes an install mode deploys."""
    if install_mode == "panel-only":
        return 1
    if install_mode == "all-in-one":
        return 2
    raise ValueError(f"Unsupported install mode: {install_mode}")


def get_default_user_short_uuid(panel_client: E2EPanelClient) -> str:
    """Retrieve default-user shortUuid from Panel and register it in redaction filter."""
    user = panel_client.get_user_by_username("default-user")
    short_uuid = user.get("shortUuid") or user.get("shortId") or user.get("uuid")
    if not short_uuid:
        raise ValueError("Failed to retrieve shortUuid for default-user from Panel")
    register_secret(short_uuid)
    return str(short_uuid)


def request_subscription_status(
    panel_domain: str,
    path: str,
    ssl_context: ssl.SSLContext,
    user_agent: Optional[str] = None,
    timeout: int = 10,
) -> int:
    """Send a subscription request with an exactly controlled User-Agent header."""
    connection = http.client.HTTPSConnection(
        panel_domain, context=ssl_context, timeout=timeout
    )
    try:
        connection.putrequest("GET", path, skip_accept_encoding=True)
        if user_agent is not None:
            connection.putheader("User-Agent", user_agent)
        connection.putheader("Connection", "close")
        connection.endheaders()
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def verify_user_agent_policy(
    panel_domain: str,
    short_uuid: str,
    ssl_context: ssl.SSLContext,
) -> Dict[str, Any]:
    """Test User-Agent policy enforcement on subscription endpoint."""
    url = f"https://{panel_domain}/api/sub/{short_uuid}/v2ray-json"

    # Missing and explicitly blank User-Agent are distinct policy cases.
    absent_code = None
    blank_code = None
    absent_error = None
    blank_error = None
    try:
        absent_code = request_subscription_status(
            panel_domain, f"/api/sub/{short_uuid}/v2ray-json",
            ssl_context, user_agent=None, timeout=10,
        )
    except Exception as exc:
        absent_error = f"{type(exc).__name__}: {exc}"
    try:
        blank_code = request_subscription_status(
            panel_domain, f"/api/sub/{short_uuid}/v2ray-json",
            ssl_context, user_agent="", timeout=10,
        )
    except Exception as exc:
        blank_error = f"{type(exc).__name__}: {exc}"

    absent_rejected = absent_code == SUBSCRIPTION_UA_REFUSAL_STATUS
    blank_rejected = blank_code == SUBSCRIPTION_UA_REFUSAL_STATUS

    # 2. Valid Xray User-Agent
    xray_accepted = False
    xray_code = None
    xray_error = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "v2rayNG/1.8.5"})
        with urllib.request.urlopen(req, context=ssl_context, timeout=10) as resp:
            xray_code = resp.status
            xray_accepted = xray_code == 200
    except urllib.error.HTTPError as exc:
        xray_code = exc.code
        xray_error = f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        xray_error = f"{type(exc).__name__}: {exc}"

    # 3. Valid Mihomo User-Agent
    clash_url = f"https://{panel_domain}/api/sub/{short_uuid}/clash"
    mihomo_accepted = False
    mihomo_code = None
    mihomo_error = None
    try:
        req = urllib.request.Request(clash_url, headers={"User-Agent": "clash.meta"})
        with urllib.request.urlopen(req, context=ssl_context, timeout=10) as resp:
            mihomo_code = resp.status
            mihomo_accepted = mihomo_code == 200
    except urllib.error.HTTPError as exc:
        mihomo_code = exc.code
        mihomo_error = f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        mihomo_error = f"{type(exc).__name__}: {exc}"

    # A known policy violation is FAIL even when another probe is inconclusive.
    # Only missing transport/HTTP evidence without a proven violation is INCOMPLETE.
    proven_failure = (
        (absent_code is not None and not absent_rejected)
        or (blank_code is not None and not blank_rejected)
        or (xray_code is not None and not xray_accepted)
        or (mihomo_code is not None and not mihomo_accepted)
    )
    missing_evidence = any(
        code is None for code in (absent_code, blank_code, xray_code, mihomo_code)
    )
    status = "FAIL" if proven_failure else ("INCOMPLETE" if missing_evidence else "PASS")
    return {
        "status": status,
        "absent_rejected": absent_rejected,
        "absent_code": absent_code,
        "absent_error": absent_error,
        "blank_rejected": blank_rejected,
        "blank_code": blank_code,
        "blank_error": blank_error,
        "xray_accepted": xray_accepted,
        "xray_code": xray_code,
        "xray_error": xray_error,
        "mihomo_accepted": mihomo_accepted,
        "mihomo_code": mihomo_code,
        "mihomo_error": mihomo_error,
    }


def fetch_and_validate_xray_subscription(
    panel_domain: str,
    short_uuid: str,
    ssl_context: ssl.SSLContext,
    has_vision: bool = False,
    ca_bundle_path: Optional[Path] = None,
    reality_fingerprint: str = REALITY_DEFAULT_FINGERPRINT,
    vision_count: Optional[int] = None,
    node_count: int = 2,
    packs: Optional[Tuple[int, ...]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Fetch Xray JSON subscription and validate schema, proxy outbounds, and xray run -test."""
    url = f"https://{panel_domain}/api/sub/{short_uuid}/v2ray-json"
    req = urllib.request.Request(url, headers={"User-Agent": "v2rayNG/1.8.5"})

    try:
        with urllib.request.urlopen(req, context=ssl_context, timeout=15) as resp:
            status_code = resp.status
            cache_control = resp.headers.get("Cache-Control", "")
            raw_body = resp.read().decode("utf-8")
    except Exception as e:
        return False, {"error": f"Failed to fetch Xray subscription: {e}"}

    if status_code != 200:
        return False, {"error": f"Unexpected status code: {status_code}"}
    if not serves_no_store(cache_control):
        return False, {"error": f"Expected Cache-Control: no-store, got '{cache_control}'"}

    try:
        sub_json = json.loads(raw_body)
    except Exception as e:
        return False, {"error": f"Malformed Xray subscription JSON: {e}"}

    # Filter proxy-capable outbounds: exclude direct, block, dns, etc.
    # The Panel serves either a single config object or a list of per-profile
    # configs; both shapes must be validated the same way.
    proxy_outbounds = []
    configs_to_validate = []
    wrapped_outbounds = []

    if isinstance(sub_json, list):
        if not sub_json:
            return False, {"error": "Xray subscription JSON root must be an object"}
        profiles = sub_json
    elif isinstance(sub_json, dict):
        profiles = [sub_json]
    else:
        return False, {"error": "Xray subscription JSON root must be an object"}

    for profile_index, profile in enumerate(profiles):
        if not isinstance(profile, dict):
            return False, {"error": f"Xray subscription profile at index {profile_index} must be an object"}
        raw_outbounds = profile.get("outbounds", [])
        if not isinstance(raw_outbounds, list):
            return False, {"error": f"Xray subscription profile at index {profile_index} outbounds must be a list"}
        if isinstance(sub_json, list):
            configs_to_validate.append(profile)
        else:
            wrapped_outbounds = raw_outbounds
        for index, outbound in enumerate(raw_outbounds):
            if not isinstance(outbound, dict):
                return False, {"error": f"Xray outbound at index {index} must be an object"}
            protocol = outbound.get("protocol", "")
            if not isinstance(protocol, str):
                return False, {"error": f"Xray outbound at index {index} has an invalid protocol"}
            if protocol.lower() in ("vless", "trojan", "vmess", "shadowsocks", "hysteria"):
                proxy_outbounds.append(outbound)

    expected_count = expected_proxy_count(has_vision, vision_count, node_count, packs)
    if len(proxy_outbounds) != expected_count:
        return False, {
            "error": f"Expected {expected_count} proxy outbounds, found {len(proxy_outbounds)}",
            "proxy_outbounds": len(proxy_outbounds),
        }

    # REALITY hosts use the configured (default firefox) fingerprint; TLS-over-TCP
    # transports keep firefox; native Hysteria2 uses QUIC/TLS without a uTLS
    # fingerprint.
    for index, outbound in enumerate(proxy_outbounds):
        protocol = (outbound.get("protocol") or "").lower()
        stream_settings = outbound.get("streamSettings", {})
        if not isinstance(stream_settings, dict):
            return False, {"error": f"Xray outbound at index {index} streamSettings must be an object"}
        security = (stream_settings.get("security") or "").lower()
        tls_settings = stream_settings.get("tlsSettings") or stream_settings.get("realitySettings") or {}
        if not isinstance(tls_settings, dict):
            return False, {"error": f"Xray outbound at index {index} TLS settings must be an object"}
        fingerprint = tls_settings.get("fingerprint", "")
        if not isinstance(fingerprint, str):
            return False, {"error": f"Xray outbound at index {index} has an invalid fingerprint"}
        if protocol == "hysteria":
            # GoWave's v2ray-json generator defaults an empty Host fingerprint
            # to "chrome" on tlsSettings even though QUIC does not use uTLS.
            if fingerprint.lower() not in ("", "chrome"):
                return False, {
                    "error": f"Outbound {outbound.get('tag')} has unexpected Hysteria2 fingerprint '{fingerprint}'"
                }
            continue
        expected_fp = reality_fingerprint if security == "reality" else "firefox"
        if fingerprint.lower() != expected_fp.lower():
            return False, {
                "error": f"Outbound {outbound.get('tag')} has fingerprint '{fingerprint}', expected '{expected_fp}'"
            }

    # Validate with real Xray CLI if installed. `xray_cli_ok` no longer starts
    # True: an absent binary left the published field claiming a validation
    # that never ran.
    xray_cli_checked = False
    xray_cli_ok = True
    if subprocess.run(["which", "xray"], capture_output=True).returncode == 0:
        xray_cli_checked = True
        env = os.environ.copy()
        if ca_bundle_path:
            env["SSL_CERT_FILE"] = str(ca_bundle_path)

        if configs_to_validate:
            # Validate each full individual profile JSON returned by the subscription
            for cfg_item in configs_to_validate:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                    json.dump(cfg_item, tf)
                    tmp_config = tf.name
                try:
                    res = subprocess.run(["xray", "run", "-test", "-config", tmp_config], capture_output=True, text=True, env=env)
                    if res.returncode != 0:
                        xray_cli_ok = False
                        break
                finally:
                    if os.path.exists(tmp_config):
                        os.remove(tmp_config)
        else:
            # Wrap into full valid Xray client config
            full_xray_config = {
                "log": {"loglevel": "warning"},
                "inbounds": [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth"}}],
                "outbounds": wrapped_outbounds,
            }
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                json.dump(full_xray_config, tf)
                tmp_config = tf.name

            try:
                res = subprocess.run(["xray", "run", "-test", "-config", tmp_config], capture_output=True, text=True, env=env)
                if res.returncode != 0:
                    xray_cli_ok = False
            finally:
                if os.path.exists(tmp_config):
                    os.remove(tmp_config)

    if xray_cli_checked and not xray_cli_ok:
        return False, {"error": "xray run -test failed on fetched subscription"}

    return True, {
        "status": "PASS",
        "proxy_outbounds_count": len(proxy_outbounds),
        "fingerprint": "firefox",
        "reality_fingerprint": reality_fingerprint,
        "xray_cli_validated": cli_validation(xray_cli_checked, xray_cli_ok)[0],
        "xray_cli_checked": cli_validation(xray_cli_checked, xray_cli_ok)[1],
    }


def fetch_and_validate_mihomo_subscription(
    panel_domain: str,
    short_uuid: str,
    ssl_context: ssl.SSLContext,
    has_vision: bool = False,
    ca_bundle_path: Optional[Path] = None,
    reality_fingerprint: str = REALITY_DEFAULT_FINGERPRINT,
    vision_count: Optional[int] = None,
    node_count: int = 2,
    packs: Optional[Tuple[int, ...]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Fetch Mihomo YAML subscription and validate schema, proxy entries, and mihomo -t."""
    url = f"https://{panel_domain}/api/sub/{short_uuid}/mihomo"
    req = urllib.request.Request(url, headers={"User-Agent": "mihomo"})

    try:
        with urllib.request.urlopen(req, context=ssl_context, timeout=15) as resp:
            status_code = resp.status
            # The same header the Xray fetcher reads: a subscription a proxy can
            # keep is a credential a cache can serve to somebody else.
            cache_control = resp.headers.get("Cache-Control", "")
            raw_body = resp.read().decode("utf-8")
    except Exception as e:
        return False, {"error": f"Failed to fetch Mihomo subscription: {e}"}

    if status_code != 200:
        return False, {"error": f"Unexpected status code: {status_code}"}
    if not serves_no_store(cache_control):
        return False, {"error": f"Expected Cache-Control: no-store, got '{cache_control}'"}

    try:
        sub_yaml = yaml.safe_load(raw_body)
    except Exception as e:
        return False, {"error": f"Malformed Mihomo subscription YAML: {e}"}

    if not isinstance(sub_yaml, dict):
        return False, {"error": "Mihomo subscription YAML root must be a mapping"}

    proxies = sub_yaml.get("proxies", [])
    if not isinstance(proxies, list):
        return False, {"error": "Mihomo subscription proxies must be a list"}
    try:
        expected_count = expected_proxy_count(has_vision, vision_count, node_count, packs)
    except ValueError as exc:
        return False, {"error": str(exc)}
    if len(proxies) != expected_count:
        return False, {
            "error": f"Expected {expected_count} proxies in YAML, found {len(proxies)}",
            "proxies_count": len(proxies),
        }

    # REALITY proxies carry the configured (default firefox) client fingerprint;
    # TLS-over-TCP proxies stay on firefox; native Hysteria2 carries no uTLS
    # fingerprint. Every REALITY proxy must also advertise the hybrid key share.
    for index, proxy in enumerate(proxies):
        if not isinstance(proxy, dict):
            return False, {"error": f"Mihomo proxy at index {index} must be a mapping"}
        proxy_type = str(proxy.get("type") or "").lower()
        reality_opts = proxy.get("reality-opts")
        is_reality = isinstance(reality_opts, dict)
        fingerprint = proxy.get("client-fingerprint") or proxy.get("fingerprint") or ""
        if not isinstance(fingerprint, str):
            return False, {"error": f"Mihomo proxy at index {index} has an invalid client-fingerprint"}
        if proxy_type == "hysteria2":
            if fingerprint.lower() not in ("", "chrome"):
                return False, {
                    "error": f"Proxy {proxy.get('name')} has unexpected Hysteria2 fingerprint '{fingerprint}'"
                }
            continue
        expected_fp = reality_fingerprint if is_reality else "firefox"
        if fingerprint.lower() != expected_fp.lower():
            return False, {
                "error": f"Proxy {proxy.get('name')} has fingerprint '{fingerprint}', expected '{expected_fp}'"
            }
        if is_reality and reality_opts.get("support-x25519mlkem768") is not True:
            return False, {
                "error": f"Proxy {proxy.get('name')} missing reality-opts support-x25519mlkem768",
            }

    # Verify routing rules present
    rules = sub_yaml.get("rules", [])
    if not isinstance(rules, list) or any(not isinstance(rule, str) for rule in rules):
        return False, {"error": "Mihomo subscription rules must be a list of strings"}
    has_geoip_rule = any("GEOIP" in rule for rule in rules) or any("MATCH" in rule for rule in rules)
    if not has_geoip_rule:
        return False, {"error": "Missing mandatory GEOIP or MATCH rule in Mihomo subscription YAML"}

    # Validate with real Mihomo CLI if installed, with the same tri-state: the
    # field says whether the check ran, not just that nothing failed.
    mihomo_cli_checked = False
    mihomo_cli_ok = True
    if subprocess.run(["which", "mihomo"], capture_output=True).returncode == 0:
        mihomo_cli_checked = True
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
            tf.write(raw_body)
            tmp_config = tf.name

        try:
            env = os.environ.copy()
            if ca_bundle_path:
                env["SSL_CERT_FILE"] = str(ca_bundle_path)
            res = subprocess.run(["mihomo", "-t", "-f", tmp_config], capture_output=True, text=True, env=env)
            if res.returncode != 0:
                mihomo_cli_ok = False
        finally:
            if os.path.exists(tmp_config):
                os.remove(tmp_config)

    if mihomo_cli_checked and not mihomo_cli_ok:
        return False, {"error": "mihomo -t failed on fetched subscription"}

    # `mihomo -t` accepts a Hysteria2 entry that points at the wrong UDP port
    # or ALPN and the handshake fails only later, so the run record keeps the
    # endpoint every proxy was rendered with. None of these fields is a secret.
    endpoints = [
        {
            "name": proxy.get("name"),
            "type": proxy.get("type"),
            "server": proxy.get("server"),
            "port": proxy.get("port"),
            "sni": proxy.get("sni"),
            "alpn": proxy.get("alpn"),
        }
        for proxy in proxies
        if isinstance(proxy, dict)
    ]

    return True, {
        "status": "PASS",
        "proxies_count": len(proxies),
        "endpoints": endpoints,
        "fingerprint": "firefox",
        "reality_fingerprint": reality_fingerprint,
        "has_geoip_rule": True,
        "mihomo_cli_validated": cli_validation(mihomo_cli_checked, mihomo_cli_ok)[0],
        "mihomo_cli_checked": cli_validation(mihomo_cli_checked, mihomo_cli_ok)[1],
    }


def serves_no_store(cache_control: str) -> bool:
    """Whether a `Cache-Control` header carries `no-store` as a directive.

    Read as a directive rather than a substring: `no-store` has to be one of the
    comma-separated tokens, so `x-no-store-cache` is not the promise it looks
    like. Both subscription representations are held to it.
    """
    return "no-store" in {
        directive.strip().lower() for directive in (cache_control or "").split(",")
    }


def cli_validation(checked: bool, ok: bool) -> "Tuple[bool, bool]":
    """``(validated, checked)`` for a client-CLI check.

    A check that never ran is not a pass: the published field said ``true`` when
    no `xray` or `mihomo` binary was installed, so the report claimed a
    validation that never happened.
    """
    return (checked and ok, checked)
