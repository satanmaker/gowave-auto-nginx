#!/usr/bin/env python3
"""Client routing presets: the legiz-ru templates, fetched at install time.

The Panel seeds one generic `Default` subscription template per client type, so
every user receives the same routing regardless of where the deployment exits.
This module fetches the curated legiz-ru templates from the upstream `main`
branch, checks that each body carries the contract its family needs, and returns
the bytes to apply together with the digest of exactly what was fetched.

Nothing here pins a digest: the upstream rules grow daily and the operator
rejected pinning, so a mismatch is not an error — the applied digest is recorded
instead. That is why `fetch_verified_artifact` in `modules/artifact.sh` is not
the primitive used here: its contract treats a mismatch as terminal.

The upstream declares no license, so the templates are never vendored: they are
fetched on the operator's request at install time and never redistributed.
"""
from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Tuple

SOURCE_ROOT = (
    "https://raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/"
)

#: The family names the Panel addresses by template type.
FAMILIES: Tuple[str, ...] = ("xray-json", "mihomo", "singbox", "stash")

#: The Panel's template type for each family, as `PATCH /api/subscription-templates`
#: spells it.
TEMPLATE_TYPES: Dict[str, str] = {
    "xray-json": "XRAY_JSON",
    "mihomo": "MIHOMO",
    "singbox": "SINGBOX",
    "stash": "STASH",
}

#: The row every subscription reads unless an external squad overrides it.
DEFAULT_TEMPLATE_NAME = "Default"

#: The matrix legiz actually publishes. Xray keeps the self-contained split
#: preset in every choice that touches it: the other Xray files name
#: `geosite:`/`geoip:` and need geodata the installer cannot place on a client.
PRESETS: Dict[str, Dict[str, str]] = {
    "none": {},
    "full-tunnel": {"mihomo": "mihomo-simple-without-ru.yaml"},
    "split-ru": {
        "xray-json": "xray-json-ru-bundle.json",
        "mihomo": "mihomo-ru-bundle.yaml",
        "singbox": "singbox-ru-bundle.json",
        "stash": "stash-ru-bundle.yaml",
    },
    "split-ru-strict-ads": {
        "xray-json": "xray-json-ru-bundle.json",
        "mihomo": "mihomo-ru-bundle.yaml",
        "singbox": "singbox-ru-bundle-oisd-big.json",
        "stash": "stash-ru-bundle.yaml",
    },
}

#: The choices the wizard offers, in the order it numbers them.
CHOICES: Tuple[str, ...] = ("none", "full-tunnel", "split-ru", "split-ru-strict-ads")

#: What each choice does per family, for the plan and the completion summary.
EFFECT: Dict[str, Dict[str, str]] = {
    "none": {family: "unchanged" for family in FAMILIES},
    "full-tunnel": {
        "xray-json": "unchanged",
        "mihomo": "full tunnel — no RU split",
        "singbox": "unchanged",
        "stash": "unchanged",
    },
    "split-ru": {family: "RU split bundle" for family in FAMILIES},
    "split-ru-strict-ads": {
        "xray-json": "RU split bundle",
        "mihomo": "RU split bundle",
        "singbox": "RU split bundle with strict ad blocking",
        "stash": "RU split bundle with strict ad blocking",
    },
}


class PresetError(RuntimeError):
    """A preset that cannot be fetched, parsed or applied."""


def files_for(choice: str) -> Dict[str, str]:
    """The file each family receives under `choice`, empty for `none`."""
    if choice not in PRESETS:
        raise PresetError(f"unknown routing preset {choice!r}; expected one of {', '.join(CHOICES)}")
    return dict(PRESETS[choice])


def effect_for(choice: str) -> Dict[str, str]:
    return dict(EFFECT[choice])


def url_for(filename: str) -> str:
    return SOURCE_ROOT + filename


def fetch(filename: str, timeout: float = 60.0) -> bytes:
    """The bytes of one template, fetched from upstream `main`."""
    url = url_for(filename)
    request = urllib.request.Request(url, headers={"User-Agent": "gowave-auto-nginx"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            status = getattr(answer, "status", 200)
            body = answer.read()
    except urllib.error.URLError as error:
        raise PresetError(f"{url}: {error}") from error
    if status != 200:
        raise PresetError(f"{url}: HTTP {status}")
    if not body.strip():
        raise PresetError(f"{url}: the body is empty")
    return body


def digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _as_json(body: bytes, filename: str) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PresetError(f"{filename}: not JSON: {error}") from error


def _yaml_text(body: bytes, filename: str) -> str:
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PresetError(f"{filename}: not UTF-8: {error}") from error


def check_xray_json(body: bytes, filename: str) -> None:
    document = _as_json(body, filename)
    if not isinstance(document, dict):
        raise PresetError(f"{filename}: the Xray template is not one config object")
    outbounds = document.get("outbounds")
    if not isinstance(outbounds, list) or not outbounds:
        raise PresetError(f"{filename}: no outbounds")
    text = json.dumps(document)
    if "geosite:" in text or "geoip:" in text:
        raise PresetError(f"{filename}: names geosite:/geoip:, which needs geodata the installer cannot supply")
    if '"proxy"' not in text:
        raise PresetError(f"{filename}: no outbound tagged proxy, so the routing rules point at nothing")


def check_singbox(body: bytes, filename: str) -> None:
    document = _as_json(body, filename)
    if not isinstance(document, dict):
        raise PresetError(f"{filename}: the sing-box template is not one config object")
    if not document.get("outbounds"):
        raise PresetError(f"{filename}: no outbounds")
    if not isinstance(document.get("route"), dict) or not (document.get("route") or {}).get("rules"):
        raise PresetError(f"{filename}: no route rules")
    tags = {
        outbound.get("tag")
        for outbound in document.get("outbounds") or []
        if isinstance(outbound, dict)
    }
    selectors = {"selector", "urltest"}
    if not any(
        isinstance(outbound, dict) and outbound.get("type") in selectors
        for outbound in document.get("outbounds") or []
    ):
        raise PresetError(f"{filename}: no selector or urltest outbound")
    if not tags:
        raise PresetError(f"{filename}: outbounds carry no tag")


def check_yaml_family(body: bytes, filename: str) -> None:
    text = _yaml_text(body, filename)
    if "proxies:" not in text:
        raise PresetError(f"{filename}: no proxies:")
    if "proxy-groups:" not in text:
        raise PresetError(f"{filename}: no proxy-groups:")


CHECKERS = {
    "xray-json": check_xray_json,
    "singbox": check_singbox,
    "mihomo": check_yaml_family,
    "stash": check_yaml_family,
}


def prepare(choice: str, timeout: float = 60.0) -> List[Dict[str, Any]]:
    """Fetch and validate every file `choice` applies, before any PATCH.

    Each record carries the family, the Panel template type, the file, the
    source URL, the SHA-256 of the bytes and the bytes themselves. Nothing is
    written to the Panel here: a body that fails its contract raises before the
    first request, so a malformed upstream leaves the deployment untouched.
    """
    records: List[Dict[str, Any]] = []
    for family, filename in files_for(choice).items():
        body = fetch(filename, timeout=timeout)
        CHECKERS[family](body, filename)
        records.append({
            "family": family,
            "template_type": TEMPLATE_TYPES[family],
            "file": filename,
            "url": url_for(filename),
            "sha256": digest(body),
            "body": body,
        })
    return records
