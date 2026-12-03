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

import base64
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

#: The matrix legiz actually publishes. The Xray family is never in it: the
#: legiz Xray file is a whole client config whose outbounds carry their own tags,
#: while `GET /api/sub/<shortUuid>/v2ray-json` is rendered from the Panel's own
#: profile blocks. Replacing that row made the endpoint answer zero bytes, and
#: merging the bundle's routing would point its rules at tags the rendered
#: configs do not have, so Xray keeps the Panel's template.
PRESETS: Dict[str, Dict[str, str]] = {
    "none": {},
    "full-tunnel": {"mihomo": "mihomo-simple-without-ru.yaml"},
    "split-ru": {
        "mihomo": "mihomo-ru-bundle.yaml",
        "singbox": "singbox-ru-bundle.json",
        "stash": "stash-ru-bundle.yaml",
    },
    "split-ru-strict-ads": {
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
    "split-ru": {
        "xray-json": "unchanged — /v2ray-json is rendered from the Panel's own profiles",
        "mihomo": "RU split bundle",
        "singbox": "RU split bundle",
        "stash": "RU split bundle",
    },
    "split-ru-strict-ads": {
        "xray-json": "unchanged — /v2ray-json is rendered from the Panel's own profiles",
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


def _json_text(value: Any) -> str:
    """A row's JSON field as text, whichever shape the Panel returned it in.

    `GET /api/subscription-templates` answers `templateJson` as an object for a
    row that carries one, and as an empty string for a row that does not, so a
    caller that assumes text crashes on the object.
    """
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    return str(value or "")


def _before_image(row: Dict[str, Any]) -> Dict[str, str]:
    """What a template row carried, in the shape the PATCH that restores it needs."""
    return {
        "templateType": str(row.get("templateType") or ""),
        "templateJson": _json_text(row.get("templateJson")),
        "encodedTemplateYaml": str(row.get("encodedTemplateYaml") or ""),
    }


def _already_carries(row: Dict[str, Any], record: Dict[str, Any]) -> bool:
    """Whether the row already holds exactly what the preset would write."""
    if record["family"] in ("xray-json", "singbox"):
        current = row.get("templateJson")
        try:
            parsed_current = (current if isinstance(current, (dict, list))
                              else json.loads(current or "{}"))
            return parsed_current == json.loads(record["body"].decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False
    current = (row.get("encodedTemplateYaml") or "").strip()
    try:
        return base64.b64decode(current, validate=False) == record["body"]
    except (ValueError, TypeError):
        return False


def default_rows(templates: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """The `Default` row of each type, keyed by the Panel's template type."""
    rows: Dict[str, Dict[str, Any]] = {}
    for row in templates or []:
        if str(row.get("name") or "") != DEFAULT_TEMPLATE_NAME:
            continue
        template_type = str(row.get("templateType") or "")
        if template_type and template_type not in rows:
            rows[template_type] = row
    return rows


def apply_preset(client: Any, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Replace the `Default` row of every covered family, all or nothing.

    Every row the preset will touch is read and its before-image recorded before
    the first PATCH; a PATCH that fails restores the rows already written and
    re-raises, so a mid-apply failure leaves all four rows as they were. A row
    that already carries the desired content is skipped, which makes a repeated
    install a no-op. A missing `Default` row fails closed: writing a second row
    would never be selected by a subscription.
    """
    if not records:
        return []
    rows = default_rows(client.get_subscription_templates())
    missing = [record["template_type"] for record in records
               if record["template_type"] not in rows]
    if missing:
        raise PresetError(
            "the Panel has no Default subscription template for: " + ", ".join(sorted(missing)))
    planned: List[Dict[str, Any]] = []
    for record in records:
        row = rows[record["template_type"]]
        if _already_carries(row, record):
            continue
        planned.append({
            "family": record["family"],
            "template_type": record["template_type"],
            "uuid": str(row.get("uuid") or ""),
            "sha256": record["sha256"],
            "before": _before_image(row),
            "record": record,
        })
    if not planned:
        return []
    applied: List[Dict[str, Any]] = []
    try:
        for entry in planned:
            record = entry["record"]
            if record["family"] in ("xray-json", "singbox"):
                client.update_subscription_template(
                    entry["uuid"], entry["template_type"],
                    template_json=record["body"].decode("utf-8"),
                    before=entry["before"],
                )
            else:
                client.update_subscription_template(
                    entry["uuid"], entry["template_type"],
                    template_yaml=record["body"],
                    before=entry["before"],
                )
            applied.append(entry)
    except Exception:
        restore_templates(client, applied)
        raise
    return [{"family": entry["family"], "template_type": entry["template_type"],
             "uuid": entry["uuid"], "sha256": entry["sha256"],
             "url": entry["record"]["url"], "file": entry["record"]["file"]}
            for entry in applied]


def restore_templates(client: Any, entries: List[Dict[str, Any]]) -> None:
    """Put back the rows an interrupted apply had already written."""
    for entry in reversed(entries):
        client.request("PATCH", "/api/subscription-templates",
                       {"uuid": entry["uuid"], **entry["before"]})


def state_records(choice: str, applied: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The two keys a completed preset writes into state and the install evidence.

    The digest is of the bytes this install applied, not a digest it compared
    against: the upstream rules grow daily and the operator rejected pinning. A
    secret never appears here — a template body is public client configuration.
    """
    if choice not in PRESETS:
        raise PresetError(f"unknown routing preset {choice!r}")
    return {
        "routingPreset": choice,
        "routingTemplates": [
            {
                "family": entry["family"],
                "templateType": entry["template_type"],
                "file": entry.get("file", ""),
                "url": entry.get("url", ""),
                "sha256": entry["sha256"],
            }
            for entry in applied
        ],
    }


def record_in_state(state: Dict[str, Any], choice: str,
                    applied: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Write the preset records into a state document and return it."""
    if not isinstance(state, dict):
        raise PresetError("the deployment state is not an object")
    state.update(state_records(choice, applied))
    return state


def recorded_choice(state: Dict[str, Any]) -> str:
    """The preset an earlier install recorded, or `none` when it recorded nothing."""
    choice = str((state or {}).get("routingPreset") or "none")
    return choice if choice in PRESETS else "none"
