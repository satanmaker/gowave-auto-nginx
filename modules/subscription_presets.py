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
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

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

#: The matrix legiz actually publishes, narrowed to the families the Panel can
#: render a preset into. Mihomo and Stash are YAML documents the Panel fills at
#: `proxies:`; Xray JSON and sing-box are whole client configurations and are
#: written through `template_json` instead of being injected into a rendered
#: body. The split preset replaces all four rows — `Clash` keeps its template —
#: which `test_subscription_template_apply` pins.
PRESETS: Dict[str, Dict[str, str]] = {
    "none": {},
    "full-tunnel": {"mihomo": "mihomo-simple-without-ru.yaml"},
    "split-ru": {
        "xray-json": "xray-json-ru-bundle.json",
        "mihomo": "mihomo-ru-bundle.yaml",
        "singbox": "singbox-ru-bundle.json",
        "stash": "stash-ru-bundle.yaml",
    },
}

#: The sing-box release the emitted rule sets are written for. Remote `.srs`
#: rule sets and the `clash_mode` route rules are what make 1.14.6 the floor;
#: the data-plane probe loads the served body with that pin, so the number here
#: is a consumer, not a label.
SINGBOX_MIN_VERSION = "1.14.6"

#: The choices the wizard offers, in the order it numbers them.
CHOICES: Tuple[str, ...] = ("none", "full-tunnel", "split-ru")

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
        "xray-json": "RU split bundle",
        "mihomo": "RU split bundle",
        "singbox": "RU split bundle",
        "stash": "RU split bundle",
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


#: How many times one file is fetched before the install gives up on it. A
#: single TLS reset inside a container aborted a whole install once, and the
#: fetch is idempotent, so two retries cost nothing when the network is healthy.
FETCH_ATTEMPTS = 8
RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


def fetch(filename: str, timeout: float = 60.0, attempts: int = FETCH_ATTEMPTS) -> bytes:
    """The bytes of one template, fetched from upstream `main`.

    A transport error is retried with a short backoff, because a container's
    first TLS handshake to a CDN can be reset while the same request succeeds a
    moment later. Transient HTTP statuses (rate limiting and upstream capacity)
    use the same bounded retry; other HTTP statuses fail immediately because a
    missing file stays missing.
    """
    url = url_for(filename)
    request = urllib.request.Request(url, headers={"User-Agent": "gowave-auto-nginx"})
    last_error: Optional[BaseException] = None
    for attempt in range(1, max(1, attempts) + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as answer:
                status = getattr(answer, "status", 200)
                body = answer.read()
            break
        except urllib.error.HTTPError as error:
            last_error = error
            if error.code not in RETRYABLE_HTTP_STATUSES or attempt == attempts:
                raise PresetError(f"{url}: HTTP {error.code}") from error
            time.sleep(min(2 ** attempt, 16))
        except (urllib.error.URLError, OSError) as error:
            last_error = error
            if attempt == attempts:
                raise PresetError(f"{url}: {error}") from error
            time.sleep(min(2 * attempt, 5))
    else:  # pragma: no cover - the loop either breaks or raises
        raise PresetError(f"{url}: {last_error}")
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


#: Top-level keys an upstream bundle may set that belong to the client's runtime,
#: not to routing. `mode: rule` made a client keep rule mode after the probe asked
#: for global, `tun:` needs a device the client image does not carry, and
#: `profile:` stores selection state on disk — none of them is routing, so a
#: preset drops them and keeps `dns`, `sniffer`, `proxies`, `proxy-groups`,
#: `rule-providers` and `rules`.
RUNTIME_KEYS = ("mode", "profile", "tun", "external-controller", "secret")

#: The two YAML families, whose documents are line-oriented and carry no JSON.
YAML_FAMILIES = ("mihomo", "stash")


def strip_runtime_controls(text: str) -> str:
    """Drop the runtime keys from a YAML document, keeping its routing.

    The scan only looks at column zero, so an indented key of the same name
    inside another block is left alone, and a blank line inside a dropped block
    stays dropped until the next top-level key.
    """
    kept: List[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        at_top = line[:1] not in (" ", "\t")
        stripped = line.strip()
        if at_top and stripped and not stripped.startswith("#"):
            skipping = stripped.split(":", 1)[0] in RUNTIME_KEYS
        if not skipping:
            kept.append(line)
    return "".join(kept)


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
    # The Panel injects the per-profile `proxy` outbound when it renders the
    # subscription, so the template carries the route target rather than the
    # outbound. A template whose rules never name `proxy` would send every
    # request to `direct` and silently disable the tunnel.
    routing = document.get("routing")
    rules = (routing or {}).get("rules") if isinstance(routing, dict) else None
    if not isinstance(rules, list) or not rules:
        raise PresetError(f"{filename}: no routing rules")
    if not any(isinstance(rule, dict) and rule.get("outboundTag") == "proxy"
               for rule in rules):
        raise PresetError(f"{filename}: no routing rule targets the injected proxy outbound")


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
    for rule in (document.get("route") or {}).get("rules") or []:
        target = rule.get("outbound") if isinstance(rule, dict) else None
        if target and target not in tags:
            raise PresetError(
                f"{filename}: route rule targets {target!r}, which no outbound defines")
    for rule_set in (document.get("route") or {}).get("rule_set") or []:
        if isinstance(rule_set, dict) and rule_set.get("type") == "remote" \
                and not rule_set.get("url"):
            raise PresetError(f"{filename}: a remote rule_set carries no url")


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
        if family in YAML_FAMILIES:
            # The applied bytes, not the fetched ones: a client's runtime keys are
            # the client's, and the digest has to describe what the Panel stores.
            body = strip_runtime_controls(_yaml_text(body, filename)).encode("utf-8")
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
                # `templateJson` is a JSON document, not a string field: the
                # Panel parses it into its template map and drops a quoted
                # string, which turns every subscription of that family empty.
                client.update_subscription_template(
                    entry["uuid"], entry["template_type"],
                    template_json=json.loads(record["body"].decode("utf-8")),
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
    """Put back the rows an interrupted apply had already written.

    The stored before-image keeps JSON as text so it can be journaled, but the
    restoring PATCH has to send it as the document itself for the same reason
    the forward patch does.
    """
    for entry in reversed(entries):
        before = dict(entry["before"])
        text = before.get("templateJson")
        if isinstance(text, str) and text.lstrip()[:1] in ("{", "["):
            before["templateJson"] = json.loads(text)
        client.request("PATCH", "/api/subscription-templates",
                       {"uuid": entry["uuid"], **before})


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
