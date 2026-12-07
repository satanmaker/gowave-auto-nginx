#!/usr/bin/env python3
"""Compare each subscription family before and after a RU-split preset.

Task 3.1 of `installer-journey-repair`: a provisioned Panel, a working node and
a synthetic user are read through their real endpoints, then the split preset is
applied to the `Default` rows and the same endpoints are read again. A failure
is classified where it happens:

* `baseline` — the endpoint was already empty before any template changed, so
  the template is not the cause;
* `panel-render` — the endpoint answered before the change and not after it;
* `client-load` — the body came back but cannot be parsed or carries no route.

Nothing is printed except statuses, byte counts, booleans and the family names.
The bodies and the administrator's credentials stay on the host, and every row
the probe touched is restored in a `finally` block.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# The same file runs from the checkout and from `/repo` inside the container.
REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
if REPO_ROOT == Path('/harness'):
    sys.path.insert(0, '/repo')

from modules import subscription_presets as presets  # noqa: E402
from modules.api_client import GoWaveClient, GoWaveAPIError  # noqa: E402
from tools.podman_e2e import panel_surface  # noqa: E402

#: The endpoint each preset family is served by. Stash reads the Clash YAML, so
#: its family is observed through the same endpoint as `clash`.
FAMILY_ENDPOINTS = {
    "xray-json": ("/api/sub/{uuid}/v2ray-json", panel_surface.XRAY_USER_AGENT),
    "mihomo": ("/api/sub/{uuid}/mihomo", panel_surface.MIHOMO_USER_AGENT),
    "singbox": ("/api/sub/{uuid}/singbox", panel_surface.SINGBOX_USER_AGENT),
    "stash": ("/api/sub/{uuid}/clash", panel_surface.CLASH_USER_AGENT),
}

def before_image(row: dict) -> dict:
    """The row's current content in the shape a restoring PATCH needs."""
    value = row.get("templateJson")
    if isinstance(value, (dict, list)):
        value = json.dumps(value, separators=(",", ":"), sort_keys=True)
    return {
        "templateType": str(row.get("templateType") or ""),
        "templateJson": "" if value is None else str(value),
        "encodedTemplateYaml": str(row.get("encodedTemplateYaml") or ""),
    }


def read_credentials(path: Path) -> tuple[str, str]:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and not key.lstrip().startswith("#"):
            values[key.strip()] = value.strip()
    username = values.get("ADMIN_USERNAME", "")
    password = values.get("ADMIN_PASSWORD", "")
    if not username or not password:
        raise SystemExit("the credentials file holds no administrator login")
    return username, password


def short_uuid_for(client: GoWaveClient, username: str) -> str:
    response = client.request("GET", f"/api/users/by-username/{username}")
    user = response.get("response", response)
    short_uuid = str(user.get("shortUuid") or "")
    if not short_uuid:
        raise SystemExit("the default client has no shortUuid")
    return short_uuid


def read_endpoint(base: str, short_uuid: str, family: str) -> dict:
    template, user_agent = FAMILY_ENDPOINTS[family]
    answer = panel_surface.fetch(base, template.format(uuid=short_uuid), user_agent)
    return {
        "status": int(answer.get("status") or 0),
        "bytes": len(answer.get("body") or b""),
        "body": answer.get("body") or b"",
    }


def parse_family(family: str, body: bytes) -> dict:
    """Whether the body is a config that keeps a route to the exit."""
    text = body.decode("utf-8", "replace")
    if not text.strip():
        return {"parse_ok": False, "route_rules": 0, "has_exit": False}
    if family == "xray-json":
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            return {"parse_ok": False, "route_rules": 0, "has_exit": False}
        configs = document if isinstance(document, list) else [document]
        rules = 0
        exits = 0
        for config in configs:
            if not isinstance(config, dict):
                continue
            routing = config.get("routing") or {}
            for rule in routing.get("rules") or []:
                if isinstance(rule, dict):
                    rules += 1
                    if rule.get("outboundTag") not in (None, "direct", "block"):
                        exits += 1
        return {"parse_ok": True, "route_rules": rules, "has_exit": exits > 0}
    if family == "singbox":
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            return {"parse_ok": False, "route_rules": 0, "has_exit": False}
        route = document.get("route") or {}
        rules = route.get("rules") or []
        tags = {str(out.get("tag")) for out in document.get("outbounds") or []
                if isinstance(out, dict)}
        exits = any(
            isinstance(rule, dict)
            and rule.get("outbound") in tags
            and rule.get("outbound") not in ("direct", "block", "")
            for rule in rules
        )
        return {"parse_ok": True, "route_rules": len(rules), "has_exit": exits}
    # Mihomo and Stash are YAML documents the Panel fills at `proxies:`.
    return {
        "parse_ok": "proxies:" in text and "rules:" in text,
        "route_rules": text.count("\n  - ") if "rules:" in text else 0,
        "has_exit": "proxy-groups:" in text or "proxies:" in text,
    }


def same_body(family: str, left: bytes, right: bytes) -> bool:
    """Whether two served bodies are the same document.

    A JSON template round-trips through the Panel's map, so key order can change
    without changing the config; comparing bytes would call that a failed
    restore. YAML rows are stored as bytes and compared exactly.
    """
    if left == right:
        return True
    if family in ("xray-json", "singbox"):
        try:
            return json.loads(left.decode("utf-8")) == json.loads(right.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
    return False


def classify(baseline: dict, applied: dict) -> str:
    """Attribute a failure to the stage that produced it."""
    if baseline.get("status") != 200 or int(baseline.get("bytes") or 0) == 0:
        return "baseline"
    if applied.get("status") != 200 or int(applied.get("bytes") or 0) == 0:
        return "panel-render"
    if not applied.get("parse_ok") or not applied.get("has_exit"):
        return "client-load"
    return "ok"


def snapshot_rows(templates) -> dict:
    rows = presets.default_rows(templates)
    return {
        str(row.get("templateType")): {
            "uuid": str(row.get("uuid") or ""),
            "before": before_image(row),
        }
        for row in rows.values()
    }


def restore(client: GoWaveClient, snapshot: dict) -> list:
    restored = []
    for template_type, entry in snapshot.items():
        before = dict(entry["before"])
        text = before.get("templateJson")
        if isinstance(text, str) and text.lstrip()[:1] in ("{", "["):
            before["templateJson"] = json.loads(text)
        try:
            client.request("PATCH", "/api/subscription-templates",
                           {"uuid": entry["uuid"], **before})
            restored.append(template_type)
        except (GoWaveAPIError, OSError, ValueError):
            continue
    return restored


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:3000")
    parser.add_argument("--credentials", default="/root/gowave-credentials.txt")
    parser.add_argument("--choice", default="split-ru")
    parser.add_argument("--username", default=panel_surface.DEFAULT_USER)
    options = parser.parse_args(argv)

    username, password = read_credentials(Path(options.credentials))
    client = GoWaveClient(options.base)
    client.login(username, password)
    short_uuid = short_uuid_for(client, options.username)

    baseline = {}
    baseline_bodies = {}
    for family in FAMILY_ENDPOINTS:
        answer = read_endpoint(options.base, short_uuid, family)
        baseline_bodies[family] = answer["body"]
        baseline[family] = {
            "status": answer["status"],
            "bytes": answer["bytes"],
            **parse_family(family, answer["body"]),
        }
    # The ordinary share links are what most clients import; a preset must not
    # rewrite them even though it rewrites the templates those clients receive.
    share = panel_surface.fetch(
        options.base, f"/api/sub/{short_uuid}", panel_surface.MOBILE_USER_AGENT)
    baseline_share = share.get("body") or b""

    templates = client.get_subscription_templates()
    snapshot = snapshot_rows(templates)
    records = presets.prepare(options.choice)
    applied_rows = []
    applied = {}
    restored_families = []
    try:
        applied_rows = presets.apply_preset(client, records)
        for family in FAMILY_ENDPOINTS:
            answer = read_endpoint(options.base, short_uuid, family)
            after = {
                "status": answer["status"],
                "bytes": answer["bytes"],
                **parse_family(family, answer["body"]),
            }
            after["differs_from_baseline"] = not same_body(
                family, answer["body"], baseline_bodies[family])
            applied[family] = after
        share_after = panel_surface.fetch(
            options.base, f"/api/sub/{short_uuid}", panel_surface.MOBILE_USER_AGENT)
        share_applied = share_after.get("body") or b""
    finally:
        restored_families = restore(client, snapshot)

    after_baseline = {}
    for family in FAMILY_ENDPOINTS:
        answer = read_endpoint(options.base, short_uuid, family)
        after_baseline[family] = {
            "status": answer["status"],
            "bytes": answer["bytes"],
            "identical_to_baseline": same_body(
                family, answer["body"], baseline_bodies[family]),
        }

    classification = {
        family: classify(baseline[family], applied[family])
        for family in FAMILY_ENDPOINTS
    }

    print(json.dumps({
        "choice": options.choice,
        "families": sorted(FAMILY_ENDPOINTS),
        "baseline": baseline,
        "applied": applied,
        "applied_rows": [
            {"family": row.get("family"), "template_type": row.get("template_type")}
            for row in applied_rows
        ],
        "restored": restored_families,
        "after_restore": after_baseline,
        "classification": classification,
        "share_links": {
            "baseline_bytes": len(baseline_share),
            "applied_bytes": len(share_applied),
            "identical": share_applied == baseline_share,
        },
        "credentials_printed": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
