#!/usr/bin/env python3
"""Opt-in reachability check from one country through Globalping.

The installer asks before anything leaves the machine: this module only runs
after the operator consented, and it sends the deployment's own public address
and domain to ``api.globalping.io``. Results are individual probes, not a
statement about a whole country, so every line names the probe that answered.

Exit codes: 0 when at least one probe answered, 2 when the provider could not be
reached, 3 when no probe covered the selected country.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

PROVIDER = "api.globalping.io"
API = f"https://{PROVIDER}/v1/measurements"
REQUEST_TIMEOUT_SECONDS = 20
POLL_INTERVAL_SECONDS = 3
POLL_ATTEMPTS = 20

EXIT_MEASURED = 0
EXIT_PROVIDER_UNAVAILABLE = 2
EXIT_NO_COVERAGE = 3
#: Every probe answered and none of them reached the address: the host is
#: down or the route to it is closed. This is a result, not a failure to ask.
EXIT_UNREACHABLE = 4


class ProviderUnavailable(RuntimeError):
    """The provider could not be reached or refused the request."""


class NoCoverage(RuntimeError):
    """The provider has no probe in the requested country."""


def _post(body: Dict[str, Any], opener: Callable[..., Any]) -> Dict[str, Any]:
    request = urllib.request.Request(
        API,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")[:300]
        raise ProviderUnavailable(f"HTTP {error.code}: {detail}") from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise ProviderUnavailable(str(error)) from error
    except json.JSONDecodeError as error:
        raise ProviderUnavailable(f"unreadable answer: {error}") from error


def _get(url: str, opener: Callable[..., Any]) -> Dict[str, Any]:
    try:
        with opener(url, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError,
            json.JSONDecodeError) as error:
        raise ProviderUnavailable(str(error)) from error


def measurement_ids(body: Dict[str, Any], opener: Callable[..., Any] = urllib.request.urlopen) -> List[str]:
    created = _post(body, opener)
    if not created.get("id"):
        raise ProviderUnavailable(f"the provider returned no measurement id: {created}")
    if int(created.get("probesCount") or 0) < 1:
        raise NoCoverage("no probe covers the requested country")
    return [created["id"]]


def _await_measurement(measurement_id: str, opener: Callable[..., Any],
                       sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    for _ in range(POLL_ATTEMPTS):
        document = _get(f"{API}/{measurement_id}", opener)
        if document.get("status") == "finished":
            return document
        sleep(POLL_INTERVAL_SECONDS)
    raise ProviderUnavailable("the measurement did not finish in time")


def _reached(result: Dict[str, Any], kind: str) -> bool:
    """Whether one finished probe actually reached the address.

    A DNS answer is not reachability: a domain can resolve to a host that is
    down, and what an operator onboarding a node needs to know is whether the
    machine answers. A ping that lost every packet and an HTTPS probe without a
    status code did not reach it.
    """
    outcome = result.get("result") or {}
    if outcome.get("status") != "finished":
        return False
    if kind == "http":
        return outcome.get("statusCode") is not None
    if kind == "ping":
        stats = outcome.get("stats") or {}
        total = stats.get("total") or 0
        loss = stats.get("loss") or 0
        return total > 0 and loss < total
    return False


def _probe_line(result: Dict[str, Any], label: str, kind: str = "") -> str:
    probe = result.get("probe") or {}
    outcome = result.get("result") or {}
    where = ", ".join(
        str(probe[key]) for key in ("country", "city", "network") if probe.get(key)
    ) or "unknown probe"
    if outcome.get("status") != "finished":
        return f"{label}: no answer from {where}"
    detail = ""
    if kind == "http" and outcome.get("statusCode") is not None:
        detail = f" HTTP {outcome['statusCode']}"
    elif outcome.get("resolvedAddress"):
        detail = f" {outcome['resolvedAddress']}"
    elif outcome.get("stats"):
        stats = outcome["stats"]
        detail = f" loss {stats.get('loss')}/{stats.get('total')}"
    return f"{label}: answered from {where}{detail}"


def _dns_answers(result: Dict[str, Any]) -> str:
    raw = (result.get("result") or {}).get("rawOutput") or ""
    answers = []
    for line in raw.splitlines():
        text = line.strip().lstrip(";").strip()
        parts = text.split()
        if len(parts) >= 4 and parts[-2] == "A":
            answers.append(f"{parts[0]} {parts[-1]}")
    return "; ".join(dict.fromkeys(answers))


def checks(stage: str, host: str, ip: str) -> List[Dict[str, Any]]:
    """The measurements an installation stage may make, and nothing else.

    Before installation no listener exists, so only DNS and ICMP are meaningful;
    port 443 is measured only after it serves.
    """
    dns = {
        "type": "dns", "target": host, "locations": [],
        "measurementOptions": {"query": {"type": "A"}},
    }
    ping_ip = {"type": "ping", "target": ip, "locations": []}
    ping_host = {"type": "ping", "target": host, "locations": []}
    https_ip = {
        "type": "http", "target": ip, "locations": [],
        "measurementOptions": {"protocol": "HTTPS", "port": 443,
                               "request": {"method": "HEAD"}},
    }
    https_host = {
        "type": "http", "target": host, "locations": [],
        "measurementOptions": {"protocol": "HTTPS", "port": 443,
                               "request": {"method": "HEAD"}},
    }
    chosen = [dns, ping_ip, ping_host]
    if stage == "post":
        chosen += [https_ip, https_host]
    return chosen


def run(country: str, host: str, ip: str, stage: str,
        opener: Callable[..., Any] = urllib.request.urlopen,
        sleep: Callable[[float], None] = time.sleep,
        out: Optional[Any] = None) -> int:
    stream = out or sys.stdout
    print(f"provider: {PROVIDER} — public measurements; the address and domain above are "
          f"sent to it", file=stream)
    print(f"country: {country}", file=stream)
    answered = 0
    reached = 0
    seen_coverage = False
    for body in checks(stage, host, ip):
        body["locations"] = [{"country": country}]
        label = {
            "dns": f"dns {host}",
            "ping": f"ping {body['target']}",
            "http": f"https {body['target']}:443",
        }[body["type"]]
        try:
            measurement_id = measurement_ids(body, opener)[0]
        except NoCoverage:
            print(f"{label}: no probe in {country}", file=stream)
            continue
        except ProviderUnavailable as error:
            print(f"{label}: provider unavailable ({error})", file=stream)
            return EXIT_PROVIDER_UNAVAILABLE
        seen_coverage = True
        document = _await_measurement(measurement_id, opener, sleep)
        for result in document.get("results") or []:
            if (result.get("result") or {}).get("status") == "finished":
                answered += 1
                if _reached(result, body["type"]):
                    reached += 1
            print(_probe_line(result, label, body["type"]), file=stream)
            if body["type"] == "dns":
                answers = _dns_answers(result)
                if answers:
                    print(f"{label}: {answers}", file=stream)
    if not seen_coverage:
        print(f"reachability: not measured — no probe covers {country}", file=stream)
        return EXIT_NO_COVERAGE
    if answered == 0:
        print(f"reachability: not determined — probes in {country} returned no result",
              file=stream)
        return EXIT_NO_COVERAGE
    if reached == 0:
        print(f"reachability: unreachable — no probe from {country} reached {host}",
              file=stream)
        return EXIT_UNREACHABLE
    print("reachability: measured from individual probes; this is not country-wide coverage",
          file=stream)
    return EXIT_MEASURED


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--country", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--ip", required=True)
    parser.add_argument("--stage", choices=("pre", "post"), default="pre")
    args = parser.parse_args(argv)
    try:
        return run(args.country, args.host, args.ip, args.stage)
    except NoCoverage as error:
        print(f"reachability: not measured — {error}")
        return EXIT_NO_COVERAGE
    except ProviderUnavailable as error:
        print(f"reachability: provider unavailable — {error}")
        return EXIT_PROVIDER_UNAVAILABLE


if __name__ == "__main__":
    raise SystemExit(main())
