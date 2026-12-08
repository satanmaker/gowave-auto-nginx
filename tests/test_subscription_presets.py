#!/usr/bin/env python3
"""Suite nonroot: the client routing presets are fetched, checked and recorded.

The Panel seeds one generic `Default` template per client type, so every user
receives the same routing. `modules/subscription_presets.py` fetches the curated
legiz-ru templates at install time, checks that each body carries the contract
its family needs, and returns the bytes with the digest of exactly what it
fetched — no expected digest, because the upstream rules grow daily and the
operator rejected pinning.

Every case here drives the real module with a modelled transport, so a body the
upstream could serve and the family cannot read is refused before the first
`PATCH`, not discovered by a client that cannot import its subscription.
"""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from modules import subscription_presets as presets

XRAY_OK = json.dumps({
    "outbounds": [
        {"tag": "proxy", "protocol": "vless"},
        {"tag": "direct", "protocol": "freedom"},
    ],
    "routing": {"rules": [{"type": "field", "outboundTag": "proxy"}]},
}).encode()

SINGBOX_OK = json.dumps({
    "outbounds": [
        {"type": "selector", "tag": "proxy", "outbounds": ["direct"]},
        {"type": "direct", "tag": "direct"},
    ],
    "route": {"rules": [{"outbound": "proxy"}]},
}).encode()

YAML_OK = b"proxies:\n  - name: node\n    type: ss\nproxy-groups:\n  - name: proxy\n    type: select\n"


class FakeAnswer:
    def __init__(self, body, status=200):
        self._body = body
        self.status = status

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


BODIES = {
    "xray-json-ru-bundle.json": XRAY_OK,
    "mihomo-ru-bundle.yaml": YAML_OK,
    "mihomo-simple-without-ru.yaml": YAML_OK,
    "singbox-ru-bundle.json": SINGBOX_OK,
    "singbox-ru-bundle-oisd-big.json": SINGBOX_OK,
    "stash-ru-bundle.yaml": YAML_OK,
}


def transport(overrides=None):
    """Serve the modelled body for whatever file the module asks for."""
    bodies = dict(BODIES)
    bodies.update(overrides or {})

    def answer(request, timeout=None):
        name = str(request.full_url).rsplit("/", 1)[-1]
        return FakeAnswer(bodies[name])

    return mock.patch.object(presets.urllib.request, "urlopen", answer)


class TestFetchAndRecord(unittest.TestCase):
    def test_a_successful_fetch_returns_the_bytes_and_their_digest(self):
        with transport():
            records = presets.prepare("split-ru")
        self.assertEqual(len(records), 4)
        stash = [record for record in records if record["family"] == "stash"][0]
        self.assertEqual(stash["body"], YAML_OK)
        self.assertEqual(stash["sha256"], presets.digest(YAML_OK))
        self.assertEqual(stash["template_type"], "STASH")
        self.assertTrue(stash["url"].startswith(presets.SOURCE_ROOT))

    def test_the_module_records_a_digest_rather_than_comparing_one(self):
        """No expected digest exists, because the upstream rules grow daily."""
        self.assertFalse(
            [name for name in dir(presets) if name.isupper() and "SHA256" in name],
            "the module pins a digest, which the operator rejected",
        )
        with transport():
            records = presets.prepare("full-tunnel")
        self.assertTrue(records[0]["sha256"])

    def test_an_http_failure_returns_nothing_and_raises(self):
        with mock.patch.object(presets.urllib.request, "urlopen",
                               side_effect=presets.urllib.error.URLError("503")):
            with self.assertRaises(presets.PresetError):
                presets.prepare("split-ru")

    def test_an_empty_body_is_refused(self):
        with transport({"mihomo-ru-bundle.yaml": b"   \n"}):
            with self.assertRaises(presets.PresetError):
                presets.prepare("split-ru")


class TestTransportRetries(unittest.TestCase):
    """A reset handshake is retried; a missing file is not.

    The first All-in-One cell that applied a preset died on
    `SSL: UNEXPECTED_EOF_WHILE_READING` for one file, and the same request
    succeeds a moment later, so the fetch retries transport errors only.
    """

    def test_one_transport_failure_is_retried(self):
        calls = {"n": 0}

        def answer(request, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise presets.urllib.error.URLError("SSL: UNEXPECTED_EOF_WHILE_READING")
            return FakeAnswer(YAML_OK)

        with mock.patch.object(presets.urllib.request, "urlopen", answer), \
                mock.patch.object(presets.time, "sleep", lambda _seconds: None):
            self.assertEqual(presets.fetch("mihomo-ru-bundle.yaml"), YAML_OK)
        self.assertEqual(calls["n"], 2)

    def test_a_missing_file_is_not_retried(self):
        calls = {"n": 0}

        def answer(request, timeout=None):
            calls["n"] += 1
            raise presets.urllib.error.HTTPError(request.full_url, 404, "not found", {}, None)

        with mock.patch.object(presets.urllib.request, "urlopen", answer), \
                mock.patch.object(presets.time, "sleep", lambda _seconds: None):
            with self.assertRaises(presets.PresetError):
                presets.fetch("missing.yaml")
        self.assertEqual(calls["n"], 1, "a 404 was retried")


class TestFamilyContracts(unittest.TestCase):
    def test_a_valid_body_per_family_is_accepted(self):
        for family, body in (
            ("xray-json", XRAY_OK),
            ("singbox", SINGBOX_OK),
            ("mihomo", YAML_OK),
            ("stash", YAML_OK),
        ):
            with self.subTest(family=family):
                presets.CHECKERS[family](body, f"{family}.example")

    def test_an_invalid_body_per_family_is_refused(self):
        for family, body in (
            ("xray-json", b'{"outbounds": []}'),
            ("xray-json", b'{"outbounds": [{"tag": "proxy", "protocol": "vless"}], '
                          b'"routing": {"rules": [{"domain": ["geosite:category-ads-all"]}]}}'),
            ("xray-json", b'{"outbounds": [{"tag": "direct", "protocol": "freedom"}]}'),
            ("singbox", b'{"outbounds": [{"type": "direct", "tag": "direct"}]}'),
            ("singbox", b'{"outbounds": [{"type": "selector", "tag": "proxy"}], "route": {}}'),
            ("mihomo", b"proxies:\n  - name: node\n"),
            ("stash", b"proxy-groups:\n  - name: proxy\n"),
        ):
            with self.subTest(family=family, body=body[:40]):
                with self.assertRaises(presets.PresetError):
                    presets.CHECKERS[family](body, f"{family}.example")

    def test_a_malformed_body_stops_the_whole_choice_before_any_apply(self):
        with transport({"stash-ru-bundle.yaml": b"proxies: []\n"}):
            with self.assertRaises(presets.PresetError):
                presets.prepare("split-ru")


class TestRuntimeKeysAreNotThePreset(unittest.TestCase):
    """A preset carries routing, not the client's runtime.

    `mode: rule` in a bundle made a Mihomo client keep rule mode after the probe
    asked for global, and every multi-node data-plane case failed on it; `tun:`
    needs a device the client image has not got, and `profile:` stores selection
    on disk. All three are dropped from the applied bytes.
    """

    bundle = (
        b"mode: rule\ntun:\n  enable: true\n  stack: system\n"
        b"profile:\n  store-selected: true\n"
        b"dns:\n  enable: true\nproxies:\n  - name: n\n    type: ss\n"
        b"proxy-groups:\n  - name: proxy\n    type: select\n"
        b"rules:\n  - MATCH,proxy\n"
    )

    def test_the_runtime_keys_are_dropped_and_routing_kept(self):
        text = presets.strip_runtime_controls(self.bundle.decode())
        self.assertNotIn("mode:", text)
        self.assertNotIn("tun:", text)
        self.assertNotIn("profile:", text)
        for kept in ("dns:", "proxies:", "proxy-groups:", "rules:"):
            self.assertIn(kept, text)

    def test_the_digest_describes_the_bytes_that_are_applied(self):
        with transport({"mihomo-ru-bundle.yaml": self.bundle}):
            records = presets.prepare("split-ru")
        mihomo = [record for record in records if record["family"] == "mihomo"][0]
        self.assertNotIn(b"mode: rule", mihomo["body"])
        self.assertEqual(mihomo["sha256"], presets.digest(mihomo["body"]))


class TestVariantMatrix(unittest.TestCase):
    def test_leaving_the_templates_unchanged_applies_nothing(self):
        self.assertEqual(presets.files_for("none"), {})
        self.assertEqual(presets.prepare("none"), [])

    def test_the_full_tunnel_choice_covers_mihomo_only(self):
        self.assertEqual(list(presets.files_for("full-tunnel")), ["mihomo"])
        self.assertEqual(presets.effect_for("full-tunnel")["xray-json"], "unchanged")

    def test_the_split_choice_covers_all_four_families(self):
        covered = sorted(presets.files_for("split-ru"))
        self.assertEqual(covered, ["mihomo", "singbox", "stash", "xray-json"])
        for family in covered:
            self.assertEqual(presets.effect_for("split-ru")[family], "RU split bundle")

    def test_the_split_choice_carries_one_file_per_family(self):
        files = presets.files_for("split-ru")
        self.assertEqual(files["xray-json"], "xray-json-ru-bundle.json")
        self.assertEqual(files["mihomo"], "mihomo-ru-bundle.yaml")
        self.assertEqual(files["singbox"], "singbox-ru-bundle.json")
        self.assertEqual(files["stash"], "stash-ru-bundle.yaml")

    def test_xray_is_offered_only_a_geodata_free_file(self):
        """The Xray row carries explicit domains, never a geosite:/geoip: list.

        `category-ads-all` names a list the installer cannot place on a client,
        and `mihomo-simple-without-ru.yaml` is another family's document.
        """
        for choice in presets.CHOICES:
            files = presets.files_for(choice)
            with self.subTest(choice=choice):
                self.assertNotIn("simple-without-ru", files.get("xray-json", ""))
                self.assertNotIn("category-ads-all", " ".join(files.values()))
        with self.assertRaises(presets.PresetError):
            presets.CHECKERS["xray-json"](
                b'{"outbounds": [{"tag": "proxy", "protocol": "vless"}], '
                b'"routing": {"rules": [{"domain": ["geosite:category-ads-all"], '
                b'"outboundTag": "proxy"}]}}',
                "xray.json",
            )

    def test_xray_must_route_something_to_the_injected_proxy(self):
        presets.CHECKERS["xray-json"](
            b'{"outbounds": [{"tag": "direct", "protocol": "freedom"}], '
            b'"routing": {"rules": [{"outboundTag": "proxy"}]}}', "xray.json")
        with self.assertRaises(presets.PresetError):
            presets.CHECKERS["xray-json"](
                b'{"outbounds": [{"tag": "direct", "protocol": "freedom"}], '
                b'"routing": {"rules": [{"outboundTag": "direct"}]}}', "xray.json")

    def test_singbox_route_targets_and_remote_rules_are_checked(self):
        with self.assertRaises(presets.PresetError):
            presets.CHECKERS["singbox"](
                b'{"outbounds": [{"type": "selector", "tag": "proxy"}], '
                b'"route": {"rules": [{"outbound": "absent"}]}}', "singbox.json")
        with self.assertRaises(presets.PresetError):
            presets.CHECKERS["singbox"](
                b'{"outbounds": [{"type": "selector", "tag": "proxy"}], '
                b'"route": {"rules": [{"outbound": "proxy"}], '
                b'"rule_set": [{"type": "remote", "tag": "ru"}]}}', "singbox.json")
        self.assertEqual(presets.SINGBOX_MIN_VERSION, "1.14.6")

    def test_an_unknown_choice_is_refused(self):
        with self.assertRaises(presets.PresetError):
            presets.files_for("split-ru-without-ru")


class TestThePositionalInstallHasNoPresetStep(unittest.TestCase):
    """Without a choice the install asks nothing, fetches nothing and PATCHes nothing.

    The wizard is the only entrypoint that reads answers and it runs only on a
    terminal, so a positional install reaches the provisioning block with an
    empty `GOWAVE_ROUTING_PRESET`. The block maps that to `none` and the whole
    preset step sits behind one guard, which is what this case reads.
    """

    def block(self):
        text = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        start = text.index('routing_choice = (os.environ.get("GOWAVE_ROUTING_PRESET")')
        end = text.index("**routing_records", start)
        return text[start:end]

    def test_an_absent_choice_becomes_the_no_change_answer(self):
        block = self.block()
        self.assertIn('routing_choice = (os.environ.get("GOWAVE_ROUTING_PRESET") or "").strip() or "none"',
                      block)
        self.assertIn('"routingPreset": routing_choice, "routingTemplates": []', block)

    def test_every_preset_call_sits_behind_that_guard(self):
        block = self.block()
        guard = block.index('if routing_choice != "none":')
        calls = [index for index, line in enumerate(block.splitlines())
                 if "subscription_presets." in line]
        self.assertGreaterEqual(len(calls), 2, "the block no longer calls the preset module")
        lines = block.splitlines()
        guard_line = next(index for index, line in enumerate(lines)
                          if line.strip() == 'if routing_choice != "none":')
        for index in calls:
            with self.subTest(line=lines[index].strip()):
                self.assertGreater(index, guard_line)
                indent = len(lines[index]) - len(lines[index].lstrip())
                self.assertGreater(indent, len(lines[guard_line]) - len(lines[guard_line].lstrip()),
                                   "a preset call sits outside the guard")

    def test_the_wizard_is_the_only_place_that_asks(self):
        script = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        self.assertEqual(script.count("wizard_read_routing_preset"), 0,
                         "the installer prompts for the preset outside the wizard module")
        wizard = (REPO_ROOT / "modules" / "wizard.sh").read_text(encoding="utf-8")
        self.assertEqual(wizard.count("wizard_read_routing_preset()"), 1)
        # The question is gated on a terminal: a restored draft that already
        # holds a choice is not asked again, and a piped plan keeps the default.
        start = wizard.index("wizard_read_routing_preset()")
        call = wizard.index("wizard_read_routing_preset", start + 1)
        self.assertIn("-t 0", wizard[call - 120:call])


if __name__ == "__main__":
    unittest.main()
