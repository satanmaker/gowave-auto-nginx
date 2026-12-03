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
        xray = [record for record in records if record["family"] == "xray-json"][0]
        self.assertEqual(xray["body"], XRAY_OK)
        self.assertEqual(xray["sha256"], presets.digest(XRAY_OK))
        self.assertEqual(xray["template_type"], "XRAY_JSON")
        self.assertTrue(xray["url"].startswith(presets.SOURCE_ROOT))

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
        with transport({"xray-json-ru-bundle.json": b"   \n"}):
            with self.assertRaises(presets.PresetError):
                presets.prepare("split-ru")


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
        with transport({"singbox-ru-bundle.json": b"not json"}):
            with self.assertRaises(presets.PresetError):
                presets.prepare("split-ru")


class TestVariantMatrix(unittest.TestCase):
    def test_leaving_the_templates_unchanged_applies_nothing(self):
        self.assertEqual(presets.files_for("none"), {})
        self.assertEqual(presets.prepare("none"), [])

    def test_the_full_tunnel_choice_covers_mihomo_only(self):
        self.assertEqual(list(presets.files_for("full-tunnel")), ["mihomo"])
        self.assertEqual(presets.effect_for("full-tunnel")["xray-json"], "unchanged")

    def test_the_split_choice_covers_all_four_families(self):
        self.assertEqual(sorted(presets.files_for("split-ru")), sorted(presets.FAMILIES))
        self.assertEqual(
            presets.files_for("split-ru")["xray-json"], "xray-json-ru-bundle.json")

    def test_the_strict_ads_choice_swaps_only_the_singbox_file(self):
        split = presets.files_for("split-ru")
        strict = presets.files_for("split-ru-strict-ads")
        self.assertEqual(split["singbox"], "singbox-ru-bundle.json")
        self.assertEqual(strict["singbox"], "singbox-ru-bundle-oisd-big.json")
        for family in ("xray-json", "mihomo", "stash"):
            self.assertEqual(split[family], strict[family])

    def test_xray_never_receives_a_template_that_needs_geodata(self):
        offered = {
            family: filename
            for choice in presets.CHOICES
            for family, filename in presets.files_for(choice).items()
            if family == "xray-json"
        }
        self.assertEqual(set(offered.values()), {"xray-json-ru-bundle.json"})

    def test_xray_is_never_offered_a_geodata_or_full_tunnel_file(self):
        """The two files the Xray family cannot use, refused by name.

        `mihomo-simple-without-ru.yaml` is a Mihomo document, and
        `category-ads-all` names a `geosite:` list the installer cannot place on
        a client; neither may reach the Xray row.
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
        self.assertIn('if [[ -t 0 ]]; then', wizard)


if __name__ == "__main__":
    unittest.main()
