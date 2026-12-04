#!/usr/bin/env python3
"""Suite nonroot: a chosen preset replaces the four Default template rows.

The Panel serves one `Default` subscription template per client type, so a user
receives the same routing everywhere unless the operator chooses a preset. The
apply is all-or-nothing: every row is read and its before-image recorded before
the first `PATCH`, a failing `PATCH` restores what was already written, a row
that already carries the content is skipped, and a missing `Default` row fails
closed instead of creating a second row no subscription would select.

`CLASH` is never in a preset — legiz publishes no Clash file — so it is the
control row every case checks for byte-identical survival.
"""
import base64
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from modules import api_client, subscription_presets as presets  # noqa: E402

XRAY_BODY = json.dumps({
    "outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}],
    "routing": {"rules": [{"type": "field", "outboundTag": "proxy"}]},
}).encode()
SINGBOX_BODY = json.dumps({
    "outbounds": [
        {"type": "selector", "tag": "proxy", "outbounds": ["direct"]},
        {"type": "direct", "tag": "direct"},
    ],
    "route": {"rules": [{"outbound": "proxy"}]},
}).encode()
MIHOMO_BODY = b"proxies:\n  - name: node\n    type: ss\nproxy-groups:\n  - name: proxy\n    type: select\n"
STASH_BODY = MIHOMO_BODY
CLASH_ROW = {"uuid": "clash-uuid", "name": "Default", "templateType": "CLASH",
             "templateJson": "", "encodedTemplateYaml": base64.b64encode(b"clash: true\n").decode()}


def records():
    return [
        {"family": "xray-json", "template_type": "XRAY_JSON", "file": "x.json",
         "url": "u", "sha256": "a" * 64, "body": XRAY_BODY},
        {"family": "mihomo", "template_type": "MIHOMO", "file": "m.yaml",
         "url": "u", "sha256": "b" * 64, "body": MIHOMO_BODY},
        {"family": "singbox", "template_type": "SINGBOX", "file": "s.json",
         "url": "u", "sha256": "c" * 64, "body": SINGBOX_BODY},
        {"family": "stash", "template_type": "STASH", "file": "t.yaml",
         "url": "u", "sha256": "d" * 64, "body": STASH_BODY},
    ]


class FakePanel:
    """A Panel that holds one Default row per type and records every write."""

    def __init__(self, failing_call=None, drop=()):
        self.rows = [
            {"uuid": f"{t.lower()}-uuid", "name": "Default", "templateType": t,
             "templateJson": "{}", "encodedTemplateYaml": base64.b64encode(b"old\n").decode()}
            for t in ("XRAY_JSON", "MIHOMO", "SINGBOX", "STASH")
            if t not in drop
        ]
        if "CLASH" not in drop:
            self.rows.append(dict(CLASH_ROW))
        self.calls = []
        self.restores = []
        self.failing_call = failing_call
        self.writes = 0

    def get_subscription_templates(self):
        return [dict(row) for row in self.rows]

    def update_subscription_template(self, uuid, template_type, template_json=None,
                                     template_yaml=None, before=None):
        self.writes += 1
        if self.failing_call is not None and self.writes == self.failing_call:
            raise api_client.GoWaveAPIError("the Panel refused the PATCH", status_code=500)
        self.calls.append({"uuid": uuid, "type": template_type,
                           "json": template_json, "yaml": template_yaml, "before": before})
        for row in self.rows:
            if row["uuid"] != uuid:
                continue
            if template_json is not None:
                row["templateJson"] = template_json
            if template_yaml is not None:
                row["encodedTemplateYaml"] = base64.b64encode(template_yaml).decode()

    def request(self, method, endpoint, data=None, **_):
        self.restores.append({"method": method, "endpoint": endpoint, "data": data})
        # The rollback path PATCHes the row it recorded, so the fake applies the
        # payload the way the Panel does; a fake that only recorded the call
        # would let a failing restore pass as a success.
        if method == "PATCH" and endpoint == "/api/subscription-templates" and isinstance(data, dict):
            for row in self.rows:
                if row["uuid"] == data.get("uuid"):
                    for key in ("templateType", "templateJson", "encodedTemplateYaml"):
                        if key in data:
                            row[key] = data[key]
        return {}


class TestTemplatePatchShape(unittest.TestCase):
    """The PATCH body carries the field the row's type is stored in."""

    def client(self):
        client = api_client.GoWaveClient("http://127.0.0.1:3000", token="t")
        client.request = mock.Mock(return_value={"ok": True})
        return client

    def test_a_json_family_is_patched_as_template_json(self):
        client = self.client()
        before = {"templateType": "XRAY_JSON", "templateJson": "{}", "encodedTemplateYaml": ""}
        client.update_subscription_template("xray-uuid", "XRAY_JSON",
                                            template_json='{"outbounds": []}', before=before)
        method, endpoint, payload = client.request.call_args[0]
        self.assertEqual((method, endpoint), ("PATCH", "/api/subscription-templates"))
        self.assertEqual(payload["templateJson"], '{"outbounds": []}')
        self.assertNotIn("encodedTemplateYaml", payload)
        self.assertEqual(client.transaction_entities[-1]["type"], "template")
        self.assertEqual(client.transaction_entities[-1]["before"], before)

    def test_a_yaml_family_is_patched_as_base64_yaml(self):
        client = self.client()
        before = {"templateType": "MIHOMO", "templateJson": "", "encodedTemplateYaml": "b2xk"}
        client.update_subscription_template("mihomo-uuid", "MIHOMO",
                                            template_yaml=b"proxies: []\n", before=before)
        _method, _endpoint, payload = client.request.call_args[0]
        self.assertEqual(base64.b64decode(payload["encodedTemplateYaml"]), b"proxies: []\n")
        self.assertNotIn("templateJson", payload)

    def test_an_update_without_a_before_image_is_refused(self):
        client = self.client()
        with self.assertRaises(api_client.GoWaveAPIError):
            client.update_subscription_template("xray-uuid", "XRAY_JSON", template_json="{}")
        client.request.assert_not_called()


class TestApplyIsAllOrNothing(unittest.TestCase):
    def test_the_four_covered_rows_change_and_clash_does_not(self):
        panel = FakePanel()
        applied = presets.apply_preset(panel, records())
        self.assertEqual([entry["template_type"] for entry in applied],
                         ["XRAY_JSON", "MIHOMO", "SINGBOX", "STASH"])
        clash = [row for row in panel.rows if row["templateType"] == "CLASH"][0]
        self.assertEqual(clash, CLASH_ROW)

    def test_a_row_that_already_carries_the_content_is_not_written(self):
        panel = FakePanel()
        presets.apply_preset(panel, records())
        panel.calls.clear()
        panel.writes = 0
        again = presets.apply_preset(panel, records())
        self.assertEqual(again, [])
        self.assertEqual(panel.writes, 0, "a repeated install wrote a row it did not need to")

    def test_a_json_row_the_panel_returns_as_an_object_is_read_and_replaced(self):
        """The Panel answers `templateJson` as an object, not as text.

        A caller that assumed text crashed on the first real Panel (`'dict'
        object has no attribute 'strip'`), so both shapes are exercised here.
        """
        panel = FakePanel()
        for row in panel.rows:
            if row["templateType"] == "XRAY_JSON":
                row["templateJson"] = {"outbounds": [{"tag": "old", "protocol": "freedom"}]}
        applied = presets.apply_preset(panel, records()[:1])
        self.assertEqual(len(applied), 1, "a changed object-shaped row was not replaced")
        self.assertIsInstance(panel.calls[0]["before"]["templateJson"], str,
                              "the before-image must be text the restore PATCH can send")

    def test_an_object_row_that_already_matches_is_skipped(self):
        panel = FakePanel()
        for row in panel.rows:
            if row["templateType"] == "XRAY_JSON":
                row["templateJson"] = json.loads(XRAY_BODY)
        self.assertEqual(presets.apply_preset(panel, records()[:1]), [])
        self.assertEqual(panel.writes, 0)

    def test_a_missing_default_row_fails_closed(self):
        panel = FakePanel(drop=("STASH",))
        with self.assertRaises(presets.PresetError) as caught:
            presets.apply_preset(panel, records())
        self.assertIn("STASH", str(caught.exception))
        self.assertEqual(panel.writes, 0, "a missing row must not be papered over with a PATCH")

    def test_a_failure_mid_apply_restores_every_row_already_written(self):
        panel = FakePanel(failing_call=3)
        with self.assertRaises(api_client.GoWaveAPIError):
            presets.apply_preset(panel, records())
        restored = {entry["data"]["uuid"]: entry["data"] for entry in panel.restores}
        self.assertEqual(set(restored), {"xray_json-uuid", "mihomo-uuid"},
                         "the rows written before the failure were not both restored")
        self.assertEqual(restored["xray_json-uuid"]["templateJson"], "{}")
        self.assertEqual(base64.b64decode(restored["mihomo-uuid"]["encodedTemplateYaml"]), b"old\n")

    def test_a_failed_apply_leaves_every_row_exactly_as_it_was(self):
        """The rows the failure reached are restored, the rest never moved."""
        panel = FakePanel(failing_call=3)
        before = [dict(row) for row in panel.rows]
        with self.assertRaises(api_client.GoWaveAPIError):
            presets.apply_preset(panel, records())
        self.assertEqual(panel.rows, before,
                         "a failed apply left the Panel's template rows changed")

    def test_an_empty_choice_touches_the_panel_at_nothing(self):
        """`none` is the empty record set: no read, no PATCH, no fetch."""
        panel = FakePanel()
        before = [dict(row) for row in panel.rows]
        self.assertEqual(presets.apply_preset(panel, []), [])
        self.assertEqual(panel.rows, before)
        self.assertEqual(panel.writes, 0)
        self.assertEqual(panel.restores, [])

    def test_every_row_is_read_before_the_first_write(self):
        panel = FakePanel(failing_call=1)
        with self.assertRaises(api_client.GoWaveAPIError):
            presets.apply_preset(panel, records())
        self.assertEqual(panel.writes, 1)
        self.assertEqual(panel.restores, [], "nothing was written, so nothing should be restored")


class TestDefaultRowSelection(unittest.TestCase):
    def test_only_the_default_rows_are_addressed(self):
        templates = [
            {"uuid": "a", "name": "Default", "templateType": "MIHOMO"},
            {"uuid": "b", "name": "Custom", "templateType": "MIHOMO"},
            {"uuid": "c", "name": "Default", "templateType": "CLASH"},
        ]
        rows = presets.default_rows(templates)
        self.assertEqual(rows["MIHOMO"]["uuid"], "a")
        self.assertNotIn("Custom", [row.get("name") for row in rows.values()])

    def test_a_second_default_row_does_not_replace_the_first(self):
        templates = [
            {"uuid": "a", "name": "Default", "templateType": "MIHOMO"},
            {"uuid": "b", "name": "Default", "templateType": "MIHOMO"},
        ]
        self.assertEqual(presets.default_rows(templates)["MIHOMO"]["uuid"], "a")


class TestStateRecords(unittest.TestCase):
    """What a completed preset leaves in state and in the install evidence."""

    def applied(self):
        panel = FakePanel()
        return presets.apply_preset(panel, records())

    def test_the_records_name_the_preset_and_every_applied_digest(self):
        applied = self.applied()
        state = presets.record_in_state({}, "split-ru", applied)
        self.assertEqual(state["routingPreset"], "split-ru")
        self.assertEqual(len(state["routingTemplates"]), 4)
        for entry in state["routingTemplates"]:
            self.assertEqual(set(entry), {"family", "templateType", "file", "url", "sha256"})
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(entry["url"].startswith("u") or entry["url"].startswith("http"))

    def test_no_expected_digest_and_no_secret_is_recorded(self):
        text = json.dumps(presets.state_records("split-ru", self.applied())).lower()
        for forbidden in ("expected", "secret", "password", "token", "private"):
            self.assertNotIn(forbidden, text)

    def test_a_recorded_choice_survives_a_rerun_that_names_none(self):
        state = presets.record_in_state({}, "split-ru", self.applied())
        self.assertEqual(presets.recorded_choice(state), "split-ru")
        self.assertEqual(presets.recorded_choice({}), "none")
        self.assertEqual(presets.recorded_choice({"routingPreset": "bogus"}), "none")


class TestJournalAcceptsATemplate(unittest.TestCase):
    """A template update is journalled with the before-image a restore needs."""

    def journal(self, before):
        return {
            "transaction_id": "provision_1", "op": "provision",
            "state": "PROVISION_APPLYING", "timestamp": "2026-12-02T00:00:00Z",
            "entities": [{"type": "template", "uuid": "xray-uuid", "action": "updated",
                          "before": before}],
        }

    def test_a_template_before_image_is_valid(self):
        from modules import recovery

        recovery.validate_journal(self.journal({
            "templateType": "XRAY_JSON", "templateJson": "{}", "encodedTemplateYaml": "",
        }))

    def test_a_before_image_without_its_content_keys_is_refused(self):
        from modules import recovery

        with self.assertRaises(recovery.JournalValidationError):
            recovery.validate_journal(self.journal({"templateType": "XRAY_JSON"}))


if __name__ == "__main__":
    unittest.main()
