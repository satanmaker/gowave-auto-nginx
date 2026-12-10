"""Suite nonroot: the required-input contract and the proxy refusal.

Both are pure-shell decisions that must run before the first host mutation, so
the tests drive the shipped functions rather than reading them: the contract is
sourced directly, and `resolve_node_inputs` is sliced out of `gowave-auto.sh`
and executed in a harness that already carries the contract.
"""
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PREFLIGHT_SH = REPO_ROOT / "modules" / "preflight.sh"
WIZARD_SH = REPO_ROOT / "modules" / "wizard.sh"
GOWAVE_AUTO = REPO_ROOT / "gowave-auto.sh"
NODE_AUTO = REPO_ROOT / "gowave-node-auto.sh"

SOURCE_PREFLIGHT = f"source {shlex.quote(str(PREFLIGHT_SH))}\n"
SOURCE_WIZARD = f"source {shlex.quote(str(WIZARD_SH))}\n"


def bash(script, env=None):
    merged = dict(os.environ)
    for key in (
        "GOWAVE_PREFLIGHT_PROXY_CIDRS",
        "GOWAVE_PREFLIGHT_ALLOW_PROXIED",
        "GOWAVE_NODE_NAME",
        "GOWAVE_NODE_IP",
        "GOWAVE_NODE_DOMAIN",
        "GOWAVE_REALITY_DOMAIN",
        "GOWAVE_SSH_USER",
        "GOWAVE_SSH_PORT",
        "GOWAVE_VISION_DOMAIN",
        "VISION_DOMAIN",
    ):
        merged.pop(key, None)
    merged.update(env or {})
    return subprocess.run(
        ["bash", "-c", script], text=True, capture_output=True, env=merged, timeout=120
    )


def function_text(name):
    text = GOWAVE_AUTO.read_text(encoding="utf-8")
    start = text.index(f"{name}() {{")
    return text[start:text.index("\n}\n", start) + 2]


class TestPreflightInputs(unittest.TestCase):
    def contract(self, component, *values):
        args = " ".join(shlex.quote(value) for value in values)
        return bash(f"{SOURCE_PREFLIGHT}preflight_require_inputs {component} {args}\n")

    def test_a_complete_install_invocation_passes(self):
        result = self.contract(
            "install", "panel.example.com", "cdn.example.com", "acme@example.com", ""
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_missing_panel_input_names_the_component_and_the_field(self):
        result = self.contract("install", "", "cdn.example.com", "acme@example.com", "")
        self.assertEqual(result.returncode, 2)
        self.assertIn("install requires the panel domain", result.stderr)
        self.assertIn("not provided", result.stderr)

    def test_a_malformed_email_names_the_field(self):
        result = self.contract("install", "panel.example.com", "cdn.example.com", "acme@example", "")
        self.assertEqual(result.returncode, 2)
        self.assertIn("install requires the ACME contact email", result.stderr)

    def test_panel_and_reality_must_differ(self):
        result = self.contract(
            "install", "SAME.example.com", "same.example.com", "acme@example.com", ""
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("differ", result.stderr)

    def test_vision_is_optional_but_validated(self):
        missing = self.contract(
            "install", "p.example.com", "c.example.com", "acme@example.com", ""
        )
        self.assertEqual(missing.returncode, 0, missing.stderr)
        malformed = self.contract(
            "install", "p.example.com", "c.example.com", "acme@example.com", "not_a_domain"
        )
        self.assertEqual(malformed.returncode, 2)
        self.assertIn("the Vision domain", malformed.stderr)

    def test_a_complete_node_invocation_passes(self):
        result = self.contract(
            "node", "node-1", "203.0.113.10", "node-1.example.com", "cdn.example.com",
            "root", "22", "",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_missing_reality_domain_is_named(self):
        result = self.contract(
            "node", "node-1", "203.0.113.10", "node-1.example.com", "", "root", "22", ""
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("node requires the REALITY domain", result.stderr)

    def test_every_node_field_is_checked(self):
        good = ["node-1", "203.0.113.10", "node-1.example.com", "cdn.example.com",
                "root", "22", ""]
        cases = (
            (0, "bad\tname", "the Node name"),
            (1, "not-an-ip", "the Node address"),
            (1, "999.1.1.1", "the Node address"),
            (2, "not_a_domain", "the Node domain"),
            (3, "cdn", "the REALITY domain"),
            (4, "-bad", "the SSH user"),
            (5, "0", "the SSH port"),
            (5, "65536", "the SSH port"),
            (5, "22x", "the SSH port"),
            (6, "not_a_domain", "the Vision domain"),
        )
        for index, value, label in cases:
            with self.subTest(field=index, value=value):
                values = list(good)
                values[index] = value
                result = self.contract("node", *values)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(label, result.stderr)

    def test_a_display_name_with_an_internal_space_is_accepted(self):
        """The wizard accepts `NL 2`; its registration contract must too."""
        for name in ("NL 2", "DE 1", "NL-1", "US-East", "  NL 2  "):
            with self.subTest(name=name):
                result = self.contract(
                    "node", name, "203.0.113.10", "node-1.example.com",
                    "cdn.example.com", "root", "22", "",
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_name_contract_trims_and_rejects_control_characters(self):
        self.assertEqual(
            bash(f'{SOURCE_PREFLIGHT}preflight_normalize_node_name "  NL 2  "\n').stdout,
            "NL 2")
        for name in ("", "   ", "bad\tname", "bad\nname", "a" * 65):
            with self.subTest(name=repr(name)):
                result = bash(
                    f"{SOURCE_PREFLIGHT}"
                    f"if preflight_validate_node_name {shlex.quote(name)}; then echo OK;"
                    " else echo REFUSED; fi\n"
                )
                self.assertIn("REFUSED", result.stdout)

    def test_a_valid_ipv6_address_is_accepted(self):
        result = self.contract(
            "node", "node-1", "2001:db8::10", "node-1.example.com", "cdn.example.com",
            "root", "22", "",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_node_add_and_payload_keep_distinct_field_tables(self):
        result = bash(
            SOURCE_PREFLIGHT
            + 'printf "%s\\n" "${PREFLIGHT_NODE_FIELDS[*]}" '
            + '"${PREFLIGHT_NODE_KINDS[*]}" "${#PREFLIGHT_NODE_LABELS[@]}" '
            + '"${PREFLIGHT_NODE_PAYLOAD_FIELDS[*]}" '
            + '"${PREFLIGHT_NODE_PAYLOAD_KINDS[*]}" "${#PREFLIGHT_NODE_PAYLOAD_LABELS[@]}"\n'
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "name address node_domain reality_domain ssh_user ssh_port vision_domain",
            "node_name address hostname hostname ssh_user port optional_hostname",
            "7",
            "node_domain reality_domain vision_domain node_port",
            "hostname hostname optional_hostname port",
            "4",
        ])
        node_values = ["NL 2", "203.0.113.10", "node.example.com", "cdn.example.com",
                       "root", "22", "vision.example.com"]
        payload_values = ["node.example.com", "cdn.example.com", "vision.example.com", "3002"]
        for component, values, fields in (
            ("node", node_values, (0, 1, 2, 3, 4, 5)),
            ("node-payload", payload_values, (0, 1, 3)),
        ):
            with self.subTest(component=component):
                accepted = self.contract(component, *values)
                self.assertEqual(accepted.returncode, 0, accepted.stderr)
            for index in fields:
                with self.subTest(component=component, missing_field=index):
                    missing = list(values)
                    missing[index] = ""
                    refused = self.contract(component, *missing)
                    self.assertEqual(refused.returncode, 2, refused.stdout)
                    self.assertIn(f"{component} requires", refused.stderr)
                    self.assertIn("not provided", refused.stderr)
        for component, wrong_values in (("node", payload_values), ("node-payload", node_values)):
            with self.subTest(component=component, wrong_contract=True):
                refused = self.contract(component, *wrong_values)
                self.assertEqual(refused.returncode, 2, refused.stdout)
                self.assertIn(f"{component} requires", refused.stderr)

    def test_an_unknown_component_is_refused(self):
        result = self.contract("nonsense")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown preflight component", result.stderr)

    def test_the_wizard_and_the_positional_path_refuse_the_same_value(self):
        candidates = (
            "example.com",
            "a.b",
            "panel-1.example.com",
            "EXAMPLE.COM",
            "bad_name.example.com",
            "bad..example.com",
            ".example.com",
            "example.com.",
            "localhost",
            "*.example.com",
            "exa mple.com",
            "a" * 64 + ".com",
        )
        script = SOURCE_WIZARD + "for candidate in \"$@\"; do\n"
        script += "  wizard=bad; preflight=bad\n"
        script += "  wizard_validate_hostname \"$candidate\" && wizard=ok\n"
        script += "  preflight_validate_hostname \"$candidate\" && preflight=ok\n"
        script += "  printf '%s\\t%s\\t%s\\n' \"$candidate\" \"$wizard\" \"$preflight\"\n"
        script += "done\n"
        result = subprocess.run(
            ["bash", "-c", script, "harness", *candidates],
            text=True, capture_output=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [line.split("\t") for line in result.stdout.splitlines() if "\t" in line]
        self.assertEqual(len(rows), len(candidates))
        for name, wizard, preflight in rows:
            self.assertEqual(wizard, preflight, f"the two paths disagree about {name!r}")


class TestNodeEnvironmentContract(unittest.TestCase):
    def run_resolver(self, env, *positionals):
        args = " ".join(shlex.quote(value) for value in positionals)
        script = (
            SOURCE_PREFLIGHT
            + function_text("resolve_node_inputs")
            + f"\nresolve_node_inputs {args}\n"
            + "printf 'name=%s\\naddress=%s\\nnode=%s\\nreality=%s\\nuser=%s\\nport=%s\\nvision=%s\\n' "
            + '"$NODE_INPUT_NAME" "$NODE_INPUT_ADDRESS" "$NODE_INPUT_NODE_DOMAIN" '
            + '"$NODE_INPUT_REALITY_DOMAIN" "$NODE_INPUT_SSH_USER" "$NODE_INPUT_SSH_PORT" '
            + '"$NODE_INPUT_VISION_DOMAIN"\n'
        )
        return bash(script, env=env)

    def resolved(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)

    def environment(self, **overrides):
        values = {
            "GOWAVE_NODE_NAME": "node-env",
            "GOWAVE_NODE_IP": "203.0.113.10",
            "GOWAVE_NODE_DOMAIN": "node-env.example.com",
            "GOWAVE_REALITY_DOMAIN": "cdn.example.com",
        }
        values.update(overrides)
        return values

    def test_an_environment_only_invocation_resolves_every_field(self):
        facts = self.resolved(self.run_resolver(self.environment()))
        self.assertEqual(facts["name"], "node-env")
        self.assertEqual(facts["address"], "203.0.113.10")
        self.assertEqual(facts["node"], "node-env.example.com")
        self.assertEqual(facts["reality"], "cdn.example.com")
        self.assertEqual(facts["user"], "root")
        self.assertEqual(facts["port"], "22")
        self.assertEqual(facts["vision"], "")

    def test_an_empty_variable_counts_as_unset(self):
        result = self.run_resolver(self.environment(GOWAVE_SSH_USER="", GOWAVE_SSH_PORT=""))
        facts = self.resolved(result)
        self.assertEqual(facts["user"], "root")
        self.assertEqual(facts["port"], "22")

    def test_a_positional_overrides_its_variable(self):
        facts = self.resolved(
            self.run_resolver(
                self.environment(GOWAVE_NODE_NAME="node-env", GOWAVE_SSH_PORT="2222"),
                "node-pos", "", "", "", "", "2200",
            )
        )
        self.assertEqual(facts["name"], "node-pos")
        self.assertEqual(facts["address"], "203.0.113.10", "an empty positional must not clear the variable")
        self.assertEqual(facts["port"], "2200")

    def test_the_flag_overrides_the_vision_variable(self):
        facts = self.resolved(
            self.run_resolver(
                self.environment(GOWAVE_VISION_DOMAIN="vision-env.example.com"),
                "", "", "", "", "", "", "vision-flag.example.com",
            )
        )
        self.assertEqual(facts["vision"], "vision-flag.example.com")

    def test_an_invalid_environment_value_is_refused_on_its_field(self):
        result = self.run_resolver(self.environment(GOWAVE_NODE_IP="not-an-ip"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("node requires the Node address", result.stderr)

    def test_the_secret_is_not_an_input_of_this_contract(self):
        body = function_text("resolve_node_inputs")
        self.assertNotIn("SECRET", body)
        result = self.run_resolver(self.environment(GOWAVE_NODE_SECRET_KEY="sentinel-secret"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("sentinel-secret", result.stdout + result.stderr)


class TestNodePayloadContract(unittest.TestCase):
    """The Node side refuses the same fields, from the same module."""

    def contract(self, *values):
        args = " ".join(shlex.quote(value) for value in values)
        return bash(f"{SOURCE_PREFLIGHT}preflight_require_inputs node-payload {args}\n")

    def payload_main(self):
        text = NODE_AUTO.read_text(encoding="utf-8")
        # The payload entrypoint is the only line that starts with main(); the
        # derive_*_from_domain functions merely end in it.
        start = text.index("\nmain() {") + 1
        return text[start:text.index('\nmain "$@"', start)]

    def test_a_complete_node_invocation_passes(self):
        result = self.contract("node-1.example.com", "cdn.example.com", "", "3002")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_missing_node_domain_is_named(self):
        result = self.contract("", "cdn.example.com", "", "3002")
        self.assertEqual(result.returncode, 2)
        self.assertIn("node-payload requires the Node domain", result.stderr)

    def test_an_invalid_port_is_named(self):
        result = self.contract("node-1.example.com", "cdn.example.com", "", "70000")
        self.assertEqual(result.returncode, 2)
        self.assertIn("node-payload requires the Node port", result.stderr)

    def test_the_node_and_reality_domains_must_differ(self):
        result = self.contract("same.example.com", "SAME.example.com", "", "3002")
        self.assertEqual(result.returncode, 2)
        self.assertIn("differ", result.stderr)

    def test_a_vision_name_is_validated_when_present(self):
        malformed = self.contract("node-1.example.com", "cdn.example.com", "not_a_domain", "3002")
        self.assertEqual(malformed.returncode, 2)
        self.assertIn("the Vision domain", malformed.stderr)
        duplicate = self.contract("node-1.example.com", "cdn.example.com",
                                  "node-1.example.com", "3002")
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn("differ", duplicate.stderr)

    def test_the_payload_ships_the_module_instead_of_a_copy(self):
        text = NODE_AUTO.read_text(encoding="utf-8")
        self.assertEqual(text.count("preflight_require_inputs() {"), 0,
                         "the payload must not carry its own copy of the contract")
        self.assertEqual(text.count('cat "$preflight_module"'), 1)
        self.assertIn('preflight_module="$SCRIPT_DIR/modules/preflight.sh"', text)

    def test_the_contract_runs_before_the_first_mutation(self):
        body = self.payload_main()
        self.assertEqual(body.count("preflight_require_inputs node-payload "), 1,
                         "the Node payload must call the contract exactly once")
        contract = body.index("preflight_require_inputs node-payload ")
        self.assertLess(contract, body.index("bootstrap_early_tools"))
        self.assertLess(contract, body.index("acquire_mutation_lock"))
        self.assertLess(contract, body.index("verify_deploy_hook_preflight"))
        self.assertLess(contract, body.index("base64 -d > /run/gowave-acme-test-ca.pem"))
        # The traps that clean up after a refusal are installed before it.
        self.assertLess(body.index("trap 'handle_error"), contract)

    def test_there_is_exactly_one_payload_entrypoint_to_patch(self):
        # Task 3.2 counts the copies before the edit; this pins the count the
        # edit was made against, so a second entrypoint cannot appear silently.
        text = NODE_AUTO.read_text(encoding="utf-8")
        self.assertEqual(text.count("\nmain() {"), 1)


class TestPreflightProxyRefusal(unittest.TestCase):
    def resolver(self, directory, mapping):
        path = Path(directory) / "getent"
        marker = Path(directory) / "called"
        lines = ["#!/usr/bin/env bash", f'printf "%s\\n" "$2" >> {shlex.quote(str(marker))}']
        lines.append('case "$1" in')
        lines.append("  ahosts) ;;")
        lines.append("  *) exit 2 ;;")
        lines.append("esac")
        for name, address in mapping.items():
            lines.append(
                f'if [[ "$2" == {shlex.quote(name)} ]]; then '
                f"printf '%s STREAM %s\\n' {shlex.quote(address)} {shlex.quote(name)}; exit 0; fi"
            )
        lines.append("exit 2")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        path.chmod(0o755)
        # The directory, not the stub path: PATH is a list of directories, and a
        # file name there makes every lookup fall through to the real resolver.
        return str(Path(directory)), marker

    def direct_check(self, mapping, env=None, extra_args=()):
        with tempfile.TemporaryDirectory() as directory:
            bin_dir, marker = self.resolver(directory, mapping)
            args = " ".join(shlex.quote(value) for value in ("panel.example.com",) + extra_args)
            merged = {"PATH": f"{bin_dir}:{os.environ['PATH']}"}
            merged.update(env or {})
            result = bash(
                f"{SOURCE_PREFLIGHT}preflight_require_direct_dns {args}\n", env=merged
            )
            called = marker.read_text(encoding="utf-8") if marker.exists() else ""
        return result, called

    def test_a_proxied_reality_name_stops_the_run(self):
        result, called = self.direct_check(
            {"panel.example.com": "203.0.113.10", "cdn.example.com": "104.16.1.2"},
            extra_args=("cdn.example.com",),
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("cdn.example.com resolves to 104.16.1.2", result.stderr)
        self.assertIn("DNS-only", result.stderr)
        self.assertIn("panel.example.com", called, "the check must ask the resolver, not assume")

    def test_a_proxied_panel_name_stops_the_run(self):
        result, _ = self.direct_check({"panel.example.com": "172.64.0.9"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("panel.example.com", result.stderr)

    def test_a_proxied_vision_name_stops_the_run(self):
        result, _ = self.direct_check(
            {
                "panel.example.com": "203.0.113.10",
                "cdn.example.com": "203.0.113.11",
                "vision.example.com": "2606:4700:3033::6815:1a2f",
            },
            extra_args=("cdn.example.com", "vision.example.com"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("vision.example.com", result.stderr)

    def test_an_unproxied_deployment_proceeds(self):
        result, _ = self.direct_check(
            {"panel.example.com": "203.0.113.10", "cdn.example.com": "2001:db8::10"},
            extra_args=("cdn.example.com",),
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_an_unresolvable_name_is_reported_not_guessed(self):
        # The control name answers here, so the missing record is the finding.
        result, _ = self.direct_check({"panel.example.com": "203.0.113.10",
                                       "debian.org": "203.0.113.53"},
                                      extra_args=("missing.example.com",))
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not resolve missing.example.com", result.stderr)
        self.assertNotIn("resolver failure", result.stderr)

    def test_a_broken_local_resolver_is_not_a_wrong_record(self):
        # No name answers, not even the control: the planned record was never
        # disproved, so the run stops on the resolver instead of sending the
        # operator to edit a record that answers from elsewhere.
        result, _ = self.direct_check({"panel.example.com": "203.0.113.10"},
                                      extra_args=("missing.example.com",))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("resolver failure", result.stderr)
        self.assertIn("not proven wrong", result.stderr)
        self.assertNotIn("could not resolve missing.example.com", result.stderr)
        self.assertIn("Do not change records", result.stderr)

    def test_an_explicit_override_is_honoured(self):
        result, _ = self.direct_check(
            {"panel.example.com": "104.16.1.2"},
            env={"GOWAVE_PREFLIGHT_ALLOW_PROXIED": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("GOWAVE_PREFLIGHT_ALLOW_PROXIED=1", result.stderr)

    def test_an_operator_declared_range_replaces_the_snapshot(self):
        refused, _ = self.direct_check(
            {"panel.example.com": "203.0.113.10"},
            env={"GOWAVE_PREFLIGHT_PROXY_CIDRS": "203.0.113.0/24"},
        )
        self.assertEqual(refused.returncode, 1)
        self.assertIn("inside 203.0.113.0/24", refused.stderr)
        allowed, _ = self.direct_check(
            {"panel.example.com": "104.16.1.2"},
            env={"GOWAVE_PREFLIGHT_PROXY_CIDRS": "203.0.113.0/24"},
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def cidr(self, address, cidr):
        script = (
            SOURCE_PREFLIGHT
            + f"if preflight_cidr_match {shlex.quote(address)} {shlex.quote(cidr)}; "
            + "then echo inside; else echo outside; fi\n"
        )
        result = bash(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_ipv4_ranges_are_matched_by_prefix(self):
        self.assertEqual(self.cidr("104.16.5.5", "104.16.0.0/13"), "inside")
        self.assertEqual(self.cidr("104.23.255.255", "104.16.0.0/13"), "inside")
        self.assertEqual(self.cidr("104.32.0.1", "104.16.0.0/13"), "outside")
        self.assertEqual(self.cidr("203.0.113.10", "203.0.113.0/24"), "inside")

    def test_ipv6_ranges_are_matched_by_prefix(self):
        self.assertEqual(self.cidr("2606:4700:3033::6815:1a2f", "2606:4700::/32"), "inside")
        self.assertEqual(self.cidr("2606:4701::1", "2606:4700::/32"), "outside")
        # A /29 cuts inside the second group: 2a06:98c0..2a06:98c7.
        self.assertEqual(self.cidr("2a06:98c7::1", "2a06:98c0::/29"), "inside")
        self.assertEqual(self.cidr("2a06:98c8::1", "2a06:98c0::/29"), "outside")
        self.assertEqual(self.cidr("2001:db8::1", "2606:4700::/32"), "outside")

    def test_a_cross_family_range_never_matches(self):
        self.assertEqual(self.cidr("203.0.113.10", "2606:4700::/32"), "outside")
        self.assertEqual(self.cidr("2606:4700::1", "203.0.113.0/24"), "outside")


class TestPreflightDocumentation(unittest.TestCase):
    def test_every_documented_variable_is_read_by_the_contract(self):
        readmes = {
            name: (REPO_ROOT / name).read_text(encoding="utf-8")
            for name in ("README.md", "README.ru.md")
        }
        body = function_text("resolve_node_inputs")
        variables = (
            "GOWAVE_NODE_NAME",
            "GOWAVE_NODE_IP",
            "GOWAVE_NODE_DOMAIN",
            "GOWAVE_REALITY_DOMAIN",
            "GOWAVE_SSH_USER",
            "GOWAVE_SSH_PORT",
            "GOWAVE_VISION_DOMAIN",
        )
        for variable in variables:
            for name, readme in readmes.items():
                with self.subTest(page=name, variable=variable):
                    self.assertIn(variable, readme, f"{name} does not document {variable}")
            self.assertIn(variable, body, f"resolve_node_inputs does not read {variable}")

    def test_the_usage_text_names_the_environment_contract(self):
        source = GOWAVE_AUTO.read_text(encoding="utf-8")
        usage = source[source.index('echo "Usage: gowave-auto.sh node add'):]
        usage = usage[: usage.index("\n", usage.index("\n") + 1)]
        for variable in ("GOWAVE_NODE_NAME", "GOWAVE_NODE_IP", "GOWAVE_NODE_DOMAIN",
                         "GOWAVE_REALITY_DOMAIN", "GOWAVE_SSH_USER", "GOWAVE_SSH_PORT",
                         "GOWAVE_VISION_DOMAIN"):
            self.assertIn(variable, usage)


class TestHysteria2PreflightAndHealth(unittest.TestCase):
    def test_udp_443_conflict_refuses_unrelated_listener_and_allows_managed_node(self):
        script = (
            SOURCE_PREFLIGHT
            + 'ss() { echo \'UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:(("caddy",pid=4242,fd=8))\'; }\n'
            + 'preflight_pid_is_managed() { return 1; }\n'
            + 'check_udp_port_availability 443\n'
        )
        refused = bash(script)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("UDP port 443", refused.stderr)
        self.assertIn("4242", refused.stderr)

        managed_script = (
            SOURCE_PREFLIGHT
            + 'ss() { echo \'UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:(("rw-core",pid=4242,fd=8))\'; }\n'
            + 'preflight_pid_is_managed() { [[ "$1" == "4242" ]]; }\n'
            + 'check_udp_port_availability 443\n'
        )
        allowed = bash(managed_script)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def test_hysteria2_health_checks_listener_and_preserves_legacy_and_panel_only(self):
        health_fn = function_text("check_hysteria2_health")
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "state.json"

            # 1. Enabled Hysteria2 with missing UDP/443 listener fails non-zero
            state_path.write_text(
                '{"installationMode":"all-in-one","hysteria2":{"enabled":true,"port":443,"protocol":"udp","families":["ipv4"]}}',
                encoding="utf-8",
            )
            missing = bash(
                f'STATE_FILE={shlex.quote(str(state_path))}\n'
                + 'ss() { return 0; }\n'
                + health_fn
                + '\ncheck_hysteria2_health\n'
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("UDP/443", missing.stderr)

            # 2. Enabled Hysteria2 with listener owned by gowave-node.service passes
            healthy = bash(
                SOURCE_PREFLIGHT
                + f'STATE_FILE={shlex.quote(str(state_path))}\n'
                + 'ss() { echo \'UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:(("rw-core",pid=777,fd=9))\'; }\n'
                + 'preflight_pid_is_managed() { [[ "$1" == "777" ]]; }\n'
                + health_fn
                + '\ncheck_hysteria2_health\n'
            )
            self.assertEqual(healthy.returncode, 0, healthy.stderr)

            # 3. Panel-only and legacy states without hysteria2 remain unaffected
            for payload in (
                '{"installationMode":"panel-only"}',
                '{"installationMode":"all-in-one","nodes":[{"name":"local-node"}]}',
            ):
                state_path.write_text(payload, encoding="utf-8")
                noop = bash(
                    f'STATE_FILE={shlex.quote(str(state_path))}\n'
                    + 'ss() { return 0; }\n'
                    + health_fn
                    + '\ncheck_hysteria2_health\n'
                )
                self.assertEqual(noop.returncode, 0, noop.stderr)


if __name__ == "__main__":
    unittest.main()
