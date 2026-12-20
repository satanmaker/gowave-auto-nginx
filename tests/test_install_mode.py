#!/usr/bin/env python3
"""Suite nonroot: the install mode contract, Panel-only rendering and provisioning.

The provisioning tests execute the same heredoc the installer feeds to python3,
with a stub GoWave client on PYTHONPATH, so the call order and the state document
are observed rather than inferred from the source text.
"""
import http.server
import json
import os
import shlex
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
GOWAVE_AUTO = REPO_ROOT / "gowave-auto.sh"
INSTALL_ARGS_SH = REPO_ROOT / "modules" / "install_args.sh"
NGINX_SH = REPO_ROOT / "modules" / "nginx.sh"
API_CLIENT = REPO_ROOT / "modules" / "api_client.py"
sys.path.insert(0, str(REPO_ROOT))

from modules.api_client import GoWaveClient  # noqa: E402

INSTALL_HEREDOC_MARKER = (
    '"$JOURNAL_FILE" "$STATE_FILE" "$CREDENTIALS_FILE" "$vision_domain" "$install_mode" '
    '3<<< "$admin_pass"'
)
NODE_ADD_HEREDOC_MARKER = (
    '"$node_port" "$admin_user" "$JOURNAL_FILE" "$STATE_FILE" "$vision_domain" '
    '3<<< "$admin_pass"'
)

STUB_CLIENT = r'''
import json
import os

DEFAULT_GEODATA_CRON = "@every 15m"


def _log(name, *args):
    with open(os.environ["CALL_LOG"], "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"name": name, "args": [repr(arg) for arg in args]}) + "\n")


class GoWaveNodeNameTaken(Exception):
    pass


class GoWaveClient:
    def __init__(self, base_url):
        self.base_url = base_url
        self.transaction_callback = None
        self.transaction_entities = []

    def register_initial_admin(self, username, password):
        _log("register_initial_admin", username)

    def login(self, username, password):
        _log("login", username)

    def existing_reality_material(self, *args):
        _log("existing_reality_material", *args)
        return None

    def generate_x25519(self):
        _log("generate_x25519")
        return {"privateKey": "private-stub", "publicKey": "public-stub"}

    def compile_config_profile(self, *args, **kwargs):
        _log("compile_config_profile")
        return "{}"

    def provision_config_profile(self, profile_name, raw_config):
        _log("provision_config_profile", profile_name)
        return {
            "profile_uuid": "profile-stub",
            "inbounds": [
                {"uuid": "inbound-stub-1", "tag": "vless-reality-local-node"},
                {"uuid": "inbound-stub-2", "tag": "vless-xhttp-local-node"},
            ],
        }

    def associate_node(self, *args, **kwargs):
        _log("associate_node", *args)
        if kwargs.get("country_code"):
            _log("associate_node_country", kwargs["country_code"])
        return "node-stub"

    def list_nodes(self):
        # The registration reads the Panel's inventory before it writes; this
        # stub Panel holds no nodes, which is the state a first add meets.
        return []

    def provision_internal_squad(self, *args):
        _log("provision_internal_squad", *args)
        name = str(args[0]) if args else ""
        if name.startswith("Direct:"):
            return os.environ.get("STUB_DIRECT_SQUAD", "direct-squad-stub")
        return os.environ.get("STUB_SQUAD", "squad-stub")

    def provision_hosts(self, profile_uuid, inbounds, node_uuid, squad_uuid, *args, **kwargs):
        _log("provision_hosts", squad_uuid)
        if kwargs.get("known_host_uuids"):
            _log("provision_hosts_known", *kwargs["known_host_uuids"])
        if kwargs.get("country"):
            _log("provision_hosts_country", kwargs["country"])
        if kwargs.get("extra_squad_uuids"):
            _log("provision_hosts_extra_squads", *kwargs["extra_squad_uuids"])
        return ["host-stub"]

    def _record_transaction_entity(self, *args, **kwargs):
        _log("transaction_entity", *args)

    def request(self, method, endpoint, data=None, **kwargs):
        _log("request", method, endpoint, data)
        return {"response": {}}

    def provision_user(self, username, squad_uuid, **kwargs):
        _log("provision_user", username, squad_uuid)
        return "short-stub"

    def get_user_by_username(self, username):
        groups = [
            item for item in (os.environ.get("STUB_USER_SQUADS") or "").split(",") if item
        ]
        return {
            "id": 1,
            "uuid": "user-stub",
            "username": username,
            "status": "ACTIVE",
            "shortUuid": "short-stub",
            "activeInternalSquads": [{"uuid": group} for group in groups],
        }

    def attach_squad_to_user(self, username, squad_uuid):
        _log("attach_squad_to_user", username, squad_uuid)
        return os.environ.get("STUB_ATTACH", "True") != "None"

    def ensure_api_token(self, **kwargs):
        _log("ensure_api_token")
        return {"token": "token-stub"}


def atomic_write_state(state, path):
    _log("atomic_write_state", json.dumps(state, sort_keys=True))
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(state, handle)


def save_credentials(admin_user, admin_password, panel_url, token, path, login_url=None):
    _log("save_credentials", admin_user, panel_url)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(f"ADMIN_USERNAME={admin_user}\nADMIN_PASSWORD={admin_password}\n")


'''

STUB_RECOVERY = r'''
import json
import os


def write_journal_atomically(path, data):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
'''

STUB_CASCADE = r'''
import os


def direct_node_squad_name(node_name):
    return f"Direct: {str(node_name).strip()}"


def cascade_plan_participant_keys(env=None):
    environ = os.environ if env is None else env
    raw = str(environ.get("GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS") or "").strip()
    return {part for part in raw.replace(",", " ").split() if part}


def plan_node_is_cascade_participant(plan_key, env=None):
    key = str(plan_key or "").strip()
    return bool(key) and key in cascade_plan_participant_keys(env)


def user_squad_uuids(user):
    if not isinstance(user, dict):
        return []
    out = []
    for item in user.get("activeInternalSquads") or []:
        uid = item.get("uuid") if isinstance(item, dict) else item
        if uid and str(uid) not in out:
            out.append(str(uid))
    return out


def default_user_uses_cascade_groups(default_user, cascades):
    groups = set(user_squad_uuids(default_user))
    squads = {
        str(cdata.get("client_squad_uuid"))
        for cdata in (cascades or {}).values()
        if isinstance(cdata, dict) and cdata.get("client_squad_uuid")
    }
    return bool(groups & squads)


def grant_squad_to_user(client, username, squad_uuid, *, record_journal=None):
    user = client.get_user_by_username(username)
    if not isinstance(user, dict):
        return False
    current = user_squad_uuids(user)
    if str(squad_uuid) in current:
        return False
    key = user.get("uuid") or user.get("id")
    client._record_transaction_entity(
        "user", key, "updated", {"activeInternalSquads": current}
    )
    if record_journal is not None:
        record_journal()
    client.request("PATCH", f"/api/users/{key}", {
        "activeInternalSquads": [*current, str(squad_uuid)],
    })
    return True
'''


def _run_bash(script, timeout=60, env=None):
    return subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=timeout,
        env={**os.environ, **(env or {})},
    )


def _quote(*values):
    return " ".join(shlex.quote(str(value)) for value in values)


def _heredoc_after(marker):
    text = GOWAVE_AUTO.read_text(encoding="utf-8")
    at = text.index(marker)
    opener = text.index("<<'PY'", at) + len("<<'PY'")
    # The opener line may carry a status capture after the redirection
    # (`<<'PY' || register_rc=$?`), so the body starts after that line ends.
    start = text.index("\n", opener) + 1
    end = text.index("\nPY\n", start)
    return text[start:end]


def _prepare_stub_tree(root):
    """Write the stub modules package the extracted heredoc imports."""
    modules = root / "modules"
    modules.mkdir()
    (modules / "__init__.py").write_text("", encoding="utf-8")
    # `confirmed_country` is the shipped helper rather than a stub copy: the
    # country a node entry keeps across an unasked run is what these tests read,
    # and a second implementation here could drift from the one that runs.
    reexport = (
        "import importlib.util as _importlib_util\n"
        f"_spec = _importlib_util.spec_from_file_location('_shipped_api_client', {str(API_CLIENT)!r})\n"
        "_shipped = _importlib_util.module_from_spec(_spec)\n"
        "_spec.loader.exec_module(_shipped)\n"
        "confirmed_country = _shipped.confirmed_country\n"
        # The state writer the `node add` heredoc imports: a stub that mirrors the
        # module's API has to carry every name that heredoc asks for.
        "record_node_in_state = _shipped.record_node_in_state\n"
    )
    (modules / "api_client.py").write_text(
        "from json import dumps as _dumps\n" + reexport + STUB_CLIENT, encoding="utf-8"
    )
    (modules / "recovery.py").write_text(STUB_RECOVERY, encoding="utf-8")
    (modules / "egress.py").write_text(
        "import os\n"
        "def measure_egress_ipv4(env=None, *, fetcher=None):\n"
        "    return (os.environ.get('GOWAVE_STUB_EGRESS_IP') or '').strip() or None\n",
        encoding="utf-8",
    )
    (modules / "cascade.py").write_text(STUB_CASCADE, encoding="utf-8")


def _call_log(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class TestInstallArgumentContract(unittest.TestCase):
    def parse(self, *args):
        script = (
            f'source "{INSTALL_ARGS_SH}" && parse_install_arguments {_quote(*args)}; '
            "status=$?; printf 'STATUS=%s\\n' \"$status\"; "
            "printf 'MODE=%s\\n' \"${GOWAVE_INSTALL_MODE:-}\"; "
            "for value in \"${GOWAVE_INSTALL_POSITIONAL[@]:-}\"; do "
            "printf 'ARG=%s\\n' \"$value\"; done"
        )
        return _run_bash(script)

    def values(self, finished, prefix):
        return [line[len(prefix):] for line in finished.stdout.splitlines() if line.startswith(prefix)]

    def test_default_mode_is_all_in_one(self):
        finished = self.parse("panel.example.com", "cdn.example.com", "ops@example.com")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual(self.values(finished, "STATUS="), ["0"])
        self.assertEqual(self.values(finished, "MODE="), ["all-in-one"])
        self.assertEqual(
            self.values(finished, "ARG="),
            ["panel.example.com", "cdn.example.com", "ops@example.com"],
        )

    def test_panel_only_flag_is_accepted_in_either_position(self):
        for args in (
            ("--panel-only", "panel.example.com", "cdn.example.com", "ops@example.com"),
            ("panel.example.com", "cdn.example.com", "ops@example.com", "--panel-only"),
            ("panel.example.com", "cdn.example.com", "--panel-only", "ops@example.com"),
        ):
            finished = self.parse(*args)
            self.assertEqual(finished.returncode, 0, finished.stderr)
            self.assertEqual(self.values(finished, "MODE="), ["panel-only"])
            self.assertEqual(
                self.values(finished, "ARG="),
                ["panel.example.com", "cdn.example.com", "ops@example.com"],
            )

    def test_explicit_mode_spellings_are_accepted(self):
        for args, expected in (
            (("--mode", "panel-only", "p.example.com", "c.example.com", "o@example.com"), "panel-only"),
            (("--mode=all-in-one", "p.example.com", "c.example.com", "o@example.com"), "all-in-one"),
            (("--mode=panel-only", "p.example.com", "c.example.com", "o@example.com"), "panel-only"),
        ):
            finished = self.parse(*args)
            self.assertEqual(finished.returncode, 0, finished.stderr)
            self.assertEqual(self.values(finished, "MODE="), [expected])

    def test_unknown_option_and_missing_mode_value_are_refused(self):
        for args, expected in (
            (("--bogus",), "unknown install option"),
            (("--mode",), "--mode requires"),
            (("--mode", "sideways"), "unsupported installation mode"),
        ):
            finished = self.parse(*args)
            self.assertNotEqual(finished.returncode, 0)
            self.assertIn(expected, finished.stderr)

    def test_panel_only_refuses_a_vision_domain(self):
        finished = self.parse(
            "--panel-only", "p.example.com", "c.example.com", "o@example.com", "v.example.com"
        )
        self.assertNotEqual(finished.returncode, 0)
        self.assertIn("no Vision domain", finished.stderr)


class TestPanelOnlyNginxRendering(unittest.TestCase):
    def render(self, mode, vision="", cover="", panel="panel.example.com", reality="cdn.example.com"):
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "gowave-stream.conf"
            inet6 = Path(tmpdir) / "if_inet6"
            command = (
                f'source "{NGINX_SH}" && generate_stream_config {_quote(panel, reality, out, inet6, vision, cover, mode)}'
            )
            finished = _run_bash(command, env={"GOWAVE_COVER_WWW": "yes"})
            self.assertEqual(finished.returncode, 0, finished.stderr)
            return out.read_text(encoding="utf-8")

    def map_block(self, content):
        start = content.index("map $ssl_preread_server_name $sni_backend {")
        end = content.index("}", start) + 1
        return content[start:end]

    def test_all_in_one_map_keeps_the_traffic_backends(self):
        block = self.map_block(self.render("all-in-one", vision="vision.example.com", cover="example.com"))
        self.assertIn("panel.example.com 127.0.0.1:7443;", block)
        self.assertIn("cdn.example.com 127.0.0.1:8443;", block)
        self.assertIn("vision.example.com 127.0.0.1:8444;", block)
        self.assertIn("example.com 127.0.0.1:9443;", block)
        self.assertIn("www.example.com 127.0.0.1:9443;", block)
        self.assertIn("default 127.0.0.1:8443;", block)

    def test_panel_only_map_has_no_closed_traffic_port(self):
        content = self.render(
            "panel-only", vision="vision.example.com", cover="example.com"
        )
        block = self.map_block(content)
        self.assertIn("panel.example.com 127.0.0.1:7443;", block)
        self.assertIn("cdn.example.com 127.0.0.1:9443;", block)
        self.assertIn("example.com 127.0.0.1:9443;", block)
        self.assertIn("www.example.com 127.0.0.1:9443;", block)
        self.assertIn("default 127.0.0.1:9443;", block)
        self.assertNotIn("8443", content)
        self.assertNotIn("8444", content)

    def test_a_domain_change_keeps_the_panel_only_shape(self):
        first = self.render("panel-only", cover="example.com")
        second = self.render(
            "panel-only", panel="new-panel.example.com", reality="new-cdn.example.com", cover="example.com"
        )
        for content in (first, second):
            block = self.map_block(content)
            self.assertNotIn("8443", block)
            self.assertNotIn("8444", block)
            self.assertIn("default 127.0.0.1:9443;", block)
        self.assertEqual(first.count("\n"), second.count("\n"))

    def test_cover_vhost_uses_the_reality_lineage(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "gowave-cover.conf"
            cover = Path(tmpdir) / "cover-reality"
            command = (
                f'source "{NGINX_SH}" && generate_cover_vhost '
                f'{_quote("cdn.example.com", out, "nginx", cover, "example.com")}'
            )
            finished = _run_bash(command)
            self.assertEqual(finished.returncode, 0, finished.stderr)
            content = out.read_text(encoding="utf-8")
            self.assertIn("ssl_certificate /etc/letsencrypt/live/cdn.example.com/fullchain.pem;", content)
            self.assertIn("ssl_certificate_key /etc/letsencrypt/live/cdn.example.com/privkey.pem;", content)

    def test_a_selected_www_alias_redirects_to_the_apex(self):
        """The alias is one certificate and one redirect, not a second site."""
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "gowave-cover.conf"
            cover = Path(tmpdir) / "cover-reality"
            command = (
                f'source "{NGINX_SH}" && export GOWAVE_COVER_WWW=yes && generate_cover_vhost '
                f'{_quote("cdn.example.com", out, "nginx", cover, "example.com")}'
            )
            finished = _run_bash(command)
            self.assertEqual(finished.returncode, 0, finished.stderr)
            content = out.read_text(encoding="utf-8")
        self.assertIn("server_name cdn.example.com example.com;", content)
        self.assertIn("server_name www.example.com;", content)
        self.assertIn("return 301 https://example.com$request_uri;", content)
        # One certificate serves both names; the redirect block does not render
        # the site a second time.
        self.assertEqual(content.count("root /"), 1)

    def test_without_the_alias_no_www_block_is_rendered(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "gowave-cover.conf"
            cover = Path(tmpdir) / "cover-reality"
            command = (
                f'source "{NGINX_SH}" && export GOWAVE_COVER_WWW=no && generate_cover_vhost '
                f'{_quote("cdn.example.com", out, "nginx", cover, "example.com")}'
            )
            finished = _run_bash(command)
            self.assertEqual(finished.returncode, 0, finished.stderr)
            content = out.read_text(encoding="utf-8")
        self.assertNotIn("www.example.com", content)
        self.assertNotIn("return 301", content)


class TestInstallSourceContract(unittest.TestCase):
    def test_panel_only_skips_the_vision_fallback_and_the_local_node(self):
        text = GOWAVE_AUTO.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            r'\[\[ "\$mode" != all-in-one \|\| -z "\$vision" \]\] \|\| generate_vision_fallback_vhost',
        )
        self.assertRegex(
            text,
            r'if \[\[ "\$install_mode" == "all-in-one" \]\]; then\s*\n\s*local secret_key',
        )

    def test_node_add_takes_the_squad_from_the_call_that_provides_it(self):
        body = _heredoc_after(NODE_ADD_HEREDOC_MARKER)
        self.assertIn('squad_uuid = client.provision_internal_squad(', body)
        self.assertNotIn('state_data.get("squadUuid")', body)
        self.assertLess(
            body.index("squad_uuid = client.provision_internal_squad("),
            body.index("client.provision_hosts("),
        )

    def test_install_records_the_owned_names_before_issuing_certificates(self):
        """A run that dies mid-issuance still leaves the selection it made.

        The record is also the only place the role and the SAN sets exist for a
        later migration: re-deriving them from the transport names is exactly
        the suffix guess this change removed.
        """
        text = GOWAVE_AUTO.read_text(encoding="utf-8")
        self.assertLess(
            text.index('record_domain_ownership "$STATE_FILE" panel'),
            text.index("Acquiring Let's Encrypt TLS certificate for Panel"),
            "ownership must be recorded before the first issuance",
        )
        self.assertIn('reality_cert_args+=(-d "$cover_name")', text)
        self.assertIn("reality_cert_flags+=(--expand)", text)

    def test_renewal_dry_run_separates_endpoint_and_skips_random_delay(self):
        """Issuance and dry-run endpoints are separated, and only dry runs skip random sleep.

        Default or explicit production issuance must keep targeting production
        without `--no-random-sleep-on-renew`, while installation-time renewal
        dry runs always target Let's Encrypt staging (or the validated pinned
        Pebble fixture with its CA trust intact) with `--no-random-sleep-on-renew`.
        Scheduled renewal files and deploy hooks must remain untouched.
        """
        import hashlib
        text = GOWAVE_AUTO.read_text(encoding="utf-8")
        nginx_text = (REPO_ROOT / "modules" / "nginx.sh").read_text(encoding="utf-8")
        install = text[text.index("cmd_install() {"):]
        install = install[:install.index("\n}\n")]

        # Call site passes only the lineage; issuance args are never forwarded.
        dry_run = install.index("verify_renewal_dry_run")
        self.assertIn('verify_renewal_dry_run "$owned_lineage"', install[dry_run:dry_run + 120])
        self.assertNotIn('"${certbot_extra_args[@]}"', install[dry_run:dry_run + 120])

        # Scheduled renewal configuration and deploy hooks are not modified with the flag.
        self.assertNotIn("--no-random-sleep-on-renew", text)
        hook_body = nginx_text[nginx_text.index("install_managed_deploy_hook() {"):]
        hook_body = hook_body[:hook_body.index("\n}\n")]
        self.assertNotIn("--no-random-sleep-on-renew", hook_body)
        self.assertNotIn("cli.ini", nginx_text)
        self.assertNotIn("certbot.timer", text)

        staging = "https://acme-staging-v02.api.letsencrypt.org/directory"
        production = "https://acme-v02.api.letsencrypt.org/directory"
        pebble = "https://pebble.testbed.internal:14000/dir"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            calls = tmp / "calls.jsonl"
            fake_certbot = bin_dir / "certbot"
            fake_certbot.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                f"with open({str(calls)!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps({\n"
                "        'argv': sys.argv[1:],\n"
                "        'REQUESTS_CA_BUNDLE': os.environ.get('REQUESTS_CA_BUNDLE', ''),\n"
                "        'SSL_CERT_FILE': os.environ.get('SSL_CERT_FILE', ''),\n"
                "    }) + '\\n')\n",
                encoding="utf-8",
            )
            fake_certbot.chmod(0o755)

            ca_file = tmp / "pebble-ca.pem"
            ca_file.write_bytes(b"-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n")
            ca_sha = hashlib.sha256(ca_file.read_bytes()).hexdigest()

            def run_pair(extra_env: dict[str, str]):
                if calls.exists():
                    calls.unlink()
                env = os.environ.copy()
                env["PATH"] = f"{bin_dir}:{env['PATH']}"
                for key in (
                    "GOWAVE_ACME_SERVER",
                    "GOWAVE_ACME_TEST_MODE",
                    "GOWAVE_ACME_TEST_CA_FILE",
                    "GOWAVE_ACME_TEST_CA_SHA256",
                ):
                    env.pop(key, None)
                env.update(extra_env)
                script = (
                    f'source "{REPO_ROOT / "modules" / "nginx.sh"}"\n'
                    'certbot_extra_args=()\n'
                    'if [[ -n "${GOWAVE_ACME_SERVER:-}" ]]; then\n'
                    '    certbot_extra_args+=(--server "$GOWAVE_ACME_SERVER")\n'
                    'fi\n'
                    'run_certbot certonly --webroot -w /var/www/gowave-acme '
                    '-d panel.example.com --cert-name panel.example.com '
                    '--non-interactive --agree-tos -m ops@example.com --keep-until-expiring '
                    '"${certbot_extra_args[@]}"\n'
                    'verify_renewal_dry_run "panel.example.com"\n'
                )
                res = subprocess.run(["bash", "-Eeuo", "pipefail", "-c", script],
                                     capture_output=True, text=True, env=env)
                records = (
                    [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
                    if calls.exists() else []
                )
                return res, records

            # 1. Default issuance: certonly uses Certbot's production default, dry run uses staging.
            res, records = run_pair({})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(len(records), 2, records)
            certonly, dryrun = records
            self.assertEqual(certonly["argv"][0], "certonly")
            self.assertNotIn("--server", certonly["argv"])
            self.assertNotIn("--no-random-sleep-on-renew", certonly["argv"])
            self.assertEqual(dryrun["argv"][:2], ["renew", "--dry-run"])
            self.assertIn("--no-random-sleep-on-renew", dryrun["argv"])
            self.assertEqual(dryrun["argv"][dryrun["argv"].index("--server") + 1], staging)
            self.assertEqual(dryrun["REQUESTS_CA_BUNDLE"], "")

            # 2. Explicit production issuance: certonly uses production, dry run still uses staging.
            res, records = run_pair({"GOWAVE_ACME_SERVER": production})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(len(records), 2, records)
            certonly, dryrun = records
            self.assertEqual(certonly["argv"][certonly["argv"].index("--server") + 1], production)
            self.assertNotIn("--no-random-sleep-on-renew", certonly["argv"])
            self.assertIn("--no-random-sleep-on-renew", dryrun["argv"])
            self.assertEqual(dryrun["argv"][dryrun["argv"].index("--server") + 1], staging)
            self.assertEqual(dryrun["REQUESTS_CA_BUNDLE"], "")

            # 3. Fixture mode: both target pinned Pebble with CA trust intact; flag only on dry run.
            res, records = run_pair({
                "GOWAVE_ACME_TEST_MODE": "1",
                "GOWAVE_ACME_SERVER": pebble,
                "GOWAVE_ACME_TEST_CA_FILE": str(ca_file),
                "GOWAVE_ACME_TEST_CA_SHA256": ca_sha,
            })
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(len(records), 2, records)
            certonly, dryrun = records
            self.assertEqual(certonly["argv"][certonly["argv"].index("--server") + 1], pebble)
            self.assertNotIn("--no-random-sleep-on-renew", certonly["argv"])
            self.assertEqual(certonly["REQUESTS_CA_BUNDLE"], str(ca_file))
            self.assertEqual(certonly["SSL_CERT_FILE"], str(ca_file))
            self.assertIn("--no-random-sleep-on-renew", dryrun["argv"])
            self.assertEqual(dryrun["argv"][dryrun["argv"].index("--server") + 1], pebble)
            self.assertEqual(dryrun["REQUESTS_CA_BUNDLE"], str(ca_file))
            self.assertEqual(dryrun["SSL_CERT_FILE"], str(ca_file))

            # 4. Fixture mode with bad CA digest fails closed before invoking certbot for dry run.
            if calls.exists():
                calls.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"
            env.update({
                "GOWAVE_ACME_TEST_MODE": "1",
                "GOWAVE_ACME_SERVER": pebble,
                "GOWAVE_ACME_TEST_CA_FILE": str(ca_file),
                "GOWAVE_ACME_TEST_CA_SHA256": "0" * 64,
            })
            bad = subprocess.run(
                ["bash", "-Eeuo", "pipefail", "-c",
                 f'source "{REPO_ROOT / "modules" / "nginx.sh"}" && verify_renewal_dry_run "panel.example.com"'],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(calls.exists(), "bad CA digest must refuse before running certbot")

    def test_domain_change_reads_the_recorded_mode(self):
        text = GOWAVE_AUTO.read_text(encoding="utf-8")
        self.assertIn("install_mode=$(installation_mode_from_state)", text)
        self.assertRegex(
            text,
            r'generate_stream_config "\$new_panel_domain" .*"\$cover_domain" "\$install_mode"',
        )


class TestLocalNodeOrder(unittest.TestCase):
    """The local node asks its country, then its name, and neither answer aborts.

    The address is the Panel's own and its probe runs before the first mutation,
    so this is the step after the node serves. A failed country lookup and an
    empty name are answers, not failures: the install is past its mutation point
    and the historical name is better than an abort.
    """

    def identity(self, country_ok=1, name_ok=1, interactive=1, name_country="",
                 known_name=""):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "calls.log"
            script = (
                f"source {shlex.quote(str(REPO_ROOT / 'modules' / 'i18n.sh'))}\n"
                f"source {shlex.quote(str(REPO_ROOT / 'modules' / 'geoip.sh'))}\n"
                f"source {shlex.quote(str(REPO_ROOT / 'modules' / 'wizard.sh'))}\n"
                f"LOG={shlex.quote(str(log))}\n"
                f"COUNTRY_OK={country_ok} NAME_OK={name_ok} INTERACTIVE={interactive}\n"
                f"NAME_COUNTRY={shlex.quote(name_country)}\n"
                "wizard_should_run() { (( INTERACTIVE == 1 )); }\n"
                "wizard_local_exit_country() { printf 'COUNTRY\\n' >> \"$LOG\";"
                " if (( COUNTRY_OK == 1 )); then printf 'DE'; return 0; fi; return 1; }\n"
                "wizard_read_node_name() { printf 'NAME:%s:%s\\n' \"$1\" \"$2\" >> \"$LOG\";"
                " GOWAVE_NODE_NAME_COUNTRY=\"$NAME_COUNTRY\";"
                " if (( NAME_OK == 1 )); then printf 'NL 1'; return 0; fi; return 1; }\n"
                "rc=0\n"
                "wizard_local_node_identity 127.0.0.1" + (f" {shlex.quote(known_name)}" if known_name else "") + " || rc=$?\n"
                'printf \'\\nRC=%s\\n\' "$rc"\n'
            )
            result = subprocess.run(["bash", "-c", script], capture_output=True,
                                    text=True, check=False, timeout=60)
            calls = log.read_text() if log.exists() else ""
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 2, result.stdout)
        country, name = lines[0].split("\t")
        self.assertEqual(lines[1], "RC=0")
        return country, name, calls, result.stderr

    def test_the_country_is_asked_before_the_name(self):
        country, name, calls, _ = self.identity()
        self.assertEqual((country, name), ("DE", "NL 1"))
        self.assertLess(calls.index("COUNTRY"), calls.index("NAME:"))
        self.assertIn("NAME:DE:127.0.0.1", calls,
                      "the name was asked without the country that precedes it")

    def test_an_unknown_country_does_not_abort_and_the_name_is_still_asked(self):
        country, name, calls, _ = self.identity(country_ok=0)
        self.assertEqual(country, "")
        self.assertEqual(name, "NL 1")
        self.assertIn("NAME::127.0.0.1", calls)

    def test_an_empty_name_keeps_the_historical_one(self):
        country, name, _calls, _ = self.identity(name_ok=0)
        self.assertEqual(country, "DE")
        self.assertEqual(name, "local-node")

    def test_a_non_interactive_run_asks_only_the_country(self):
        country, name, calls, _ = self.identity(interactive=0)
        self.assertEqual((country, name), ("DE", "local-node"))
        self.assertIn("COUNTRY", calls)
        self.assertNotIn("NAME:", calls)

    def test_a_pasted_flag_country_is_adopted_when_the_lookup_found_none(self):
        country, name, _calls, _ = self.identity(country_ok=0, name_country="NL")
        self.assertEqual((country, name), ("NL", "NL 1"))

    def test_a_registered_name_is_not_asked_again(self):
        country, name, calls, _ = self.identity(known_name="ams-01")
        self.assertEqual((country, name), ("DE", "ams-01"))
        self.assertNotIn("NAME:", calls)


class TestInstallProvisioning(unittest.TestCase):
    def run_install_heredoc(self, mode, vision="", env="", state_seed=None):
        body = _heredoc_after(INSTALL_HEREDOC_MARKER)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            script_dir = root / "stub-src"
            script_dir.mkdir()
            _prepare_stub_tree(script_dir)
            script = root / "install_provision.py"
            script.write_text(body, encoding="utf-8")
            state = root / "state.json"
            if state_seed is not None:
                state.write_text(json.dumps(state_seed), encoding="utf-8")
            journal = root / "journal.json"
            credentials = root / "credentials.txt"
            log = root / "calls.jsonl"
            command = (
                f'CALL_LOG={shlex.quote(str(log))} {env}python3 {shlex.quote(str(script))} '
                f'{_quote(script_dir, "panel.example.com", "cdn.example.com", "admin", journal, state, credentials, vision, mode)} '
                f"3<<<'admin-password'"
            )
            finished = _run_bash(command)
            return (
                finished,
                _call_log(log),
                state.read_text(encoding="utf-8") if state.exists() else None,
                credentials.exists(),
            )

    def test_provisioning_preserves_the_domain_ownership_record(self):
        seed = {
            "domainOwnership": {
                "role": "panel",
                "names": {"panel": "panel.example.com", "reality": "cdn.example.com"},
                "sans": {"panel": ["panel.example.com"], "reality": ["cdn.example.com"]},
            },
            "certificateLineages": {"panel": "panel.example.com"},
        }
        for mode in ("all-in-one", "panel-only"):
            with self.subTest(mode=mode):
                finished, _calls, state, _credentials = self.run_install_heredoc(mode, state_seed=seed)
                self.assertEqual(finished.returncode, 0, finished.stderr)
                document = json.loads(state)
                self.assertEqual(document["domainOwnership"], seed["domainOwnership"])
                self.assertEqual(document["certificateLineages"], seed["certificateLineages"])
                self.assertEqual(document["installationMode"], mode)

    def test_all_in_one_provisions_the_local_node_in_order(self):
        finished, calls, state, _credentials = self.run_install_heredoc("all-in-one")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        names = [call["name"] for call in calls]
        expected = [
            "register_initial_admin",
            "login",
            "existing_reality_material",
            "generate_x25519",
            "compile_config_profile",
            "provision_config_profile",
            "associate_node",
            "provision_internal_squad",
            "provision_hosts",
            "provision_user",
            "ensure_api_token",
            "save_credentials",
            "atomic_write_state",
        ]
        self.assertEqual(names, expected)
        document = json.loads(state)
        self.assertEqual(document["installationMode"], "all-in-one")
        self.assertEqual(document["schemaVersion"], 2)
        self.assertEqual(document["defaultUserId"], 1)
        self.assertEqual(document["squadUuid"], "squad-stub")
        self.assertEqual([node["name"] for node in document["nodes"]], ["local-node"])

    def test_the_state_records_the_hosts_the_run_owns(self):
        finished, calls, state, _credentials = self.run_install_heredoc("all-in-one")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        document = json.loads(state)
        self.assertEqual(document["nodes"][0]["hostUuids"], ["host-stub"])

    def test_a_fresh_cascade_plan_creates_default_user_without_the_broad_squad(self):
        finished, calls, state, _credentials = self.run_install_heredoc("all-in-one", env="GOWAVE_CASCADE_PLANNED=1 ")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        user_calls = [call for call in calls if call["name"] == "provision_user"]
        self.assertEqual(user_calls[0]["args"], ["'default-user'", "None"])
        self.assertEqual(json.loads(state)["defaultUserId"], 1)
        plain, plain_calls, _state, _credentials = self.run_install_heredoc("all-in-one")
        self.assertEqual(plain.returncode, 0, plain.stderr)
        plain_user = [call for call in plain_calls if call["name"] == "provision_user"]
        self.assertEqual(plain_user[0]["args"], ["'default-user'", "'squad-stub'"])
        self.assertEqual(
            [call["name"] for call in calls if call["name"] == "provision_hosts_known"],
            [],
            "a first install has no recorded Hosts to reconcile",
        )

    def test_a_fresh_cascade_plan_grants_direct_access_for_a_standalone_local_node(self):
        finished, calls, state, _credentials = self.run_install_heredoc(
            "all-in-one",
            env="GOWAVE_CASCADE_PLANNED=1 GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS='node-1' GOWAVE_NODE_PLAN_KEY=local-node ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        squads = [call["args"] for call in calls if call["name"] == "provision_internal_squad"]
        self.assertIn(["'Direct: local-node'", "['inbound-stub-1', 'inbound-stub-2']"], squads)
        self.assertEqual([call["args"] for call in calls if call["name"] == "provision_hosts_extra_squads"],
                         [["'direct-squad-stub'"]])
        grants = [call["args"] for call in calls if call["name"] == "request" and call["args"][0] == "'PATCH'"]
        self.assertEqual(len(grants), 1)
        self.assertIn("'direct-squad-stub'", grants[0][2])
        self.assertEqual(json.loads(state)["nodes"][0]["name"], "local-node")

    def test_a_fresh_cascade_plan_does_not_create_direct_group_for_a_participating_local_node(self):
        finished, calls, _state, _credentials = self.run_install_heredoc(
            "all-in-one",
            env="GOWAVE_CASCADE_PLANNED=1 GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS='local-node node-1' GOWAVE_NODE_PLAN_KEY=local-node ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        squads = [call["args"][0] for call in calls if call["name"] == "provision_internal_squad"]
        self.assertEqual(squads, ["'Default MVP Squad'"])
        self.assertEqual([call for call in calls if call["name"] == "provision_hosts_extra_squads"], [])
        self.assertEqual(
            [call for call in calls if call["name"] == "request" and call["args"][0] == "'PATCH'"], []
        )

    def test_a_plain_install_keeps_the_single_mvp_squad_without_direct_groups(self):
        finished, calls, _state, _credentials = self.run_install_heredoc("all-in-one")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        squads = [call["args"][0] for call in calls if call["name"] == "provision_internal_squad"]
        self.assertEqual(squads, ["'Default MVP Squad'"])
        self.assertEqual([call for call in calls if call["name"] == "provision_hosts_extra_squads"], [])
        self.assertEqual(
            [call for call in calls if call["name"] == "request" and call["args"][0] == "'PATCH'"], []
        )

    def test_the_confirmed_country_reaches_the_host_labels(self):
        finished, calls, state, _credentials = self.run_install_heredoc(
            "all-in-one", env="GOWAVE_LOCAL_COUNTRY=NL ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        labelled = [call for call in calls if call["name"] == "provision_hosts_country"]
        self.assertEqual(len(labelled), 1, "the Host labels are rendered from the confirmed code")
        self.assertEqual(labelled[0]["args"], ["'NL'"])
        self.assertEqual(json.loads(state)["nodes"][0]["country"], "NL")

    def test_the_confirmed_country_reaches_the_node_record_not_its_name(self):
        """The Panel draws the flag from `countryCode`; the name stays plain."""
        finished, calls, _state, _credentials = self.run_install_heredoc(
            "all-in-one", env="GOWAVE_LOCAL_COUNTRY=NL ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        recorded = [call for call in calls if call["name"] == "associate_node_country"]
        self.assertEqual([call["args"] for call in recorded], [["'NL'"]],
                         "the node record was not sent the confirmed country")
        associated = next(call for call in calls if call["name"] == "associate_node")
        self.assertNotIn("\U0001F1F3\U0001F1F1", " ".join(associated["args"]),
                         "the node name was made to carry the flag")

    def test_the_local_node_registers_the_name_and_country_the_run_resolved(self):
        """The registration reads the two answers, not the plan."""
        finished, _calls, state, _credentials = self.run_install_heredoc(
            "all-in-one", env="GOWAVE_LOCAL_NODE_NAME='NL 1' GOWAVE_LOCAL_COUNTRY=DE ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        entry = json.loads(state)["nodes"][0]
        self.assertEqual(entry["name"], "NL 1")
        self.assertEqual(entry["country"], "DE")

    def test_the_observed_egress_is_recorded_for_the_local_node(self):
        finished, _calls, state, _credentials = self.run_install_heredoc(
            "all-in-one", env="GOWAVE_STUB_EGRESS_IP=198.51.100.77 ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        document = json.loads(state)
        self.assertEqual(document["localEgressIp"], "198.51.100.77")
        self.assertEqual(document["nodes"][0]["egressIp"], "198.51.100.77")

    def test_a_failed_egress_lookup_warns_without_aborting_the_install(self):
        finished, _calls, state, _credentials = self.run_install_heredoc("all-in-one")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertIn("Warning: could not determine the local node egress IPv4", finished.stderr)
        document = json.loads(state)
        self.assertNotIn("localEgressIp", document)
        self.assertNotIn("egressIp", document["nodes"][0])

    def test_a_rerun_keeps_the_recorded_egress_when_the_lookup_fails(self):
        seed = {
            "schemaVersion": 2,
            "installationMode": "all-in-one",
            "localEgressIp": "198.51.100.88",
            "nodes": [{
                "name": "local-node",
                "address": "127.0.0.1",
                "egressIp": "198.51.100.88",
            }],
        }
        finished, _calls, state, _credentials = self.run_install_heredoc(
            "all-in-one", state_seed=seed,
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        document = json.loads(state)
        self.assertEqual(document["localEgressIp"], "198.51.100.88")
        self.assertEqual(document["nodes"][0]["egressIp"], "198.51.100.88")

    def test_a_recorded_country_fills_the_record_when_the_rerun_asks_nothing(self):
        # A rerun that never reached the country prompt keeps the answer
        # state.json already holds; the record is still sent it, so a node
        # registered before this field existed gains its flag on the next run.
        seed = {
            "schemaVersion": 2,
            "installationMode": "all-in-one",
            "nodes": [{"name": "local-node", "address": "127.0.0.1", "country": "DE"}],
        }
        finished, calls, state, _credentials = self.run_install_heredoc(
            "all-in-one", state_seed=seed,
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        recorded = [call for call in calls if call["name"] == "associate_node_country"]
        self.assertEqual([call["args"] for call in recorded], [["'DE'"]],
                         "the recorded country never reached the node record")
        self.assertEqual(json.loads(state)["nodes"][0]["country"], "DE")

    def test_panel_only_stops_after_admin_token_and_default_user(self):
        finished, calls, state, credentials = self.run_install_heredoc("panel-only")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        names = [call["name"] for call in calls]
        self.assertEqual(
            names,
            ["register_initial_admin", "login", "provision_user", "ensure_api_token",
             "save_credentials", "atomic_write_state"],
        )
        user_call = next(call for call in calls if call["name"] == "provision_user")
        self.assertEqual(user_call["args"], ["'default-user'", "None"])
        document = json.loads(state)
        self.assertEqual(document["installationMode"], "panel-only")
        self.assertEqual(document["schemaVersion"], 2)
        self.assertEqual(document["panelDomain"], "panel.example.com")
        self.assertEqual(document["realityDomain"], "cdn.example.com")
        self.assertEqual(document["nodes"], [])
        for absent in ("localNodeUuid", "nodePort", "profileUuid", "squadUuid"):
            self.assertNotIn(absent, document)
        self.assertTrue(credentials)


class TestNodeSquadProvisioning(unittest.TestCase):
    def run_node_add(self, state_document, squad, name="node-1", env=""):
        body = _heredoc_after(NODE_ADD_HEREDOC_MARKER)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            script_dir = root / "stub-src"
            script_dir.mkdir()
            _prepare_stub_tree(script_dir)
            script = root / "node_add.py"
            script.write_text(body, encoding="utf-8")
            state = root / "state.json"
            state.write_text(json.dumps(state_document), encoding="utf-8")
            journal = root / "journal.json"
            log = root / "calls.jsonl"
            command = (
                f'CALL_LOG={shlex.quote(str(log))} STUB_SQUAD={shlex.quote(squad)} {env}'
                f'python3 {shlex.quote(str(script))} '
                f'{_quote(script_dir, name, "203.0.113.10", "w1.example.com", "w1-cdn.example.com", "3002", "admin", journal, state, "")} '
                f"3<<<'admin-password'"
            )
            finished = _run_bash(command)
            return finished, _call_log(log), state.read_text(encoding="utf-8")

    def test_a_name_with_a_space_is_registered_as_typed(self):
        """The wizard accepts any non-blank name; the registration must too."""
        finished, _calls, state = self.run_node_add(
            {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []},
            "squad-new", name="NL 1",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual(json.loads(state)["nodes"][0]["name"], "NL 1")

    def test_a_blank_or_control_character_name_is_refused_before_any_write(self):
        for name in ("", "   ", "ams\x01one"):
            with self.subTest(name=name):
                original = {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []}
                finished, calls, state = self.run_node_add(original, "squad-new", name=name)
                self.assertNotEqual(finished.returncode, 0)
                self.assertIn("Invalid node name", finished.stderr)
                self.assertEqual(json.loads(state), original)
                self.assertEqual(calls, [], "a refused name still reached the Panel")

    def test_the_first_node_after_a_panel_only_install_carries_the_new_squad(self):
        finished, calls, state = self.run_node_add(
            {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []}, "squad-new"
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        host_calls = [call for call in calls if call["name"] == "provision_hosts"]
        self.assertEqual(len(host_calls), 1)
        self.assertEqual(host_calls[0]["args"], ["'squad-new'"])
        self.assertNotIn("None", host_calls[0]["args"])
        document = json.loads(state)
        self.assertEqual(document["squadUuid"], "squad-new")
        self.assertEqual(document["nodes"][0]["name"], "node-1")

    def test_an_empty_squad_aborts_before_the_host_record(self):
        original = {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []}
        finished, calls, state = self.run_node_add(original, "")
        self.assertNotEqual(finished.returncode, 0)
        self.assertIn("no internal squad identifier", finished.stderr)
        self.assertEqual([call["name"] for call in calls if call["name"] == "provision_hosts"], [])
        self.assertEqual(json.loads(state), original)

    def test_the_default_user_joins_the_squad_before_the_host_records(self):
        # Measured on the live pair: a Panel-only install creates default-user with
        # no squad, and the Panel answered that user's subscription with its own
        # "No Hosts Available" placeholder until the user was assigned the squad.
        finished, calls, _ = self.run_node_add(
            {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []}, "squad-new"
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        order = [call["name"] for call in calls]
        attach = [call for call in calls if call["name"] == "attach_squad_to_user"]
        self.assertEqual(len(attach), 1, order)
        self.assertEqual(attach[0]["args"], ["'default-user'", "'squad-new'"])
        self.assertLess(order.index("provision_internal_squad"), order.index("attach_squad_to_user"))
        self.assertLess(order.index("attach_squad_to_user"), order.index("provision_hosts"))

    def test_a_retry_reconciles_the_hosts_and_the_country_it_recorded(self):
        recorded = {
            "schemaVersion": 2,
            "installationMode": "all-in-one",
            "nodes": [{
                "name": "node-1",
                "address": "203.0.113.10",
                "port": 3002,
                "uuid": "node-1",
                "country": "DE",
                "hostUuids": ["host-old"],
            }],
        }
        finished, calls, state = self.run_node_add(recorded, "squad-new")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        known = [call for call in calls if call["name"] == "provision_hosts_known"]
        self.assertEqual([call["args"] for call in known], [["'host-old'"]])
        entry = json.loads(state)["nodes"][0]
        self.assertEqual(len(json.loads(state)["nodes"]), 1, "a retry updates its record, it does not add one")
        self.assertEqual(entry["hostUuids"], ["host-stub"])
        self.assertEqual(entry["country"], "DE", "a run that asked nothing keeps the confirmed country")
        self.assertEqual([call["args"] for call in calls if call["name"] == "provision_hosts_country"],
                         [["'DE'"]], "the relabelled records carry the country the entry already held")

    def test_a_fresh_cascade_plan_does_not_attach_the_broad_squad_to_default_user(self):
        finished, calls, _state = self.run_node_add(
            {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []},
            "squad-new",
            env="GOWAVE_CASCADE_PLANNED=1 ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual([call for call in calls if call["name"] == "attach_squad_to_user"], [])
        self.assertEqual(len([call for call in calls if call["name"] == "provision_hosts"]), 1)

    def test_a_planned_cascade_participant_node_gets_no_direct_group(self):
        finished, calls, _state = self.run_node_add(
            {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []},
            "squad-new",
            name="node-1",
            env="GOWAVE_CASCADE_PLANNED=1 GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS='local-node node-1' GOWAVE_NODE_PLAN_KEY=node-1 ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        squads = [call["args"][0] for call in calls if call["name"] == "provision_internal_squad"]
        self.assertEqual(squads, ["'Default MVP Squad'"])
        self.assertEqual([call for call in calls if call["name"] == "provision_hosts_extra_squads"], [])
        self.assertEqual([call for call in calls if call["name"] == "attach_squad_to_user"], [])

    def test_a_planned_standalone_node_gets_direct_group_without_attach(self):
        finished, calls, _state = self.run_node_add(
            {"schemaVersion": 2, "installationMode": "panel-only", "nodes": []},
            "squad-new",
            name="node-2",
            env="GOWAVE_CASCADE_PLANNED=1 GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS='local-node node-1' GOWAVE_NODE_PLAN_KEY=node-2 ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        squads = [call["args"][0] for call in calls if call["name"] == "provision_internal_squad"]
        self.assertIn("'Direct: node-2'", squads)
        self.assertEqual([call["args"] for call in calls if call["name"] == "provision_hosts_extra_squads"],
                         [["'direct-squad-stub'"]])
        grants = [call for call in calls if call["name"] == "request" and call["args"][0] == "'PATCH'"]
        self.assertEqual(len(grants), 1)
        self.assertIn("'direct-squad-stub'", grants[0]["args"][2])
        self.assertEqual([call for call in calls if call["name"] == "attach_squad_to_user"], [])

    def test_a_later_node_add_on_a_cascade_panel_grants_direct_access(self):
        state = {
            "schemaVersion": 2,
            "installationMode": "panel-only",
            "nodes": [],
            "cascades": {"c1": {"client_squad_uuid": "sq-client"}},
        }
        finished, calls, _state = self.run_node_add(
            state,
            "squad-new",
            name="node-2",
            env="STUB_USER_SQUADS=sq-client ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        squads = [call["args"][0] for call in calls if call["name"] == "provision_internal_squad"]
        self.assertIn("'Direct: node-2'", squads)
        self.assertEqual([call["args"] for call in calls if call["name"] == "provision_hosts_extra_squads"],
                         [["'direct-squad-stub'"]])
        grants = [call for call in calls if call["name"] == "request" and call["args"][0] == "'PATCH'"]
        self.assertEqual(len(grants), 1)
        self.assertEqual([call for call in calls if call["name"] == "attach_squad_to_user"], [])

    def test_a_later_node_add_with_mvp_membership_does_not_create_direct_group(self):
        state = {
            "schemaVersion": 2,
            "installationMode": "panel-only",
            "nodes": [],
            "cascades": {"c1": {"client_squad_uuid": "sq-client"}},
        }
        finished, calls, _state = self.run_node_add(
            state,
            "squad-new",
            name="node-2",
            env="STUB_USER_SQUADS=squad-new ",
        )
        self.assertEqual(finished.returncode, 0, finished.stderr)
        squads = [call["args"][0] for call in calls if call["name"] == "provision_internal_squad"]
        self.assertEqual(squads, ["'Default MVP Squad'"])
        self.assertEqual([call for call in calls if call["name"] == "provision_hosts_extra_squads"], [])
        self.assertEqual([call for call in calls if call["name"] == "attach_squad_to_user"], [])

    def test_an_already_assigned_user_does_not_stop_the_node(self):
        # An All-in-One node add finds the user already holding the squad, so the
        # attach reports False and stops nothing; a Panel without that user reports
        # None, which is the same answer as "nothing to attach".
        for stub in ("False", "None"):
            with self.subTest(stub=stub):
                with mock.patch.dict(os.environ, {"STUB_ATTACH": stub}):
                    finished, calls, state = self.run_node_add(
                        {"schemaVersion": 2, "installationMode": "all-in-one", "nodes": []},
                        "squad-existing",
                    )
                self.assertEqual(finished.returncode, 0, finished.stderr)
                self.assertEqual(
                    [call["name"] for call in calls].count("provision_hosts"), 1
                )
                self.assertEqual(json.loads(state)["nodes"][0]["name"], "node-1")


class _SquadHandler(http.server.BaseHTTPRequestHandler):
    posts = []
    squads = {}

    def log_message(self, format, *args):
        pass

    def send_json(self, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/internal-squads":
            self.send_json({"response": {"internalSquads": list(self.squads.values())}})
        else:
            self.send_json({"response": {}})

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/internal-squads" and body.get("uuid") in self.squads:
            self.squads[body["uuid"]].update(body)
        self.send_json({"response": {"status": "updated"}})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        type(self).posts.append(self.path)
        uuid = f"squad-{len(self.squads) + 1}"
        type(self).squads[uuid] = {"uuid": uuid, **body}
        self.send_json({"response": {"uuid": uuid, "name": body.get("name")}})


class TestSquadReuse(unittest.TestCase):
    def test_the_second_node_reuses_the_squad_without_a_duplicate_post(self):
        _SquadHandler.posts = []
        _SquadHandler.squads = {}
        server = http.server.HTTPServer(("127.0.0.1", 0), _SquadHandler)
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        try:
            client = GoWaveClient(f"http://127.0.0.1:{server.server_address[1]}")
            first = client.provision_internal_squad("Default MVP Squad", ["inbound-1"])
            second = client.provision_internal_squad("Default MVP Squad", ["inbound-2"])
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(first, second)
        self.assertEqual(_SquadHandler.posts, ["/api/internal-squads"])
        inbounds = _SquadHandler.squads[first]["inbounds"]
        self.assertEqual(inbounds, ["inbound-1", "inbound-2"])


class TestPanelOnlyHealthAndStatus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "systemctl").write_text(
            "#!/usr/bin/env bash\necho inactive\nexit 1\n", encoding="utf-8"
        )
        (self.bin / "ss").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (self.bin / "curl").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        for command in self.bin.iterdir():
            command.chmod(0o755)
        self.state = self.root / "state.json"
        self.state.write_text(
            json.dumps({
                "schemaVersion": 2,
                "installationMode": "panel-only",
                "panelDomain": "panel.example.com",
                "realityDomain": "cdn.example.com",
                "nodes": [],
            }),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def run_command(self, verb):
        return subprocess.run(
            ["bash", str(GOWAVE_AUTO), verb],
            capture_output=True,
            text=True,
            timeout=60,
            env={
                **os.environ,
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "GOWAVE_STATE_FILE": str(self.state),
            },
        )

    def test_health_is_healthy_without_a_local_node(self):
        finished = self.run_command("health")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertIn("intentionally absent in Panel-only mode", finished.stderr)
        self.assertIn("Overall health status: HEALTHY", finished.stdout)

    def test_a_silent_node_in_a_node_mode_is_unhealthy(self):
        # The Node branch only warned, so a mode that runs a Node still printed
        # HEALTHY and exited 0 with the listener down.
        self.state.write_text(
            json.dumps({
                "schemaVersion": 2,
                "installationMode": "all-in-one",
                "panelDomain": "panel.example.com",
                "realityDomain": "cdn.example.com",
                "nodes": [],
            }),
            encoding="utf-8",
        )
        finished = self.run_command("health")
        self.assertEqual(finished.returncode, 1, finished.stdout + finished.stderr)
        self.assertIn("[FAIL] GoWave Node listener (127.0.0.1:3002) is not listening", finished.stderr)
        self.assertIn("Overall health status: UNHEALTHY", finished.stderr)
        self.assertNotIn("HEALTHY\n", finished.stdout.replace("UNHEALTHY", ""))

    def test_status_names_the_absent_node_and_free_ports(self):
        finished = self.run_command("status")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertRegex(finished.stdout, r"gowave-node\.service\s+: not present \(panel-only installation\)")
        for port in ("3002", "8443", "8444"):
            self.assertRegex(finished.stdout, rf"Port {port}\s+: FREE")


class TestRouterRefusesUnknownInput(unittest.TestCase):
    """An unmatched word in a routed arm is a usage error, not a silent success.

    `user` and `recover` had no `else`, so `user bogus` and `recover --bootfiles`
    reached the end of the script and exited 0 having done nothing.
    """

    def run_cli(self, *argv):
        return subprocess.run(
            ["bash", str(GOWAVE_AUTO), *argv],
            capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
        )

    def test_an_unknown_user_word_prints_usage_and_fails(self):
        finished = self.run_cli("user", "bogus")
        self.assertEqual(finished.returncode, 1, finished.stdout + finished.stderr)
        self.assertIn("Usage: gowave-auto.sh user links", finished.stderr)

    def test_an_unknown_recover_flag_prints_usage_and_fails(self):
        finished = self.run_cli("recover", "--bootfiles")
        self.assertEqual(finished.returncode, 1, finished.stdout + finished.stderr)
        self.assertIn("Usage: gowave-auto.sh recover", finished.stderr)

    def test_the_documented_forms_still_run(self):
        # `user links` prints the subscription commands for the default user.
        finished = self.run_cli("user", "links")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertIn("mihomo", finished.stdout)
        # `recover --boot-files` is a real action: as a non-root caller it
        # refuses with the root sentence rather than a usage message.
        if os.geteuid() != 0:
            refused = self.run_cli("recover", "--boot-files")
            self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
            self.assertIn("needs root privileges", refused.stderr)
            self.assertNotIn("Usage: gowave-auto.sh recover", refused.stderr)

class TestNodeRollbackArgumentContract(unittest.TestCase):
    """`node rollback`/`node remove` refuse a bad target before any ssh.

    The branch took `ssh_user` straight from the positional list and
    interpolated it into `ssh "${ssh_user}@${host}"`, where a value starting with
    a dash is an OpenSSH option (`-oProxyCommand=...`) rather than a user name.
    """

    REFUSALS = {
        "username": ("-oProxyCommand=payload", "22", "invalid SSH username"),
        "port": ("root", "not-a-port", "SSH port must be between 1 and 65535"),
        "port-range": ("root", "70000", "SSH port must be between 1 and 65535"),
    }

    def run_subcommand(self, subcommand, user, port, workdir):
        marker = workdir / "ssh-called"
        bin_dir = workdir / "bin"
        bin_dir.mkdir(exist_ok=True)
        ssh = bin_dir / "ssh"
        ssh.write_text(
            f'#!/usr/bin/env bash\ntouch "{marker}"\nexit 0\n', encoding="utf-8",
        )
        ssh.chmod(0o755)
        return subprocess.run(
            [
                "bash", str(GOWAVE_AUTO), "node", subcommand,
                "203.0.113.9", "node.example.com", "reality.example.com", user, port,
            ],
            capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
            env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"},
        )

    def test_a_dash_prefixed_user_and_a_bad_port_are_refused_before_ssh(self):
        if os.geteuid() == 0:
            self.skipTest("the refusal answers a non-root call; the root run refuses earlier")
        for subcommand in ("rollback", "remove"):
            for name, (user, port, message) in self.REFUSALS.items():
                with self.subTest(subcommand=subcommand, refusal=name):
                    with tempfile.TemporaryDirectory() as directory:
                        workdir = Path(directory)
                        finished = self.run_subcommand(
                            subcommand, user, port, workdir)
                        self.assertEqual(
                            finished.returncode, 2, finished.stdout + finished.stderr)
                        self.assertIn(message, finished.stderr)
                        self.assertFalse(
                            (workdir / "ssh-called").exists(),
                            "an ssh process was started for a refused target",
                        )

class TestRootPrecondition(unittest.TestCase):
    """A mutating subcommand refuses a non-root caller before the first change.

    The fake ``apt-get`` writes a marker, so a refusal that let the package
    bootstrap run would be visible even though the shell still exited non-zero.
    """

    REFUSAL = "needs root privileges"

    def setUp(self):
        if os.geteuid() == 0:
            self.skipTest("the refusal only happens below EUID 0; run --suite nonroot")
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.marker = self.root / "apt-called"
        stubs = {
            "apt-get": '#!/usr/bin/env bash\ntouch "$GOWAVE_APT_MARKER"\nexit 0\n',
            "systemctl": "#!/usr/bin/env bash\necho inactive\nexit 1\n",
            "ss": "#!/usr/bin/env bash\nexit 0\n",
            "curl": "#!/usr/bin/env bash\nexit 0\n",
        }
        for name, body in stubs.items():
            stub = self.bin / name
            stub.write_text(body, encoding="utf-8")
            stub.chmod(0o755)
        self.state = self.root / "state.json"
        self.state.write_text(
            json.dumps({
                "schemaVersion": 2,
                "installationMode": "panel-only",
                "panelDomain": "panel.example.com",
                "realityDomain": "cdn.example.com",
                "nodes": [],
            }),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        return subprocess.run(
            ["bash", str(GOWAVE_AUTO), *argv],
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env={
                **os.environ,
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "GOWAVE_APT_MARKER": str(self.marker),
                "GOWAVE_STATE_FILE": str(self.state),
            },
        )

    def assert_refused(self, finished):
        self.assertEqual(finished.returncode, 1, finished.stdout + finished.stderr)
        self.assertIn(self.REFUSAL, finished.stderr)
        for route in ("root", "sudo", "su -"):
            self.assertIn(route, finished.stderr)
        self.assertFalse(
            self.marker.exists(),
            "the refusal let a package manager invocation through before it fired",
        )

    def test_install_is_refused_before_the_package_manager_runs(self):
        self.assert_refused(self.run_cli(
            "install", "panel.example.com", "cover.example.com", "ops@example.com"
        ))

    def test_node_add_is_refused_before_the_lock_and_before_any_package(self):
        finished = self.run_cli(
            "node", "add", "node-1", "203.0.113.20", "node1.example.net", "cover1.example.net"
        )
        self.assert_refused(finished)
        self.assertNotIn("Another process currently holds the mutation lock", finished.stderr)

    def test_the_argument_contract_still_answers_first(self):
        finished = self.run_cli("install")
        self.assertEqual(finished.returncode, 2, finished.stdout + finished.stderr)
        self.assertIn("Usage: gowave-auto.sh install", finished.stderr)
        self.assertNotIn(self.REFUSAL, finished.stderr)

    def test_read_only_commands_run_without_the_refusal(self):
        for argv, needle in (
            (("status",), "GoWave Auto NGINX Service Status"),
            (("health",), "Overall health status: HEALTHY"),
            (("node", "list"), "No nodes are registered."),
        ):
            with self.subTest(argv=argv):
                finished = self.run_cli(*argv)
                self.assertEqual(finished.returncode, 0, finished.stdout + finished.stderr)
                self.assertIn(needle, finished.stdout)
                self.assertNotIn(self.REFUSAL, finished.stderr)

    def test_restore_fails_on_its_own_contract_not_the_guard(self):
        finished = self.run_cli("restore")
        self.assertNotEqual(finished.returncode, 0)
        self.assertNotIn(self.REFUSAL, finished.stderr)
        self.assertIn("Archive", finished.stderr)


if __name__ == "__main__":
    unittest.main()

class TestLocalNodeStepOrder(unittest.TestCase):
    """The local node takes the same order, with the Panel's own address.

    The probe of that address already ran before the first mutation, the node
    answers by serving, and the country and name are asked before the
    registration that consumes them.
    """

    def test_the_probe_precedes_the_node_and_the_registration_comes_last(self):
        source = GOWAVE_AUTO.read_text(encoding="utf-8")
        body = source[source.index("cmd_install() {"):]
        probe = body.index('reachability_offer pre "$panel_domain"')
        node = body.index("install_local_node \"$secret_key\" 3002")
        identity = body.index("wizard_local_node_identity 127.0.0.1")
        registration = body.index('GOWAVE_LOCAL_NODE_NAME="$local_node_name"')
        self.assertLess(probe, node, "the address was not probed before the node")
        self.assertLess(node, identity, "the country was asked before the node answered")
        self.assertLess(identity, registration,
                        "the name or country was resolved after the registration")

    def test_the_plan_no_longer_names_the_local_node(self):
        source = GOWAVE_AUTO.read_text(encoding="utf-8")
        self.assertNotIn('local_node_name="${GOWAVE_PLAN_LOCAL_LABEL', source)
