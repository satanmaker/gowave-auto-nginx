"""Whitelist-only configuration parser and validator for Live VPS E2E Testing.
Enforces POSIX mode 0600 on config files and validates all parameters against a strict whitelist.
"""
from __future__ import annotations

import ipaddress
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict

# The uTLS presets a Host record can carry are the installer's vocabulary, not a
# second list here: a copy would let the live runner accept a preset the Host
# record it provisions cannot mint. Appended, not prepended, so the repository
# root only extends the search path and shadows nothing.
if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.append(str(Path(__file__).resolve().parents[2]))

from modules.api_client import REALITY_DEFAULT_FINGERPRINT, REALITY_FINGERPRINTS  # noqa: E402

WHITELIST_KEYS = {
    "PANEL_IP",
    "PANEL_DOMAIN",
    "PANEL_REALITY_DOMAIN",
    "PANEL_VISION_DOMAIN",
    "PANEL_SSH_PORT",
    "PANEL_SSH_USER",
    "NODE_IP",
    "NODE_DOMAIN",
    "NODE_REALITY_DOMAIN",
    "NODE_VISION_DOMAIN",
    "NODE_SSH_PORT",
    "NODE_SSH_USER",
    "SSH_KEY_PATH",
    "SSH_KNOWN_HOSTS",
    "PANEL_SSH_KEY_PATH",
    "NODE_SSH_KEY_PATH",
    "PANEL_KNOWN_HOSTS_PATH",
    "NODE_KNOWN_HOSTS_PATH",
    "ACME_MODE",
    "INSTALL_MODE",
    "PANEL_PROTOCOL_PACK",
    "NODE_PROTOCOL_PACK",
    "EXIT_PROTOCOL_PACK",
    "ADMIN_EMAIL",
    "GOWAVE_PANEL_VERSION",
    "GOWAVE_NODE_VERSION",
    "GOWAVE_NODE_INSTALLER_COMMIT",
    "GOWAVE_NODE_INSTALLER_SHA256",
    "XRAY_SERVER_VERSION",
    "XRAY_CLIENT_VERSION",
    "MIHOMO_CLIENT_VERSION",
    "REALITY_FINGERPRINT",
    "ENABLE_IPV6",
    "PANEL_IPV6",
    "NODE_IPV6",
    "EXPECTED_PANEL_EGRESS_IP",
    "EXPECTED_NODE_EGRESS_IP",
    "NODE_READY_TIMEOUT",
    "API_TIMEOUT",
    "TRAFFIC_TIMEOUT",
    "RESTORE_TIMEOUT",
    "TEST_TRAFFIC_VERIFICATION",
    "TEST_MIHOMO_TRAFFIC",
    "TEST_NEGATIVE_SUITE",
    "TEST_TEARDOWN_POLICY",
    "PANEL_SNAPSHOT_ID",
    "NODE_SNAPSHOT_ID",
    "SNAPSHOT_RESTORE_HOOK",
    "SNAPSHOT_RESTORE_HOOK_SHA256",
    "EXIT_IP",
    "EXIT_DOMAIN",
    "EXIT_REALITY_DOMAIN",
    "EXIT_VISION_DOMAIN",
    "EXIT_SSH_PORT",
    "EXIT_SSH_USER",
    "EXIT_SSH_KEY_PATH",
    "EXIT_KNOWN_HOSTS_PATH",
    "EXIT_IPV6",
    "EXPECTED_EXIT_EGRESS_IP",
    "EXIT_SNAPSHOT_ID",
    "TEST_CASCADE_SUITE",
    "CASCADE_PLACEMENT",
}

MANDATORY_KEYS = {
    "PANEL_IP",
    "PANEL_DOMAIN",
    "PANEL_REALITY_DOMAIN",
    "NODE_IP",
    "NODE_DOMAIN",
    "NODE_REALITY_DOMAIN",
    "GOWAVE_PANEL_VERSION",
    "GOWAVE_NODE_VERSION",
    "GOWAVE_NODE_INSTALLER_COMMIT",
    "GOWAVE_NODE_INSTALLER_SHA256",
    "XRAY_SERVER_VERSION",
    "XRAY_CLIENT_VERSION",
    "MIHOMO_CLIENT_VERSION",
}

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
HEX40_REGEX = re.compile(r"^[0-9a-fA-F]{40}$")
HEX64_REGEX = re.compile(r"^[0-9a-fA-F]{64}$")
VERSION_REGEX = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")


def parse_bool(val: str, key_name: str) -> bool:
    normalized = val.strip().lower()
    if normalized in ("true", "1", "yes"):
        return True
    if normalized in ("false", "0", "no"):
        return False
    raise ValueError(f"Invalid boolean value for {key_name}: '{val}'. Must be 'true' or 'false'.")


def parse_port(val: str, key_name: str) -> int:
    try:
        port = int(val)
        if not (1 <= port <= 65535):
            raise ValueError
        return port
    except ValueError:
        raise ValueError(f"Invalid port for {key_name}: '{val}'. Must be integer 1-65535.")


def parse_positive_int(val: str, key_name: str) -> int:
    try:
        n = int(val)
        if n <= 0:
            raise ValueError
        return n
    except ValueError:
        raise ValueError(f"Invalid positive integer for {key_name}: '{val}'.")


def validate_public_ip(val: str, key_name: str, allow_v6: bool = False) -> str:
    try:
        ip = ipaddress.ip_address(val)
    except ValueError:
        raise ValueError(f"Invalid IP address for {key_name}: '{val}'")

    if not allow_v6 and ip.version != 4:
        raise ValueError(f"Expected IPv4 address for {key_name}, got IPv6: '{val}'")
    if allow_v6 and ip.version != 6:
        raise ValueError(f"Expected IPv6 address for {key_name}, got IPv4: '{val}'")

    # `is_global` is True for a multicast group in both families (239.0.0.0/8 and
    # ff00::/8 are neither private nor reserved), so the class the refusal message
    # names has to be asked for separately or the message would promise a rule the
    # check does not apply.
    if not ip.is_global or ip.is_multicast:
        raise ValueError(
            f"{key_name} ('{val}') is not a public routable address (private, loopback, multicast, or documentation address rejected)."
        )
    return str(ip)


def validate_domain(val: str, key_name: str) -> str:
    val = val.strip().rstrip(".")
    if not DOMAIN_REGEX.match(val):
        raise ValueError(f"Invalid domain format for {key_name}: '{val}'")
    return val


@dataclass
class LiveVPSConfig:
    raw: Dict[str, str] = field(default_factory=dict)
    values: Dict[str, Any] = field(default_factory=dict)

    def __getitem__(self, key: str) -> Any:
        return self.values[key]

    # The teardown runner reads the hook as `restore_hook_path` and
    # `restore_hook_sha256`, which `__getattr__` would resolve to
    # `RESTORE_HOOK_PATH` and `RESTORE_HOOK_SHA256` — names no configuration
    # carries, because the canonical keys are `SNAPSHOT_RESTORE_HOOK` and
    # `SNAPSHOT_RESTORE_HOOK_SHA256`. Without these two properties the first
    # RESTORE_SNAPSHOT teardown raised AttributeError instead of refusing, and
    # every unit test passed because each one handed in a mock.
    @property
    def restore_hook_path(self) -> Any:
        return self.values.get("SNAPSHOT_RESTORE_HOOK")

    @property
    def restore_hook_sha256(self) -> Any:
        return self.values.get("SNAPSHOT_RESTORE_HOOK_SHA256")

    def __getattr__(self, name: str) -> Any:
        # Canonical storage uses uppercase environment keys; the runner uses
        # lowercase Python-style attributes. Resolve both consistently.
        key = name.upper()
        if key in self.values:
            return self.values[key]
        raise AttributeError(f"'LiveVPSConfig' has no attribute '{name}'")

    def get(self, key: str, default: Any = None) -> Any:
        return self.values.get(key, default)


def load_config(path: str | Path, skip_mode_check: bool = False) -> LiveVPSConfig:
    supplied_path = Path(path)
    if supplied_path.is_symlink():
        raise ValueError(f"Configuration file must not be a symlink: {supplied_path}")
    config_path = supplied_path.resolve()
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    # Enforce POSIX file permissions: must not be group or world readable/writable/executable
    if not skip_mode_check:
        st = config_path.stat()
        permissions = stat.S_IMODE(st.st_mode)
        if permissions not in (0o600, 0o400):
            oct_mode = oct(permissions)
            raise PermissionError(
                f"Configuration file {config_path} has insecure permissions {oct_mode}. "
                f"It must have mode 0600 or 0400 to protect credentials."
            )

    raw_pairs: Dict[str, str] = {}
    with open(config_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError(f"Malformed line {line_num} in {config_path}: missing '='")
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()

            # Handle quotes around value
            if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                val = val[1:-1]

            if key in raw_pairs:
                raise ValueError(f"Duplicate configuration key at line {line_num}: '{key}'")
            if key not in WHITELIST_KEYS:
                raise ValueError(f"Unknown configuration key at line {line_num}: '{key}' (not in whitelist)")

            raw_pairs[key] = val

    # Verify all mandatory keys are present
    missing = MANDATORY_KEYS - set(raw_pairs.keys())
    if missing:
        raise ValueError(f"Missing mandatory configuration keys: {sorted(missing)}")

    # Type coercion and semantic validation
    parsed: Dict[str, Any] = {}

    # Target IPs
    parsed["PANEL_IP"] = validate_public_ip(raw_pairs["PANEL_IP"], "PANEL_IP")
    parsed["NODE_IP"] = validate_public_ip(raw_pairs["NODE_IP"], "NODE_IP")
    if parsed["PANEL_IP"] == parsed["NODE_IP"]:
        raise ValueError("PANEL_IP and NODE_IP must identify different VPS hosts.")

    # Target Domains
    parsed["PANEL_DOMAIN"] = validate_domain(raw_pairs["PANEL_DOMAIN"], "PANEL_DOMAIN")
    parsed["PANEL_REALITY_DOMAIN"] = validate_domain(raw_pairs["PANEL_REALITY_DOMAIN"], "PANEL_REALITY_DOMAIN")
    if parsed["PANEL_DOMAIN"].lower() == parsed["PANEL_REALITY_DOMAIN"].lower():
        raise ValueError("PANEL_DOMAIN and PANEL_REALITY_DOMAIN must be different.")

    parsed["NODE_DOMAIN"] = validate_domain(raw_pairs["NODE_DOMAIN"], "NODE_DOMAIN")
    parsed["NODE_REALITY_DOMAIN"] = validate_domain(raw_pairs["NODE_REALITY_DOMAIN"], "NODE_REALITY_DOMAIN")
    if parsed["NODE_DOMAIN"].lower() == parsed["NODE_REALITY_DOMAIN"].lower():
        raise ValueError("NODE_DOMAIN and NODE_REALITY_DOMAIN must be different.")

    # Panel and Node Vision are independent endpoints. Panel-only Vision is
    # a supported topology; Node Vision remains independently optional.
    # Optional Vision domains
    if "PANEL_VISION_DOMAIN" in raw_pairs and raw_pairs["PANEL_VISION_DOMAIN"]:
        parsed["PANEL_VISION_DOMAIN"] = validate_domain(raw_pairs["PANEL_VISION_DOMAIN"], "PANEL_VISION_DOMAIN")
        if parsed["PANEL_VISION_DOMAIN"].lower() in (
            parsed["PANEL_DOMAIN"].lower(),
            parsed["PANEL_REALITY_DOMAIN"].lower(),
        ):
            raise ValueError("PANEL_VISION_DOMAIN must differ from Panel and REALITY domains.")
    else:
        parsed["PANEL_VISION_DOMAIN"] = None

    if "NODE_VISION_DOMAIN" in raw_pairs and raw_pairs["NODE_VISION_DOMAIN"]:
        parsed["NODE_VISION_DOMAIN"] = validate_domain(raw_pairs["NODE_VISION_DOMAIN"], "NODE_VISION_DOMAIN")
        if parsed["NODE_VISION_DOMAIN"].lower() in (
            parsed["NODE_DOMAIN"].lower(),
            parsed["NODE_REALITY_DOMAIN"].lower(),
        ):
            raise ValueError("NODE_VISION_DOMAIN must differ from Node domain and Reality domains.")
    else:
        parsed["NODE_VISION_DOMAIN"] = None

    domain_values = [
        parsed["PANEL_DOMAIN"], parsed["PANEL_REALITY_DOMAIN"],
        parsed["NODE_DOMAIN"], parsed["NODE_REALITY_DOMAIN"],
    ]
    if parsed["PANEL_VISION_DOMAIN"]:
        domain_values.append(parsed["PANEL_VISION_DOMAIN"])
    if parsed["NODE_VISION_DOMAIN"]:
        domain_values.append(parsed["NODE_VISION_DOMAIN"])
    normalized_domains = [domain.lower() for domain in domain_values]
    if len(normalized_domains) != len(set(normalized_domains)):
        raise ValueError("All configured Panel/Node Panel, REALITY, and independently configured Vision domains must be globally distinct.")

    # SSH configuration. E2E v1 deliberately supports root SSH only; no sudo adapter exists.
    parsed["PANEL_SSH_PORT"] = parse_port(raw_pairs.get("PANEL_SSH_PORT", "22"), "PANEL_SSH_PORT")
    parsed["NODE_SSH_PORT"] = parse_port(raw_pairs.get("NODE_SSH_PORT", "22"), "NODE_SSH_PORT")
    parsed["PANEL_SSH_USER"] = raw_pairs.get("PANEL_SSH_USER", "root").strip()
    parsed["NODE_SSH_USER"] = raw_pairs.get("NODE_SSH_USER", "root").strip()
    if parsed["PANEL_SSH_USER"] != "root" or parsed["NODE_SSH_USER"] != "root":
        raise ValueError("E2E v1 requires PANEL_SSH_USER=root and NODE_SSH_USER=root; sudo fallback is unsupported.")

    # Support per-host credentials without requiring legacy shared paths.
    parsed["SSH_KEY_PATH"] = raw_pairs.get("SSH_KEY_PATH")
    parsed["SSH_KNOWN_HOSTS"] = raw_pairs.get("SSH_KNOWN_HOSTS")
    parsed["PANEL_SSH_KEY_PATH"] = raw_pairs.get("PANEL_SSH_KEY_PATH", parsed["SSH_KEY_PATH"])
    parsed["NODE_SSH_KEY_PATH"] = raw_pairs.get("NODE_SSH_KEY_PATH", parsed["SSH_KEY_PATH"])
    parsed["PANEL_KNOWN_HOSTS_PATH"] = raw_pairs.get("PANEL_KNOWN_HOSTS_PATH", parsed["SSH_KNOWN_HOSTS"])
    parsed["NODE_KNOWN_HOSTS_PATH"] = raw_pairs.get("NODE_KNOWN_HOSTS_PATH", parsed["SSH_KNOWN_HOSTS"])
    for key in ("PANEL_SSH_KEY_PATH", "NODE_SSH_KEY_PATH",
                "PANEL_KNOWN_HOSTS_PATH", "NODE_KNOWN_HOSTS_PATH"):
        if not parsed[key]:
            raise ValueError(f"{key} (or its shared SSH_KEY_PATH/SSH_KNOWN_HOSTS fallback) is mandatory.")

    # ACME mode
    acme_mode = raw_pairs.get("ACME_MODE", "staging").lower()
    if acme_mode not in ("staging", "production"):
        raise ValueError(f"Invalid ACME_MODE: '{acme_mode}'. Must be 'staging' or 'production'.")
    parsed["ACME_MODE"] = acme_mode
    parsed["ADMIN_EMAIL"] = raw_pairs.get("ADMIN_EMAIL", "admin@example.com")

    # Installation mode. The runner drives the flag rather than the wizard, so the
    # mode is configuration and defaults to the topology the older runs recorded.
    install_mode = (raw_pairs.get("INSTALL_MODE", "all-in-one").strip().lower()
                    or "all-in-one")
    if install_mode not in ("all-in-one", "panel-only"):
        raise ValueError(
            f"Invalid INSTALL_MODE: '{install_mode}'. Must be 'all-in-one' or 'panel-only'."
        )
    if install_mode == "panel-only" and parsed["PANEL_VISION_DOMAIN"]:
        raise ValueError(
            "PANEL_VISION_DOMAIN requires a traffic plane; INSTALL_MODE=panel-only deploys none on the Panel."
        )
    parsed["INSTALL_MODE"] = install_mode

    def parse_protocol_pack(key: str, vision_key: Optional[str], vision: Any) -> int:
        """The protocol pack a server installs, consistent with its Vision domain.

        A pack carrying Vision (2 or 4) requires the domain and a pack without it
        (1 or 3) has nowhere to terminate one. A configuration that names no pack
        keeps the full compatibility set — pack 4 with a Vision domain and pack 3
        without — so every existing cell keeps the matrix it was written against
        while a base-pair cell asks for packs 1 and 2 explicitly.
        """
        raw = raw_pairs.get(key, "").strip()
        if not raw:
            return 4 if vision else 3
        if raw not in ("1", "2", "3", "4"):
            raise ValueError(f"Invalid {key}: '{raw}'. Must be 1, 2, 3 or 4.")
        pack = int(raw)
        if (pack in (2, 4)) != bool(vision):
            if pack in (2, 4):
                raise ValueError(f"{key}={pack} requires {vision_key}.")
            raise ValueError(f"{key}={pack} excludes {vision_key}.")
        return pack

    if install_mode == "panel-only":
        if raw_pairs.get("PANEL_PROTOCOL_PACK", "").strip():
            raise ValueError(
                "PANEL_PROTOCOL_PACK requires a traffic plane; INSTALL_MODE=panel-only deploys none on the Panel."
            )
        parsed["PANEL_PROTOCOL_PACK"] = None
    else:
        parsed["PANEL_PROTOCOL_PACK"] = parse_protocol_pack(
            "PANEL_PROTOCOL_PACK", "PANEL_VISION_DOMAIN", parsed["PANEL_VISION_DOMAIN"],
        )
    parsed["NODE_PROTOCOL_PACK"] = parse_protocol_pack(
        "NODE_PROTOCOL_PACK", "NODE_VISION_DOMAIN", parsed["NODE_VISION_DOMAIN"],
    )

    # Component versions follow the upstream release channel by default: "latest"
    # is the documented value, and the runner then verifies that each component
    # reports some version instead of comparing it to a hardcoded tag. An explicit
    # version/tag is still accepted for a deliberate pin; other floating names are
    # rejected because they are not channels the upstream projects publish.
    for version_key in (
        "GOWAVE_PANEL_VERSION", "GOWAVE_NODE_VERSION",
        "XRAY_SERVER_VERSION", "XRAY_CLIENT_VERSION", "MIHOMO_CLIENT_VERSION",
    ):
        version_value = raw_pairs[version_key].strip()
        if version_value.lower() == "latest":
            parsed[version_key] = "latest"
            continue
        if not VERSION_REGEX.fullmatch(version_value) or version_value.lower() in ("stable", "main", "master"):
            raise ValueError(
                f"{version_key} must be 'latest' or an explicit version/tag, not a floating channel."
            )
        parsed[version_key] = version_value

    # REALITY Host fingerprint. Defaults to the one `modules/api_client` mints
    # for a Host record and must match what the installer provisions; any
    # supported uTLS preset can be pinned explicitly.
    reality_fp = (raw_pairs.get("REALITY_FINGERPRINT", REALITY_DEFAULT_FINGERPRINT).strip().lower()
                  or REALITY_DEFAULT_FINGERPRINT)
    if reality_fp not in REALITY_FINGERPRINTS:
        raise ValueError(
            f"Invalid REALITY_FINGERPRINT: '{reality_fp}'. "
            f"Supported values: {', '.join(REALITY_FINGERPRINTS)}"
        )
    parsed["REALITY_FINGERPRINT"] = reality_fp

    commit = raw_pairs["GOWAVE_NODE_INSTALLER_COMMIT"]
    if not HEX40_REGEX.match(commit):
        raise ValueError(
            f"Invalid GOWAVE_NODE_INSTALLER_COMMIT: '{commit}'. Must be an explicit 40-hex SHA commit."
        )
    parsed["GOWAVE_NODE_INSTALLER_COMMIT"] = commit

    sha256 = raw_pairs["GOWAVE_NODE_INSTALLER_SHA256"]
    if not HEX64_REGEX.match(sha256):
        raise ValueError(
            f"Invalid GOWAVE_NODE_INSTALLER_SHA256: '{sha256}'. Must be an explicit 64-hex SHA256 digest."
        )
    parsed["GOWAVE_NODE_INSTALLER_SHA256"] = sha256

    # IPv6
    enable_ipv6 = parse_bool(raw_pairs.get("ENABLE_IPV6", "false"), "ENABLE_IPV6")
    parsed["ENABLE_IPV6"] = enable_ipv6
    if enable_ipv6:
        if "PANEL_IPV6" not in raw_pairs or not raw_pairs["PANEL_IPV6"]:
            raise ValueError("PANEL_IPV6 is mandatory when ENABLE_IPV6=true")
        if "NODE_IPV6" not in raw_pairs or not raw_pairs["NODE_IPV6"]:
            raise ValueError("NODE_IPV6 is mandatory when ENABLE_IPV6=true")
        parsed["PANEL_IPV6"] = validate_public_ip(raw_pairs["PANEL_IPV6"], "PANEL_IPV6", allow_v6=True)
        parsed["NODE_IPV6"] = validate_public_ip(raw_pairs["NODE_IPV6"], "NODE_IPV6", allow_v6=True)
    else:
        parsed["PANEL_IPV6"] = raw_pairs.get("PANEL_IPV6")
        parsed["NODE_IPV6"] = raw_pairs.get("NODE_IPV6")

    # Egress expectations
    parsed["EXPECTED_PANEL_EGRESS_IP"] = (
        validate_public_ip(raw_pairs["EXPECTED_PANEL_EGRESS_IP"], "EXPECTED_PANEL_EGRESS_IP")
        if raw_pairs.get("EXPECTED_PANEL_EGRESS_IP") else None
    )
    parsed["EXPECTED_NODE_EGRESS_IP"] = (
        validate_public_ip(raw_pairs["EXPECTED_NODE_EGRESS_IP"], "EXPECTED_NODE_EGRESS_IP")
        if raw_pairs.get("EXPECTED_NODE_EGRESS_IP") else None
    )

    # Timeouts
    parsed["NODE_READY_TIMEOUT"] = parse_positive_int(raw_pairs.get("NODE_READY_TIMEOUT", "120"), "NODE_READY_TIMEOUT")
    parsed["API_TIMEOUT"] = parse_positive_int(raw_pairs.get("API_TIMEOUT", "15"), "API_TIMEOUT")
    parsed["TRAFFIC_TIMEOUT"] = parse_positive_int(raw_pairs.get("TRAFFIC_TIMEOUT", "30"), "TRAFFIC_TIMEOUT")
    parsed["RESTORE_TIMEOUT"] = parse_positive_int(raw_pairs.get("RESTORE_TIMEOUT", "900"), "RESTORE_TIMEOUT")

    # Test toggles
    parsed["TEST_TRAFFIC_VERIFICATION"] = parse_bool(
        raw_pairs.get("TEST_TRAFFIC_VERIFICATION", "true"), "TEST_TRAFFIC_VERIFICATION"
    )
    parsed["TEST_MIHOMO_TRAFFIC"] = parse_bool(
        raw_pairs.get("TEST_MIHOMO_TRAFFIC", "true"), "TEST_MIHOMO_TRAFFIC"
    )
    parsed["TEST_NEGATIVE_SUITE"] = parse_bool(
        raw_pairs.get("TEST_NEGATIVE_SUITE", "true"), "TEST_NEGATIVE_SUITE"
    )

    # Teardown policy
    policy = raw_pairs.get("TEST_TEARDOWN_POLICY", "PRESERVE").upper()
    if policy == "DESTROY":
        raise ValueError(
            "TEST_TEARDOWN_POLICY=DESTROY is unsupported in v1; use PRESERVE or RESTORE_SNAPSHOT."
        )
    if policy not in ("PRESERVE", "RESTORE_SNAPSHOT"):
        raise ValueError(
            f"Invalid TEST_TEARDOWN_POLICY: '{policy}'. Must be 'PRESERVE' or 'RESTORE_SNAPSHOT'."
        )
    parsed["TEST_TEARDOWN_POLICY"] = policy

    if policy == "RESTORE_SNAPSHOT":
        for k in ("PANEL_SNAPSHOT_ID", "NODE_SNAPSHOT_ID", "SNAPSHOT_RESTORE_HOOK", "SNAPSHOT_RESTORE_HOOK_SHA256"):
            if k not in raw_pairs or not raw_pairs[k]:
                raise ValueError(f"{k} is mandatory when TEST_TEARDOWN_POLICY=RESTORE_SNAPSHOT")
        parsed["PANEL_SNAPSHOT_ID"] = raw_pairs["PANEL_SNAPSHOT_ID"]
        parsed["NODE_SNAPSHOT_ID"] = raw_pairs["NODE_SNAPSHOT_ID"]

        hook_path = Path(raw_pairs["SNAPSHOT_RESTORE_HOOK"])
        if not hook_path.is_absolute():
            raise ValueError(f"SNAPSHOT_RESTORE_HOOK must be an absolute path: '{hook_path}'")
        if hook_path.is_symlink():
            raise ValueError(f"SNAPSHOT_RESTORE_HOOK must not be a symlink: '{hook_path}'")
        if not hook_path.is_file():
            raise ValueError(f"SNAPSHOT_RESTORE_HOOK regular executable file not found: '{hook_path}'")
        if not os.access(str(hook_path), os.X_OK):
            raise ValueError(f"SNAPSHOT_RESTORE_HOOK is not executable: '{hook_path}'")

        hook_stat = hook_path.stat()
        # Must be owned by runner user or root
        if hook_stat.st_uid not in (0, os.getuid()):
            raise ValueError(f"SNAPSHOT_RESTORE_HOOK must be owned by current user or root (uid: {hook_stat.st_uid})")
        # Must not be group or world writable
        if hook_stat.st_mode & 0o022:
            raise ValueError(f"SNAPSHOT_RESTORE_HOOK must not be group or world writable (mode: {oct(hook_stat.st_mode & 0o777)})")

        hook_sha = raw_pairs["SNAPSHOT_RESTORE_HOOK_SHA256"]
        if not HEX64_REGEX.match(hook_sha):
            raise ValueError(f"Invalid SNAPSHOT_RESTORE_HOOK_SHA256: '{hook_sha}'. Must be 64-hex SHA256.")
        parsed["SNAPSHOT_RESTORE_HOOK"] = str(hook_path)
        parsed["SNAPSHOT_RESTORE_HOOK_SHA256"] = hook_sha
    else:
        parsed["PANEL_SNAPSHOT_ID"] = raw_pairs.get("PANEL_SNAPSHOT_ID")
        parsed["NODE_SNAPSHOT_ID"] = raw_pairs.get("NODE_SNAPSHOT_ID")
        parsed["SNAPSHOT_RESTORE_HOOK"] = raw_pairs.get("SNAPSHOT_RESTORE_HOOK")
        parsed["SNAPSHOT_RESTORE_HOOK_SHA256"] = raw_pairs.get("SNAPSHOT_RESTORE_HOOK_SHA256")

    # Optional Cascade E2E configuration & third EXIT server (Task 7.5)
    parsed["TEST_CASCADE_SUITE"] = parse_bool(raw_pairs.get("TEST_CASCADE_SUITE", "false"), "TEST_CASCADE_SUITE")
    placement = (raw_pairs.get("CASCADE_PLACEMENT", "both-2server").strip().lower() or "both-2server")
    if placement not in ("panel-entry", "panel-exit", "both-2server", "three-server"):
        raise ValueError(
            f"Invalid CASCADE_PLACEMENT: '{placement}'. Expected panel-entry, panel-exit, both-2server, or three-server."
        )
    parsed["CASCADE_PLACEMENT"] = placement

    exit_ip_raw = raw_pairs.get("EXIT_IP", "").strip()
    if exit_ip_raw:
        parsed["EXIT_IP"] = validate_public_ip(exit_ip_raw, "EXIT_IP")
        if parsed["EXIT_IP"] in (parsed["PANEL_IP"], parsed["NODE_IP"]):
            raise ValueError("EXIT_IP must differ from PANEL_IP and NODE_IP.")
        for k in ("EXIT_DOMAIN", "EXIT_REALITY_DOMAIN"):
            if not raw_pairs.get(k, "").strip():
                raise ValueError(f"{k} is mandatory when EXIT_IP is configured.")
        parsed["EXIT_DOMAIN"] = validate_domain(raw_pairs["EXIT_DOMAIN"], "EXIT_DOMAIN")
        parsed["EXIT_REALITY_DOMAIN"] = validate_domain(raw_pairs["EXIT_REALITY_DOMAIN"], "EXIT_REALITY_DOMAIN")
        if parsed["EXIT_DOMAIN"].lower() == parsed["EXIT_REALITY_DOMAIN"].lower():
            raise ValueError("EXIT_DOMAIN and EXIT_REALITY_DOMAIN must be different.")
        if raw_pairs.get("EXIT_VISION_DOMAIN", "").strip():
            parsed["EXIT_VISION_DOMAIN"] = validate_domain(raw_pairs["EXIT_VISION_DOMAIN"], "EXIT_VISION_DOMAIN")
            if parsed["EXIT_VISION_DOMAIN"].lower() in (
                parsed["EXIT_DOMAIN"].lower(),
                parsed["EXIT_REALITY_DOMAIN"].lower(),
            ):
                raise ValueError("EXIT_VISION_DOMAIN must differ from EXIT_DOMAIN and EXIT_REALITY_DOMAIN.")
        else:
            parsed["EXIT_VISION_DOMAIN"] = None
        exit_domains = [parsed["EXIT_DOMAIN"].lower(), parsed["EXIT_REALITY_DOMAIN"].lower()]
        if parsed["EXIT_VISION_DOMAIN"]:
            exit_domains.append(parsed["EXIT_VISION_DOMAIN"].lower())
        existing_lower = {d.lower() for d in domain_values}
        overlap = [d for d in exit_domains if d in existing_lower]
        if overlap:
            raise ValueError(f"Exit server domains collide with Panel/Node domains: {', '.join(overlap)}")

        parsed["EXIT_SSH_PORT"] = parse_port(raw_pairs.get("EXIT_SSH_PORT", "22"), "EXIT_SSH_PORT")
        parsed["EXIT_SSH_USER"] = raw_pairs.get("EXIT_SSH_USER", "root").strip()
        if parsed["EXIT_SSH_USER"] != "root":
            raise ValueError("E2E v1 requires EXIT_SSH_USER=root; sudo fallback is unsupported.")
        parsed["EXIT_SSH_KEY_PATH"] = raw_pairs.get("EXIT_SSH_KEY_PATH", parsed["SSH_KEY_PATH"])
        parsed["EXIT_KNOWN_HOSTS_PATH"] = raw_pairs.get("EXIT_KNOWN_HOSTS_PATH", parsed["SSH_KNOWN_HOSTS"])
        for key in ("EXIT_SSH_KEY_PATH", "EXIT_KNOWN_HOSTS_PATH"):
            if not parsed[key]:
                raise ValueError(f"{key} (or its shared SSH_KEY_PATH/SSH_KNOWN_HOSTS fallback) is mandatory when EXIT_IP is set.")
        if enable_ipv6:
            if not raw_pairs.get("EXIT_IPV6", "").strip():
                raise ValueError("EXIT_IPV6 is mandatory when ENABLE_IPV6=true and EXIT_IP is set.")
            parsed["EXIT_IPV6"] = validate_public_ip(raw_pairs["EXIT_IPV6"], "EXIT_IPV6", allow_v6=True)
        else:
            parsed["EXIT_IPV6"] = raw_pairs.get("EXIT_IPV6")
        parsed["EXPECTED_EXIT_EGRESS_IP"] = (
            validate_public_ip(raw_pairs["EXPECTED_EXIT_EGRESS_IP"], "EXPECTED_EXIT_EGRESS_IP")
            if raw_pairs.get("EXPECTED_EXIT_EGRESS_IP") else None
        )
        parsed["EXIT_PROTOCOL_PACK"] = parse_protocol_pack(
            "EXIT_PROTOCOL_PACK", "EXIT_VISION_DOMAIN", parsed["EXIT_VISION_DOMAIN"],
        )
        if policy == "RESTORE_SNAPSHOT" and not raw_pairs.get("EXIT_SNAPSHOT_ID", "").strip():
            raise ValueError("EXIT_SNAPSHOT_ID is mandatory when TEST_TEARDOWN_POLICY=RESTORE_SNAPSHOT and EXIT_IP is set.")
        parsed["EXIT_SNAPSHOT_ID"] = raw_pairs.get("EXIT_SNAPSHOT_ID")
    else:
        if placement == "three-server":
            raise ValueError("CASCADE_PLACEMENT=three-server requires EXIT_IP to be configured.")
        parsed["EXIT_IP"] = None
        parsed["EXIT_DOMAIN"] = None
        parsed["EXIT_REALITY_DOMAIN"] = None
        parsed["EXIT_VISION_DOMAIN"] = None
        parsed["EXIT_PROTOCOL_PACK"] = None
        parsed["EXIT_SSH_PORT"] = parse_port(raw_pairs.get("EXIT_SSH_PORT", "22"), "EXIT_SSH_PORT")
        parsed["EXIT_SSH_USER"] = "root"
        parsed["EXIT_SSH_KEY_PATH"] = None
        parsed["EXIT_KNOWN_HOSTS_PATH"] = None
        parsed["EXIT_IPV6"] = None
        parsed["EXPECTED_EXIT_EGRESS_IP"] = None
        parsed["EXIT_SNAPSHOT_ID"] = None

    return LiveVPSConfig(raw=raw_pairs, values=parsed)
