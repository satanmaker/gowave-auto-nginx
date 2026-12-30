"""Clean supported target images for the All-in-One product E2E.

The image deliberately contains only a working service manager and package
manager. Every package the product needs is installed by the operator under
test, so a missing prerequisite step fails the case instead of being masked by
the test image.

Base images are pinned by registry digest through ``images.build``; the
resolved digest is part of the evidence and never a mutable tag.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONTAINERFILE = REPO_ROOT / "tests" / "Containerfile.target"
IMAGES_LOCK = REPO_ROOT / "tests" / "cases" / "images.lock.yaml"

# Product-owned paths that must not exist before the operator starts; the
# cleanliness probe reads them on the target and refuses the history when any
# is already present.
PRODUCT_STATE_PATHS = (
    "/opt/gowave",
    "/opt/gowave-node",
    "/var/lib/gowave-auto-nginx",
    "/var/lib/gowave-node",
    "/root/gowave-credentials.txt",
    "/etc/systemd/system/gowave.service",
    "/etc/systemd/system/gowave-node.service",
    "/etc/nginx/conf.d/gowave-http.conf",
    "/etc/nginx/stream-enabled/gowave-stream.conf",
    "/usr/local/bin/xray",
)

TAG_PREFIX = "gowave-e2e-target"

DISTRIBUTIONS = {
    "ubuntu-24.04": "ubuntu",
    "ubuntu-26.04": "ubuntu",
    "debian-12": "debian",
    "debian-13": "debian",
}

# Exactly the packages the operator is responsible for installing. None of them
# may be baked into the image, which is what makes the install path observable.
# gzip is omitted on purpose: it ships in every supported base image, so its
# presence says nothing about what the operator did. The whole SSH pair is out
# for the same class of reason: a VPS is administered over SSH, so the image
# ships openssh-server as host baseline, and that package depends on
# openssh-client. Neither presence nor absence would then say anything about
# what the operator installed.
PRODUCT_PACKAGES = (
    "nginx-full",
    "libnginx-mod-stream",
    "certbot",
    "python3-systemd",
    "sqlite3",
    "openssl",
    "ufw",
    "fail2ban",
    "systemd-resolved",
    "iproute2",
    "ca-certificates",
    "sudo",
)


class TargetImageError(RuntimeError):
    pass


def distribution(alias: str) -> str:
    try:
        return DISTRIBUTIONS[alias]
    except KeyError as exc:
        raise TargetImageError(f"unsupported target distribution: {alias!r}") from exc


def tag(alias: str) -> str:
    distribution(alias)
    return f"{TAG_PREFIX}:{alias}"


def stand_dependencies() -> Tuple[str, ...]:
    """The manifest's explicitly allowed testbed package additions."""
    try:
        lock = yaml.safe_load(IMAGES_LOCK.read_text(encoding="utf-8")) or {}
    except OSError as error:
        raise TargetImageError(f"{IMAGES_LOCK.relative_to(REPO_ROOT)} cannot be read: {error}") from error
    dependencies = lock.get("testbed_dependencies") if isinstance(lock, dict) else None
    if (
        not isinstance(dependencies, list)
        or not dependencies
        or any(not isinstance(item, str) or not item for item in dependencies)
        or len(set(dependencies)) != len(dependencies)
    ):
        raise TargetImageError(
            "tests/cases/images.lock.yaml must list testbed_dependencies as unique package names"
        )
    return tuple(sorted(dependencies))


def _apt_install_packages(code: str) -> List[str]:
    """Every package named by apt-get install in the target Containerfile."""
    unfolded = re.sub(r"\\\n", " ", code)
    packages: List[str] = []
    for match in re.finditer(r"apt-get\s+install\b([^;&|\n]*)", unfolded):
        for token in match.group(1).split():
            if token.startswith("-"):
                continue
            packages.append(token.strip("'\""))
    return packages


def containerfile() -> str:
    """The target Containerfile, validated against the cleanliness contract."""
    if not CONTAINERFILE.is_file():
        raise TargetImageError(f"{CONTAINERFILE.relative_to(REPO_ROOT)} is missing")
    text = CONTAINERFILE.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    if "ARG BASE_IMAGE=docker.io/library/" not in code:
        raise TargetImageError("the target image must declare a pinned BASE_IMAGE build argument")
    if "FROM ${BASE_IMAGE}" not in code:
        raise TargetImageError("the target image must build from ${BASE_IMAGE}")
    if 'CMD ["/sbin/init"]' not in code:
        raise TargetImageError("the target image must boot systemd as PID 1")
    if "STOPSIGNAL SIGRTMIN+3" not in code:
        raise TargetImageError("the target image must stop systemd with SIGRTMIN+3")
    if "systemctl enable ssh.service" not in code:
        raise TargetImageError("the target image must run sshd like the VPS the product inspects")
    if "ENV container=podman" not in code:
        raise TargetImageError("the target image must declare the Podman container environment")
    baked = [package for package in PRODUCT_PACKAGES if re.search(rf"(?<![\w-]){re.escape(package)}(?![\w-])", code)]
    if baked:
        raise TargetImageError(
            "the target image must stay clean; the operator installs: " + ", ".join(baked)
        )
    allowed = set(stand_dependencies())
    installed = _apt_install_packages(code)
    unexpected = sorted(set(installed) - allowed)
    if unexpected:
        raise TargetImageError(
            "the target image installs packages outside the allowed testbed dependencies: "
            + ", ".join(unexpected)
        )
    missing = sorted(allowed - set(installed))
    if missing:
        raise TargetImageError(
            "the target image omits allowed testbed dependencies required for the host baseline: "
            + ", ".join(missing)
        )
    return text


def build(podman, alias: str, context_dir: Optional[Path] = None, *, image_tag: Optional[str] = None) -> str:
    """Build the clean target image from the digest-pinned base."""
    containerfile()
    image_tag = image_tag or tag(alias)
    podman.build(
        tag=image_tag,
        base_alias=alias,
        containerfile=CONTAINERFILE,
        context_dir=Path(context_dir) if context_dir else CONTAINERFILE.parent,
        build_args={"APT_CACHE_PACKAGES": (
            "python3 iproute2 curl ca-certificates openssl certbot python3-systemd "
            "sqlite3 gnupg tar ufw fail2ban systemd-resolved unattended-upgrades"
        )},
    )
    return image_tag


def cleanliness_probe() -> str:
    """Shell probe that reports what the image contains before the operator runs."""
    package_list = " ".join(PRODUCT_PACKAGES)
    stand_list = " ".join(stand_dependencies())
    state_list = " ".join(f"'{path}'" for path in PRODUCT_STATE_PATHS)
    return (
        'printf "init=%s\\n" "$(ps -p 1 -o comm= 2>/dev/null || true)"; '
        'printf "systemd=%s\\n" "$(systemctl --version 2>/dev/null | head -n1 || true)"; '
        'printf "sshd=%s\\n" "$(systemctl is-active ssh.service 2>/dev/null || true)"; '
        'for pkg in ' + package_list + '; do '
        'if dpkg-query -W -f=\'${Status}\' "$pkg" 2>/dev/null | grep -q "install ok installed"; then '
        'printf "installed=%s\\n" "$pkg"; fi; done; '
        'for pkg in ' + stand_list + '; do '
        'if dpkg-query -W -f=\'${Status}\' "$pkg" 2>/dev/null | grep -q "install ok installed"; then '
        'printf "stand=%s\\n" "$pkg"; fi; done; '
        'for path in ' + state_list + '; do '
        'if [ -e "$path" ] || [ -L "$path" ]; then printf "state=%s\\n" "$path"; fi; done'
    )


def parse_probe(output: str) -> Dict[str, Any]:
    init = ""
    systemd = ""
    sshd = ""
    installed = []
    stand = []
    state = []
    for line in output.splitlines():
        key, _, value = line.partition("=")
        if key == "init":
            init = value.strip()
        elif key == "systemd":
            systemd = value.strip()
        elif key == "sshd":
            sshd = value.strip()
        elif key == "installed":
            installed.append(value.strip())
        elif key == "stand":
            stand.append(value.strip())
        elif key == "state":
            state.append(value.strip())
    return {
        "init": init,
        "systemd": systemd,
        "sshd": sshd,
        "installed": sorted(item for item in installed if item),
        "stand": sorted(item for item in stand if item),
        "state": sorted(item for item in state if item),
    }


def assert_clean(podman, container: str) -> Dict[str, Any]:
    """Prove the target is a clean systemd host before the operator touches it."""
    result = podman.exec(container, ["bash", "-lc", cleanliness_probe()])
    facts = parse_probe(result.stdout)
    if facts["init"] != "systemd":
        raise TargetImageError(f"{container} is not running systemd as PID 1 (found {facts['init']!r})")
    if not facts["systemd"].startswith("systemd"):
        raise TargetImageError(f"{container} has no usable systemctl: {facts['systemd']!r}")
    if facts["sshd"] != "active":
        # The product validates the live SSH configuration with ``sshd -t``, which
        # only works once the service has created its runtime directory.
        raise TargetImageError(f"{container} is not running sshd (found {facts['sshd']!r})")
    missing_stand = sorted(set(stand_dependencies()) - set(facts["stand"]))
    if missing_stand:
        raise TargetImageError(
            f"{container} is missing allowed testbed dependencies: {', '.join(missing_stand)}"
        )
    if facts["installed"]:
        raise TargetImageError(
            f"{container} already contains product packages: {', '.join(facts['installed'])}"
        )
    if facts["state"]:
        raise TargetImageError(
            f"{container} already contains product state: {', '.join(facts['state'])}"
        )
    return facts


def evidence(alias: str, container: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "distribution": distribution(alias),
        "distribution_alias": alias,
        "image_tag": tag(alias),
        "container": container,
        "pid1": facts.get("init", ""),
        "systemd": facts.get("systemd", ""),
        "allowed_testbed_dependencies": list(stand_dependencies()),
        "testbed_dependencies": facts.get("stand", []),
        "preinstalled_product_packages": facts.get("installed", []),
        "preinstalled_product_state": facts.get("state", []),
    }
