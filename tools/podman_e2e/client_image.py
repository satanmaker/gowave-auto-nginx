"""Pinned client-engine image for the Podman acceptance suite.

The Control Machine role needs real client engines, because "the Panel served a
subscription" is only meaningful when the engine that consumes it is the pinned
one. Every engine is baked into an image built from a digest-pinned base, with
the release artifact pinned by SHA-256 and its reported version re-checked at
build time: a wrong or substituted download fails the build instead of producing
a verdict about the product. The legacy Xray build pinned under
``compatibility_xray`` is installed into the same image as
``/usr/local/bin/xray-old`` through the same verifying installer.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from . import images

REPO_ROOT = images.REPO_ROOT
CONTAINERFILE = REPO_ROOT / "tests" / "Containerfile.client"
INSTALLER = REPO_ROOT / "tests" / "install_client_artifact.py"
MATRIX_PATH = REPO_ROOT / "tests" / "cases" / "matrix.yaml"

BASE_ALIAS = "client-base"
TAG_PREFIX = "gowave-e2e-client"
COMPATIBILITY_KEY = "compatibility_xray"
COMPATIBILITY_PREFIX = "COMPAT_XRAY"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ARCHIVES = ("zip", "gz", "tar.gz")


class ClientImageError(RuntimeError):
    pass


def load_matrix(path: Path = MATRIX_PATH) -> Dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError as exc:
        raise ClientImageError(f"{path.relative_to(REPO_ROOT)} is missing") from exc
    if not isinstance(data, dict):
        raise ClientImageError(f"{path.relative_to(REPO_ROOT)} must contain a mapping")
    return data


def versions(matrix: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    data = matrix if matrix is not None else load_matrix()
    product = data.get("product") or {}
    result: Dict[str, str] = {}
    for client in data.get("clients") or []:
        key = client.get("version_key")
        version = str(product.get(key) or "")
        if not version:
            raise ClientImageError(f"{client.get('id')}: product.{key} must pin the client version")
        result[str(client.get("id"))] = version
    return result


def _artifact_contract(label: str, entry: Dict[str, Any], version: str) -> Dict[str, str]:
    """One pinned release as the matrix, the build and the installer read it."""
    artifact = entry.get("artifact") or {}
    check = entry.get("version_check") or {}
    url = str(artifact.get("url") or "")
    digest = str(artifact.get("sha256") or "")
    archive = str(artifact.get("archive") or "")
    contains = str(check.get("contains") or "")
    if not url or not digest:
        raise ClientImageError(f"{label}: artifact url and sha256 are required")
    if not SHA256_RE.match(digest):
        raise ClientImageError(f"{label}: artifact sha256 {digest!r} is not a sha256 digest")
    if archive not in ARCHIVES:
        raise ClientImageError(f"{label}: archive must be one of {', '.join(ARCHIVES)}")
    if not version or version not in url:
        raise ClientImageError(
            f"{label}: artifact url does not carry the pinned version {version!r}: {url}"
        )
    if not contains:
        raise ClientImageError(f"{label}: version_check.contains is required")
    return {
        "url": url,
        "sha256": digest,
        "archive": archive,
        "member": str(artifact.get("member") or ""),
        "argument": str(check.get("argument") or "version"),
        "contains": contains,
    }


def compatibility(matrix: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The legacy Xray build pinned outside ``clients``.

    It carries no mandatory tuple and no positive case count, so it is declared
    apart from the engines every data-plane case is measured with; the client
    image still installs it through the verifying installer and checks its
    banner, so a substituted build fails the image build, not a verdict.
    """
    data = matrix if matrix is not None else load_matrix()
    entry = data.get(COMPATIBILITY_KEY)
    if not isinstance(entry, dict):
        raise ClientImageError(
            f"{COMPATIBILITY_KEY}: the matrix must pin the compatibility client build"
        )
    identifier = str(entry.get("id") or "")
    if not identifier:
        raise ClientImageError(f"{COMPATIBILITY_KEY}: id is required")
    declared = {str(client.get("id")) for client in data.get("clients") or []}
    if identifier in declared:
        raise ClientImageError(
            f"{COMPATIBILITY_KEY}: {identifier!r} is already a mandatory client id"
        )
    version = str(entry.get("version") or "")
    if not version:
        raise ClientImageError(f"{identifier}: version is required")
    destination = str(entry.get("destination") or "")
    if not destination:
        raise ClientImageError(f"{identifier}: destination is required")
    check = entry.get("version_check") or {}
    if str(check.get("argument") or "") != "version":
        raise ClientImageError(f"{identifier}: version_check.argument must be 'version'")
    contract = _artifact_contract(identifier, entry, version)
    if version not in contract["contains"]:
        raise ClientImageError(
            f"{identifier}: version_check.contains must name the pinned version {version!r}"
        )
    return {
        "id": identifier,
        "binary": str(entry.get("binary") or identifier),
        "version": version,
        "destination": destination,
        "artifact": {
            "url": contract["url"],
            "sha256": contract["sha256"],
            "archive": contract["archive"],
            "member": contract["member"],
        },
        "version_check": {
            "argument": contract["argument"],
            "contains": contract["contains"],
        },
    }


def build_args(matrix: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """Build arguments for the Containerfile, derived from the pinned matrix."""
    data = matrix if matrix is not None else load_matrix()
    pinned = versions(data)
    arguments: Dict[str, str] = {}
    for client in data.get("clients") or []:
        client_id = str(client.get("id"))
        contract = _artifact_contract(client_id, client, pinned[client_id])
        prefix = client_id.upper()
        arguments[f"{prefix}_URL"] = contract["url"]
        arguments[f"{prefix}_SHA256"] = contract["sha256"]
        arguments[f"{prefix}_EXPECT"] = contract["contains"]
    legacy = compatibility(data)
    arguments[f"{COMPATIBILITY_PREFIX}_SHA256"] = legacy["artifact"]["sha256"]
    arguments[f"{COMPATIBILITY_PREFIX}_EXPECT"] = legacy["version_check"]["contains"]
    return arguments


def tag(matrix: Optional[Dict[str, Any]] = None) -> str:
    data = matrix if matrix is not None else load_matrix()
    pinned = list(versions(data).values())
    pinned.append(compatibility(data)["version"])
    return f"{TAG_PREFIX}:{'-'.join(sorted(pinned))}"


#: A leading-dash version argument in any quoting; the equals form is the only
#: shape argparse leaves alone.
VERSION_ARG_LEADING_DASH = re.compile(r"--version-arg\s+[\"']?--?\w")


def _instructions(code: str) -> List[str]:
    """Containerfile instructions with their line continuations joined."""
    instructions: List[str] = []
    pending = ""
    for line in code.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.endswith("\\"):
            pending = f"{pending}{stripped[:-1].strip()} "
            continue
        instructions.append(f"{pending}{stripped}".strip())
        pending = ""
    if pending:
        instructions.append(pending.strip())
    return instructions


def containerfile(matrix: Optional[Dict[str, Any]] = None) -> str:
    """The client Containerfile, validated against the pinning contract."""
    if not CONTAINERFILE.is_file():
        raise ClientImageError(f"{CONTAINERFILE.relative_to(REPO_ROOT)} is missing")
    if not INSTALLER.is_file():
        raise ClientImageError(f"{INSTALLER.relative_to(REPO_ROOT)} is missing")
    text = CONTAINERFILE.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    if "ARG BASE_IMAGE=docker.io/library/" not in code:
        raise ClientImageError("the client image must declare a pinned BASE_IMAGE build argument")
    if "FROM ${BASE_IMAGE}" not in code:
        raise ClientImageError("the client image must build from ${BASE_IMAGE}")
    if "install_client_artifact.py" not in code:
        raise ClientImageError("the client image must install its engines through the verifying installer")
    if "COPY client-artifacts/" not in code or "--file " not in code:
        raise ClientImageError(
            "the client image must install the verified artifacts prepared into the build context"
        )
    legacy = compatibility(matrix if matrix is not None else load_matrix())
    for argument in (
        "XRAY_SHA256", "MIHOMO_SHA256", "SINGBOX_SHA256",
        f"{COMPATIBILITY_PREFIX}_SHA256", f"{COMPATIBILITY_PREFIX}_EXPECT",
    ):
        if f'"${{{argument}}}"' not in code:
            raise ClientImageError(f"the client image must verify {argument}")
    if f"COPY client-artifacts/{legacy['id']}.artifact" not in code:
        raise ClientImageError(
            f"the client image must copy the pinned {legacy['id']} artifact into the build context"
        )
    required = (
        f"--file /tmp/client-artifacts/{legacy['id']}.artifact",
        f"--sha256 \"${{{COMPATIBILITY_PREFIX}_SHA256}}\"",
        f"--archive {legacy['artifact']['archive']}",
        f"--member {legacy['artifact']['member']}",
        f"--dest {legacy['destination']}",
        f"--version-arg {legacy['version_check']['argument']}",
        f"--expect \"${{{COMPATIBILITY_PREFIX}_EXPECT}}\"",
    )
    installs = [line for line in _instructions(code) if "install_client_artifact.py" in line]
    if not any(all(token in line for token in required) for line in installs):
        raise ClientImageError(
            f"the client image must install {legacy['id']} at {legacy['destination']} through "
            "install_client_artifact.py with its pinned digest and version banner"
        )
    for command in ("curl", "wget", "apt-get", "apk add"):
        if command in code:
            raise ClientImageError(
                f"the client image must not use {command!r}: the base image ships python3 and "
                "the installer verifies every byte"
            )
    # Any quoting: `"-v"`, `'-v'` and a bare `-v` all leave argparse reading a
    # dash argument, so the quoting cannot decide whether the rule applies.
    if VERSION_ARG_LEADING_DASH.search(code):
        # argparse claims a bare '-v' as its own flag, so the build fails on the
        # engine whose banner is requested with a leading dash.
        raise ClientImageError(
            "the client image must pass a leading-dash version argument as "
            "--version-arg=<arg>; a space-separated '-v' is consumed by argparse"
        )
    return text


def build(podman: Any, context_dir: Optional[Path] = None) -> str:
    """Build the client image once per run and return its local tag.

    ``context_dir`` is the prepared build context materialized after the pinned
    archives were downloaded and verified; without it the raw tests directory is
    used only by callers that do not run the full cell preparation.
    """
    matrix = load_matrix()
    containerfile(matrix)
    image_tag = tag(matrix)
    podman.build(
        tag=image_tag,
        base_alias=BASE_ALIAS,
        containerfile=CONTAINERFILE,
        context_dir=Path(context_dir) if context_dir else CONTAINERFILE.parent,
        build_args=build_args(matrix),
    )
    return image_tag


def engine_list(matrix: Optional[Dict[str, Any]] = None) -> List[Dict[str, str]]:
    """The engines a case may run, as ``{id, binary, argument, contains}``."""
    data = matrix if matrix is not None else load_matrix()
    engines: List[Dict[str, str]] = []
    for client in data.get("clients") or []:
        check = client.get("version_check") or {}
        engines.append({
            "id": str(client.get("id")),
            "binary": str(client.get("binary") or client.get("id")),
            "argument": str(check.get("argument") or "version"),
            "contains": str(check.get("contains") or ""),
        })
    legacy = compatibility(data)
    engines.append({
        "id": legacy["id"],
        "binary": legacy["binary"],
        "argument": legacy["version_check"]["argument"],
        "contains": legacy["version_check"]["contains"],
    })
    return engines
