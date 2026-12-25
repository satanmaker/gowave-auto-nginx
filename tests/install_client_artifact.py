#!/usr/bin/env python3
"""Download, verify and install one pinned client-engine artifact at build time.

The client engines in the acceptance testbed must be exactly the versions the
case matrix pins, and the bytes must be the ones whose SHA-256 was recorded.
This script is build-time tooling for ``tests/Containerfile.client``: it is not
product code and it never runs inside a case, so a broken download cannot turn
an acceptance result into a failure that says nothing about GoWave.

    python3 install_client_artifact.py \
        --url https://.../Xray-linux-64.zip --sha256 <hex> --archive zip \
        --member xray --dest /usr/local/bin/xray --version-arg version --expect "Xray 26.11.9"
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional, Sequence

CHUNK = 1 << 20
DOWNLOAD_TIMEOUT_SECONDS = 180


def download(url: str, destination: Path) -> None:
    deadline = time.monotonic() + DOWNLOAD_TIMEOUT_SECONDS
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=max(1, deadline - time.monotonic())) as response:
                with destination.open("wb") as handle:
                    shutil.copyfileobj(response, handle, CHUNK)
            return
        except (urllib.error.URLError, ConnectionError, TimeoutError) as error:
            if isinstance(error, urllib.error.HTTPError):
                transient = error.code in (408, 429, 500, 502, 503, 504)
                error.close()
            else:
                transient = isinstance(getattr(error, "reason", error), (ConnectionError, TimeoutError))
            delay = 2 ** attempt
            if not transient or attempt == 3 or time.monotonic() + delay >= deadline:
                raise
            time.sleep(delay)


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def extract(archive: Path, kind: str, member: str, destination: Path) -> None:
    if kind == "zip":
        with zipfile.ZipFile(archive) as bundle:
            names = bundle.namelist()
            match = member if member in names else next(
                (name for name in names if name.rsplit("/", 1)[-1] == member), None
            )
            if match is None:
                raise SystemExit(
                    f"{archive.name} carries no {member!r} entry; entries: {', '.join(sorted(names)[:10])}"
                )
            with bundle.open(match) as source, destination.open("wb") as target:
                shutil.copyfileobj(source, target, CHUNK)
    elif kind == "gz":
        with gzip.open(archive, "rb") as source, destination.open("wb") as target:
            shutil.copyfileobj(source, target, CHUNK)
    elif kind == "tar.gz":
        with tarfile.open(archive, "r:gz") as bundle:
            names = bundle.getnames()
            match = member if member in names else next(
                (name for name in names if name.rsplit("/", 1)[-1] == member), None
            )
            if match is None:
                raise SystemExit(
                    f"{archive.name} carries no {member!r} entry; entries: {', '.join(sorted(names)[:10])}"
                )
            source = bundle.extractfile(match)
            if source is None:
                raise SystemExit(f"{archive.name}: {match!r} is not a regular file")
            with source, destination.open("wb") as target:
                shutil.copyfileobj(source, target, CHUNK)
    else:
        raise SystemExit(f"unsupported archive kind: {kind!r}")
    os.chmod(destination, 0o755)


def reported_version(binary: Path, argument: str) -> str:
    proc = subprocess.run([str(binary), argument], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise SystemExit(
            f"{binary.name} {argument} failed with exit {proc.returncode}: "
            f"{(proc.stderr or proc.stdout).strip()[:400]}"
        )
    return (proc.stdout or proc.stderr).strip()


#: What a version token may be wrapped in when a client prints a banner.
_VERSION_TOKEN_SEPARATORS = " \t\n\r,;:()[]"


def normalize_version(token: str) -> str:
    """One version without its banner punctuation or its leading `v`."""
    return token.strip(_VERSION_TOKEN_SEPARATORS).lstrip("vV")


def pinned_version_matches(reported: str, expect: str) -> bool:
    """Whether the reported banner names exactly the pinned version.

    `expect not in reported` accepted `v1.19.34-beta` and `Xray 26.11.9.1` for a
    pin the docstring calls exact: a substring is not the version, and a
    prerelease of the pin is a different build.
    """
    parts = expect.split()
    wanted = normalize_version(parts[-1] if parts else "")
    if not wanted:
        return False
    if len(parts) > 1:
        # A pin that names its product ("Xray 26.11.9") also names what must have
        # answered: a different client reporting the same numbers is not the pin.
        name = " ".join(parts[:-1]).casefold()
        if name not in reported.casefold():
            return False
    return any(
        normalize_version(token) == wanted
        for token in re.split(r"[\s,;()\[\]]+", reported.strip())
        if token
    )


def install_archive(
    source: Path,
    expected_sha256: str,
    archive: str,
    member: str,
    destination: Path,
    expect: str,
    version_argument: str,
    *,
    label: Optional[str] = None,
) -> dict:
    """Verify an already-downloaded artifact, install one member, and check its banner."""
    label = label or str(source)
    actual = sha256_of(source)
    if actual != expected_sha256.lower():
        raise SystemExit(
            f"{label} has SHA-256 {actual}, but the matrix pins {expected_sha256}; refusing to install it"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    extract(source, archive, member, destination)
    version = reported_version(destination, version_argument)
    if not pinned_version_matches(version, expect):
        raise SystemExit(
            f"{destination} reports {version!r}, which is not the pinned {expect!r}"
        )
    return {
        "sha256": actual,
        "destination": str(destination),
        "version": version.splitlines()[0] if version else "",
    }


def install(
    url: str,
    expected_sha256: str,
    archive: str,
    member: str,
    destination: Path,
    expect: str,
    version_argument: str,
) -> dict:
    with tempfile.TemporaryDirectory(prefix="client-artifact-") as tmp:
        local = Path(tmp) / "download"
        download(url, local)
        facts = install_archive(
            local, expected_sha256, archive, member, destination,
            expect, version_argument, label=url,
        )
    facts["url"] = url
    return facts


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Install one pinned client-engine artifact")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--matrix-client")
    source.add_argument("--url")
    source.add_argument("--file", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--archive", choices=("zip", "gz", "tar.gz"))
    parser.add_argument("--member", default="")
    parser.add_argument("--dest", required=True, type=Path)
    parser.add_argument("--expect")
    parser.add_argument("--version-arg", default="version")
    args = parser.parse_args(argv)
    if args.matrix_client:
        import yaml

        matrix = yaml.safe_load(Path(__file__).with_name("cases").joinpath("matrix.yaml").read_text(encoding="utf-8"))
        client = next((entry for entry in matrix["clients"] if entry["id"] == args.matrix_client), None)
        if client is None:
            parser.error(f"unknown matrix client: {args.matrix_client}")
        artifact, check = client["artifact"], client["version_check"]
        facts = install(
            artifact["url"], artifact["sha256"], artifact["archive"], artifact["member"],
            args.dest, check["contains"], check["argument"],
        )
    else:
        if not (args.sha256 and args.archive and args.expect):
            parser.error("--url and --file require --sha256, --archive and --expect")
        if args.file is not None:
            facts = install_archive(
                args.file, args.sha256, args.archive, args.member,
                args.dest, args.expect, args.version_arg,
            )
        else:
            facts = install(
                args.url, args.sha256, args.archive, args.member,
                args.dest, args.expect, args.version_arg,
            )
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
