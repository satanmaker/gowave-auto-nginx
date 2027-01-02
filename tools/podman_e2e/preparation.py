"""Prepare pinned client engines and receiver identity before the first history.

The client engines and the answering receiver are part of what a subscription
verdict is measured with, so a wrong or substituted artifact must fail the cell
before any case starts. Downloads, SHA-256 verification, archive extraction,
version probes, cached-artifact checks and the client image build context are
produced here; the cases then consume those verified bytes rather than letting
a download failure surface as a product failure.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Mapping, Tuple
from urllib.parse import urlparse

from tools.podman_e2e import client_image, result_v2

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MATRIX_PATH = REPO_ROOT / "tests" / "cases" / "matrix.yaml"
INSTALLER_PATH = REPO_ROOT / "tests" / "install_client_artifact.py"
CLIENT_CACHE_ENV = "GOWAVE_E2E_CLIENT_CACHE"


class PreparationError(RuntimeError):
    """The cell cannot prove which client engines or receiver it would run."""


def default_cache_dir() -> Path:
    override = os.environ.get(CLIENT_CACHE_ENV)
    if override:
        return Path(override)
    return Path(tempfile.gettempdir()) / f"gowave-e2e-client-artifacts-{os.geteuid()}"


def _installer_module():
    spec = importlib.util.spec_from_file_location(
        "gowave_install_client_artifact", INSTALLER_PATH
    )
    if spec is None or spec.loader is None:
        raise PreparationError(f"client artifact installer cannot be loaded: {INSTALLER_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _validate_matrix(matrix_path: Path, matrix_data: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    try:
        data = dict(matrix_data) if matrix_data is not None else client_image.load_matrix(Path(matrix_path))
        client_image.build_args(data)
    except client_image.ClientImageError as error:
        raise PreparationError(str(error)) from error
    clients = data.get("clients")
    if not isinstance(clients, list) or not clients:
        raise PreparationError("matrix pins no client engines")
    seen = set()
    for client in clients:
        client_id = str((client or {}).get("id") or "")
        if not client_id or client_id in seen:
            raise PreparationError(f"matrix client id is missing or duplicated: {client_id!r}")
        seen.add(client_id)
    return data


def _artifact_path(cache_root: Path, client_id: str, url: str) -> Path:
    parsed = urlparse(url)
    name = Path(parsed.path).name
    if not name or name in (".", ".."):
        name = "artifact"
    return cache_root / client_id / name


def _cache_artifact(client: Mapping[str, Any], cache_root: Path, installer) -> Path:
    client_id = str(client["id"])
    artifact = client["artifact"]
    url = str(artifact["url"])
    expected = str(artifact["sha256"]).lower()
    path = _artifact_path(cache_root, client_id, url)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file():
            raise PreparationError(
                f"{client_id}: cached artifact {path} is not a regular file"
            )
        actual = installer.sha256_of(path)
        if actual != expected:
            raise PreparationError(
                f"{client_id}: cached artifact {path} has SHA-256 {actual}, "
                f"matrix pins {expected}"
            )
        return path
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise PreparationError(f"{client_id}: cache directory {path.parent} cannot be created: {error}") from error
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        try:
            installer.download(url, temporary)
        except Exception as error:
            raise PreparationError(f"{client_id}: download from {url} failed: {error}") from error
        actual = installer.sha256_of(temporary)
        if actual != expected:
            raise PreparationError(
                f"{client_id}: downloaded {url} has SHA-256 {actual}, matrix pins {expected}"
            )
        os.replace(temporary, path)
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY)
        except OSError:
            directory_fd = -1
        if directory_fd >= 0:
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        if temporary.exists():
            temporary.unlink()
    return path


def _verify_artifact(
    entry: Mapping[str, Any], cache_root: Path, installer
) -> Tuple[Path, Dict[str, Any]]:
    """Cache, verify and probe one pinned artifact, refusing a wrong build."""
    engine_id = str(entry["id"])
    artifact = entry["artifact"]
    check = entry["version_check"]
    archive_path = _cache_artifact(entry, cache_root, installer)
    with tempfile.TemporaryDirectory(prefix=f"gowave-client-check-{engine_id}-") as tmp:
        destination = Path(tmp) / str(entry.get("binary") or engine_id)
        try:
            installed = installer.install_archive(
                archive_path,
                str(artifact["sha256"]),
                str(artifact["archive"]),
                str(artifact.get("member") or ""),
                destination,
                str(check["contains"]),
                str(check.get("argument") or "version"),
            )
        except (SystemExit, OSError, ValueError, subprocess.SubprocessError) as error:
            raise PreparationError(
                f"{engine_id}: cached/downloaded artifact {archive_path} was refused: {error}"
            ) from error
    return archive_path, installed


def prepare_clients(
    cache_dir: Optional[Path] = None,
    *,
    matrix_path: Optional[Path] = None,
    matrix_data: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Download or re-verify every pinned client and prove its version.

    The compatibility Xray build pinned under ``compatibility_xray`` is verified
    the same way and materialized into the same build context as
    ``client-artifacts/<id>.artifact``, so the image cannot carry an unverified
    legacy binary; it stays outside the mandatory client pins because it adds no
    tuple and no case count.
    """
    resolved_matrix = Path(matrix_path) if matrix_path is not None else MATRIX_PATH
    data = _validate_matrix(resolved_matrix, matrix_data)
    installer = _installer_module()
    cache_root = Path(cache_dir) if cache_dir is not None else default_cache_dir()
    pins = result_v2.client_pins(data)
    pins_by_id = {pin["id"]: pin for pin in pins}
    facts: List[Dict[str, Any]] = []
    artifacts: Dict[str, Path] = {}
    for client in sorted(data.get("clients") or [], key=lambda item: str(item.get("id"))):
        client_id = str(client["id"])
        archive_path, installed = _verify_artifact(client, cache_root, installer)
        pin = pins_by_id.get(client_id)
        if pin is None:
            raise PreparationError(f"{client_id}: prepared artifact has no identity pin")
        if str(installed.get("sha256")) != pin["sha256"]:
            raise PreparationError(
                f"{client_id}: prepared SHA-256 {installed.get('sha256')} does not match pin {pin['sha256']}"
            )
        artifacts[client_id] = archive_path
        facts.append({
            "id": client_id,
            "version": pin["version"],
            "sha256": pin["sha256"],
            "reported_version": str(installed.get("version") or ""),
            "path": str(archive_path),
        })
    if {fact["id"] for fact in facts} != {pin["id"] for pin in pins}:
        raise PreparationError("prepared clients do not cover every mandatory matrix client")
    legacy = client_image.compatibility(data)
    legacy_path, legacy_installed = _verify_artifact(legacy, cache_root, installer)
    legacy_sha = str(legacy["artifact"]["sha256"])
    if str(legacy_installed.get("sha256")) != legacy_sha:
        raise PreparationError(
            f"{legacy['id']}: prepared SHA-256 {legacy_installed.get('sha256')} does not match pin {legacy_sha}"
        )
    if str(legacy["id"]) in artifacts:
        raise PreparationError(
            f"{legacy['id']}: compatibility build collides with a mandatory client artifact"
        )
    artifacts[str(legacy["id"])] = legacy_path
    compatibility = {
        "id": str(legacy["id"]),
        "binary": str(legacy["binary"]),
        "destination": str(legacy["destination"]),
        "version": str(legacy["version"]),
        "sha256": legacy_sha,
        "reported_version": str(legacy_installed.get("version") or ""),
        "path": str(legacy_path),
    }
    return {
        "pins": pins,
        "facts": facts,
        "artifacts": artifacts,
        "compatibility": compatibility,
    }


def materialize_context(prepared: Mapping[str, Any], destination: Path) -> Path:
    """Build the client-image context from the verified cached artifacts."""
    context = Path(destination)
    artifacts_dir = context / "client-artifacts"
    try:
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(INSTALLER_PATH, context / "install_client_artifact.py")
        for client_id, source in sorted(prepared["artifacts"].items()):
            target = artifacts_dir / f"{client_id}.artifact"
            temporary = target.with_name(f".{target.name}.tmp")
            shutil.copy2(source, temporary)
            os.replace(temporary, target)
    except OSError as error:
        raise PreparationError(f"client build context {context} cannot be materialized: {error}") from error
    return context


def required_aliases(topology: Optional[str], distribution: Optional[str]) -> List[str]:
    aliases = ["acme-pebble", "fixture-echo", "client-base"]
    if distribution:
        aliases.insert(0, distribution)
    return aliases


def prepare_cell(
    context: Any,
    podman: Any = None,
    *,
    matrix_path: Optional[Path] = None,
    matrix_data: Optional[Mapping[str, Any]] = None,
    cache_dir: Optional[Path] = None,
    harness_commit: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify clients, receiver and images before any case can start."""
    resolved_matrix = Path(matrix_path) if matrix_path is not None else MATRIX_PATH
    data = _validate_matrix(resolved_matrix, matrix_data)
    prepared = prepare_clients(
        cache_dir if cache_dir is not None else getattr(context, "client_cache_dir", None),
        matrix_path=resolved_matrix,
        matrix_data=data,
    )
    commit = harness_commit
    if commit is None:
        commit = result_v2.repository_commit() or "unknown"
    try:
        tools = result_v2.build_tools_identity(
            commit, getattr(context, "harness_root", None), data
        )
    except (OSError, ValueError, FileNotFoundError) as error:
        raise PreparationError(str(error)) from error
    if not tools.get("clients"):
        raise PreparationError("tools identity names no mandatory clients")
    if tools["clients"] != prepared["pins"]:
        raise PreparationError("prepared client artifacts do not match the matrix identity")
    if not prepared.get("compatibility"):
        raise PreparationError("prepared client artifacts name no compatibility Xray build")
    if podman is not None:
        for alias in required_aliases(
            getattr(context, "topology", None), getattr(context, "distribution", None)
        ):
            try:
                podman.ensure_image(alias)
            except Exception as error:
                raise PreparationError(
                    f"required image {alias} cannot be verified before the first history: {error}"
                ) from error
    build_context = materialize_context(
        prepared, Path(context.secret_dir) / "client-build-context"
    )
    context.client_build_context = build_context
    context.prepared_tools = tools
    context.prepared_clients = prepared["facts"]
    return tools


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, default=MATRIX_PATH)
    parser.add_argument("--cache", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        prepared = prepare_clients(args.cache, matrix_path=args.matrix)
    except PreparationError as error:
        print(f"preparation refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps({
        "pins": prepared["pins"],
        "facts": prepared["facts"],
        "compatibility": prepared["compatibility"],
    }, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
