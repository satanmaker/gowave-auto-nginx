#!/usr/bin/env python3
"""CLEANUP-RUN-LABEL / CLEANUP-FOREIGN: the suite reclaims only its own stale runs.

Both cases drive the real ``Podman.remove_stale_runs`` and
``Podman._drop_built_image`` against a real rootful Podman store on the run
host. Resources of an old run of this suite are removed, while a young run, the
current run, an unlabelled foreign container/volume/network, and a resource
whose ``gowave.e2e.started`` label cannot be read are left exactly as they are.
Image tags are dropped only when no container still uses them.
"""
from __future__ import annotations

import contextlib
import fcntl
import os
import time
import uuid
from typing import Any, Dict, Iterator, List, Optional

from tools.podman_e2e.podman import STALE_AFTER_SECONDS, Podman
from tools.podman_e2e.runner import require

CASE_ID = "CLEANUP-RUN-LABEL"
FOREIGN_CASE_ID = "CLEANUP-FOREIGN"

_LABEL_RUN = "gowave.e2e.run"
_LABEL_STARTED = "gowave.e2e.started"


@contextlib.contextmanager
def cleanup_probe_lock() -> Iterator[None]:
    """Serialize stale-run probes across concurrent cells sharing one Podman store."""
    path = f"/tmp/gowave-e2e-podman-cleanup-{os.geteuid()}.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _image(podman: Podman, case_id: str) -> str:
    proc = podman._run(["images", "--format", "{{.Repository}}:{{.Tag}}"], check=False)
    for line in (proc.stdout or "").splitlines():
        reference = line.strip()
        if reference and "<none>" not in reference and not reference.endswith(":"):
            return reference
    raise AssertionError(f"{case_id}: no local image is available to create a container")


def _exists(podman: Podman, kind: str, name: str) -> bool:
    argv = {
        "container": ["container", "exists", name],
        "volume": ["volume", "exists", name],
        "network": ["network", "exists", name],
        "image": ["image", "exists", name],
    }[kind]
    return podman._run(argv, check=False).returncode == 0


def _identifier(podman: Podman, kind: str, name: str) -> str:
    fmt = {
        "container": ["inspect", "--format", "{{.Id}}", name],
        "volume": ["volume", "inspect", "--format", "{{.Name}}", name],
        "network": ["network", "inspect", "--format", "{{.Id}}", name],
    }[kind]
    return (podman._run(fmt, check=True).stdout or "").strip()


def _reference(podman: Podman, kind: str, name: str) -> str:
    return f"{kind}:{_identifier(podman, kind, name)}"


def _create_container(podman: Podman, name: str, image: str, labels: Dict[str, str]) -> None:
    args = ["create", "--name", name]
    for key, value in labels.items():
        args += ["--label", f"{key}={value}"]
    args.append(image)
    podman._run(args, check=True)


def _create_volume(podman: Podman, name: str, labels: Dict[str, str]) -> None:
    args = ["volume", "create"]
    for key, value in labels.items():
        args += ["--label", f"{key}={value}"]
    args.append(name)
    podman._run(args, check=True)


def _create_network(podman: Podman, name: str, labels: Dict[str, str]) -> None:
    args = ["network", "create"]
    for key, value in labels.items():
        args += ["--label", f"{key}={value}"]
    args.append(name)
    podman._run(args, check=True)


def _remove(podman: Podman, resources: List[tuple]) -> None:
    for kind, name in resources:
        argv = {
            "container": ["rm", "-f", name],
            "volume": ["volume", "rm", "-f", name],
            "network": ["network", "rm", "-f", name],
            "image": ["rmi", "-f", name],
        }[kind]
        podman._run(argv, check=False)


def _labels(run_id: str, started: Optional[int]) -> Dict[str, str]:
    # The target/client images carry the labels of the run that built them, and
    # a container inherits image labels on create. Override both keys so a
    # foreign or current-run container is not mistaken for an old owned one.
    labels = {_LABEL_RUN: run_id, _LABEL_STARTED: "" if started is None else str(started)}
    return labels


def _cleanup_run_label(context: Any = None) -> Dict[str, Any]:
    """Stale resources of this suite are removed; young and in-use ones stay."""
    podman = Podman(context)
    token = uuid.uuid4().hex[:8]
    now = int(time.time())
    stale_id = f"podman-aio-cleanup-stale-{token}"
    young_id = f"podman-aio-cleanup-young-{token}"
    stale_started = now - STALE_AFTER_SECONDS - 600
    young_started = now - 60
    image = _image(podman, CASE_ID)
    stale = [
        ("container", f"cleanup-stale-container-{token}"),
        ("volume", f"cleanup-stale-volume-{token}"),
        ("network", f"cleanup-stale-network-{token}"),
    ]
    young = [
        ("container", f"cleanup-young-container-{token}"),
        ("volume", f"cleanup-young-volume-{token}"),
        ("network", f"cleanup-young-network-{token}"),
    ]
    used_tag = f"localhost/gowave-cleanup-used-{token}:test"
    unused_tag = f"localhost/gowave-cleanup-unused-{token}:test"
    used_container = f"cleanup-used-image-{token}"
    cleanup_images = [("image", used_tag), ("image", unused_tag)]
    try:
        _create_container(podman, stale[0][1], image, _labels(stale_id, stale_started))
        _create_volume(podman, stale[1][1], _labels(stale_id, stale_started))
        _create_network(podman, stale[2][1], _labels(stale_id, stale_started))
        _create_container(podman, young[0][1], image, _labels(young_id, young_started))
        _create_volume(podman, young[1][1], _labels(young_id, young_started))
        _create_network(podman, young[2][1], _labels(young_id, young_started))
        stale_references = {_reference(podman, kind, name) for kind, name in stale}
        young_references = {_reference(podman, kind, name) for kind, name in young}
        podman._run(["tag", image, used_tag], check=True)
        podman._run(["tag", image, unused_tag], check=True)
        _create_container(podman, used_container, used_tag, _labels("", None))

        removed = podman.remove_stale_runs(now=now)

        stale_removed = all(not _exists(podman, kind, name) for kind, name in stale)
        young_kept = all(_exists(podman, kind, name) for kind, name in young)
        removed_names = set(removed)
        reported_stale = stale_references.issubset(removed_names)
        reported_young = any(reference in removed_names for reference in young_references)

        podman._drop_built_image(unused_tag)
        unused_gone = not _exists(podman, "image", unused_tag)
        podman._drop_built_image(used_tag)
        used_kept = _exists(podman, "image", used_tag)
        podman._run(["rm", "-f", used_container], check=False)
        _remove(podman, [("container", used_container)])
        podman._drop_built_image(used_tag)
        used_gone = not _exists(podman, "image", used_tag)

        evidence = {
            "stale_removed": stale_removed,
            "young_kept": young_kept,
            "reported_stale": reported_stale,
            "reported_young": not reported_young,
            "unused_image_tag_removed": unused_gone,
            "used_image_tag_kept": used_kept,
            "tag_dropped_after_container_removed": used_gone,
        }
    finally:
        _remove(podman, [("container", used_container), *stale, *young, *cleanup_images])
    failed = [key for key, ok in evidence.items() if not ok]
    if failed:
        raise AssertionError(f"{CASE_ID}: cleanup ownership failed: {', '.join(failed)}")
    return evidence


def _cleanup_foreign(context: Any = None) -> Dict[str, Any]:
    """Foreign, current-run and unreadable-age resources are never reclaimed."""
    podman = Podman(context)
    token = uuid.uuid4().hex[:8]
    now = int(time.time())
    old_started = now - STALE_AFTER_SECONDS - 600
    image = _image(podman, FOREIGN_CASE_ID)
    current_id = getattr(context, "run_id", f"podman-aio-current-{token}")
    unknown_id = f"podman-aio-cleanup-unknown-{token}"
    foreign = [
        ("container", f"cleanup-foreign-container-{token}"),
        ("volume", f"cleanup-foreign-volume-{token}"),
        ("network", f"cleanup-foreign-network-{token}"),
    ]
    current = [
        ("container", f"cleanup-current-container-{token}"),
        ("volume", f"cleanup-current-volume-{token}"),
    ]
    unknown = ("container", f"cleanup-unknown-age-{token}")
    try:
        for kind, name in foreign:
            labels = {**_labels("", None), "com.example.owner": "someone-else"}
            if kind == "container":
                _create_container(podman, name, image, labels)
            elif kind == "volume":
                _create_volume(podman, name, labels)
            else:
                _create_network(podman, name, labels)
        _create_container(podman, current[0][1], image, _labels(current_id, old_started))
        _create_volume(podman, current[1][1], _labels(current_id, old_started))
        _create_container(podman, unknown[1], image, _labels(unknown_id, None))

        removed = podman.remove_stale_runs(now=now)

        sentinels = [*foreign, *current, unknown]
        kept = all(_exists(podman, kind, name) for kind, name in sentinels)
        removed_names = set(removed)
        sentinel_references = {
            _reference(podman, kind, name) for kind, name in sentinels
        }
        reported_sentinel = any(
            reference in removed_names for reference in sentinel_references
        )
        evidence = {
            "foreign_container_kept": _exists(podman, "container", foreign[0][1]),
            "foreign_volume_kept": _exists(podman, "volume", foreign[1][1]),
            "foreign_network_kept": _exists(podman, "network", foreign[2][1]),
            "current_run_kept": all(_exists(podman, kind, name) for kind, name in current),
            "missing_started_kept": _exists(podman, unknown[0], unknown[1]),
            "sentinels_not_reported": not reported_sentinel,
            "all_sentinels_present": kept,
        }
    finally:
        _remove(podman, [*foreign, *current, unknown])
    failed = [key for key, ok in evidence.items() if not ok]
    if failed:
        raise AssertionError(f"{FOREIGN_CASE_ID}: cleanup ownership failed: {', '.join(failed)}")
    return evidence


def case_cleanup_run_label(context: Any = None) -> Dict[str, Any]:
    with cleanup_probe_lock():
        evidence = _cleanup_run_label(context)
        return evidence


def case_cleanup_foreign(context: Any = None) -> Dict[str, Any]:
    with cleanup_probe_lock():
        evidence = _cleanup_foreign(context)
        return evidence
