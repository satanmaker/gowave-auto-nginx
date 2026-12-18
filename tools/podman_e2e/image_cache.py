"""Move the pinned acceptance images between a CI run's jobs.

Every acceptance cell pulls the same digest-pinned bases from Docker Hub, and a
matrix that runs twenty jobs spends the anonymous pull budget long before the
product is exercised: on 2026-11-28 two All-in-One cells died at image init with
`toomanyrequests: You have reached your unauthenticated pull rate limit`.

The images are content-addressed, so they can be carried across jobs instead:
one job pulls them once, saves them as tarballs under a cache key derived from
`tests/cases/images.lock.yaml`, and every cell loads them from the cache and
finds `podman pull` already satisfied.

Only the lock file decides what is carried. A digest that changes with the lock
produces a new cache key, so a stale cache can never stand in for a new pin.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional

from tools.podman_e2e import images

Runner = Callable[[List[str]], "subprocess.CompletedProcess[str]"]

TARBALL_SUFFIX = ".tar"


def pinned_references(lock: Optional[Dict] = None) -> List[str]:
    """Every locked image as the immutable reference the harness pulls.

    The alias list comes from the lock, so a duplicated digest behind two aliases
    is carried once, and a missing digest is refused here rather than surfacing
    as an unpinned pull inside a cell.
    """
    document = lock if lock is not None else images.load_lock()
    aliases = sorted((document.get("images") or {}))
    if not aliases:
        raise images.ImageLockError("the image lock names no image")
    resolved = images.resolve_all(aliases, document)
    pinned: List[str] = []
    for reference in resolved:
        if reference not in pinned:
            pinned.append(reference)
    return pinned


#: A pull or a save of a several-hundred-megabyte image on a CI runner is slow, but
#: a hang here would hold every cell behind the preparation job.
IMAGE_COMMAND_TIMEOUT_SECONDS = 900


def _default_runner(argv: List[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(argv, capture_output=True, text=True, check=False,
                          timeout=IMAGE_COMMAND_TIMEOUT_SECONDS)


def _tarball(directory: Path, reference: str) -> Path:
    name = (reference.split("docker.io/library/", 1)[-1]
            .split("ghcr.io/", 1)[-1]
            .replace(":", "-").replace("/", "-").replace("@", "-"))
    return directory / f"{name}{TARBALL_SUFFIX}"


def save(directory: Path, runner: Runner = _default_runner,
         lock: Optional[Dict] = None) -> List[Path]:
    """Pull every locked image and write one tarball per digest."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    for reference in pinned_references(lock):
        pulled = runner(["podman", "pull", reference])
        if pulled.returncode != 0:
            raise RuntimeError(
                f"could not pull {reference}: {(pulled.stderr or pulled.stdout or '').strip()[-400:]}"
            )
        target = _tarball(directory, reference)
        saved = runner(["podman", "save", "-o", str(target), reference])
        if saved.returncode != 0:
            raise RuntimeError(
                f"could not save {reference}: {(saved.stderr or saved.stdout or '').strip()[-400:]}"
            )
        written.append(target)
    return written


def verify_loaded(runner: Runner = _default_runner, lock: Optional[Dict] = None) -> None:
    """Prove each pinned image present after a cache load has its locked digest."""
    for reference in pinned_references(lock):
        digest = reference.rsplit("@", 1)[1]
        result = runner([
            "podman", "image", "inspect", "--format", "{{json .RepoDigests}}", reference,
        ])
        if result.returncode != 0:
            raise RuntimeError(
                f"cached image {reference} cannot be inspected: "
                f"{(result.stderr or result.stdout or '').strip()[-400:]}"
            )
        try:
            digests = json.loads(result.stdout or "[]")
        except ValueError:
            digests = []
        if not isinstance(digests, list) or not any(
            str(entry).endswith(f"@{digest}") for entry in digests
        ):
            raise RuntimeError(
                f"cached image {reference} reports digests {digests}; refusing to use an unverified cache"
            )


def load(directory: Path, runner: Runner = _default_runner,
         lock: Optional[Dict] = None) -> List[Path]:
    """Load every tarball a previous `save` wrote and verify its digest."""
    directory = Path(directory)
    loaded: List[Path] = []
    for tarball in sorted(directory.glob(f"*{TARBALL_SUFFIX}")):
        result = runner(["podman", "load", "-i", str(tarball)])
        if result.returncode != 0:
            raise RuntimeError(
                f"could not load {tarball}: {(result.stderr or result.stdout or '').strip()[-400:]}"
            )
        loaded.append(tarball)
    if loaded:
        verify_loaded(runner, lock)
    return loaded


def main(argv: Optional[List[str]] = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 2 or arguments[0] not in ("--save", "--load"):
        print("usage: python3 -m tools.podman_e2e.image_cache --save DIR | --load DIR",
              file=sys.stderr)
        return 2
    action, directory = arguments
    try:
        written = save(directory) if action == "--save" else load(directory)
    except (RuntimeError, images.ImageLockError) as error:
        print(f"image cache: {error}", file=sys.stderr)
        return 1
    print(f"image cache: {len(written)} image(s) {'saved to' if action == '--save' else 'loaded from'} "
          f"{directory}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
