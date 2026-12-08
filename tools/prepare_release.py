#!/usr/bin/env python3
"""Build the release archive from a named, clean commit, reproducibly.

The archive is the tree ``git archive <commit>`` exports — never the working
tree — so what ships is what was reviewed, and the commit and its tree identity
are recorded in the artifact name and beside the digest. Every member carries
normalised metadata (commit time or ``SOURCE_DATE_EPOCH``, uid/gid 0, ``root``)
and the gzip header carries no build time, so two builds of one commit are
byte-identical and can be compared by SHA-256.

    python3 tools/prepare_release.py v1.0.0 <40-hex commit> dist/
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import tempfile
from pathlib import Path
import re
import subprocess
import sys
import tarfile

REPO_ROOT = Path(__file__).resolve().parent.parent

#: The tar format the writer emits. Naming it keeps a Python upgrade from
#: silently changing the bytes a rebuild produces.
TAR_FORMAT = tarfile.GNU_FORMAT


class ReleaseRefused(Exception):
    """The request cannot produce the archive it names, and nothing is written."""


def git(*args: str) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=str(REPO_ROOT), stderr=subprocess.PIPE
    ).decode().strip()


def git_bytes(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=str(REPO_ROOT), stderr=subprocess.PIPE)


def working_tree_changes() -> list[str]:
    """The paths a dirty tree would put beside the archive it does not build from."""
    # Read the raw porcelain output: `git()` strips the leading status column of
    # the first line, which would cut the first character off that path.
    listed = git_bytes("status", "--porcelain").decode()
    return [line[3:].strip() for line in listed.splitlines() if len(line) > 3]


def resolve_commit(commit: str) -> str:
    """The commit the request names, refused unless this repository holds it."""
    try:
        resolved = git("rev-parse", "--verify", f"{commit}^{{commit}}")
    except subprocess.CalledProcessError:
        raise ReleaseRefused(f"this repository has no commit {commit}") from None
    if not re.fullmatch(r"[0-9a-f]{40}", resolved):
        raise ReleaseRefused(f"git resolved {commit} to {resolved!r}, which is not a commit id")
    return resolved


def source_date_epoch(commit: str) -> int:
    """The build time: the caller's SOURCE_DATE_EPOCH, else the commit's own."""
    declared = os.environ.get("SOURCE_DATE_EPOCH", "")
    if declared:
        if not re.fullmatch(r"[0-9]+", declared):
            raise ReleaseRefused(f"SOURCE_DATE_EPOCH must be whole seconds, got: {declared}")
        return int(declared)
    return int(git("show", "-s", "--format=%ct", commit))


def exported_tree(commit: str) -> tuple[bytes, str]:
    """The commit's tree as ``git archive`` writes it, plus the tree's own id."""
    return git_bytes("archive", "--format=tar", commit), git("rev-parse", f"{commit}^{{tree}}")


def normalise(info: tarfile.TarInfo, epoch: int) -> tarfile.TarInfo:
    """One member with the metadata a rebuild must not be able to change."""
    info.mtime = epoch
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.pax_headers = {}
    return info


def write_archive(archive_path: Path, tree_tar: bytes, epoch: int) -> None:
    """Write ``archive_path`` byte-for-byte reproducibly from the exported tree."""
    with tarfile.open(fileobj=io.BytesIO(tree_tar), mode="r:") as source:
        members = sorted(source.getmembers(), key=lambda member: member.name)
        payloads = {
            member.name: source.extractfile(member).read() if member.isfile() else None
            for member in members
        }

    temporary = archive_path.with_name(archive_path.name + ".tmp")
    with open(temporary, "wb") as raw:
        # ``mtime=0`` and an empty name: a gzip header that carries neither the
        # build time nor the path of the machine that produced it.
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=TAR_FORMAT) as target:
                for member in members:
                    payload = payloads[member.name]
                    target.addfile(
                        normalise(member, epoch),
                        io.BytesIO(payload) if payload is not None else None,
                    )
        raw.flush()
        os.fsync(raw.fileno())
    os.replace(temporary, archive_path)
    directory = os.open(archive_path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def prepare_release(tag, commit, output_dir):
    if not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag):
        raise ValueError(f"Expected a semantic version tag (e.g. v1.0.0), got: {tag}")

    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"Expected an exact 40-character lowercase hex commit SHA, got: {commit}")

    # A release is built from a commit, so a tree that carries changes the commit
    # does not have is refused rather than quietly left out of the archive.
    changes = working_tree_changes()
    if changes:
        raise ReleaseRefused(
            "the working tree has uncommitted changes, so no commit describes what is here: "
            + ", ".join(changes)
            + "; commit or discard them before building a release"
        )

    resolved = resolve_commit(commit)
    epoch = source_date_epoch(resolved)
    tree_tar, tree_id = exported_tree(resolved)

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(str(out), 0o755)

    archive_name = f"gowave-auto-nginx-{tag}-{resolved[:12]}.tar.gz"
    archive_path = out / archive_name

    print(f"Creating reproducible release archive: {archive_name} from commit {resolved}...")

    write_archive(archive_path, tree_tar, epoch)

    sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    checksum_file = out / f"{archive_name}.sha256"
    checksum_file.write_text(
        f"{sha256}  {archive_name}\n"
        f"# commit {resolved}\n"
        f"# tree {tree_id}\n",
        encoding="utf-8",
    )

    print(f"Release Archive:  {archive_path}")
    print(f"Commit:           {resolved}")
    print(f"Tree:             {tree_id}")
    print(f"SHA-256 Checksum: {sha256}")
    print(f"Checksum Sidecar: {checksum_file}")
    return sha256


RUNTIME_ROOT_FILES = frozenset({
    "gowave-auto.sh", "gowave-node-auto.sh", "gowave-cleanup.sh", "install.sh",
    "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md", "README.ru.md",
})
RUNTIME_FORBIDDEN = frozenset({
    ".git", ".github", ".agents", ".qwen", ".idea", "tests", "tools", "openspec",
    "skills", "artifacts", ".venv", "__pycache__", ".env", "AGENTS.md", "QWEN.md",
})


def runtime_path(path: str) -> None:
    parts = path.split("/")
    if (not path or any(part in ("", ".", "..") for part in parts)
            or "\\" in path or any(ord(char) < 32 or ord(char) == 127 for char in path)
            or any(char in path for char in "*?[]")
            or any(part in RUNTIME_FORBIDDEN for part in parts)
            or any(part.endswith((".pyc", ".pem", ".key")) or part.startswith(".env.")
                   or part in {"id_rsa", "id_ed25519"} for part in parts)
            or (path not in RUNTIME_ROOT_FILES and parts[0] not in {"modules", "assets"})):
        raise ReleaseRefused(f"forbidden runtime path: {path!r}")


def runtime_tree(commit: str, release_id: str) -> tuple[bytes, dict]:
    try:
        selection = git_bytes("show", f"{commit}:packaging/runtime-files.txt")
    except subprocess.CalledProcessError:
        raise ReleaseRefused("target commit has no packaging/runtime-files.txt") from None
    if b"\r" in selection:
        raise ReleaseRefused("runtime selection must use LF line endings")
    paths = []
    for line in selection.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        runtime_path(line)
        if line in paths:
            raise ReleaseRefused(f"duplicate runtime path: {line}")
        paths.append(line)
    if not paths:
        raise ReleaseRefused("empty runtime selection")
    tree_id = git("rev-parse", f"{commit}^{{tree}}")
    inventory = []
    payloads = {}
    directories = set()
    total = 0
    for path in sorted(paths):
        entry = git_bytes("ls-tree", "-z", commit, "--", path).split(b"\0")
        if len(entry) != 2 or not entry[0]:
            raise ReleaseRefused(f"runtime file is missing: {path}")
        metadata, actual = entry[0].split(b"\t", 1)
        mode, kind, object_id = metadata.decode().split()
        if actual.decode() != path or mode not in {"100644", "100755"} or kind != "blob":
            raise ReleaseRefused(f"runtime file is not a regular Git blob: {path}")
        size = int(git("cat-file", "-s", object_id))
        total += size
        if size > 32 * 1024 * 1024 or total > 128 * 1024 * 1024:
            raise ReleaseRefused("runtime payload exceeds size limits")
        payload = git_bytes("cat-file", "blob", object_id)
        payloads[path] = payload
        inventory.append({"path": path, "size": size, "mode": mode[2:],
                          "sha256": hashlib.sha256(payload).hexdigest()})
        directories.update(str(parent) for parent in Path(path).parents if str(parent) != ".")
    manifest = {
        "format_version": 1, "kind": "runtime", "release_id": release_id,
        "commit": commit, "tree": tree_id,
        "selection_sha256": hashlib.sha256(selection).hexdigest(), "files": inventory,
    }
    manifest_bytes = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(manifest_bytes) > 2 * 1024 * 1024 or len(paths) + len(directories) + 1 > 4096:
        raise ReleaseRefused("runtime manifest or member count exceeds limits")
    payloads["distribution.json"] = manifest_bytes
    modes = {record["path"]: int(record["mode"], 8) for record in inventory}
    modes["distribution.json"] = 0o644
    tree = io.BytesIO()
    with tarfile.open(fileobj=tree, mode="w", format=TAR_FORMAT) as target:
        for path in sorted(set(payloads) | directories):
            info = tarfile.TarInfo(path)
            if path in directories:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                target.addfile(info)
            else:
                info.mode = modes[path]
                info.size = len(payloads[path])
                target.addfile(info, io.BytesIO(payloads[path]))
    print(f"Runtime payload: {len(paths)} files, {total} bytes")
    print(f"Manifest SHA-256: {hashlib.sha256(manifest_bytes).hexdigest()}")
    return tree.getvalue(), manifest


def prepare_runtime_release(release_id, commit, output_dir):
    stable = re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", release_id)
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected an exact 40-character lowercase hex commit SHA")
    if not stable and release_id != f"installer-dev-{commit}":
        raise ValueError("Expected a semantic version or installer-dev-<exact commit>")
    changes = working_tree_changes()
    if changes:
        raise ReleaseRefused("the working tree has uncommitted changes: " + ", ".join(changes))
    resolved = resolve_commit(commit)
    epoch = source_date_epoch(resolved)
    tree_tar, manifest = runtime_tree(resolved, release_id)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    archive_name = f"gowave-auto-nginx-runtime-{release_id}-{resolved[:12]}.tar.gz"
    archive = out / archive_name
    sidecar = out / (archive_name + ".sha256")
    with tempfile.TemporaryDirectory(prefix=".runtime-build-", dir=out) as scratch:
        candidate = Path(scratch) / archive_name
        write_archive(candidate, tree_tar, epoch)
        if candidate.stat().st_size > 64 * 1024 * 1024:
            raise ReleaseRefused("compressed runtime exceeds 64 MiB")
        data = candidate.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        checksum = (f"{digest}  {archive_name}\n# commit {resolved}\n"
                    f"# tree {manifest['tree']}\n# kind runtime\n# release {release_id}\n").encode()
        for destination, content in ((archive, data), (sidecar, checksum)):
            if destination.is_symlink() or (destination.exists() and (
                    not destination.is_file() or destination.read_bytes() != content)):
                raise ReleaseRefused(f"refusing to overwrite different artifact: {destination.name}")
        candidate_sidecar = Path(scratch) / sidecar.name
        with candidate_sidecar.open("xb") as stream:
            stream.write(checksum)
            stream.flush()
            os.fsync(stream.fileno())
        for source, destination in ((candidate, archive), (candidate_sidecar, sidecar)):
            os.chmod(source, 0o644)
            try:
                os.link(source, destination)
            except FileExistsError:
                if destination.is_symlink() or not destination.is_file() or destination.read_bytes() != source.read_bytes():
                    raise ReleaseRefused(f"artifact appeared with different bytes: {destination.name}") from None
        directory = os.open(out, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    print(f"Release Archive: {archive}\nSHA-256 Checksum: {digest}")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag", help="Release tag (e.g. v1.0.0)")
    parser.add_argument("commit", help="40-hex commit SHA")
    parser.add_argument("output", help="Output directory for release assets")
    parser.add_argument("--kind", choices=("source", "runtime"), default="source")
    args = parser.parse_args()

    try:
        builder = prepare_runtime_release if args.kind == "runtime" else prepare_release
        builder(args.tag, args.commit, args.output)
    except Exception as e:
        print(f"Error preparing release: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
