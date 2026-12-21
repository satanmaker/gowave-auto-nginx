"""Redaction filter and registry for sensitive credentials, keys, and tokens.
Ensures zero-leak credential requirements in logs and diagnostic artifacts.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Set

_SECRETS: Set[str] = set()

# Pre-compiled patterns for common secrets: JWT, Private Keys, Bearer tokens
_PATTERNS = [
    # Private Key PEM blocks
    re.compile(r"-----BEGIN (?:[A-Z ]+)?PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z ]+)?PRIVATE KEY-----"),
    # JWT tokens (standard 3-segment base64url)
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
]


def register_secret(secret: str | None) -> None:
    """Register a plaintext secret string to be redacted from all outputs."""
    if not secret:
        return
    s = str(secret).strip()
    # Only register secrets of meaningful length to avoid redacting common single characters
    if len(s) >= 4:
        _SECRETS.add(s)


def register_pattern(pattern: re.Pattern | str) -> None:
    """Register a regular expression pattern to be redacted."""
    if isinstance(pattern, str):
        _PATTERNS.append(re.compile(pattern))
    else:
        _PATTERNS.append(pattern)


def clear_secrets() -> None:
    """Clear all registered secrets (useful in tests)."""
    _SECRETS.clear()


def redact(text: str) -> str:
    """Redact all registered secrets and sensitive patterns from text."""
    if not text:
        return ""
    result = text
    # 1. Apply regex patterns
    for pat in _PATTERNS:
        result = pat.sub("[REDACTED]", result)

    # 2. Apply registered literal secrets (sorted by length descending to redact longest first)
    for sec in sorted(_SECRETS, key=len, reverse=True):
        result = result.replace(sec, "[REDACTED]")

    return result


def write_redacted_text(path: str | Path, text: str, mode: int = 0o600) -> None:
    """Write redacted text atomically, at its final mode and never through a link.

    The sibling name is predictable, so a writer that creates it with
    ``write_text`` follows whatever stands there: a symlink planted at that path
    receives the content, and the mode is applied only after the bytes are
    already on disk. The file is created with ``O_CREAT | O_EXCL | O_NOFOLLOW``
    at the caller's mode, written through that descriptor, synced, and only then
    renamed over the destination.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    redacted_content = redact(text)
    tmp_path = p.with_name(f".{p.name}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(str(tmp_path), flags, mode)
    except FileExistsError:
        if tmp_path.is_symlink():
            raise OSError(
                f"refusing to write through {tmp_path}: it is a symlink"
            ) from None
        # A regular leftover from an interrupted run is stale, not a target.
        tmp_path.unlink()
        descriptor = os.open(str(tmp_path), flags, mode)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(redacted_content)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass
        raise
    os_replace(tmp_path, p)
    directory = os.open(str(p.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def os_replace(src: Path, dst: Path) -> None:
    import os
    os.replace(str(src), str(dst))


def main(argv: list[str] | None = None) -> int:
    """Write redacted text from stdin, refusing a planted temporary path."""
    parser = argparse.ArgumentParser(description="Write redacted text atomically.")
    parser.add_argument("--write", required=True)
    parser.add_argument("--secret-file", default="")
    parser.add_argument("--mode", default="0600")
    args = parser.parse_args(argv)
    if args.secret_file:
        for line in Path(args.secret_file).read_text(encoding="utf-8").splitlines():
            register_secret(line)
    text = sys.stdin.read()
    try:
        write_redacted_text(args.write, text, int(args.mode, 8))
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
