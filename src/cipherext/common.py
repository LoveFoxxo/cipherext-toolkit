from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

Progress = Callable[[int, int], None]


class CipherExtError(Exception):
    """A safe, user-facing operation error."""


def sha256_file(path: os.PathLike[str] | str, progress: Progress | None = None) -> str:
    digest = hashlib.sha256()
    total = Path(path).stat().st_size
    done = 0
    with open(path, "rb") as source:
        while block := source.read(1024 * 1024):
            digest.update(block)
            done += len(block)
            if progress:
                progress(done, total)
    return digest.hexdigest()


def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64d(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


@contextmanager
def atomic_output(path: os.PathLike[str] | str, mode: int = 0o600) -> Iterator:
    """Create a new destination atomically; never overwrite an existing file."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        raise CipherExtError(f"Destination already exists: {destination}")
    temporary = destination.with_name(f".{destination.name}.{secrets.token_hex(8)}.tmp")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(descriptor, "wb") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def write_new_bytes(path: os.PathLike[str] | str, data: bytes, mode: int = 0o600) -> None:
    with atomic_output(path, mode) as output:
        output.write(data)


def read_private_bytes(path: os.PathLike[str] | str) -> bytes:
    value = Path(path).read_bytes()
    if len(value) > 1024 * 1024:
        raise CipherExtError("Key file is unreasonably large")
    return value


def check_cancel(cancel) -> None:
    if cancel is not None and cancel.is_set():
        raise CipherExtError("Operation cancelled; partial output removed")


def emit(progress: Progress | None, done: int, total: int) -> None:
    if progress:
        progress(done, total)


def public_json(path: os.PathLike[str] | str, value: dict) -> None:
    write_new_bytes(path, (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"), 0o644)
