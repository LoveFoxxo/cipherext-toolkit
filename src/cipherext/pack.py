from __future__ import annotations

import argparse
import io
import json
import lzma
import os
import secrets
import shutil
import stat
import tarfile
from pathlib import Path, PurePosixPath

from .common import CipherExtError, atomic_output, check_cancel, emit, sha256_file

DEFAULT_LIMIT = 2 * 1024 * 1024 * 1024
DEFAULT_MEMBERS = 100_000


def _archive_name(path: str) -> str:
    pure = PurePosixPath(path)
    if not path or pure.is_absolute() or ".." in pure.parts or "." in pure.parts or ":" in path or "\\" in path:
        raise CipherExtError(f"Unsafe archive path: {path!r}")
    return str(pure)


def _files(root: Path):
    if root.is_symlink() or not root.exists():
        raise CipherExtError("Input must be a regular file or directory without symlinks")
    if root.is_file():
        yield root, PurePosixPath(root.name)
        return
    if not root.is_dir():
        raise CipherExtError("Input is not a regular file or directory")
    yield root, PurePosixPath(root.name)
    for base, directories, files in os.walk(root):
        directories.sort()
        files.sort()
        for name in directories + files:
            path = Path(base) / name
            relative = PurePosixPath(root.name) / PurePosixPath(path.relative_to(root).as_posix())
            if path.is_symlink():
                raise CipherExtError(f"Symlinks are not archived: {path}")
            if path.is_dir():
                yield path, relative
            elif path.is_file():
                yield path, relative
            else:
                raise CipherExtError(f"Special files are not archived: {path}")


def pack(source: os.PathLike[str] | str, destination: os.PathLike[str] | str, *, preset: int = 6, cancel=None, progress=None) -> dict:
    source = Path(source)
    entries = list(_files(source))
    total = sum(path.stat().st_size for path, _ in entries if path.is_file())
    done = 0
    with atomic_output(destination, 0o644) as raw:
        with lzma.LZMAFile(raw, "wb", format=lzma.FORMAT_XZ, preset=preset) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
                for path, name in entries:
                    check_cancel(cancel)
                    info = tarfile.TarInfo(str(name) + ("/" if path.is_dir() else ""))
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mode = 0o755 if path.is_dir() else 0o644
                    if path.is_dir():
                        info.type = tarfile.DIRTYPE
                        archive.addfile(info)
                    else:
                        info.size = path.stat().st_size
                        with path.open("rb") as input_stream:
                            archive.addfile(info, input_stream)
                        done += info.size
                        emit(progress, done, total)
    return {"operation": "pack", "members": len(entries), "source_bytes": total, "output_bytes": Path(destination).stat().st_size, "output_sha256": sha256_file(destination), "format": "deterministic-tar-xz"}


def _target(root: Path, name: str, seen: set[str]) -> Path:
    normalized = _archive_name(name.rstrip("/"))
    if normalized in seen:
        raise CipherExtError(f"Duplicate archive member: {normalized}")
    seen.add(normalized)
    target = root.joinpath(*PurePosixPath(normalized).parts)
    if root.resolve() not in target.resolve().parents:
        raise CipherExtError("Archive member escapes destination")
    return target


def unpack(source: os.PathLike[str] | str, destination: os.PathLike[str] | str, *, max_bytes: int = DEFAULT_LIMIT, max_members: int = DEFAULT_MEMBERS, max_ratio: int = 200, cancel=None, progress=None) -> dict:
    source, destination = Path(source), Path(destination)
    compressed_size = source.stat().st_size
    if compressed_size == 0:
        raise CipherExtError("Archive is empty")
    if destination.exists() or destination.is_symlink():
        raise CipherExtError(f"Destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{secrets.token_hex(8)}.tmp")
    temporary.mkdir(mode=0o700)
    total = 0
    count = 0
    seen: set[str] = set()
    try:
        with source.open("rb") as raw, lzma.LZMAFile(raw, "rb", format=lzma.FORMAT_XZ) as compressed, tarfile.open(fileobj=compressed, mode="r|") as archive:
            for info in archive:
                check_cancel(cancel)
                count += 1
                if count > max_members:
                    raise CipherExtError("Archive member limit exceeded")
                if not info.isreg() and not info.isdir():
                    raise CipherExtError("Links and special archive members are forbidden")
                target = _target(temporary, info.name, seen)
                if info.isdir():
                    target.mkdir(parents=True, exist_ok=True, mode=0o755)
                    continue
                total += info.size
                if total > max_bytes or info.size < 0 or total > compressed_size * max_ratio:
                    raise CipherExtError("Archive expansion limit exceeded")
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(info) as input_stream, target.open("xb") as output_stream:
                    remaining = info.size
                    while remaining:
                        block = input_stream.read(min(1024 * 1024, remaining))
                        if not block:
                            raise CipherExtError("Archive member is truncated")
                        output_stream.write(block)
                        remaining -= len(block)
                    os.chmod(target, 0o644)
                emit(progress, total, min(max_bytes, max(total, compressed_size)))
        os.replace(temporary, destination)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return {"operation": "unpack", "members": count, "output_bytes": total, "output_root": str(destination), "archive_sha256": sha256_file(source)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cxpack", description="Deterministic packing and bounded safe extraction")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("pack")
    create.add_argument("source")
    create.add_argument("destination")
    create.add_argument("--preset", type=int, default=6)
    extract = sub.add_parser("unpack")
    extract.add_argument("source")
    extract.add_argument("destination")
    extract.add_argument("--max-bytes", type=int, default=DEFAULT_LIMIT)
    extract.add_argument("--max-members", type=int, default=DEFAULT_MEMBERS)
    extract.add_argument("--max-ratio", type=int, default=200)
    args = parser.parse_args(argv)
    try:
        result = pack(args.source, args.destination, preset=args.preset) if args.command == "pack" else unpack(args.source, args.destination, max_bytes=args.max_bytes, max_members=args.max_members, max_ratio=args.max_ratio)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (CipherExtError, OSError, ValueError, tarfile.TarError, lzma.LZMAError) as error:
        parser.exit(1, f"cxpack: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
