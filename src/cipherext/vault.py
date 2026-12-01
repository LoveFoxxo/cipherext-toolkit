from __future__ import annotations

import argparse
import base64
import getpass
import os
import secrets
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .common import CipherExtError, atomic_output, check_cancel, emit, read_private_bytes, sha256_file, write_new_bytes

MAGIC = b"CEVT"
VERSION = 1
HEADER = struct.Struct(">4sBB16s12sIIIIQ")
KEY_MAGIC = b"CEKEY1\n"
DEFAULT_CHUNK = 4 * 1024 * 1024
MAX_CHUNK = 64 * 1024 * 1024


@dataclass(frozen=True)
class KdfPolicy:
    time_cost: int = 3
    memory_kib: int = 64 * 1024
    lanes: int = 4


def _derive(password: bytes, salt: bytes, policy: KdfPolicy) -> bytes:
    if not password:
        raise CipherExtError("Password must not be empty")
    if not 1 <= policy.time_cost <= 20 or not 8192 <= policy.memory_kib <= 1024 * 1024 or not 1 <= policy.lanes <= 16:
        raise CipherExtError("Argon2id policy is outside accepted limits")
    return Argon2id(salt=salt, length=32, iterations=policy.time_cost, memory_cost=policy.memory_kib, lanes=policy.lanes).derive(password)


def create_keyfile(path: os.PathLike[str] | str) -> dict:
    key = secrets.token_bytes(32)
    write_new_bytes(path, KEY_MAGIC + base64.b64encode(key) + b"\n")
    return {"key_file": str(path), "key_bytes": len(key)}


def _load_keyfile(path: os.PathLike[str] | str) -> bytes:
    raw = read_private_bytes(path)
    if not raw.startswith(KEY_MAGIC):
        raise CipherExtError("Not a CipherExt CEKEY1 key file")
    try:
        key = base64.b64decode(raw[len(KEY_MAGIC):].strip(), validate=True)
    except ValueError as error:
        raise CipherExtError("Invalid key-file encoding") from error
    if len(key) != 32:
        raise CipherExtError("Key file must contain exactly 32 bytes")
    return key


def _nonce(prefix: bytes, index: int) -> bytes:
    return prefix[:8] + (int.from_bytes(prefix[8:], "big") ^ index).to_bytes(4, "big")


def _aad(header: bytes, index: int, length: int, final: bool) -> bytes:
    return header + struct.pack(">QIB", index, length, int(final))


def _key_and_header(first: bytes, password: bytes | None, key_path: os.PathLike[str] | str | None, policy: KdfPolicy | None = None):
    if (password is None) == (key_path is None):
        raise CipherExtError("Select exactly one of password or key file")
    if len(first) != HEADER.size:
        raise CipherExtError("Encrypted file is truncated at its header")
    magic, version, kind, salt, prefix, time_cost, memory_kib, lanes, chunk_size, plain_size = HEADER.unpack(first)
    if magic != MAGIC or version != VERSION or kind not in (1, 2):
        raise CipherExtError("Unsupported CipherExt container")
    if not 4096 <= chunk_size <= MAX_CHUNK or plain_size > chunk_size * 0xFFFFFFFF:
        raise CipherExtError("Invalid container limits")
    if (kind == 1) != (password is not None):
        raise CipherExtError("Container requires the other credential type")
    actual = KdfPolicy(time_cost, memory_kib, lanes)
    if kind == 1:
        if policy is not None and policy != actual:
            raise CipherExtError("KDF policy is stored in the container; do not override it")
        key = _derive(password, salt, actual)
    else:
        if (time_cost, memory_kib, lanes) != (0, 0, 0):
            raise CipherExtError("Malformed raw-key container")
        key = _load_keyfile(key_path)
    return key, prefix, chunk_size, plain_size


def encrypt_file(source: os.PathLike[str] | str, destination: os.PathLike[str] | str, *, password: bytes | None = None, key_path: os.PathLike[str] | str | None = None, policy: KdfPolicy = KdfPolicy(), chunk_size: int = DEFAULT_CHUNK, cancel=None, progress=None) -> dict:
    source, destination = Path(source), Path(destination)
    if not source.is_file() or source.is_symlink():
        raise CipherExtError("Input must be a regular, non-symlink file")
    if not 4096 <= chunk_size <= MAX_CHUNK:
        raise CipherExtError("Chunk size must be between 4 KiB and 64 MiB")
    if (password is None) == (key_path is None):
        raise CipherExtError("Select exactly one of password or key file")
    if password is not None:
        if not 1 <= policy.time_cost <= 20 or not 8192 <= policy.memory_kib <= 1024 * 1024 or not 1 <= policy.lanes <= 16:
            raise CipherExtError("Argon2id policy is outside accepted limits")
        salt = secrets.token_bytes(16)
        key = _derive(password, salt, policy)
        kind = 1
    else:
        salt = bytes(16)
        key = _load_keyfile(key_path)
        policy = KdfPolicy(0, 0, 0)
        kind = 2
    total = source.stat().st_size
    if total > chunk_size * 0xFFFFFFFF:
        raise CipherExtError("Input exceeds container size limit")
    prefix = secrets.token_bytes(12)
    header = HEADER.pack(MAGIC, VERSION, kind, salt, prefix, policy.time_cost, policy.memory_kib, policy.lanes, chunk_size, total)
    cipher = AESGCM(key)
    try:
        with source.open("rb") as input_stream, atomic_output(destination) as output_stream:
            output_stream.write(header)
            remaining = total
            index = 0
            while remaining or index == 0:
                check_cancel(cancel)
                length = min(chunk_size, remaining)
                plain = input_stream.read(length)
                if len(plain) != length:
                    raise CipherExtError("Input changed while being encrypted")
                final = length == remaining
                encrypted = cipher.encrypt(_nonce(prefix, index), plain, _aad(header, index, length, final))
                output_stream.write(encrypted)
                remaining -= length
                index += 1
                emit(progress, total - remaining, total)
            if input_stream.read(1):
                raise CipherExtError("Input grew while being encrypted")
    finally:
        if isinstance(key, bytearray):
            key[:] = bytes(len(key))
    return {"operation": "encrypt", "source_bytes": total, "output_bytes": destination.stat().st_size, "output_sha256": sha256_file(destination), "algorithm": "AES-256-GCM", "kdf": "Argon2id" if kind == 1 else "CEKEY1"}


def decrypt_file(source: os.PathLike[str] | str, destination: os.PathLike[str] | str, *, password: bytes | None = None, key_path: os.PathLike[str] | str | None = None, cancel=None, progress=None) -> dict:
    source, destination = Path(source), Path(destination)
    if not source.is_file() or source.is_symlink():
        raise CipherExtError("Input must be a regular, non-symlink file")
    with source.open("rb") as input_stream:
        first = input_stream.read(HEADER.size)
        key, prefix, chunk_size, total = _key_and_header(first, password, key_path)
        cipher = AESGCM(key)
        try:
            with atomic_output(destination) as output_stream:
                remaining = total
                index = 0
                while remaining or index == 0:
                    check_cancel(cancel)
                    length = min(chunk_size, remaining)
                    encrypted = input_stream.read(length + 16)
                    if len(encrypted) != length + 16:
                        raise CipherExtError("Authentication failed: file is truncated")
                    final = length == remaining
                    try:
                        plain = cipher.decrypt(_nonce(prefix, index), encrypted, _aad(first, index, length, final))
                    except InvalidTag as error:
                        raise CipherExtError("Authentication failed: wrong credential or modified data") from error
                    output_stream.write(plain)
                    remaining -= length
                    index += 1
                    emit(progress, total - remaining, total)
                if input_stream.read(1):
                    raise CipherExtError("Authentication failed: trailing data")
        finally:
            if isinstance(key, bytearray):
                key[:] = bytes(len(key))
    return {"operation": "decrypt", "output_bytes": total, "output_sha256": sha256_file(destination), "algorithm": "AES-256-GCM"}


def _secret(confirm: bool = False) -> bytes:
    if not sys.stdin.isatty():
        return sys.stdin.buffer.readline().rstrip(b"\r\n")
    first = getpass.getpass("Password: ").encode("utf-8")
    if confirm and first != getpass.getpass("Confirm password: ").encode("utf-8"):
        raise CipherExtError("Passwords do not match")
    return first


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cxvault", description="Streaming authenticated file encryption")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("encrypt", "decrypt"):
        item = sub.add_parser(name)
        item.add_argument("source")
        item.add_argument("destination")
        group = item.add_mutually_exclusive_group()
        group.add_argument("--key-file")
        group.add_argument("--password-stdin", action="store_true", help="Read one password line from standard input")
    keygen = sub.add_parser("keygen")
    keygen.add_argument("destination")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            result = create_keyfile(args.destination)
        else:
            password = _secret(args.command == "encrypt") if not args.key_file else None
            function = encrypt_file if args.command == "encrypt" else decrypt_file
            result = function(args.source, args.destination, password=password, key_path=args.key_file)
        import json
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (CipherExtError, OSError, ValueError) as error:
        parser.exit(1, f"cxvault: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
