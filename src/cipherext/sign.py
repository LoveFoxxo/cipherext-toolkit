from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .common import CipherExtError, b64d, b64e, public_json, read_private_bytes, sha256_file, write_new_bytes

SCHEMA = "cipherext-ed25519-file-v1"


def _fingerprint(public_bytes: bytes) -> str:
    return "SHA256:" + base64.urlsafe_b64encode(hashlib.sha256(public_bytes).digest()).decode("ascii").rstrip("=")


def keygen(private_path: os.PathLike[str] | str, public_path: os.PathLike[str] | str, password: bytes) -> dict:
    if not password:
        raise CipherExtError("Private-key password must not be empty")
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    encrypted = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password))
    # Write the public half first: a failure never leaves an unusable private key without its identity.
    write_new_bytes(public_path, b"CEPUBLIC1\n" + b64e(public).encode("ascii") + b"\n", 0o644)
    try:
        write_new_bytes(private_path, encrypted)
    except BaseException:
        Path(public_path).unlink(missing_ok=True)
        raise
    return {"public_key": str(public_path), "fingerprint": _fingerprint(public), "private_key_encrypted": True}


def _load_public(path: os.PathLike[str] | str) -> bytes:
    raw = read_private_bytes(path)
    if not raw.startswith(b"CEPUBLIC1\n"):
        raise CipherExtError("Not a CipherExt public-key file")
    try:
        key = b64d(raw.split(b"\n", 1)[1].strip().decode("ascii"))
    except (ValueError, UnicodeDecodeError) as error:
        raise CipherExtError("Invalid public-key encoding") from error
    if len(key) != 32:
        raise CipherExtError("Ed25519 public key must be 32 bytes")
    return key


def _load_private(path: os.PathLike[str] | str, password: bytes):
    try:
        key = serialization.load_pem_private_key(read_private_bytes(path), password)
    except (ValueError, TypeError) as error:
        raise CipherExtError("Cannot decrypt or parse private key") from error
    if not isinstance(key, Ed25519PrivateKey):
        raise CipherExtError("Private key is not Ed25519")
    return key


def _statement(path: Path) -> bytes:
    statement = {"schema": SCHEMA, "path": path.name, "size": path.stat().st_size, "sha256": sha256_file(path)}
    return json.dumps(statement, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_file(source: os.PathLike[str] | str, signature_path: os.PathLike[str] | str, private_path: os.PathLike[str] | str, password: bytes) -> dict:
    source = Path(source)
    if not source.is_file() or source.is_symlink():
        raise CipherExtError("Only regular, non-symlink files can be signed")
    private = _load_private(private_path, password)
    statement = _statement(source)
    signature = private.sign(statement)
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    document = {"schema": SCHEMA, "algorithm": "Ed25519", "statement": json.loads(statement), "public_key": b64e(public), "public_key_fingerprint": _fingerprint(public), "signature": b64e(signature), "signed_at": datetime.now(timezone.utc).isoformat()}
    public_json(signature_path, document)
    return {"operation": "sign", "file": str(source), "sha256": document["statement"]["sha256"], "fingerprint": document["public_key_fingerprint"], "signature_file": str(signature_path)}


def verify_file(source: os.PathLike[str] | str, signature_path: os.PathLike[str] | str, public_path: os.PathLike[str] | str) -> dict:
    source = Path(source)
    try:
        document = json.loads(Path(signature_path).read_text("utf-8"))
        if document.get("schema") != SCHEMA or document.get("algorithm") != "Ed25519":
            raise CipherExtError("Unsupported signature document")
        public = _load_public(public_path)
        if b64d(document["public_key"]) != public or document["public_key_fingerprint"] != _fingerprint(public):
            return {"valid": False, "reason": "Trusted public key does not match signature", "fingerprint": _fingerprint(public)}
        expected = _statement(source)
        actual = json.dumps(document["statement"], ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if actual != expected:
            return {"valid": False, "reason": "File name, size or SHA-256 does not match", "fingerprint": _fingerprint(public)}
        Ed25519PublicKey.from_public_bytes(public).verify(b64d(document["signature"]), expected)
        return {"valid": True, "file": str(source), "sha256": document["statement"]["sha256"], "fingerprint": _fingerprint(public)}
    except (InvalidSignature, KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        return {"valid": False, "reason": f"Invalid signature: {error}"}


def _password(confirm=False) -> bytes:
    if not sys.stdin.isatty():
        first = sys.stdin.buffer.readline().rstrip(b"\r\n")
        if confirm and first != sys.stdin.buffer.readline().rstrip(b"\r\n"):
            raise CipherExtError("Passwords do not match")
        return first
    first = getpass.getpass("Private-key password: ").encode("utf-8")
    if confirm and first != getpass.getpass("Confirm password: ").encode("utf-8"):
        raise CipherExtError("Passwords do not match")
    return first


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cxsign", description="Ed25519 file signatures with explicit public-key fingerprints")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("keygen")
    create.add_argument("private_key")
    create.add_argument("public_key")
    sign = sub.add_parser("sign")
    sign.add_argument("source")
    sign.add_argument("signature")
    sign.add_argument("private_key")
    verify = sub.add_parser("verify")
    verify.add_argument("source")
    verify.add_argument("signature")
    verify.add_argument("public_key")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            result = keygen(args.private_key, args.public_key, _password(True))
        elif args.command == "sign":
            result = sign_file(args.source, args.signature, args.private_key, _password())
        else:
            result = verify_file(args.source, args.signature, args.public_key)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0 if result.get("valid", True) else 2
    except (CipherExtError, OSError, ValueError) as error:
        parser.exit(1, f"cxsign: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
