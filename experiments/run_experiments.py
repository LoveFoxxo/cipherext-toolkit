#!/usr/bin/env python3
"""Run real file operations and write auditable raw results.

No password is accepted on the command line or written to any report. Test-only
credentials are random, process-local values. This is a functional experiment,
not a cryptographic proof or an OpenSSL performance comparison.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import secrets
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend

from cipherext.common import CipherExtError, sha256_file
from cipherext.pack import pack, unpack
from cipherext.sign import keygen, sign_file, verify_file
from cipherext.vault import decrypt_file, encrypt_file


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.open("xb").write(data)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    work = args.work_dir.resolve()
    output = args.output_dir.resolve()
    if work.exists():
        raise SystemExit(f"Refusing to reuse experiment directory: {work}")
    work.mkdir(parents=True)
    output.mkdir(parents=True, exist_ok=True)

    records: list[dict] = []
    operations: list[dict] = []
    password = secrets.token_bytes(24)
    key_password = secrets.token_bytes(24)

    def record(tool: str, operation: str, source: Path, destination: Path, function, expected_error=False):
        started = time.perf_counter_ns()
        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "operation": operation,
            "source": str(source) if source else None,
            "destination": str(destination) if destination else None,
        }
        try:
            result = function()
            elapsed = time.perf_counter_ns() - started
            entry.update(status="PASS", elapsed_ms=round(elapsed / 1_000_000, 3), result=result)
            if expected_error:
                raise AssertionError(f"Expected operation to fail: {operation}")
        except CipherExtError as error:
            elapsed = time.perf_counter_ns() - started
            if not expected_error:
                raise
            entry.update(status="PASS_EXPECTED_REJECTION", elapsed_ms=round(elapsed / 1_000_000, 3), error_type=type(error).__name__)
            if destination and destination.exists():
                raise AssertionError(f"Rejected operation left output: {destination}")
        operations.append(entry)
        print(json.dumps({k: v for k, v in entry.items() if k != "result"}, ensure_ascii=False), flush=True)
        return entry

    try:
        inputs = work / "inputs"
        cases = {
            "empty.bin": b"",
            "repetitive.bin": b"CipherExt reproducible experiment\n" * 65536,
            "random-cross-chunk.bin": secrets.token_bytes(5 * 1024 * 1024 + 123),
            "binary-cross-chunk.bin": bytes(range(256)) * (8 * 1024 * 1024 // 256) + b"tail",
        }
        for name, content in cases.items():
            source = inputs / name
            write_new(source, content)
            encrypted = work / "encrypted" / f"{name}.cevt"
            restored = work / "restored" / name
            enc = record("cxvault", "encrypt", source, encrypted, lambda s=source, e=encrypted: encrypt_file(s, e, password=password))
            dec = record("cxvault", "decrypt", encrypted, restored, lambda e=encrypted, r=restored: decrypt_file(e, r, password=password))
            source_hash = sha256_file(source)
            restored_hash = sha256_file(restored)
            assert source_hash == restored_hash
            records.append({
                "case": name,
                "source_bytes": source.stat().st_size,
                "encrypted_bytes": encrypted.stat().st_size,
                "source_sha256": source_hash,
                "restored_sha256": restored_hash,
                "encrypted_sha256": enc["result"]["output_sha256"],
                "round_trip": True,
                "encrypt_ms": enc["elapsed_ms"],
                "decrypt_ms": dec["elapsed_ms"],
            })

        tampered = work / "negative" / "tampered.cevt"
        original = work / "encrypted" / "random-cross-chunk.bin.cevt"
        tampered.parent.mkdir()
        data = bytearray(original.read_bytes())
        data[len(data) // 2] ^= 1
        tampered.write_bytes(data)
        record("cxvault", "reject_tampered", tampered, work / "negative" / "must-not-exist.bin", lambda: decrypt_file(tampered, work / "negative" / "must-not-exist.bin", password=password), True)

        key_file = work / "keys" / "random.cekey"
        from cipherext.vault import create_keyfile
        record("cxvault", "keygen", None, key_file, lambda: create_keyfile(key_file))
        key_encrypted = work / "encrypted" / "key-mode.cevt"
        key_restored = work / "restored" / "key-mode.bin"
        record("cxvault", "encrypt_key_file", inputs / "random-cross-chunk.bin", key_encrypted, lambda: encrypt_file(inputs / "random-cross-chunk.bin", key_encrypted, key_path=key_file))
        record("cxvault", "decrypt_key_file", key_encrypted, key_restored, lambda: decrypt_file(key_encrypted, key_restored, key_path=key_file))
        assert sha256_file(key_restored) == sha256_file(inputs / "random-cross-chunk.bin")

        dataset = work / "dataset"
        write_new(dataset / "alpha.txt", b"alpha\n" * 10000)
        write_new(dataset / "nested" / "beta.bin", secrets.token_bytes(1024 * 1024 + 17))
        write_new(dataset / "nested" / "empty.txt", b"")
        archive1 = work / "archives" / "dataset-1.tar.xz"
        archive2 = work / "archives" / "dataset-2.tar.xz"
        unpacked = work / "unpacked"
        record("cxpack", "pack_first", dataset, archive1, lambda: pack(dataset, archive1))
        record("cxpack", "pack_second", dataset, archive2, lambda: pack(dataset, archive2))
        assert sha256_file(archive1) == sha256_file(archive2)
        record("cxpack", "unpack", archive1, unpacked, lambda: unpack(archive1, unpacked))
        original_hashes = {p.relative_to(dataset).as_posix(): sha256_file(p) for p in dataset.rglob("*") if p.is_file()}
        restored_hashes = {p.relative_to(unpacked / dataset.name).as_posix(): sha256_file(p) for p in (unpacked / dataset.name).rglob("*") if p.is_file()}
        assert original_hashes == restored_hashes
        records.append({
            "case": "deterministic-directory",
            "source_files": original_hashes,
            "restored_files": restored_hashes,
            "archive_bytes": archive1.stat().st_size,
            "archive_1_sha256": sha256_file(archive1),
            "archive_2_sha256": sha256_file(archive2),
            "deterministic": True,
            "round_trip": True,
        })

        private_key = work / "keys" / "ed25519-private.pem"
        public_key = work / "keys" / "ed25519-public.cepub"
        signature = work / "signatures" / "random-cross-chunk.bin.cesig.json"
        record("cxsign", "keygen", None, private_key, lambda: keygen(private_key, public_key, key_password))
        signed = record("cxsign", "sign", inputs / "random-cross-chunk.bin", signature, lambda: sign_file(inputs / "random-cross-chunk.bin", signature, private_key, key_password))
        valid = record("cxsign", "verify", inputs / "random-cross-chunk.bin", signature, lambda: verify_file(inputs / "random-cross-chunk.bin", signature, public_key))
        assert valid["result"]["valid"] is True
        changed = work / "negative" / "changed.bin"
        shutil.copyfile(inputs / "random-cross-chunk.bin", changed)
        with changed.open("ab") as stream:
            stream.write(b"changed")
        invalid = record("cxsign", "verify_changed_file", changed, signature, lambda: verify_file(changed, signature, public_key))
        assert invalid["result"]["valid"] is False
        records.append({
            "case": "ed25519-signature",
            "source_sha256": signed["result"]["sha256"],
            "public_key_fingerprint": signed["result"]["fingerprint"],
            "valid_original": True,
            "valid_changed_file": False,
        })

        report = {
            "schema": "cipherext-experiment-v1",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "environment": {
                "os": platform.platform(),
                "machine": platform.machine(),
                "python": sys.version,
                "cryptography": cryptography.__version__,
                "cryptography_openssl": openssl_backend.openssl_version_text(),
                "cpu_count": os.cpu_count(),
            },
            "vault_policy": {"cipher": "AES-256-GCM", "kdf": "Argon2id", "memory_kib": 65536, "time_cost": 3, "lanes": 4, "chunk_bytes": 4194304},
            "records": records,
            "operations": operations,
            "credentials_recorded": False,
            "scope_note": "Functional and timing observations on this host only; not a security proof or OpenSSL equivalence claim.",
        }
        (output / "results.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with (output / "file-operations.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for entry in operations:
                stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        with (output / "timings.csv").open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["tool", "operation", "status", "elapsed_ms", "source", "destination"])
            writer.writeheader()
            for entry in operations:
                writer.writerow({key: entry.get(key) for key in writer.fieldnames})
        manifest = {name: sha256_file(output / name) for name in ("results.json", "file-operations.jsonl", "timings.csv")}
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"result": "PASS", "operations": len(operations), "work_dir": str(work), "output_dir": str(output)}, ensure_ascii=False))
        return 0
    finally:
        password = bytes(len(password))
        key_password = bytes(len(key_password))


if __name__ == "__main__":
    raise SystemExit(main())
