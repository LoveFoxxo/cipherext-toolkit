from __future__ import annotations

import io
import json
import lzma
import os
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

from cipherext.common import CipherExtError
from cipherext.pack import pack, unpack
from cipherext.sign import keygen, sign_file, verify_file
from cipherext.vault import KdfPolicy, create_keyfile, decrypt_file, encrypt_file

FAST = KdfPolicy(time_cost=1, memory_kib=8192, lanes=1)


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.plain = self.root / "sample.bin"
        self.plain.write_bytes(os.urandom(20000))
        self.encrypted = self.root / "sample.cevt"

    def tearDown(self):
        self.temp.cleanup()

    def test_round_trip_across_chunks(self):
        result = encrypt_file(self.plain, self.encrypted, password=b"correct horse", policy=FAST, chunk_size=4096)
        restored = self.root / "restored.bin"
        decrypt_file(self.encrypted, restored, password=b"correct horse")
        self.assertEqual(self.plain.read_bytes(), restored.read_bytes())
        self.assertGreater(result["output_bytes"], 20000)

    def test_empty_file(self):
        self.plain.write_bytes(b"")
        encrypt_file(self.plain, self.encrypted, password=b"test", policy=FAST)
        restored = self.root / "empty"
        decrypt_file(self.encrypted, restored, password=b"test")
        self.assertEqual(b"", restored.read_bytes())

    def test_wrong_password_leaves_no_output(self):
        encrypt_file(self.plain, self.encrypted, password=b"right", policy=FAST)
        restored = self.root / "no"
        with self.assertRaisesRegex(CipherExtError, "Authentication failed"):
            decrypt_file(self.encrypted, restored, password=b"wrong")
        self.assertFalse(restored.exists())
        self.assertEqual([], list(self.root.glob("*.tmp")))

    def test_tamper_and_truncation(self):
        encrypt_file(self.plain, self.encrypted, password=b"test", policy=FAST)
        for index, mutated in (("tamper", bytearray(self.encrypted.read_bytes())), ("truncate", bytearray(self.encrypted.read_bytes()[:-1]))):
            if index == "tamper":
                mutated[-1] ^= 1
            candidate = self.root / index
            candidate.write_bytes(mutated)
            with self.assertRaises(CipherExtError):
                decrypt_file(candidate, self.root / (index + ".out"), password=b"test")

    def test_trailing_data_and_existing_output(self):
        encrypt_file(self.plain, self.encrypted, password=b"test", policy=FAST)
        with self.encrypted.open("ab") as output:
            output.write(b"extra")
        with self.assertRaisesRegex(CipherExtError, "trailing"):
            decrypt_file(self.encrypted, self.root / "extra.out", password=b"test")
        with self.assertRaisesRegex(CipherExtError, "exists"):
            encrypt_file(self.plain, self.plain, password=b"test", policy=FAST)

    def test_key_file_and_cancellation(self):
        key = self.root / "key.cekey"
        create_keyfile(key)
        encrypt_file(self.plain, self.encrypted, key_path=key)
        restored = self.root / "raw"
        decrypt_file(self.encrypted, restored, key_path=key)
        self.assertEqual(self.plain.read_bytes(), restored.read_bytes())
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaisesRegex(CipherExtError, "cancelled"):
            encrypt_file(self.plain, self.root / "cancelled", key_path=key, cancel=cancelled)
        self.assertFalse((self.root / "cancelled").exists())


class PackTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "tree"
        self.source.mkdir()
        (self.source / "empty").write_bytes(b"")
        (self.source / "repeat.txt").write_text("abc" * 10000, encoding="utf-8")
        (self.source / "sub").mkdir()
        (self.source / "sub" / "random").write_bytes(os.urandom(10000))
        self.archive = self.root / "tree.tar.xz"

    def tearDown(self):
        self.temp.cleanup()

    def test_deterministic_round_trip(self):
        first = pack(self.source, self.archive)
        second = self.root / "second.xz"
        pack(self.source, second)
        self.assertEqual(self.archive.read_bytes(), second.read_bytes())
        self.assertEqual(first["output_sha256"], pack(self.source, self.root / "third.xz")["output_sha256"])
        result = unpack(self.archive, self.root / "out")
        restored = self.root / "out" / "tree"
        self.assertEqual((self.source / "sub" / "random").read_bytes(), (restored / "sub" / "random").read_bytes())
        self.assertEqual(5, result["members"])

    def test_reject_existing_and_limits(self):
        pack(self.source, self.archive)
        with self.assertRaises(CipherExtError):
            unpack(self.archive, self.root)
        with self.assertRaisesRegex(CipherExtError, "limit"):
            unpack(self.archive, self.root / "small", max_bytes=10)
        self.assertFalse((self.root / "small").exists())

    def _hostile(self, name, kind=tarfile.REGTYPE, linkname=""):
        target = self.root / "hostile.xz"
        with target.open("wb") as raw, lzma.LZMAFile(raw, "wb") as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = linkname
            info.size = 1 if kind == tarfile.REGTYPE else 0
            archive.addfile(info, io.BytesIO(b"x") if info.size else None)
        with self.assertRaises(CipherExtError):
            unpack(target, self.root / "hostile-out")

    def test_reject_traversal_link_and_duplicate(self):
        self._hostile("../escape")
        self._hostile("/absolute")
        self._hostile("link", tarfile.SYMTYPE, "../../escape")
        target = self.root / "duplicate.xz"
        with target.open("wb") as raw, lzma.LZMAFile(raw, "wb") as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
            for _ in range(2):
                info = tarfile.TarInfo("same")
                info.size = 1
                archive.addfile(info, io.BytesIO(b"x"))
        with self.assertRaisesRegex(CipherExtError, "Duplicate"):
            unpack(target, self.root / "duplicate-out")


class SignTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.private = self.root / "private.pem"
        self.public = self.root / "public.cepub"
        keygen(self.private, self.public, b"password")
        self.file = self.root / "artifact.bin"
        self.file.write_bytes(os.urandom(4096))
        self.signature = self.root / "artifact.json"

    def tearDown(self):
        self.temp.cleanup()

    def test_sign_verify_and_fingerprint(self):
        result = sign_file(self.file, self.signature, self.private, b"password")
        verified = verify_file(self.file, self.signature, self.public)
        self.assertTrue(verified["valid"])
        self.assertEqual(result["fingerprint"], verified["fingerprint"])
        self.assertEqual(64, len(result["sha256"]))

    def test_modification_fails(self):
        sign_file(self.file, self.signature, self.private, b"password")
        self.file.write_bytes(b"changed")
        self.assertFalse(verify_file(self.file, self.signature, self.public)["valid"])

    def test_wrong_trusted_key_fails(self):
        sign_file(self.file, self.signature, self.private, b"password")
        other_public = self.root / "other.pub"
        keygen(self.root / "other.pem", other_public, b"password")
        self.assertFalse(verify_file(self.file, self.signature, other_public)["valid"])

    def test_wrong_key_password(self):
        with self.assertRaises(CipherExtError):
            sign_file(self.file, self.signature, self.private, b"wrong")


if __name__ == "__main__":
    unittest.main()
