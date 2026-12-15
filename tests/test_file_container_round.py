"""Regression + behaviour tests for the FileEncryptionManager container.

The 2026-12-16 quality round found that the old newline-delimited
container corrupted roughly 12% of round trips: IVs and GCM tags are
random binary and legitimately contain ``0x0A`` bytes, which the
``readline()``-based parser treated as field separators. The container
is now length-prefixed (4-byte big-endian + field); these tests pin the
format, the round-trip reliability and the malformed-container errors.
"""

from __future__ import annotations

import os

import pytest
from cryptography.exceptions import InvalidTag

from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.specialized_security.file_encryption_manager import FileEncryptionManager


class TestFileEncryptionManager:
    def test_roundtrip_binary_file(self, tmp_path):
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        key = os.urandom(32)
        src = tmp_path / "data.bin"
        src.write_bytes(os.urandom(256 * 1024))
        manager.encrypt_file(str(src), str(tmp_path / "data.bin.enc"), key)
        manager.decrypt_file(str(tmp_path / "data.bin.enc"), str(tmp_path / "data.bin.out"), key)
        assert (tmp_path / "data.bin.out").read_bytes() == src.read_bytes()

    def test_roundtrip_preserves_content(self, tmp_path):
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        key = os.urandom(32)
        src = tmp_path / "doc.txt"
        payload = b"confidential payload \x00\x01\x02" * 1000
        src.write_bytes(payload)
        manager.encrypt_file(str(src), str(tmp_path / "doc.enc"), key)
        manager.decrypt_file(str(tmp_path / "doc.enc"), str(tmp_path / "doc.out"), key)
        assert (tmp_path / "doc.out").read_bytes() == payload

    def test_roundtrip_with_associated_data(self, tmp_path):
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        key = os.urandom(32)
        src = tmp_path / "doc.txt"
        src.write_bytes(b"AD-bound payload")
        manager.encrypt_file(str(src), str(tmp_path / "doc.enc"), key,
            associated_data=b"header-v1")
        manager.decrypt_file(str(tmp_path / "doc.enc"), str(tmp_path / "doc.out"), key,
            associated_data=b"header-v1")
        assert (tmp_path / "doc.out").read_bytes() == b"AD-bound payload"

    def test_wrong_key_fails(self, tmp_path):
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        src = tmp_path / "doc.txt"
        src.write_bytes(b"secret")
        manager.encrypt_file(str(src), str(tmp_path / "doc.enc"), os.urandom(32))
        with pytest.raises(InvalidTag):
            manager.decrypt_file(str(tmp_path / "doc.enc"), str(tmp_path / "doc.out"),
                os.urandom(32))

    def test_wrong_associated_data_fails(self, tmp_path):
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        key = os.urandom(32)
        src = tmp_path / "doc.txt"
        src.write_bytes(b"secret")
        manager.encrypt_file(str(src), str(tmp_path / "doc.enc"), key,
            associated_data=b"header-v1")
        with pytest.raises(InvalidTag):
            manager.decrypt_file(str(tmp_path / "doc.enc"), str(tmp_path / "doc.out"), key,
                associated_data=b"header-v2")

    def test_missing_input_file_fails_on_encrypt(self, tmp_path):
        manager = FileEncryptionManager(EncryptionFramework())
        with pytest.raises(FileNotFoundError):
            manager.encrypt_file(str(tmp_path / "missing.bin"), str(tmp_path / "out.enc"),
                os.urandom(32))

    def test_roundtrip_20_random_keys(self, tmp_path):
        """Regression for the newline-framing bug: IVs and GCM tags are random
        binary and contained 0x0A in ~12% of runs, which corrupted the old
        container. The length-prefixed container must survive every run."""
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        for i in range(20):
            key = os.urandom(32)
            src = tmp_path / f"doc-{i}.txt"
            payload = f"payload-{i}".encode()
            src.write_bytes(payload)
            enc = tmp_path / f"doc-{i}.enc"
            out = tmp_path / f"doc-{i}.out"
            manager.encrypt_file(str(src), str(enc), key)
            manager.decrypt_file(str(enc), str(out), key)
            assert out.read_bytes() == payload

    def test_malformed_container_raises_value_error(self, tmp_path):
        manager = FileEncryptionManager(EncryptionFramework())
        garbage = tmp_path / "garbage.enc"
        garbage.write_bytes(b"definitely not a container")
        with pytest.raises(ValueError, match="Malformed"):
            manager.decrypt_file(str(garbage), str(tmp_path / "out.bin"), os.urandom(32))

    def test_truncated_container_raises_value_error(self, tmp_path):
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        key = os.urandom(32)
        src = tmp_path / "doc.txt"
        src.write_bytes(b"cut me")
        manager.encrypt_file(str(src), str(tmp_path / "doc.enc"), key)
        blob = (tmp_path / "doc.enc").read_bytes()
        truncated = tmp_path / "truncated.enc"
        truncated.write_bytes(blob[:-12])
        with pytest.raises(ValueError):
            manager.decrypt_file(str(truncated), str(tmp_path / "out.bin"), key)

    def test_container_layout(self, tmp_path):
        framework = EncryptionFramework()
        manager = FileEncryptionManager(framework)
        key = os.urandom(32)
        src = tmp_path / "doc.txt"
        src.write_bytes(b"layout-check")
        manager.encrypt_file(str(src), str(tmp_path / "doc.enc"), key)
        blob = (tmp_path / "doc.enc").read_bytes()
        algo_len = int.from_bytes(blob[:4], "big")
        algo = blob[4 : 4 + algo_len]
        assert algo in (b"AES-GCM", b"ChaCha20")
        assert b"layout-check" not in blob  # plaintext never stored raw
