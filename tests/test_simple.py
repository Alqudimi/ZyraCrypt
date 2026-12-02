"""Tests for zyracrypt.simple.SimpleCrypt - the easy, password-based API."""

import os

import pytest

from zyracrypt import SimpleCrypt
from zyracrypt.simple import (
    CorruptedDataError,
    FILE_SUFFIX,
    WrongPasswordError,
)

PWD = "correct-horse-battery-staple"


# ---------------------------------------------------------------------------
# Round trips
# ---------------------------------------------------------------------------
class TestRoundTrips:
    def test_text_roundtrip(self):
        crypt = SimpleCrypt(PWD)
        blob = crypt.encrypt_text("Hello, ZyraCrypt!")
        assert isinstance(blob, str)
        assert crypt.decrypt_text(blob) == "Hello, ZyraCrypt!"

    def test_text_roundtrip_unicode(self):
        crypt = SimpleCrypt(PWD)
        for text in ("مرحبا بالعالم", "ZyraCrypt 🚀 — déjà vu", "line1\nline2\t"):
            assert crypt.decrypt_text(crypt.encrypt_text(text)) == text

    def test_bytes_roundtrip(self):
        crypt = SimpleCrypt(PWD)
        data = bytes(range(256)) * 4
        assert crypt.decrypt_bytes(crypt.encrypt_bytes(data)) == data

    def test_empty_bytes_roundtrip(self):
        crypt = SimpleCrypt(PWD)
        assert crypt.decrypt_bytes(crypt.encrypt_bytes(b"")) == b""

    def test_large_payload(self):
        crypt = SimpleCrypt(PWD)
        data = os.urandom(1_000_000)  # 1 MiB
        assert crypt.decrypt_bytes(crypt.encrypt_bytes(data)) == data

    def test_binary_container_has_magic(self):
        crypt = SimpleCrypt(PWD)
        blob = crypt.encrypt_bytes(b"data")
        assert blob[:3] == b"ZC1"
        assert blob[3] == 1  # format version


# ---------------------------------------------------------------------------
# Security properties
# ---------------------------------------------------------------------------
class TestSecurity:
    def test_wrong_password_rejected(self):
        crypt = SimpleCrypt(PWD)
        blob = crypt.encrypt_text("secret")
        with pytest.raises(WrongPasswordError):
            SimpleCrypt("another-password").decrypt_text(blob)

    def test_ciphertext_randomised(self):
        """Same plaintext twice -> different ciphertexts (fresh salt+nonce)."""
        crypt = SimpleCrypt(PWD)
        a = crypt.encrypt_bytes(b"same message")
        b = crypt.encrypt_bytes(b"same message")
        assert a != b

    def test_tamper_detection(self):
        crypt = SimpleCrypt(PWD)
        blob = bytearray(crypt.encrypt_bytes(b"tamper me"))
        blob[-1] ^= 0x01  # flip one bit of the GCM tag
        with pytest.raises(WrongPasswordError):
            crypt.decrypt_bytes(bytes(blob))

    def test_bad_magic_rejected(self):
        with pytest.raises(CorruptedDataError):
            SimpleCrypt(PWD).decrypt_bytes(b"XXX" + os.urandom(60))

    def test_too_short_rejected(self):
        with pytest.raises(CorruptedDataError):
            SimpleCrypt(PWD).decrypt_bytes(b"ZC1")

    def test_invalid_base64_rejected(self):
        with pytest.raises(CorruptedDataError):
            SimpleCrypt(PWD).decrypt_text("!!!not-base64!!!")

    def test_key_is_32_bytes(self):
        key = SimpleCrypt.generate_key()
        assert isinstance(key, bytes)
        assert len(key) == 32

    def test_generated_passwords_unique_and_length(self):
        passwords = {SimpleCrypt.generate_password(length=16) for _ in range(10)}
        assert len(passwords) == 10
        assert all(len(p) == 16 for p in passwords)
        with pytest.raises(ValueError):
            SimpleCrypt.generate_password(length=4)

    def test_short_password_warns(self):
        with pytest.warns(UserWarning):
            SimpleCrypt("short")

    def test_empty_password_rejected(self):
        with pytest.raises(ValueError):
            SimpleCrypt("")


# ---------------------------------------------------------------------------
# File API
# ---------------------------------------------------------------------------
class TestFileApi:
    def test_file_roundtrip_default_suffix(self, tmp_path):
        src = tmp_path / "notes.txt"
        src.write_text("top secret notes")
        crypt = SimpleCrypt(PWD)

        enc = crypt.encrypt_file(src)
        assert enc.name == "notes.txt" + FILE_SUFFIX
        assert enc.read_bytes()[:3] == b"ZC1"
        assert src.read_text() == "top secret notes"  # original untouched

        dec = crypt.decrypt_file(enc)
        assert dec == src
        assert dec.read_text() == "top secret notes"

    def test_file_roundtrip_explicit_output(self, tmp_path):
        src = tmp_path / "a.bin"
        src.write_bytes(b"\x00\x01\x02")
        crypt = SimpleCrypt(PWD)

        enc = crypt.encrypt_file(src, output=tmp_path / "enc.bin")
        assert enc == tmp_path / "enc.bin"

        dec = crypt.decrypt_file(enc, output=tmp_path / "dec.bin")
        assert dec.read_bytes() == b"\x00\x01\x02"

    def test_decrypt_without_suffix_appends_decrypted(self, tmp_path):
        f = tmp_path / "blob.bin"
        f.write_bytes(SimpleCrypt(PWD).encrypt_bytes(b"data"))
        out = SimpleCrypt(PWD).decrypt_file(f)
        assert out.name == "blob.bin.decrypted"
        assert out.read_bytes() == b"data"

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            SimpleCrypt(PWD).encrypt_file(tmp_path / "nope.txt")

    def test_wrong_password_file_raises(self, tmp_path):
        src = tmp_path / "x.txt"
        src.write_text("hidden")
        enc = SimpleCrypt(PWD).encrypt_file(src)
        with pytest.raises(WrongPasswordError):
            SimpleCrypt("wrong-password-123").decrypt_file(enc)
