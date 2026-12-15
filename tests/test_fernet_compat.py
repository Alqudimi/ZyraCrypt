"""Tests for zyracrypt.fernet_compat — the Fernet-compatible envelope.

Covers the two directions of interop (tokens produced by
``cryptography.fernet`` are consumed here, and vice versa), the scrypt
password-key derivation, and the failure surface (wrong key, tampering,
truncation, garbage, expired/negative TTL, bad argument types).
"""

from __future__ import annotations

import base64
import datetime
import os
import time
import warnings

import pytest
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import zyracrypt
from zyracrypt import FernetEnvelope


def _aged_fernet_token(key_b64: str, *, age_seconds: int, payload: bytes = b"aged") -> bytes:
    """Hand-craft a valid Fernet token whose timestamp lies in the past.

    The rust-backed ``Fernet`` cannot mint backdated tokens, so this
    helper follows the Fernet spec directly (version byte 0x80, 8-byte
    big-endian timestamp, AES-128-CBC + PKCS7, HMAC-SHA256 encrypt-then-MAC).
    The result is self-validated against a real ``Fernet`` instance, so a
    bug in the helper can never masquerade as a library failure.
    """
    raw = base64.urlsafe_b64decode(key_b64)
    sign_key, enc_key = raw[:16], raw[16:]
    issued = int(time.time()) - age_seconds
    stamp = issued.to_bytes(8, "big")
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(payload) + padder.finalize()
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    mac = hmac.HMAC(sign_key, hashes.SHA256())
    mac.update(bytes([0x80]) + stamp + iv + ciphertext)
    wire = bytes([0x80]) + stamp + iv + ciphertext + mac.finalize()
    token = base64.urlsafe_b64encode(wire)  # the base64url form Fernet speaks
    assert Fernet(key_b64).decrypt(token) == payload  # fixture self-check
    return token


class TestKeyMaterial:
    def test_generate_key_is_standard_fernet_key(self):
        key = FernetEnvelope.generate_key()
        assert isinstance(key, str)
        raw = base64.urlsafe_b64decode(key)
        assert len(raw) == 32
        # The exact same material must be accepted by the real Fernet class.
        Fernet(key)  # must not raise

    def test_accepts_str_key(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        token = env.encrypt(b"data")
        assert env.decrypt(token) == b"data"

    def test_accepts_raw_32_byte_key(self):
        raw = base64.urlsafe_b64decode(FernetEnvelope.generate_key())
        env = FernetEnvelope(raw)
        token = env.encrypt(b"raw-key")
        assert env.decrypt(token) == b"raw-key"

    def test_str_and_raw_keys_of_same_material_interoperate(self):
        key_str = FernetEnvelope.generate_key()
        token = FernetEnvelope(key_str).encrypt(b"same")
        assert FernetEnvelope(base64.urlsafe_b64decode(key_str)).decrypt(token) == b"same"

    def test_rejects_wrong_length_bytes(self):
        with pytest.raises(ValueError):
            FernetEnvelope(b"0" * 16)
        with pytest.raises(ValueError):
            FernetEnvelope(b"0" * 31)

    def test_rejects_garbage_str_key(self):
        with pytest.raises(ValueError):
            FernetEnvelope("definitely-not-base64-key!!")

    def test_rejects_none_key(self):
        with pytest.raises(TypeError):
            FernetEnvelope(None)


class TestKeyFromPassword:
    def test_returns_key_and_fresh_salt(self):
        key, salt = FernetEnvelope.key_from_password("passw0rd")
        assert isinstance(key, str)
        assert isinstance(salt, bytes)
        assert len(salt) == 16
        assert len(base64.urlsafe_b64decode(key)) == 32
        key2, salt2 = FernetEnvelope.key_from_password("passw0rd")
        assert salt2 != salt  # fresh salt per call
        assert key2 != key

    def test_deterministic_with_same_salt(self):
        key1, salt = FernetEnvelope.key_from_password("passw0rd")
        key2, _ = FernetEnvelope.key_from_password("passw0rd", salt=salt)
        assert key1 == key2

    def test_explicit_salt_is_honoured(self):
        _, salt_a = FernetEnvelope.key_from_password("pw")
        _, salt_b = FernetEnvelope.key_from_password("pw", salt=salt_a)
        assert salt_b == salt_a
        key_fixed, _ = FernetEnvelope.key_from_password("pw", salt=salt_a)
        key_again, _ = FernetEnvelope.key_from_password("pw", salt=salt_a)
        assert key_fixed == key_again

    def test_str_and_bytes_passwords_are_equivalent(self):
        _, salt = FernetEnvelope.key_from_password("passw0rd")
        from_str, _ = FernetEnvelope.key_from_password("passw0rd", salt=salt)
        from_bytes, _ = FernetEnvelope.key_from_password(b"passw0rd", salt=salt)
        assert from_str == from_bytes

    def test_wrong_password_yields_different_key(self):
        _, salt = FernetEnvelope.key_from_password("passw0rd")
        good, _ = FernetEnvelope.key_from_password("passw0rd", salt=salt)
        bad, _ = FernetEnvelope.key_from_password("wrong", salt=salt)
        assert good != bad

    def test_rejects_non_string_password(self):
        with pytest.raises(TypeError):
            FernetEnvelope.key_from_password(12345)

    def test_rejects_non_bytes_salt(self):
        with pytest.raises(TypeError):
            FernetEnvelope.key_from_password("pw", salt="sixteen-byte-str")

    def test_rejects_empty_salt(self):
        with pytest.raises(ValueError):
            FernetEnvelope.key_from_password("pw", salt=b"")

    def test_rejects_invalid_scrypt_cost(self):
        with pytest.raises(ValueError):
            FernetEnvelope.key_from_password("pw", scrypt_n=1)

    def test_custom_scrypt_params_accepted(self):
        key1, _ = FernetEnvelope.key_from_password("pw", salt=b"s", scrypt_n=1024, scrypt_r=8, scrypt_p=1)
        key2, _ = FernetEnvelope.key_from_password("pw", salt=b"s", scrypt_n=1024, scrypt_r=8, scrypt_p=1)
        assert key1 == key2
        assert len(base64.urlsafe_b64decode(key1)) == 32

    def test_rejects_empty_password(self):
        with pytest.raises(ValueError):
            FernetEnvelope.key_from_password("")
        with pytest.raises(ValueError):
            FernetEnvelope.key_from_password(b"")

    def test_short_password_warns_but_still_derives(self):
        with pytest.warns(UserWarning, match="use at least 12 random characters"):
            key, _ = FernetEnvelope.key_from_password("ab")
        assert len(base64.urlsafe_b64decode(key)) == 32

    def test_adequate_password_does_not_warn(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            key, _ = FernetEnvelope.key_from_password("correct horse")
        assert len(base64.urlsafe_b64decode(key)) == 32

    def test_derived_key_full_roundtrip(self):
        key, _ = FernetEnvelope.key_from_password("correct horse battery staple")
        env = FernetEnvelope(key)
        assert env.decrypt(env.encrypt(b"e2e")) == b"e2e"


class TestRoundTrip:
    def test_bytes_roundtrip(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        token = env.encrypt(b"hello zyracrypt")
        assert env.decrypt(token) == b"hello zyracrypt"

    def test_empty_plaintext_roundtrip(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        assert env.decrypt(env.encrypt(b"")) == b""

    def test_unicode_payload_roundtrip(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        payload = "مرحبا 🔐 secret".encode("utf-8")
        assert env.decrypt(env.encrypt(payload)) == payload

    def test_large_payload_roundtrip(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        payload = os.urandom(1024 * 1024)
        assert env.decrypt(env.encrypt(payload)) == payload

    def test_token_is_bytes_and_hides_plaintext(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        token = env.encrypt(b"visibly-secret")
        assert isinstance(token, bytes)
        assert b"visibly-secret" not in token

    def test_same_plaintext_gives_fresh_tokens(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        assert env.encrypt(b"same") != env.encrypt(b"same")  # fresh IV per token

    def test_decrypt_accepts_str_token(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        token = env.encrypt(b"text-form")
        assert env.decrypt(token.decode("ascii")) == b"text-form"


class TestInterop:
    def test_decrypts_token_from_real_fernet(self):
        key = FernetEnvelope.generate_key()
        token = Fernet(key).encrypt(b"from-stdlib-fernet")
        assert FernetEnvelope(key).decrypt(token) == b"from-stdlib-fernet"

    def test_real_fernet_decrypts_envelope_token(self):
        key = FernetEnvelope.generate_key()
        token = FernetEnvelope(key).encrypt(b"from-envelope")
        assert Fernet(key).decrypt(token) == b"from-envelope"

    def test_extract_timestamp_matches_real_fernet(self):
        key = FernetEnvelope.generate_key()
        token = Fernet(key).encrypt(b"ts")
        expected_int = Fernet(key).extract_timestamp(token)
        dt = FernetEnvelope(key).extract_timestamp(token)
        assert isinstance(dt, datetime.datetime)
        assert dt.tzinfo is datetime.timezone.utc
        assert int(dt.timestamp()) == expected_int

    def test_extract_timestamp_on_aged_token(self):
        key = FernetEnvelope.generate_key()
        age = 3600
        token = _aged_fernet_token(key, age_seconds=age)
        dt = FernetEnvelope(key).extract_timestamp(token)
        issued = int(time.time()) - age
        assert int(dt.timestamp()) == issued


class TestFailurePaths:
    def test_wrong_key_raises_invalid_token(self):
        token = FernetEnvelope(FernetEnvelope.generate_key()).encrypt(b"private")
        with pytest.raises(InvalidToken):
            FernetEnvelope(FernetEnvelope.generate_key()).decrypt(token)

    def test_tampered_token_raises_invalid_token(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        token = bytearray(env.encrypt(b"integrity"))
        token[len(token) // 2] ^= 0xFF
        with pytest.raises(InvalidToken):
            env.decrypt(bytes(token))

    def test_truncated_token_raises_invalid_token(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        token = env.encrypt(b"truncated")
        with pytest.raises(InvalidToken):
            env.decrypt(token[:-8])

    def test_garbage_token_raises_invalid_token(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        with pytest.raises(InvalidToken):
            env.decrypt(b"definitely not a fernet token")

    def test_empty_token_raises_invalid_token(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        with pytest.raises(InvalidToken):
            env.decrypt(b"")

    def test_expired_ttl_raises_invalid_token(self):
        key = FernetEnvelope.generate_key()
        token = _aged_fernet_token(key, age_seconds=3600)
        with pytest.raises(InvalidToken):
            FernetEnvelope(key).decrypt(token, ttl=60)

    def test_generous_ttl_accepts_recent_token(self):
        key = FernetEnvelope.generate_key()
        token = _aged_fernet_token(key, age_seconds=60)
        assert FernetEnvelope(key).decrypt(token, ttl=3600) == b"aged"

    def test_negative_ttl_raises_invalid_token(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        token = env.encrypt(b"now")
        with pytest.raises(InvalidToken):
            env.decrypt(token, ttl=-1)

    def test_encrypt_requires_bytes(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        with pytest.raises(TypeError):
            env.encrypt("encode-me-first")

    def test_decrypt_requires_token_not_int(self):
        env = FernetEnvelope(FernetEnvelope.generate_key())
        with pytest.raises(TypeError):
            env.decrypt(12345)

    def test_exported_from_top_level(self):
        assert zyracrypt.FernetEnvelope is FernetEnvelope
        assert "FernetEnvelope" in zyracrypt.__all__
