"""Coverage round 4 (2026-12-16 quality round): user-facing facade modules.

Targets the biggest remaining coverage gaps outside core_cryptography
(which reached 100% across all nine modules in the 2026-12-15 round):
``KeyGenerator``, the ``KeyManager`` facade and ``SecureSessionManager``.
(The ``FileEncryptionManager`` tests live in
``tests/test_file_container_round.py`` alongside that round's container
fix.) Every behavioural test pairs a happy path with its failure path
where one exists.
"""

from __future__ import annotations

import os
import types

import pytest

from zyracrypt.key_management.key_generator import KeyGenerator
from zyracrypt.key_management.key_manager import KeyManager
from zyracrypt.specialized_security.secure_session_manager import SecureSessionManager


class TestKeyGenerator:
    def test_symmetric_key_lengths(self):
        gen = KeyGenerator()
        assert len(gen.generate_symmetric_key(128)) == 16
        assert len(gen.generate_symmetric_key(192)) == 24
        assert len(gen.generate_symmetric_key(256)) == 32

    def test_symmetric_key_fresh_randomness(self):
        gen = KeyGenerator()
        assert gen.generate_symmetric_key(256) != gen.generate_symmetric_key(256)

    def test_symmetric_key_rejects_invalid_strength(self):
        gen = KeyGenerator()
        for bad in (0, 100, 512, -128, "256"):
            with pytest.raises(ValueError):
                gen.generate_symmetric_key(bad)

    def test_pbkdf2_deterministic_and_length_honored(self):
        gen = KeyGenerator()
        salt = os.urandom(16)
        k1 = gen.derive_key_pbkdf2(b"pw", salt, iterations=1000, length=32)
        k2 = gen.derive_key_pbkdf2(b"pw", salt, iterations=1000, length=32)
        assert k1 == k2
        assert len(gen.derive_key_pbkdf2(b"pw", salt, iterations=1000, length=16)) == 16
        assert len(gen.derive_key_pbkdf2(b"pw", salt, iterations=1000, length=64)) == 64

    def test_pbkdf2_wrong_password_or_salt_changes_key(self):
        gen = KeyGenerator()
        salt = os.urandom(16)
        base = gen.derive_key_pbkdf2(b"pw", salt, iterations=1000)
        assert gen.derive_key_pbkdf2(b"PW", salt, iterations=1000) != base
        assert gen.derive_key_pbkdf2(b"pw", os.urandom(16), iterations=1000) != base

    def test_scrypt_deterministic_and_params_honored(self):
        gen = KeyGenerator()
        salt = os.urandom(16)
        k1 = gen.derive_key_scrypt(b"pw", salt, n=1024, r=8, p=1, length=32)
        k2 = gen.derive_key_scrypt(b"pw", salt, n=1024, r=8, p=1, length=32)
        assert k1 == k2
        assert len(gen.derive_key_scrypt(b"pw", salt, n=1024, length=64)) == 64
        assert gen.derive_key_scrypt(b"pw", salt, n=512) != gen.derive_key_scrypt(
            b"pw", salt, n=1024
        )

    def test_argon2_deterministic_and_length_honored(self):
        gen = KeyGenerator()
        salt = os.urandom(16)
        k1 = gen.derive_key_argon2(b"pw", salt, length=32)
        k2 = gen.derive_key_argon2(b"pw", salt, length=32)
        assert k1 == k2
        assert len(gen.derive_key_argon2(b"pw", salt, length=64)) == 64

    def test_argon2_wrong_password_changes_key(self):
        gen = KeyGenerator()
        salt = os.urandom(16)
        assert gen.derive_key_argon2(b"pw", salt) != gen.derive_key_argon2(b"PW", salt)

    def test_quantum_resistant_key_sizes(self):
        gen = KeyGenerator()
        assert len(gen.generate_quantum_resistant_key("lattice")) == 64
        assert len(gen.generate_quantum_resistant_key("code")) == 128
        assert len(gen.generate_quantum_resistant_key("hash")) == 32

    def test_quantum_resistant_rejects_unknown_type(self):
        gen = KeyGenerator()
        with pytest.raises(ValueError):
            gen.generate_quantum_resistant_key("isogeny")


class TestKeyManagerFacade:
    def test_store_and_retrieve_roundtrip(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        key = manager.generate_and_store_symmetric_key("api-token", 256)
        assert len(key) == 32
        assert manager.get_symmetric_key("api-token") == key

    def test_delete_key_then_get_fails(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        manager.generate_and_store_symmetric_key("ephemeral", 128)
        manager.delete_key("ephemeral")
        with pytest.raises(ValueError, match="not found"):
            manager.get_symmetric_key("ephemeral")

    def test_store_rejects_invalid_bit_strength(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        with pytest.raises(ValueError):
            manager.generate_and_store_symmetric_key("bad", 100)

    def test_derive_key_from_password_all_kdfs(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        salt = os.urandom(16)
        pb = manager.derive_key_from_password("pw", salt, kdf_type="PBKDF2", iterations=1000)
        sc = manager.derive_key_from_password("pw", salt, kdf_type="scrypt", n=1024)
        ar = manager.derive_key_from_password("pw", salt, kdf_type="Argon2")
        for derived in (pb, sc, ar):
            assert len(derived) == 32
        assert (
            manager.derive_key_from_password("pw", salt, kdf_type="PBKDF2", iterations=1000)
            == pb
        )

    def test_derive_key_from_password_custom_length(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        salt = os.urandom(16)
        assert len(manager.derive_key_from_password("pw", salt, kdf_type="PBKDF2",
            iterations=1000, length=64)) == 64

    def test_derive_key_rejects_unknown_kdf(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        with pytest.raises(ValueError, match="Unsupported KDF"):
            manager.derive_key_from_password("pw", os.urandom(16), kdf_type="md5")

    def test_ecdh_pair_and_shared_secret(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        alice_priv, alice_pub = manager.generate_ecdh_key_pair()
        bob_priv, bob_pub = manager.generate_ecdh_key_pair()
        secret_a = manager.derive_shared_secret_ecdh(alice_priv, bob_pub)
        secret_b = manager.derive_shared_secret_ecdh(bob_priv, alice_pub)
        assert secret_a == secret_b
        assert len(secret_a) == 32
        assert len(manager.derive_shared_secret_ecdh(alice_priv, bob_pub, length=64)) == 64

    def test_dh_pair_and_shared_secret(self, tmp_path):
        manager = KeyManager(str(tmp_path / "store.json"))
        params = manager.generate_dh_parameters(1024)
        alice_priv, alice_pub = manager.generate_dh_key_pair(params)
        bob_priv, bob_pub = manager.generate_dh_key_pair(params)
        assert manager.derive_shared_secret_dh(alice_priv, bob_pub) == (
            manager.derive_shared_secret_dh(bob_priv, alice_pub)
        )

    def test_pqc_facade_delegates_to_injected_unit(self, tmp_path):
        """The facade forwards to the PQC unit; liboqs is absent here, so a
        stub proves the delegation contract without the optional backend."""
        manager = KeyManager(str(tmp_path / "store.json"))
        stub = types.SimpleNamespace(
            generate_kem_key_pair=lambda name: (b"pub-" + name.encode(), b"priv"),
            simulate_qkd=lambda length: b"\x11" * length,
        )
        manager.pqc_unit = stub
        pub, priv = manager.generate_pqc_key_pair("Kyber768")
        assert pub == b"pub-Kyber768"
        assert priv == b"priv"
        assert manager.simulate_qkd(16) == b"\x11" * 16


class TestSecureSessionManager:
    def test_create_returns_unique_ids(self):
        manager = SecureSessionManager()
        first = manager.create_session()
        second = manager.create_session()
        assert first != second
        assert len(first) == 43  # token_urlsafe(32)
        assert first in manager.sessions

    def test_get_unknown_session_raises(self):
        manager = SecureSessionManager()
        with pytest.raises(KeyError):
            manager.get_session_data("no-such-session")

    def test_set_and_get_session_data(self):
        manager = SecureSessionManager()
        sid = manager.create_session()
        manager.set_session_data(sid, {"user": "alice", "role": "admin"})
        data = manager.get_session_data(sid)
        assert data["user"] == "alice"
        assert "created_at" in data  # original record preserved on update

    def test_set_unknown_session_raises(self):
        manager = SecureSessionManager()
        with pytest.raises(KeyError, match="Create session first"):
            manager.set_session_data("ghost", {"user": "bob"})

    def test_destroy_session_lifecycle(self):
        manager = SecureSessionManager()
        sid = manager.create_session()
        manager.destroy_session(sid)
        assert sid not in manager.sessions
        with pytest.raises(KeyError):
            manager.get_session_data(sid)

    def test_destroy_unknown_session_is_noop(self):
        manager = SecureSessionManager()
        manager.destroy_session("never-existed")  # must not raise
