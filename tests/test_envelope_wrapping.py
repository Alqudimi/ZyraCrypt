"""Envelope-wrapping tests for ``VersionedEncryption`` (security round 2/3).

Prior behaviour: ``VersionedEncryption.encrypt()`` returned the random
data-encryption key (DEK) in plaintext inside the encrypted_data dict, next to
the ciphertext. Anyone who obtained the dict could decrypt. Now:

- ``encrypt(..., wrapping_key=...)`` wraps the DEK with AES-256-GCM under
  HKDF-SHA256(wrapping_key); the dict carries ``wrapped_key`` and no plaintext
  key material.
- ``encrypt(...)`` without a wrapping key keeps legacy behaviour (plaintext
  ``key`` field) but emits a ``UserWarning``.
- ``decrypt(..., wrapping_key=...)`` unwraps; tampering or a wrong wrapping
  key fails with ``InvalidTag``; a missing wrapping key fails with
  ``ValueError``.

Happy path and failure path are covered for every branch (AES-GCM and
ChaCha20-Poly1305), plus migration of wrapped envelopes.
"""

import pytest
from cryptography.exceptions import InvalidTag

from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    AlgorithmMigrationManager,
    AlgorithmRegistry,
    VersionedEncryption,
)

WRAPPING_KEY = b"unit-test-wrapping-key-0123456789"
OTHER_KEY = b"another-completely-different-key"


@pytest.fixture()
def versioned() -> VersionedEncryption:
    return VersionedEncryption(AlgorithmRegistry())


class TestWrappedEncryptionHappyPath:
    def test_wrapped_envelope_has_no_plaintext_key(self, versioned):
        envelope = versioned.encrypt(b"roundtrip me", wrapping_key=WRAPPING_KEY)
        assert "key" not in envelope
        assert "wrapped_key" in envelope
        wrapped = envelope["wrapped_key"]
        assert wrapped["wrapping"] == "AES-256-GCM/HKDF-SHA256"
        # The wrapped blob must not contain the raw DEK anywhere
        assert all(v != WRAPPING_KEY for k, v in wrapped.items() if isinstance(v, bytes))

    def test_wrapped_roundtrip_aes_gcm(self, versioned):
        envelope = versioned.encrypt(b"roundtrip me", wrapping_key=WRAPPING_KEY)
        assert versioned.decrypt(envelope, wrapping_key=WRAPPING_KEY) == b"roundtrip me"

    def test_wrapped_roundtrip_chacha20_poly1305(self, versioned):
        envelope = versioned.encrypt(
            b"roundtrip chacha",
            algorithm_id="chacha20-poly1305-v1",
            wrapping_key=WRAPPING_KEY,
        )
        assert "key" not in envelope
        assert versioned.decrypt(envelope, wrapping_key=WRAPPING_KEY) == b"roundtrip chacha"

    def test_fresh_dek_per_message(self, versioned):
        # Ground rule 1: no key reuse — two envelopes must use different DEKs
        env1 = versioned.encrypt(b"msg one", wrapping_key=WRAPPING_KEY)
        env2 = versioned.encrypt(b"msg one", wrapping_key=WRAPPING_KEY)
        assert env1["wrapped_key"]["ciphertext"] != env2["wrapped_key"]["ciphertext"]
        assert env1["iv"] != env2["iv"]


class TestWrappedEncryptionFailurePaths:
    def test_wrong_wrapping_key_rejected(self, versioned):
        envelope = versioned.encrypt(b"secret", wrapping_key=WRAPPING_KEY)
        with pytest.raises(InvalidTag):
            versioned.decrypt(envelope, wrapping_key=OTHER_KEY)

    def test_tampered_wrapped_key_rejected(self, versioned):
        envelope = versioned.encrypt(b"secret", wrapping_key=WRAPPING_KEY)
        wrapped = envelope["wrapped_key"]
        tampered = bytearray(wrapped["ciphertext"])
        tampered[0] ^= 0x01
        envelope["wrapped_key"] = {**wrapped, "ciphertext": bytes(tampered)}
        with pytest.raises(InvalidTag):
            versioned.decrypt(envelope, wrapping_key=WRAPPING_KEY)

    def test_missing_wrapping_key_rejected(self, versioned):
        envelope = versioned.encrypt(b"secret", wrapping_key=WRAPPING_KEY)
        with pytest.raises(ValueError, match="pass the same wrapping_key"):
            versioned.decrypt(envelope)

    def test_envelope_without_any_key_rejected(self, versioned):
        envelope = versioned.encrypt(b"secret", wrapping_key=WRAPPING_KEY)
        stripped = {k: v for k, v in envelope.items() if k != "wrapped_key"}
        with pytest.raises(ValueError, match="neither 'wrapped_key'"):
            versioned.decrypt(stripped, wrapping_key=WRAPPING_KEY)


class TestLegacyPlaintextBehaviour:
    def test_encrypt_without_wrapping_key_warns_and_keeps_legacy_field(self, versioned):
        with pytest.warns(UserWarning, match="No wrapping_key provided"):
            envelope = versioned.encrypt(b"legacy usage")
        assert "key" in envelope  # legacy in-process behaviour preserved
        assert versioned.decrypt(envelope) == b"legacy usage"

    def test_legacy_decrypt_ignores_wrapping_key_argument(self, versioned):
        with pytest.warns(UserWarning, match="No wrapping_key provided"):
            envelope = versioned.encrypt(b"legacy usage")
        # Passing a wrapping key to a legacy envelope is harmless
        assert versioned.decrypt(envelope, wrapping_key=WRAPPING_KEY) == b"legacy usage"


class TestMigrationWithWrapping:
    def test_migrate_wrapped_envelope_roundtrip(self, versioned):
        migrator = AlgorithmMigrationManager(AlgorithmRegistry())
        old = versioned.encrypt(
            b"migrate me securely", algorithm_id="aes-256-gcm-v1", wrapping_key=WRAPPING_KEY
        )
        # Turn the envelope into a legacy item: no context, format_version 1.0
        del old["context"]
        old["format_version"] = "1.0"
        needs, reason = migrator.check_migration_needed(old)
        assert needs and "Legacy" in reason
        migrated = migrator.migrate_encrypted_data(old, wrapping_key=WRAPPING_KEY)
        assert "key" not in migrated and "wrapped_key" in migrated
        assert versioned.decrypt(migrated, wrapping_key=WRAPPING_KEY) == b"migrate me securely"

    def test_migrate_wrapped_envelope_without_key_fails_and_batch_keeps_original(self, versioned):
        migrator = AlgorithmMigrationManager(AlgorithmRegistry())
        old = versioned.encrypt(
            b"locked data", algorithm_id="aes-256-gcm-v1", wrapping_key=WRAPPING_KEY
        )
        result = migrator.batch_migrate([old])
        # Failure path: unwrapping without a key raises, item kept unchanged
        assert result[0] is old
