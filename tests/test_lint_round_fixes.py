"""Regression tests for the real bugs repaired by the lint-cleanup round.

All three modules were broken before the round:

* ``advanced_features/threshold_multisig.py`` called an undefined
  ``default_backend()`` in ``ECDSAThresholdSigner`` (NameError on first use),
* ``key_management/enhanced_kdf.py`` used ``@side_channel_safe`` /
  ``@timing_safe`` decorators without importing them (NameError at import),
* ``advanced_features/group_e2e_encryption.py`` still imported the dead
  pre-2.1.0 ``encryption_system.*`` layout (ModuleNotFoundError at import),
* ``advanced_features/pqc_cryptography.py`` hard-imported ``oqs`` (import
  crashed without the optional ``pqc`` extra).

Success paths prove the repaired behaviour; failure paths prove the guards.
"""

import pytest

import zyracrypt.advanced_features.group_e2e_encryption as group_e2e_encryption
import zyracrypt.advanced_features.pqc_cryptography as pqc_cryptography
from zyracrypt.advanced_features.threshold_multisig import ECDSAThresholdSigner
from zyracrypt.key_management.enhanced_kdf import (
    EnhancedKDF,
    KDFAlgorithm,
    KDFParameters,
)
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.key_management.key_manager import KeyManager


class TestECDSAThresholdSigner:
    """The signer used to raise NameError (undefined ``default_backend``)."""

    def setup_method(self):
        self.signer = ECDSAThresholdSigner()

    def test_sign_verify_roundtrip(self):
        """Success path: generate, sign and verify a full ECDSA cycle."""
        private_key, public_key = self.signer.generate_keypair()
        signature = self.signer.sign(private_key, b"message-to-sign")
        assert isinstance(signature, bytes) and len(signature) > 0
        assert self.signer.verify(public_key, b"message-to-sign", signature) is True

    def test_verify_rejects_tampered_message(self):
        """Failure path: a signature over one message must not verify another."""
        private_key, public_key = self.signer.generate_keypair()
        signature = self.signer.sign(private_key, b"authentic")
        assert self.signer.verify(public_key, b"tampered", signature) is False

    def test_verify_rejects_malformed_public_key(self):
        """Failure path: malformed keys return False instead of raising."""
        _private, public_key = self.signer.generate_keypair()
        _priv2, pub2 = self.signer.generate_keypair()
        signature = self.signer.sign(_private, b"msg")
        assert self.signer.verify(b"not-a-key", b"msg", signature) is False
        # a valid key of a different pair must not verify this signature
        assert self.signer.verify(pub2, b"msg", signature) is False


class TestEnhancedKDF:
    """``EnhancedKDF`` was unimportable (missing decorator imports)."""

    def test_derive_key_roundtrip_length(self):
        kdf = EnhancedKDF()
        derived = kdf.derive_key(b"password", b"0123456789abcdef")
        assert isinstance(derived, bytes) and len(derived) == 32

    def test_derive_key_is_deterministic_per_instance(self):
        kdf = EnhancedKDF()
        first = kdf.derive_key(b"password", b"0123456789abcdef")
        second = kdf.derive_key(b"password", b"0123456789abcdef")
        assert first == second

    def test_fresh_instance_uses_unique_pepper(self):
        first = EnhancedKDF().derive_key(b"password", b"0123456789abcdef")
        second = EnhancedKDF().derive_key(b"password", b"0123456789abcdef")
        assert first != second

    def test_unsupported_algorithm_rejected(self):
        """Failure path: unknown algorithm names raise ValueError."""
        kdf = EnhancedKDF()
        params = KDFParameters.get_secure_defaults(KDFAlgorithm.ARGON2ID)
        params.algorithm = "bogus-algorithm"
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            kdf.derive_key(b"password", b"0123456789abcdef", params)

    def test_short_salt_rejected(self):
        """Failure path: Argon2 requires sufficiently long salts."""
        with pytest.raises(Exception):
            EnhancedKDF().derive_key(b"password", b"short")

    def test_without_pepper_still_works(self):
        kdf = EnhancedKDF(enable_pepper=False)
        assert isinstance(kdf.derive_key(b"password", b"0123456789abcdef"), bytes)


class TestGroupE2EEncryption:
    """The module was unimportable since the 2.1.0 layout migration."""

    def test_create_group_roundtrip(self):
        """Success path: a group can be created through the repaired imports."""
        manager = group_e2e_encryption.GroupE2EEncryption(KeyManager(), EncryptionFramework())
        result = manager.create_group("group-1", "alice", b"alice-public-key")
        assert result["status"] == "created"
        assert result["member_count"] == 1
        assert "group-1" in manager.groups

    def test_add_member_to_missing_group_fails(self):
        """Failure path: unknown groups raise ValueError."""
        manager = group_e2e_encryption.GroupE2EEncryption(KeyManager(), EncryptionFramework())
        with pytest.raises(ValueError):
            manager.add_member_to_group("missing", "bob", b"pk", "alice")


class TestPQCOptionalDependency:
    """``pqc_cryptography`` imports cleanly without liboqs and fails clearly."""

    def test_module_imports_without_oqs(self):
        assert hasattr(pqc_cryptography, "OQS_AVAILABLE")

    @pytest.mark.skipif(pqc_cryptography.OQS_AVAILABLE, reason="liboqs is installed on this host")
    def test_missing_oqs_raises_helpful_error(self):
        """Failure path: a clear ImportError instead of a hard module crash."""
        with pytest.raises(ImportError, match="liboqs"):
            pqc_cryptography.PQCKeyEncapsulation()
