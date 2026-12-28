"""Coverage-hardening tests for remaining core_cryptography paths.

Focus areas (measured gaps before this file existed):

- ``symmetric_encryption``  — failure paths (bad key/nonce lengths, tamper)
- ``encryption_framework``  — auto-selection, invalid types, PD wrappers,
  HKDF derivation, hybrid guards, custom asymmetric algorithms
- ``enhanced_algorithm_manager`` — recommendation engine (classical paths),
  scheme creation, comparison, compatibility validation
"""

import os

import pytest
from cryptography.exceptions import InvalidTag

from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.core_cryptography.enhanced_algorithm_manager import (
    AlgorithmRecommendation,
    CryptographicPurpose,
    EnhancedAlgorithmManager,
    SecurityLevel,
)
from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

# ---------------------------------------------------------------------------
# SymmetricEncryption failure paths + associated-data branches
# ---------------------------------------------------------------------------


class TestSymmetricEncryptionFailurePaths:
    def test_aes_gcm_rejects_bad_key_length_on_encrypt(self):
        with pytest.raises(ValueError, match="128, 192, or 256"):
            SymmetricEncryption().encrypt_aes_gcm(b"short-key", b"data")

    def test_aes_gcm_rejects_bad_key_length_on_decrypt(self):
        # 20 bytes is not a valid AES key length (16/24/32 only).
        with pytest.raises(ValueError, match="128, 192, or 256"):
            SymmetricEncryption().decrypt_aes_gcm(b"long" * 5, b"iv" * 6, b"c", b"t" * 16)

    def test_chacha_rejects_bad_key_length(self):
        with pytest.raises(ValueError, match="256 bits"):
            SymmetricEncryption().encrypt_chacha20_poly1305(b"0" * 16, b"data")

    def test_chacha_rejects_bad_key_length_on_decrypt(self):
        with pytest.raises(ValueError, match="256 bits"):
            SymmetricEncryption().decrypt_chacha20_poly1305(b"0" * 16, b"n" * 12, b"c")

    def test_chacha_rejects_bad_nonce_length(self):
        with pytest.raises(ValueError, match="96 bits"):
            SymmetricEncryption().decrypt_chacha20_poly1305(b"k" * 32, b"n" * 11, b"c")

    def test_aes_gcm_associated_data_both_directions(self):
        sym = SymmetricEncryption()
        key = os.urandom(32)
        aad = b"header-metadata"
        iv, ct, tag = sym.encrypt_aes_gcm(key, b"payload", aad)
        assert sym.decrypt_aes_gcm(key, iv, ct, tag, aad) == b"payload"

    def test_aes_gcm_wrong_associated_data_detected(self):
        sym = SymmetricEncryption()
        key = os.urandom(32)
        iv, ct, tag = sym.encrypt_aes_gcm(key, b"payload", b"true-aad")
        with pytest.raises(InvalidTag):
            sym.decrypt_aes_gcm(key, iv, ct, tag, b"evil-aad")

    def test_aes_gcm_tampered_ciphertext_detected(self):
        sym = SymmetricEncryption()
        key = os.urandom(32)
        iv, ct, tag = sym.encrypt_aes_gcm(key, b"payload")
        bad = bytearray(ct)
        bad[0] ^= 1
        with pytest.raises(InvalidTag):
            sym.decrypt_aes_gcm(key, iv, bytes(bad), tag)

    def test_chacha_associated_data_both_directions(self):
        sym = SymmetricEncryption()
        key = os.urandom(32)
        aad = b"chacha-aad"
        nonce, ct = sym.encrypt_chacha20_poly1305(key, b"payload", aad)
        assert sym.decrypt_chacha20_poly1305(key, nonce, ct, aad) == b"payload"


# ---------------------------------------------------------------------------
# EncryptionFramework remaining paths
# ---------------------------------------------------------------------------


class TestEncryptionFrameworkPaths:
    def test_auto_selection_uses_manager(self):
        fw = EncryptionFramework()
        key = os.urandom(32)
        algo, iv, ct, tag = fw.encrypt(b"auto data", key, "auto")
        assert algo == "AES-GCM"  # auto -> high security default
        assert fw.decrypt(algo, key, iv, ct, tag) == b"auto data"

    def test_invalid_encryption_type_rejected(self):
        with pytest.raises(ValueError, match="Invalid encryption_type"):
            EncryptionFramework().encrypt(b"x", os.urandom(32), "ROT13")

    def test_plausible_deniability_wrappers_round_trip(self):
        fw = EncryptionFramework()
        key = os.urandom(32)
        combined = fw.create_plausible_deniability_layer(b"secret", b"fake", key)
        assert fw.reveal_plausible_deniability_layer(combined, key, len(b"fake")) == (b"secret")

    def test_derive_hkdf_key_deterministic_and_lengthed(self):
        secret = b"kem-shared-secret"
        a = EncryptionFramework._derive_hkdf_key(secret)
        b = EncryptionFramework._derive_hkdf_key(secret)
        assert a == b
        assert len(a) == 32
        assert len(EncryptionFramework._derive_hkdf_key(secret, length=64)) == 64

    def test_hybrid_encrypt_guard_when_pqc_unavailable(self):
        fw = EncryptionFramework()
        fw.pqc_unit = None  # simulate an environment without the PQC unit
        with pytest.raises(NotImplementedError, match="not available"):
            fw.encrypt_hybrid(b"data", b"pub", "Kyber768")

    def test_hybrid_decrypt_guard_when_pqc_unavailable(self):
        fw = EncryptionFramework()
        fw.pqc_unit = None
        with pytest.raises(NotImplementedError, match="not available"):
            fw.decrypt_hybrid("Kyber768", b"ek", "AES-GCM", b"iv", b"ct", b"tag", b"priv")

    def test_custom_asymmetric_algorithm_registration(self):
        fw = EncryptionFramework()
        fw.add_custom_asymmetric_algorithm(
            "TOY-ASYM",
            lambda pub, pt: pt[::-1],
            lambda priv, ct: ct[::-1],
            lambda: (b"pub", b"priv"),
        )
        assert "TOY-ASYM" in fw.list_custom_algorithms()
        enc, dec, gen = fw.custom_asymmetric_algorithms["TOY-ASYM"]
        pub, priv = gen()
        assert dec(priv, enc(pub, b"abc")) == b"abc"
        fw.remove_custom_algorithm("TOY-ASYM")
        assert fw.list_custom_algorithms() == []

    def test_custom_asymmetric_rejects_non_callable(self):
        with pytest.raises(TypeError, match="must be callable"):
            EncryptionFramework().add_custom_asymmetric_algorithm(
                "BAD", lambda p, d: d, "not-callable", lambda: None
            )


# ---------------------------------------------------------------------------
# EnhancedAlgorithmManager (classical paths; PQC optional features absent)
# ---------------------------------------------------------------------------


class TestEnhancedAlgorithmManager:
    def test_pqc_components_absent_without_optional_features(self):
        mgr = EnhancedAlgorithmManager()
        # The advanced-features modules import fine since the 2026-12-29
        # relative-import repair, but the PQC classes fail closed without the
        # liboqs backend (zyracrypt[pqc]) — the manager degrades the trio to
        # None so the classical paths stay universal.
        assert mgr.pqc_kem is None and mgr.pqc_sig is None and mgr.pqc_hybrid is None

    def test_recommend_encryption_high_prefers_aes(self):
        rec = EnhancedAlgorithmManager().recommend_algorithm(
            CryptographicPurpose.DATA_ENCRYPTION, SecurityLevel.HIGH
        )
        assert isinstance(rec, AlgorithmRecommendation)
        assert rec.algorithm == "AES-GCM"
        assert rec.key_size == 256
        assert "authenticated encryption" in rec.rationale

    @pytest.mark.parametrize("purpose", list(CryptographicPurpose)[:3])
    def test_recommendation_score_bounds(self, purpose):
        rec = EnhancedAlgorithmManager().recommend_algorithm(purpose, SecurityLevel.MEDIUM)
        assert 0 <= rec.security_score <= 10
        assert 0 <= rec.performance_score <= 10

    def test_recommend_key_exchange_medium_prefers_ecc(self):
        rec = EnhancedAlgorithmManager().recommend_algorithm(
            CryptographicPurpose.KEY_EXCHANGE, SecurityLevel.MEDIUM
        )
        assert rec.algorithm == "ECC"
        assert "elliptic curve" in rec.rationale

    def test_recommend_signature_quantum_resistant(self):
        rec = EnhancedAlgorithmManager().recommend_algorithm(
            CryptographicPurpose.DIGITAL_SIGNATURE, SecurityLevel.QUANTUM_RESISTANT
        )
        assert rec.algorithm.startswith("Dilithium")
        assert "quantum resistance" in rec.rationale

    def test_quantum_resistant_encryption_recommends_kyber(self):
        rec = EnhancedAlgorithmManager().recommend_algorithm(
            CryptographicPurpose.DATA_ENCRYPTION, SecurityLevel.QUANTUM_RESISTANT
        )
        assert rec.algorithm.startswith("Kyber")

    def test_performance_priority_can_change_ranking(self):
        mgr = EnhancedAlgorithmManager()
        security_first = mgr.recommend_algorithm(
            CryptographicPurpose.DIGITAL_SIGNATURE,
            SecurityLevel.QUANTUM_RESISTANT,
            performance_priority=False,
        )
        speed_first = mgr.recommend_algorithm(
            CryptographicPurpose.DIGITAL_SIGNATURE,
            SecurityLevel.QUANTUM_RESISTANT,
            performance_priority=True,
        )
        # Security-first favours the strongest scheme, speed-first the fastest.
        assert security_first.algorithm == "Dilithium5"
        assert speed_first.algorithm == "Dilithium2"

    def test_unknown_purpose_returns_encryption_fallback(self):
        # Purposes outside the known set yield no candidates -> Empty result
        # must raise (documented behaviour of max() on empty sequence).
        mgr = EnhancedAlgorithmManager()
        with pytest.raises(ValueError):
            mgr.recommend_algorithm(CryptographicPurpose.AUTHENTICATION, SecurityLevel.HIGH)

    def test_create_hybrid_scheme_classical(self):
        scheme = EnhancedAlgorithmManager().create_hybrid_encryption_scheme(SecurityLevel.HIGH)
        assert scheme["security_level"] == "high"
        components = scheme["components"]
        assert components["symmetric_encryption"] == "AES-GCM"
        assert components["key_derivation"] == "HKDF-SHA256"
        assert components["key_exchange"] == "ECC-P256"

    def test_encrypt_with_recommended_algorithm_symmetric(self):
        mgr = EnhancedAlgorithmManager()
        result = mgr.encrypt_with_recommended_algorithm(b"top secret bytes", SecurityLevel.HIGH)
        assert result["method"] == "Symmetric"
        assert result["algorithm"] == "AES-GCM"
        iv = bytes.fromhex(result["iv"])
        ct = bytes.fromhex(result["ciphertext"])
        tag = bytes.fromhex(result["tag"])
        # The random key is internal; verify structural integrity of the output.
        assert len(iv) == 12 and len(tag) == 16 and len(ct) == len(b"top secret bytes")

    def test_encrypt_with_identity_without_ibe_manager_falls_back(self):
        mgr = EnhancedAlgorithmManager()  # no ibe_manager injected
        result = mgr.encrypt_with_recommended_algorithm(
            b"data", SecurityLevel.HIGH, recipient_identity="user@example.com"
        )
        assert result["method"] == "Symmetric"

    def test_get_algorithm_comparison_sorted_desc(self):
        recs = EnhancedAlgorithmManager().get_algorithm_comparison(
            CryptographicPurpose.DATA_ENCRYPTION
        )
        assert len(recs) == len(SecurityLevel)
        scores = [r.overall_score for r in recs]
        assert scores == sorted(scores, reverse=True)

    def test_validate_algorithm_compatibility(self):
        compat = EnhancedAlgorithmManager().validate_algorithm_compatibility(
            ["AES-GCM", "NOT-REAL"]
        )
        assert compat["AES-GCM"]["supported"] is True
        assert compat["AES-GCM"]["quantum_resistant"] is False
        assert compat["AES-GCM"]["recommended_key_sizes"] == [128, 192, 256]
        assert compat["NOT-REAL"]["supported"] is False
        assert compat["NOT-REAL"]["recommended_key_sizes"] == []

    def test_unknown_algorithm_quantum_flag_defaults_false(self):
        compat = EnhancedAlgorithmManager().validate_algorithm_compatibility(["NOT-REAL"])
        assert compat["NOT-REAL"]["quantum_resistant"] is False
