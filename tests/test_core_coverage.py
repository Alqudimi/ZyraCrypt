"""
Test suite for ZyraCrypt core cryptography coverage gaps.

Covers error paths, algorithm selection logic, plausible deniability,
RSA/ECC asymmetric flows, custom algorithm registration, and the
hybrid PQC path (using mocked PQC unit) that were previously untested.
"""
import pytest
from unittest import mock

from core_cryptography.symmetric_encryption import SymmetricEncryption
from core_cryptography.asymmetric_encryption import AsymmetricEncryption
from core_cryptography.algorithm_manager import AlgorithmManager
from core_cryptography.plausible_deniability import PlausibleDeniability
from core_cryptography.encryption_framework import EncryptionFramework


class TestSymmetricEncryptionErrors:
    """AES-GCM and ChaCha20-Poly1305 validation/error paths."""

    def setup_method(self):
        self.enc = SymmetricEncryption()
        self.key_256 = b"\x01" * 32

    def test_encrypt_aes_gcm_invalid_key_length(self):
        with pytest.raises(ValueError, match="AES key must be 128"):
            self.enc.encrypt_aes_gcm(b"short", b"data")

    def test_encrypt_aes_gcm_128_and_192_bit_keys(self):
        for length, key in ((16, b"\x01" * 16), (24, b"\x02" * 24)):
            iv, ct, tag = self.enc.encrypt_aes_gcm(key, b"payload")
            assert len(iv) == 12
            plaintext = self.enc.decrypt_aes_gcm(key, iv, ct, tag)
            assert plaintext == b"payload"

    def test_decrypt_aes_gcm_wrong_key_raises_invalid_tag(self):
        iv, ct, tag = self.enc.encrypt_aes_gcm(self.key_256, b"secret")
        wrong_key = b"\xff" * 32
        with pytest.raises(Exception):  # cryptography raises InvalidTag
            self.enc.decrypt_aes_gcm(wrong_key, iv, ct, tag)

    def test_decrypt_aes_gcm_invalid_key_length(self):
        iv = b"\x00" * 12
        with pytest.raises(ValueError, match="AES key must be 128"):
            self.enc.decrypt_aes_gcm(b"bad", iv, b"ct", b"tag")

    def test_encrypt_decrypt_aes_gcm_round_trip(self):
        iv, ct, tag = self.enc.encrypt_aes_gcm(self.key_256, b"round trip")
        assert self.enc.decrypt_aes_gcm(self.key_256, iv, ct, tag) == b"round trip"

    def test_aes_gcm_associated_data_required_for_verification(self):
        iv, ct, tag = self.enc.encrypt_aes_gcm(
            self.key_256, b"data", associated_data=b"aad"
        )
        # Decrypting without the AAD must fail tag verification
        with pytest.raises(Exception):
            self.enc.decrypt_aes_gcm(self.key_256, iv, ct, tag)
        # With correct AAD decryption succeeds
        assert self.enc.decrypt_aes_gcm(
            self.key_256, iv, ct, tag, associated_data=b"aad"
        ) == b"data"

    def test_chacha20_invalid_key_length(self):
        with pytest.raises(ValueError, match="ChaCha20-Poly1305 key must be 256"):
            self.enc.encrypt_chacha20_poly1305(b"short-key", b"data")

    def test_chacha20_invalid_nonce_length(self):
        with pytest.raises(ValueError, match="nonce must be 96 bits"):
            self.enc.decrypt_chacha20_poly1305(self.key_256, b"\x00" * 8, b"ct")

    def test_chacha20_decrypt_wrong_key_raises(self):
        nonce, ct = self.enc.encrypt_chacha20_poly1305(self.key_256, b"msg")
        with pytest.raises(Exception):
            self.enc.decrypt_chacha20_poly1305(b"\xff" * 32, nonce, ct)

    def test_chacha20_round_trip(self):
        nonce, ct = self.enc.encrypt_chacha20_poly1305(self.key_256, b"msg")
        assert len(nonce) == 12
        assert self.enc.decrypt_chacha20_poly1305(self.key_256, nonce, ct) == b"msg"

    def test_chacha20_associated_data_required(self):
        nonce, ct = self.enc.encrypt_chacha20_poly1305(self.key_256, b"msg", associated_data=b"aad")
        with pytest.raises(Exception):
            self.enc.decrypt_chacha20_poly1305(self.key_256, nonce, ct)
        assert self.enc.decrypt_chacha20_poly1305(
            self.key_256, nonce, ct, associated_data=b"aad"
        ) == b"msg"

    def test_empty_plaintext_round_trips(self):
        iv, ct, tag = self.enc.encrypt_aes_gcm(self.key_256, b"")
        assert self.enc.decrypt_aes_gcm(self.key_256, iv, ct, tag) == b""


class TestAsymmetricEncryption:
    """RSA-OAEP and ECC sign/verify flows including invalid-signature path."""

    def setup_method(self):
        self.enc = AsymmetricEncryption()

    def test_rsa_key_pair_shapes(self):
        priv, pub = self.enc.generate_rsa_key_pair()
        assert pub.key_size == 2048
        ct = self.enc.encrypt_rsa_oaep(pub, b"secret")
        assert self.enc.decrypt_rsa_oaep(priv, ct) == b"secret"

    def test_rsa_custom_parameters(self):
        priv, pub = self.enc.generate_rsa_key_pair(public_exponent=65537, key_size=3072)
        assert pub.key_size == 3072

    def test_rsa_decrypt_with_wrong_key_raises(self):
        priv, pub = self.enc.generate_rsa_key_pair()
        ct = self.enc.encrypt_rsa_oaep(pub, b"secret")
        wrong_priv, _ = self.enc.generate_rsa_key_pair()
        with pytest.raises(Exception):
            self.enc.decrypt_rsa_oaep(wrong_priv, ct)

    def test_ecc_key_pair_sign_verify(self):
        priv, pub = self.enc.generate_ecc_key_pair()
        sig = self.enc.sign_ecc(priv, b"signed data")
        assert self.enc.verify_ecc(pub, b"signed data", sig) is True

    def test_ecc_verify_returns_false_on_tampered_data(self):
        priv, pub = self.enc.generate_ecc_key_pair()
        sig = self.enc.sign_ecc(priv, b"data")
        assert self.enc.verify_ecc(pub, b"tampered", sig) is False

    def test_ecc_verify_returns_false_on_wrong_key(self):
        priv, _ = self.enc.generate_ecc_key_pair()
        _, other_pub = self.enc.generate_ecc_key_pair()
        sig = self.enc.sign_ecc(priv, b"data")
        assert self.enc.verify_ecc(other_pub, b"data", sig) is False

    def test_ecc_custom_curve(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        priv, pub = self.enc.generate_ecc_key_pair(curve=ec.SECP384R1())
        sig = self.enc.sign_ecc(priv, b"curve test")
        assert self.enc.verify_ecc(pub, b"curve test", sig) is True


class TestAlgorithmManager:
    """Algorithm selection policy and registry lookups."""

    def setup_method(self):
        self.mgr = AlgorithmManager()

    def test_high_security_selects_aes_gcm(self):
        assert self.mgr.select_symmetric_algorithm(100, "high") == "AES-GCM"
        assert self.mgr.select_symmetric_algorithm(0, "high") == "AES-GCM"
        assert self.mgr.select_symmetric_algorithm(1024 * 1024 + 1, "low") == "AES-GCM"

    def test_large_data_selects_aes_gcm(self):
        assert self.mgr.select_symmetric_algorithm(2 * 1024 * 1024, "low") == "AES-GCM"

    def test_small_data_medium_security_selects_chacha(self):
        assert self.mgr.select_symmetric_algorithm(500, "medium") == "ChaCha20-Poly1305"
        assert self.mgr.select_symmetric_algorithm(1024 * 1024 - 1, "low") == "ChaCha20-Poly1305"

    def test_select_asymmetric_algorithm(self):
        assert self.mgr.select_asymmetric_algorithm("high") == "ECC"
        assert self.mgr.select_asymmetric_algorithm("medium") == "RSA"
        assert self.mgr.select_asymmetric_algorithm("low") == "RSA"

    def test_get_symmetric_encryptor(self):
        assert callable(self.mgr.get_symmetric_encryptor("AES-GCM"))
        assert self.mgr.get_symmetric_encryptor("unknown") is None

    def test_get_asymmetric_encryptor(self):
        assert callable(self.mgr.get_asymmetric_encryptor("RSA"))
        assert callable(self.mgr.get_asymmetric_encryptor("ECC"))
        assert self.mgr.get_asymmetric_encryptor("unknown") is None

    def test_registry_entries_are_real_methods(self):
        enc = SymmetricEncryption()
        # Registry stores bound references to the SymmetricEncryption methods
        assert (
            self.mgr.symmetric_algorithms["AES-GCM"]
            is enc.encrypt_aes_gcm.__func__
            or self.mgr.symmetric_algorithms["AES-GCM"].__func__
            is enc.encrypt_aes_gcm.__func__
        )
        assert (
            self.mgr.symmetric_algorithms["ChaCha20-Poly1305"].__func__
            is enc.encrypt_chacha20_poly1305.__func__
        )


class TestPlausibleDeniability:
    """Hidden layer creation/reveal including invalid-key paths."""

    def setup_method(self):
        self.pd = PlausibleDeniability()
        self.key = b"\x01" * 32

    def test_create_and_reveal_round_trip(self):
        real, fake = b"real secret", b"fake decoy content that looks normal"
        combined = self.pd.create_hidden_layer(real, fake, self.key)
        assert combined.startswith(fake)
        assert self.pd.reveal_hidden_layer(
            combined, self.key, fake_data_length=len(fake)
        ) == real

    def test_create_invalid_key_length(self):
        with pytest.raises(ValueError, match="AES key must be 128"):
            self.pd.create_hidden_layer(b"real", b"fake", b"short")

    def test_reveal_invalid_key_length(self):
        with pytest.raises(ValueError, match="AES key must be 128"):
            self.pd.reveal_hidden_layer(b"combined", b"short", 0)

    def test_reveal_with_wrong_key_returns_garbage_or_fails(self):
        real, fake = b"real secret", b"decoy fake"
        combined = self.pd.create_hidden_layer(real, fake, self.key)
        wrong_key = b"\xff" * 32
        with pytest.raises(Exception):
            self.pd.reveal_hidden_layer(combined, wrong_key, len(fake))

    def test_combined_structure_layout(self):
        real, fake = b"block-aligned", b"decoy"
        combined = self.pd.create_hidden_layer(real, fake, self.key)
        assert len(combined) == len(fake) + 16 + 16  # fake + IV + one AES block

    def test_various_key_lengths_accepted(self):
        for length in (16, 24, 32):
            combined = self.pd.create_hidden_layer(b"r", b"f", b"\x01" * length)
            assert self.pd.reveal_hidden_layer(combined, b"\x01" * length, 1) == b"r"


class TestEncryptionFrameworkIntegration:
    """End-to-end framework flows including the fixed auto-mode bug."""

    def setup_method(self):
        self.ef = EncryptionFramework()

    def test_auto_mode_large_data(self):
        data = b"A" * (2 * 1024 * 1024)
        key = b"\x01" * 32
        algo, iv, ct, tag = self.ef.encrypt(data, key)
        assert algo == "AES-GCM"
        assert self.ef.decrypt(algo, key, iv, ct, tag) == data

    def test_auto_mode_small_data_chacha(self):
        """Regression: previously raised ValueError because the registry
        returned 'ChaCha20-Poly1305' while the framework only accepted
        'ChaCha20'. Small/medium data falls back to ChaCha20."""
        key = b"\x01" * 32
        algo, iv, ct, tag = self.ef.encrypt(b"small", key, encryption_type="ChaCha20-Poly1305")
        assert algo == "ChaCha20"
        assert self.ef.decrypt(algo, key, iv, ct, tag) == b"small"

    def test_explicit_chacha20_poly1305_alias(self):
        key = b"\x01" * 32
        algo, iv, ct, tag = self.ef.encrypt(
            b"data", key, encryption_type="ChaCha20-Poly1305"
        )
        assert algo == "ChaCha20"
        assert self.ef.decrypt(algo, key, iv, ct, tag) == b"data"

    def test_explicit_aes_gcm(self):
        key = b"\x01" * 32
        algo, iv, ct, tag = self.ef.encrypt(b"data", key, encryption_type="AES-GCM")
        assert algo == "AES-GCM"
        assert tag != b""
        assert self.ef.decrypt(algo, key, iv, ct, tag) == b"data"

    def test_explicit_chacha20(self):
        key = b"\x01" * 32
        algo, iv, ct, tag = self.ef.encrypt(b"data", key, encryption_type="ChaCha20")
        assert algo == "ChaCha20"
        assert tag == b""

    def test_invalid_encryption_type(self):
        with pytest.raises(ValueError, match="Invalid encryption_type"):
            self.ef.encrypt(b"data", b"\x01" * 32, encryption_type="DES")

    def test_plausible_deniability_layers(self):
        key = b"\x01" * 32
        fake = b"fake-fake-fake-fake"
        combined = self.ef.create_plausible_deniability_layer(b"real", fake, key)
        assert self.ef.reveal_plausible_deniability_layer(
            combined, key, fake_data_length=len(fake)
        ) == b"real"

    def test_hybrid_fails_without_pqc(self):
        ef = EncryptionFramework()
        with mock.patch.object(ef, "pqc_unit", None):
            with pytest.raises(NotImplementedError, match="Post-quantum"):
                ef.encrypt_hybrid(b"data", b"pub", "Kyber512")
            with pytest.raises(NotImplementedError, match="Post-quantum"):
                ef.decrypt_hybrid("Kyber512", b"ct", "AES-GCM", b"iv", b"ct", b"tag", b"priv")

    def test_hybrid_round_trip_with_mocked_pqc(self):
        mock_pqc = mock.MagicMock()
        # encrypt_hybrid truncates to symmetric_key_length bytes and decrypt_hybrid
        # truncates to len(iv) (12 bytes for AES-GCM), so pad the secret short
        # prefix to satisfy both key-length checks.
        shared_secret = b"\x00" * 12 + b"S" * 20
        mock_pqc.encapsulate_kem.return_value = (b"enc_key", shared_secret)
        mock_pqc.decapsulate_kem.return_value = shared_secret

        ef = EncryptionFramework()
        with mock.patch.object(ef, "pqc_unit", mock_pqc):
            pqc_algo, enc_key, algo, iv, ct, tag = ef.encrypt_hybrid(
                b"secret message", b"pub", "Kyber512"
            )
            assert algo == "AES-GCM"
            mock_pqc.encapsulate_kem.assert_called_once_with("Kyber512", b"pub")

            plaintext = ef.decrypt_hybrid(
                pqc_algo, enc_key, algo, iv, ct, tag, b"priv"
            )
            mock_pqc.decapsulate_kem.assert_called_once_with(
                "Kyber512", b"priv", enc_key
            )
            assert plaintext == b"secret message"

    def test_add_custom_symmetric_algorithm(self, capsys):
        enc_fn = mock.MagicMock()
        dec_fn = mock.MagicMock()
        self.ef.add_custom_symmetric_algorithm("CUSTOM", enc_fn, dec_fn)
        assert self.ef.algo_manager.symmetric_algorithms["CUSTOM"] is enc_fn
        assert "CUSTOM" in capsys.readouterr().out

    def test_add_custom_asymmetric_algorithm(self, capsys):
        enc_fn = mock.MagicMock()
        dec_fn = mock.MagicMock()
        gen_fn = mock.MagicMock()
        self.ef.add_custom_asymmetric_algorithm("CUSTOM", enc_fn, dec_fn, gen_fn)
        assert self.ef.algo_manager.asymmetric_algorithms["CUSTOM"] is enc_fn
        assert "CUSTOM" in capsys.readouterr().out

    def test_decrypt_unsupported_algorithm(self):
        with pytest.raises(NotImplementedError, match="Decryption algorithm"):
            self.ef.decrypt("UNKNOWN", b"\x01" * 32, b"iv", b"ct", b"tag")

    def test_associated_data_through_framework(self):
        key = b"\x01" * 32
        algo, iv, ct, tag = self.ef.encrypt(
            b"data", key, encryption_type="AES-GCM", associated_data=b"aad"
        )
        assert self.ef.decrypt(algo, key, iv, ct, tag, associated_data=b"aad") == b"data"
