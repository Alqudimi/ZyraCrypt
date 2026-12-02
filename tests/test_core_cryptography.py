"""
Comprehensive test suite for `zyracrypt.core_cryptography`.

Targets the three modules named in docs/ROADMAP.md (Week 1, coverage item):

- ``algorithm_manager``       — algorithm selection + accessor registry
- ``crypto_suite_registry``   — versioned suites, envelope format, registry
- ``plausible_deniability``   — hidden-layer create/reveal (AES-CBC based)

Every public API is exercised on both the happy path and the failure path,
per the quality bar in AGENTS.md.
"""

import os
import struct

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from zyracrypt.core_cryptography.algorithm_manager import AlgorithmManager
from zyracrypt.core_cryptography.asymmetric_encryption import AsymmetricEncryption
from zyracrypt.core_cryptography.crypto_suite_registry import (
    CryptographicEnvelope,
    CryptoSuite,
    CryptoSuiteRegistry,
    CryptoVersion,
    EnvelopeHeader,
)
from zyracrypt.core_cryptography.plausible_deniability import PlausibleDeniability
from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

# ---------------------------------------------------------------------------
# AlgorithmManager
# ---------------------------------------------------------------------------


class TestAlgorithmManager:
    """Algorithm selection and encryptor lookup (success + failure paths)."""

    def test_high_security_prefers_aes_gcm(self):
        mgr = AlgorithmManager()
        assert mgr.select_symmetric_algorithm(10, "high") == "AES-GCM"

    def test_large_data_prefers_aes_gcm_even_at_low_security(self):
        # The size branch: >1 MiB forces AES-GCM regardless of security level.
        mgr = AlgorithmManager()
        assert mgr.select_symmetric_algorithm(1024 * 1024 + 1, "low") == "AES-GCM"

    @pytest.mark.parametrize("security_level", ["low", "medium"])
    def test_small_data_at_lower_security_uses_chacha(self, security_level):
        mgr = AlgorithmManager()
        # Boundary: exactly 1 MiB is NOT "large", so ChaCha20 is selected.
        assert mgr.select_symmetric_algorithm(1024 * 1024, security_level) == ("ChaCha20-Poly1305")

    def test_select_asymmetric_high_uses_ecc(self):
        assert AlgorithmManager().select_asymmetric_algorithm("high") == "ECC"

    @pytest.mark.parametrize("security_level", ["low", "medium"])
    def test_select_asymmetric_non_high_uses_rsa(self, security_level):
        assert AlgorithmManager().select_asymmetric_algorithm(security_level) == "RSA"

    def test_get_symmetric_encryptor_known_and_unknown(self):
        mgr = AlgorithmManager()
        assert callable(mgr.get_symmetric_encryptor("AES-GCM"))
        assert callable(mgr.get_symmetric_encryptor("ChaCha20-Poly1305"))
        # Failure path: an unknown name must return None, not raise.
        assert mgr.get_symmetric_encryptor("NOT-A-CIPHER") is None

    def test_get_asymmetric_encryptor_known_and_unknown(self):
        mgr = AlgorithmManager()
        assert callable(mgr.get_asymmetric_encryptor("RSA"))
        assert callable(mgr.get_asymmetric_encryptor("ECC"))
        assert mgr.get_asymmetric_encryptor("DSA") is None

    def test_selected_symmetric_encryptor_round_trip(self):
        # End-to-end: whatever the manager selects must actually decrypt back.
        mgr = AlgorithmManager()
        sym = SymmetricEncryption()
        for name in ("AES-GCM", "ChaCha20-Poly1305"):
            key = os.urandom(32)
            encryptor = mgr.get_symmetric_encryptor(name)
            if name == "AES-GCM":
                iv, ciphertext, tag = encryptor(key, b"manager payload")
                plaintext = sym.decrypt_aes_gcm(key, iv, ciphertext, tag)
            else:
                nonce, ciphertext = encryptor(key, b"manager payload")
                plaintext = sym.decrypt_chacha20_poly1305(key, nonce, ciphertext)
            assert plaintext == b"manager payload"

    def test_rsa_encryptor_round_trip(self):
        mgr = AlgorithmManager()
        asym = AsymmetricEncryption()
        private_key, public_key = asym.generate_rsa_key_pair()
        encryptor = mgr.get_asymmetric_encryptor("RSA")
        ciphertext = encryptor(public_key, b"rsa payload")
        assert asym.decrypt_rsa_oaep(private_key, ciphertext) == b"rsa payload"

    def test_ecc_signer_produces_verifiable_signature(self):
        mgr = AlgorithmManager()
        asym = AsymmetricEncryption()
        private_key, public_key = asym.generate_ecc_key_pair()
        signer = mgr.get_asymmetric_encryptor("ECC")
        signature = signer(private_key, b"ecc payload")
        assert asym.verify_ecc(public_key, b"ecc payload", signature) is True

    def test_ecc_signer_rejects_tampered_data(self):
        mgr = AlgorithmManager()
        asym = AsymmetricEncryption()
        private_key, public_key = asym.generate_ecc_key_pair(ec.SECP256R1())
        signature = mgr.get_asymmetric_encryptor("ECC")(private_key, b"original")
        assert asym.verify_ecc(public_key, b"tampered", signature) is False


# ---------------------------------------------------------------------------
# CryptoVersion
# ---------------------------------------------------------------------------


class TestCryptoVersion:
    """Protocol version enum (success + failure paths)."""

    def test_latest_is_v2_0(self):
        assert CryptoVersion.latest() is CryptoVersion.V2_0

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("1.0", CryptoVersion.V1_0),
            ("1.1", CryptoVersion.V1_1),
            ("2.0", CryptoVersion.V2_0),
        ],
    )
    def test_from_string_valid(self, value, expected):
        assert CryptoVersion.from_string(value) is expected

    @pytest.mark.parametrize("value", ["0.9", "2.5", "3.0", "", "v1.0", "1"])
    def test_from_string_invalid_raises(self, value):
        with pytest.raises(ValueError, match="Unsupported version"):
            CryptoVersion.from_string(value)


# ---------------------------------------------------------------------------
# CryptoSuite / EnvelopeHeader serialization
# ---------------------------------------------------------------------------


def _sample_suite():
    return CryptoSuite(
        suite_id="TEST_SUITE",
        version=CryptoVersion.V1_1,
        key_exchange="X25519",
        signature="Ed25519",
        symmetric="AES-256-GCM",
        kdf="HKDF-SHA256",
        hash_algo="SHA256",
        min_security_level=128,
    )


class TestCryptoSuite:
    """Suite dataclass serialization (success + failure paths)."""

    def test_to_dict_serializes_version_as_string(self):
        data = _sample_suite().to_dict()
        assert data["version"] == "1.1"
        assert data["suite_id"] == "TEST_SUITE"
        assert data["symmetric"] == "AES-256-GCM"

    def test_round_trip_preserves_all_fields(self):
        suite = _sample_suite()
        restored = CryptoSuite.from_dict(suite.to_dict())
        assert restored == suite

    def test_from_dict_invalid_version_raises(self):
        data = _sample_suite().to_dict()
        data["version"] = "9.9"
        with pytest.raises(ValueError, match="Unsupported version"):
            CryptoSuite.from_dict(data)


class TestEnvelopeHeader:
    """Header serialization, including hex-encoded nonce handling."""

    def test_round_trip_minimal_header(self):
        header = EnvelopeHeader(
            version=CryptoVersion.V1_0, suite_id="CLASSIC_HIGH", timestamp=123.456
        )
        restored = EnvelopeHeader.from_dict(header.to_dict())
        assert restored == header

    def test_round_trip_full_header_with_nonce(self):
        nonce = os.urandom(12)
        header = EnvelopeHeader(
            version=CryptoVersion.V2_0,
            suite_id="PQC_HYBRID_HIGH",
            timestamp=42.0,
            sender_kid="sender-1",
            recipient_kid="recipient-1",
            nonce=nonce,
            additional_data={"purpose": "test"},
        )
        data = header.to_dict()
        assert data["nonce"] == nonce.hex()  # nonce must be hex-encoded in dict form
        restored = EnvelopeHeader.from_dict(data)
        assert restored == header
        assert restored.nonce == nonce  # and restored as raw bytes

    def test_from_dict_invalid_version_raises(self):
        header = EnvelopeHeader(version=CryptoVersion.V1_0, suite_id="S", timestamp=0.0)
        data = header.to_dict()
        data["version"] = "7.7"
        with pytest.raises(ValueError, match="Unsupported version"):
            EnvelopeHeader.from_dict(data)


# ---------------------------------------------------------------------------
# CryptographicEnvelope binary format
# ---------------------------------------------------------------------------


def _envelope(payload=b"payload bytes", tag=b"\x01" * 16):
    header = EnvelopeHeader(
        version=CryptoVersion.V1_1,
        suite_id="ENHANCED_KDF",
        timestamp=1000.0,
        recipient_kid="kid-9",
    )
    return CryptographicEnvelope(header=header, payload=payload, authentication_tag=tag)


class TestCryptographicEnvelope:
    """Versioned binary container: [MAGIC][VERSION][HDR][PAYLOAD][TAG]."""

    def test_serialized_data_starts_with_magic_bytes(self):
        assert _envelope().serialize()[:4] == b"ALQD"

    def test_serialize_deserialize_round_trip(self):
        envelope = _envelope()
        restored = CryptographicEnvelope.deserialize(envelope.serialize())
        assert restored.payload == envelope.payload
        assert restored.authentication_tag == envelope.authentication_tag
        assert restored.header == envelope.header

    def test_round_trip_with_large_payload(self):
        payload = os.urandom(50_000)
        tag = os.urandom(16)
        envelope = _envelope(payload=payload, tag=tag)
        restored = CryptographicEnvelope.deserialize(envelope.serialize())
        assert restored.payload == payload
        assert restored.authentication_tag == tag

    def test_round_trip_empty_payload_and_tag(self):
        envelope = _envelope(payload=b"", tag=b"")
        restored = CryptographicEnvelope.deserialize(envelope.serialize())
        assert restored.payload == b""
        assert restored.authentication_tag == b""

    @pytest.mark.parametrize(
        "bad_data", [b"", b"AL", b"ALQD", b"ALQD\x00\x01", b"ALQD\x00\x01\x00\x00"]
    )
    def test_deserialize_rejects_overshort_input(self, bad_data):
        with pytest.raises(ValueError, match="too short"):
            CryptographicEnvelope.deserialize(bad_data)

    def test_deserialize_rejects_wrong_magic_bytes(self):
        raw = _envelope().serialize()
        with pytest.raises(ValueError, match="wrong magic"):
            CryptographicEnvelope.deserialize(b"XXXX" + raw[4:])

    def test_deserialize_rejects_unsupported_version(self):
        raw = bytearray(_envelope().serialize())
        raw[4:6] = struct.pack("!H", 25)  # encodes version "2.5" — unsupported
        with pytest.raises(ValueError, match="Unsupported version"):
            CryptographicEnvelope.deserialize(bytes(raw))

    def test_deserialize_rejects_corrupt_header_json(self):
        raw = bytearray(_envelope().serialize())
        # Overwrite part of the header JSON body with junk (keep lengths intact).
        header_start = 4 + 2 + 4
        raw[header_start : header_start + 8] = b"XXXXXXXX"
        with pytest.raises(ValueError):
            CryptographicEnvelope.deserialize(bytes(raw))


# ---------------------------------------------------------------------------
# CryptoSuiteRegistry
# ---------------------------------------------------------------------------


class TestCryptoSuiteRegistry:
    """Suite registry: lookup, listing, deprecation, selection, envelopes."""

    def test_default_suites_are_registered(self):
        reg = CryptoSuiteRegistry()
        expected = {
            "CLASSIC_HIGH",
            "CLASSIC_CHACHA",
            "PQC_HYBRID_MEDIUM",
            "PQC_HYBRID_HIGH",
            "PQC_PURE_HIGH",
            "ENHANCED_KDF",
        }
        ids = {s.suite_id for s in reg.list_suites(include_deprecated=True)}
        assert expected <= ids

    def test_get_suite_known_returns_configured_suite(self):
        suite = CryptoSuiteRegistry().get_suite("CLASSIC_HIGH")
        assert suite is not None
        assert suite.symmetric == "AES-256-GCM"
        assert suite.signature == "Ed25519"

    def test_get_suite_unknown_returns_none(self):
        assert CryptoSuiteRegistry().get_suite("DOES-NOT-EXIST") is None

    def test_register_and_retrieve_custom_suite(self):
        reg = CryptoSuiteRegistry()
        suite = _sample_suite()
        reg.register_suite(suite)
        assert reg.get_suite("TEST_SUITE") is suite

    def test_register_overwrites_existing_id(self):
        reg = CryptoSuiteRegistry()
        reg.register_suite(_sample_suite())
        replacement = _sample_suite()
        replacement.symmetric = "ChaCha20-Poly1305"
        reg.register_suite(replacement)
        assert reg.get_suite("TEST_SUITE") is replacement

    def test_deprecate_suite_hides_it_from_default_listing(self):
        reg = CryptoSuiteRegistry()
        reg.register_suite(_sample_suite())
        reg.deprecate_suite("TEST_SUITE")
        assert reg.get_suite("TEST_SUITE").deprecated is True
        ids = {s.suite_id for s in reg.list_suites()}
        assert "TEST_SUITE" not in ids
        ids_all = {s.suite_id for s in reg.list_suites(include_deprecated=True)}
        assert "TEST_SUITE" in ids_all

    def test_deprecate_unknown_suite_is_a_noop(self):
        # Failure path: unknown id is silently ignored, no exception.
        CryptoSuiteRegistry().deprecate_suite("GHOST-SUITE")

    def test_list_suites_sorted_by_security_level(self):
        reg = CryptoSuiteRegistry()
        levels = [s.min_security_level for s in reg.list_suites(include_deprecated=True)]
        assert levels == sorted(levels)

    def test_get_default_suite_meets_requested_level(self):
        suite = CryptoSuiteRegistry().get_default_suite(128)
        assert suite.min_security_level == 128
        assert not suite.deprecated

    def test_get_default_suite_picks_highest_available_level(self):
        suite = CryptoSuiteRegistry().get_default_suite(999)
        assert suite.min_security_level == 256

    def test_get_default_suite_no_suitable_match_raises(self):
        with pytest.raises(ValueError, match="No suitable suite"):
            CryptoSuiteRegistry().get_default_suite(64)

    def test_get_hybrid_pqc_suite_returns_hybrid_at_requested_level(self):
        suite = CryptoSuiteRegistry().get_hybrid_pqc_suite(192)
        assert "+" in suite.key_exchange  # hybrid = classical + PQC KEM
        assert "+" in suite.signature
        assert suite.min_security_level == 192

    def test_get_hybrid_pqc_suite_picks_highest_available_level(self):
        suite = CryptoSuiteRegistry().get_hybrid_pqc_suite(999)
        assert suite.min_security_level == 256
        assert suite.suite_id.startswith("PQC_HYBRID")  # pure-PQC suites excluded

    def test_get_hybrid_pqc_suite_no_match_raises(self):
        # Failure path: at 128 bits no hybrid suite qualifies (192 / 256 only).
        with pytest.raises(ValueError, match="No hybrid PQC suite"):
            CryptoSuiteRegistry().get_hybrid_pqc_suite(128)

    @pytest.mark.parametrize(
        "suite_id,version,expected",
        [
            ("CLASSIC_HIGH", CryptoVersion.V1_0, True),
            ("PQC_HYBRID_MEDIUM", CryptoVersion.V1_0, False),  # '+' KEM not in v1.0
            ("CLASSIC_HIGH", CryptoVersion.V1_1, True),  # v1.0 suite usable in v1.1
            ("ENHANCED_KDF", CryptoVersion.V1_1, True),
            ("PQC_HYBRID_MEDIUM", CryptoVersion.V1_1, False),  # v2.0 suite not in v1.1
            ("CLASSIC_HIGH", CryptoVersion.V2_0, True),
            ("PQC_HYBRID_MEDIUM", CryptoVersion.V2_0, True),
        ],
    )
    def test_is_compatible(self, suite_id, version, expected):
        assert CryptoSuiteRegistry().is_compatible(suite_id, version) is expected

    def test_is_compatible_unknown_suite_returns_false(self):
        assert CryptoSuiteRegistry().is_compatible("NOPE", CryptoVersion.V2_0) is False

    def test_create_envelope_round_trips_through_binary_format(self):
        reg = CryptoSuiteRegistry()
        envelope = reg.create_envelope(
            "CLASSIC_HIGH",
            b"secret payload",
            b"\x02" * 16,
            sender_kid="s1",
            recipient_kid="r1",
            additional_data={"channel": "test"},
        )
        assert envelope.header.suite_id == "CLASSIC_HIGH"
        assert envelope.header.version is CryptoVersion.V1_0
        assert envelope.header.sender_kid == "s1"
        assert envelope.header.additional_data == {"channel": "test"}
        restored = CryptographicEnvelope.deserialize(envelope.serialize())
        assert restored.payload == b"secret payload"
        assert restored.authentication_tag == b"\x02" * 16
        assert restored.header.suite_id == "CLASSIC_HIGH"

    def test_create_envelope_unknown_suite_raises(self):
        with pytest.raises(ValueError, match="Unknown suite"):
            CryptoSuiteRegistry().create_envelope("NOPE", b"x", b"t")


def test_module_level_registry_instance_is_usable():
    """The shared `registry` singleton must serve default suites too."""
    from zyracrypt.core_cryptography.crypto_suite_registry import registry

    assert registry.get_suite("CLASSIC_HIGH") is not None
    assert len(registry.list_suites()) >= 6


# ---------------------------------------------------------------------------
# PlausibleDeniability
# ---------------------------------------------------------------------------


class TestPlausibleDeniability:
    """Hidden-layer create/reveal: round-trips, randomness, failure paths."""

    @pytest.mark.parametrize("key_size", [16, 24, 32])
    def test_round_trip_recovers_real_data(self, key_size):
        pd = PlausibleDeniability()
        fake = b"innocent-looking cover data " * 4
        real = b"the actual secret payload"
        key = os.urandom(key_size)
        combined = pd.create_hidden_layer(real, fake, key)
        # The fake layer stays readable at the front; real data is appended.
        assert combined.startswith(fake)
        assert len(combined) > len(fake)
        assert pd.reveal_hidden_layer(combined, key, len(fake)) == real

    def test_round_trip_empty_real_data(self):
        pd = PlausibleDeniability()
        fake = b"cover"
        key = os.urandom(32)
        combined = pd.create_hidden_layer(b"", fake, key)
        assert pd.reveal_hidden_layer(combined, key, len(fake)) == b""

    def test_round_trip_large_payload(self):
        pd = PlausibleDeniability()
        fake = b"cover" * 100
        real = os.urandom(10_000)
        key = os.urandom(32)
        combined = pd.create_hidden_layer(real, fake, key)
        assert pd.reveal_hidden_layer(combined, key, len(fake)) == real

    def test_hidden_layer_is_randomized_per_call(self):
        # Fresh IV per message: identical inputs must never collide.
        pd = PlausibleDeniability()
        key = os.urandom(16)
        first = pd.create_hidden_layer(b"same secret", b"cover", key)
        second = pd.create_hidden_layer(b"same secret", b"cover", key)
        assert first != second

    @pytest.mark.parametrize("bad_key", [b"", b"short", b"x" * 15, b"x" * 33])
    def test_create_hidden_layer_rejects_bad_key_lengths(self, bad_key):
        with pytest.raises(ValueError, match="128, 192, or 256"):
            PlausibleDeniability().create_hidden_layer(b"real", b"fake", bad_key)

    @pytest.mark.parametrize("bad_key", [b"", b"x" * 15, b"x" * 33])
    def test_reveal_hidden_layer_rejects_bad_key_lengths(self, bad_key):
        with pytest.raises(ValueError, match="128, 192, or 256"):
            PlausibleDeniability().reveal_hidden_layer(b"A" * 32, bad_key, 0)

    def test_reveal_with_wrong_key_fails_cleanly(self):
        # Failure path: a wrong key yields garbage that fails PKCS7 unpadding.
        pd = PlausibleDeniability()
        fake = b"cover data"
        combined = pd.create_hidden_layer(b"secret", fake, os.urandom(16))
        with pytest.raises(ValueError):
            pd.reveal_hidden_layer(combined, os.urandom(16), len(fake))

    def test_reveal_with_truncated_input_fails_cleanly(self):
        # Failure path: no IV-sized block present in the carrier data.
        with pytest.raises(ValueError):
            PlausibleDeniability().reveal_hidden_layer(b"A" * 16, os.urandom(16), 16)
