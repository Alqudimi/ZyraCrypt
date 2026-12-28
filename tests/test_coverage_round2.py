"""Coverage round 2 (quality round 2026-12-10): gaps in core_cryptography and
small previously-untested modules discovered by the full-coverage report.

Covers:
- EncryptionFramework hybrid encrypt/decrypt (PQC placeholder unit) and the
  PQC-unavailable / PQC-init-failure branches
- EnhancedAlgorithmManager quantum-resistant, IBE, PQC-hybrid, ChaCha and
  comparison-fallback paths
- AlgorithmRegistry.list_algorithms_by_type, legacy ChaCha20 warning path and
  the migration "no suitable target" guard
- PlausibleDeniability type guards and the invalid-padding-with-valid-MAC path
- CryptoSuiteRegistry re-initialization guard
- SecureMessagingProtocol (import fix round trip), TamperResistantDataStructures,
  BlockchainCryptographyFunctions, CryptographicAuditLog and the data_protection
  package (previously 0% modules)
"""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import importlib
import json
import os
import sys
import types
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    AlgorithmRegistry,
    AlgorithmStatus,
    AlgorithmType,
    VersionedEncryption,
)
from zyracrypt.core_cryptography.crypto_suite_registry import CryptoSuiteRegistry
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.core_cryptography.enhanced_algorithm_manager import (
    CryptographicPurpose,
    EnhancedAlgorithmManager,
    SecurityLevel,
)
from zyracrypt.core_cryptography.plausible_deniability import (
    PlausibleDeniability,
    _derive_subkeys,
)
from zyracrypt.key_management.key_manager import KeyManager

# ---------------------------------------------------------------------------
# EncryptionFramework: hybrid paths and PQC availability branches
# ---------------------------------------------------------------------------


class TestEncryptionFrameworkHybrid:
    def test_hybrid_encrypt_decrypt_roundtrip(self):
        """Full hybrid round trip through the placeholder PQC unit (works
        without liboqs; both sides see the same dummy shared secret)."""
        ef = EncryptionFramework()
        pub, _priv = ef.pqc_unit.generate_kem_key_pair("Kyber512")
        result = ef.encrypt_hybrid(b"payload", pub, "Kyber512")
        # Result layout: (pqc_algorithm, encapsulated_key, algo_name, iv, ct, tag)
        pqc_algorithm, encapsulated_key, algo_name, iv, ct, tag = result
        assert pqc_algorithm == "Kyber512"
        assert algo_name == "AES-GCM"
        plaintext = ef.decrypt_hybrid(
            pqc_algorithm, encapsulated_key, algo_name, iv, ct, tag, b"dummy-priv"
        )
        assert plaintext == b"payload"

    def test_encrypt_hybrid_without_pqc_unit_raises(self, monkeypatch):
        import zyracrypt.core_cryptography.encryption_framework as ef_mod

        monkeypatch.setattr(ef_mod, "PQC_IMPORT_AVAILABLE", False)
        ef = ef_mod.EncryptionFramework()
        assert ef.pqc_unit is None
        with pytest.raises(NotImplementedError, match="Post-quantum"):
            ef.encrypt_hybrid(b"x", b"pub", "Kyber512")

    def test_decrypt_hybrid_without_pqc_unit_raises(self, monkeypatch):
        import zyracrypt.core_cryptography.encryption_framework as ef_mod

        monkeypatch.setattr(ef_mod, "PQC_IMPORT_AVAILABLE", False)
        ef = ef_mod.EncryptionFramework()
        with pytest.raises(NotImplementedError, match="Post-quantum"):
            ef.decrypt_hybrid("Kyber512", b"ct", "AES-GCM", b"iv", b"ct", b"tag", b"priv")

    def test_pqc_init_failure_warns_and_falls_back(self, monkeypatch):
        import zyracrypt.core_cryptography.encryption_framework as ef_mod

        class ExplodingPQC:
            def __init__(self):
                raise RuntimeError("liboqs exploded")

        monkeypatch.setattr(ef_mod, "PostQuantumCryptographyUnit", ExplodingPQC)
        with pytest.warns(UserWarning, match="PQC unit initialization failed"):
            ef = ef_mod.EncryptionFramework()
        assert ef.pqc_unit is None

    def test_pqc_import_failure_branch(self, monkeypatch):
        """Reloading the module with the PQC unit import blocked must flip
        PQC_IMPORT_AVAILABLE to False and leave pqc_unit None."""
        import zyracrypt.core_cryptography.encryption_framework as ef_mod

        pqc_mod_name = "zyracrypt.post_quantum_cryptography.post_quantum_cryptography_unit"
        with monkeypatch.context() as m:
            m.setitem(sys.modules, pqc_mod_name, None)  # forces ImportError
            reloaded = importlib.reload(ef_mod)
            try:
                assert reloaded.PQC_IMPORT_AVAILABLE is False
                ef = reloaded.EncryptionFramework()
                assert ef.pqc_unit is None
            finally:
                importlib.reload(ef_mod)  # restore original module state


# ---------------------------------------------------------------------------
# EnhancedAlgorithmManager: previously unreachable branches
# ---------------------------------------------------------------------------


class _StubIBEManager:
    def encrypt_to_identity(self, identity, data):
        return b"IBE-encrypted:" + data


class _FakeKEM:
    def __init__(self, algorithm=None):
        self.algorithm = algorithm

    def generate_keypair(self):
        return b"fake-public-key", b"fake-private-key"


class _FakeHybrid:
    def __init__(self, kem_algorithm=None):
        self.kem_algorithm = kem_algorithm

    def encrypt_hybrid(self, public_key, data):
        return b"fake-encapsulated", bytes(data) + b"-wrapped"


class TestEnhancedAlgorithmManagerBranches:
    def _manager(self):
        return EnhancedAlgorithmManager()

    def test_non_qr_penalty_under_quantum_level(self, monkeypatch):
        mgr = self._manager()
        monkeypatch.setattr(
            mgr,
            "_get_encryption_candidates",
            lambda lvl, size: [("AES-GCM", 256), ("Kyber512", 512)],
        )
        rec = mgr.recommend_algorithm(
            CryptographicPurpose.DATA_ENCRYPTION, SecurityLevel.QUANTUM_RESISTANT
        )
        # AES-GCM loses 5 security points for being non-quantum-resistant,
        # so the Kyber candidate must win.
        assert rec.algorithm == "Kyber512"

    def test_key_exchange_quantum_resistant_candidates(self):
        mgr = self._manager()
        rec = mgr.recommend_algorithm(
            CryptographicPurpose.KEY_EXCHANGE, SecurityLevel.QUANTUM_RESISTANT
        )
        assert rec.algorithm.startswith("Kyber")
        assert rec.key_size in (512, 768, 1024)

    def test_hybrid_scheme_quantum_components(self, monkeypatch):
        import zyracrypt.core_cryptography.enhanced_algorithm_manager as eam_mod

        monkeypatch.setattr(
            eam_mod, "select_pqc_algorithm", lambda level: ("Kyber768", "Dilithium3"), raising=False
        )
        mgr = self._manager()
        scheme = mgr.create_hybrid_encryption_scheme(SecurityLevel.QUANTUM_RESISTANT)
        assert scheme["components"]["key_encapsulation"] == "Kyber768"
        assert scheme["components"]["digital_signature"] == "Dilithium3"
        assert scheme["components"]["symmetric_encryption"] == "AES-GCM"

    def test_encrypt_with_ibe_identity(self):
        mgr = EnhancedAlgorithmManager(ibe_manager=_StubIBEManager())
        out = mgr.encrypt_with_recommended_algorithm(
            b"secret", SecurityLevel.MEDIUM, recipient_identity="bob@example.com"
        )
        assert out["method"] == "IBE"
        assert out["data"] == b"IBE-encrypted:secret"

    def test_encrypt_pqc_hybrid_path(self, monkeypatch):
        import zyracrypt.core_cryptography.enhanced_algorithm_manager as eam_mod

        # Since the 2026-12-29 repair the QR path constructs BOTH helpers
        # fresh with the recommended algorithm (key generation and
        # encapsulation must share the KEM), so both module globals need
        # faking — patching mgr.pqc_hybrid alone no longer intercepts it.
        monkeypatch.setattr(eam_mod, "PQCKeyEncapsulation", _FakeKEM)
        monkeypatch.setattr(eam_mod, "PQCHybridEncryption", _FakeHybrid)
        mgr = self._manager()
        out = mgr.encrypt_with_recommended_algorithm(b"data", SecurityLevel.QUANTUM_RESISTANT)
        assert out["method"] == "PQC_Hybrid"
        assert out["algorithm"].startswith("Kyber")
        assert out["encapsulated_key"] == b"fake-encapsulated".hex()
        assert out["public_key"] == b"fake-public-key".hex()

    def test_encrypt_chacha_path(self, monkeypatch):
        mgr = self._manager()
        monkeypatch.setattr(
            mgr, "_get_encryption_candidates", lambda lvl, size: [("ChaCha20-Poly1305", 256)]
        )
        out = mgr.encrypt_with_recommended_algorithm(b"data", SecurityLevel.MEDIUM)
        assert out["method"] == "Symmetric"
        assert out["algorithm"] == "ChaCha20-Poly1305"
        assert "nonce" in out and "ciphertext" in out

    def test_get_algorithm_comparison_survives_failures(self, monkeypatch, caplog):
        mgr = self._manager()

        def boom(security_level, data_size):
            raise RuntimeError("candidate lookup failed")

        monkeypatch.setattr(mgr, "_get_encryption_candidates", boom)
        recommendations = mgr.get_algorithm_comparison(CryptographicPurpose.DATA_ENCRYPTION)
        assert recommendations == []  # every level failed and was logged
        assert any("Could not get recommendation" in r.message for r in caplog.records)


# ---------------------------------------------------------------------------
# AlgorithmRegistry / VersionedEncryption leftovers
# ---------------------------------------------------------------------------


class TestAlgorithmRegistryExtras:
    def test_list_algorithms_by_type(self):
        registry = AlgorithmRegistry()
        sym = registry.list_algorithms_by_type(AlgorithmType.SYMMETRIC_ENCRYPTION)
        ids = {spec.algorithm_id for spec in sym}
        assert {"aes-256-gcm-v1", "chacha20-poly1305-v1", "aes-128-cbc-v1"} <= ids

    def test_chacha_legacy_plaintext_key_warns_and_roundtrips(self):
        v = VersionedEncryption(AlgorithmRegistry())
        with pytest.warns(UserWarning, match="No wrapping_key provided"):
            envelope = v.encrypt(b"chacha legacy", algorithm_id="chacha20-poly1305-v1")
        assert "key" in envelope and "wrapped_key" not in envelope
        assert v.decrypt(envelope) == b"chacha legacy"

    def test_chacha_wrapped_roundtrip(self):
        v = VersionedEncryption(AlgorithmRegistry())
        wk = os.urandom(32)
        envelope = v.encrypt(
            b"chacha wrapped", algorithm_id="chacha20-poly1305-v1", wrapping_key=wk
        )
        assert "wrapped_key" in envelope and "key" not in envelope
        assert v.decrypt(envelope, wrapping_key=wk) == b"chacha wrapped"

    def test_migration_without_any_target_raises(self):
        registry = AlgorithmRegistry()
        for spec in registry.algorithms.values():
            spec.status = AlgorithmStatus.DEPRECATED  # no APPROVED candidate left
        v = VersionedEncryption(registry)
        # Build a legacy (format 1.0) envelope by hand: no context, plaintext key.
        fresh = VersionedEncryption(AlgorithmRegistry())
        env = fresh.encrypt(b"to-migrate", algorithm_id="aes-256-gcm-v1")
        legacy = {
            "format_version": "1.0",
            "algorithm": "aes-256-gcm",
            "key": env["key"],
            "iv": env["iv"],
            "ciphertext": env["ciphertext"],
            "tag": env["tag"],
        }
        from zyracrypt.core_cryptography.algorithm_agility_versioning import (
            AlgorithmMigrationManager,
        )

        mgr = AlgorithmMigrationManager(registry)
        with pytest.raises(ValueError, match="No suitable target algorithm"):
            mgr.migrate_encrypted_data(legacy)


# ---------------------------------------------------------------------------
# PlausibleDeniability guards
# ---------------------------------------------------------------------------


class TestPlausibleDeniabilityGuards:
    def test_reveal_rejects_str_key(self):
        pd = PlausibleDeniability()
        with pytest.raises(TypeError, match="key must be bytes"):
            pd.reveal_hidden_layer(b"combined", "not-bytes", 16)

    def test_reveal_rejects_non_bytes_combined(self):
        pd = PlausibleDeniability()
        with pytest.raises(TypeError, match="combined_data must be bytes"):
            pd.reveal_hidden_layer("text", b"k" * 32, 16)

    def test_invalid_padding_with_valid_mac_rejected(self):
        """A MAC-valid payload whose CBC plaintext has invalid PKCS7 padding
        must raise the dedicated ValueError."""
        pd = PlausibleDeniability()
        key = os.urandom(32)
        enc_key, mac_key = _derive_subkeys(key)
        iv = os.urandom(16)
        raw_block = b"A" * 16  # decrypts to 0x41 padding -> invalid PKCS7
        encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(raw_block) + encryptor.finalize()
        mac = hmac_mod.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
        combined = b"f" * 16 + iv + ciphertext + mac
        with pytest.raises(ValueError, match="invalid padding"):
            pd.reveal_hidden_layer(combined, key, 16)

    def test_create_reveal_roundtrip_still_works(self):
        pd = PlausibleDeniability()
        key = os.urandom(32)
        combined = pd.create_hidden_layer(b"real", b"decoy-data-here", key)
        assert pd.reveal_hidden_layer(combined, key, len(b"decoy-data-here")) == b"real"


# ---------------------------------------------------------------------------
# CryptoSuiteRegistry
# ---------------------------------------------------------------------------


class TestCryptoSuiteRegistryGuard:
    def test_double_initialization_is_noop(self):
        registry = CryptoSuiteRegistry()
        before = dict(registry._suites)
        registry._initialize_default_suites()  # guard hits the early return
        assert registry._suites == before


# ---------------------------------------------------------------------------
# SecureMessagingProtocol (module was unimportable before the import fix)
# ---------------------------------------------------------------------------


class TestSecureMessagingProtocol:
    def _protocol(self):
        from zyracrypt.advanced_features.secure_messaging_protocol import SecureMessagingProtocol

        return SecureMessagingProtocol(KeyManager(), EncryptionFramework())

    def test_send_receive_roundtrip(self):
        proto = self._protocol()
        km = proto.key_manager
        alice_priv, _alice_pub = km.generate_ecdh_key_pair()
        bob_priv, bob_pub = km.generate_ecdh_key_pair()
        message = b"perfect forward secrecy message"
        ephemeral_pub_pem, iv, ciphertext, tag = proto.send_message(alice_priv, bob_pub, message)
        plaintext = proto.receive_message(bob_priv, ephemeral_pub_pem, iv, ciphertext, tag)
        assert plaintext == message

    def test_tampered_ciphertext_rejected(self):
        proto = self._protocol()
        km = proto.key_manager
        alice_priv, _ = km.generate_ecdh_key_pair()
        bob_priv, bob_pub = km.generate_ecdh_key_pair()
        ephemeral_pub_pem, iv, ciphertext, tag = proto.send_message(
            alice_priv, bob_pub, b"tamper me"
        )
        bad = bytes([ciphertext[0] ^ 0x01]) + ciphertext[1:]
        with pytest.raises(Exception):
            proto.receive_message(bob_priv, ephemeral_pub_pem, iv, bad, tag)

    def test_ephemeral_keys_are_fresh(self):
        proto = self._protocol()
        km = proto.key_manager
        a_priv, _ = km.generate_ecdh_key_pair()
        b_priv, b_pub = km.generate_ecdh_key_pair()
        e1, _, _, _ = proto.send_message(a_priv, b_pub, b"m1")
        e2, _, _, _ = proto.send_message(a_priv, b_pub, b"m2")
        assert e1 != e2  # new ephemeral key pair per message


# ---------------------------------------------------------------------------
# TamperResistantDataStructures
# ---------------------------------------------------------------------------


class TestTamperResistantDataStructures:
    def setup_method(self):
        from zyracrypt.advanced_features.tamper_resistant_data_structures import (
            TamperResistantDataStructures,
        )

        self.trds = TamperResistantDataStructures()

    def test_hash_chain_create_and_verify(self):
        blocks = [b"alpha", b"beta", b"gamma"]
        chain = self.trds.create_hash_chain(blocks)
        assert len(chain) == 3
        assert chain[0] == hashlib.sha256(b"" + b"alpha").digest()
        assert self.trds.verify_hash_chain(blocks, chain) is True

    def test_hash_chain_empty(self):
        assert self.trds.create_hash_chain([]) == []
        assert self.trds.verify_hash_chain([], []) is True

    def test_hash_chain_detects_tampering(self):
        blocks = [b"one", b"two"]
        chain = self.trds.create_hash_chain(blocks)
        assert self.trds.verify_hash_chain([b"one", b"TW0"], chain) is False
        assert self.trds.verify_hash_chain(blocks, chain[:-1]) is False

    def test_merkle_root_matches_expected(self):
        blocks = [b"a", b"b", b"c"]
        root = self.trds.get_merkle_root(blocks)
        l0 = [hashlib.sha256(b).digest() for b in blocks]
        l1 = [
            hashlib.sha256(l0[0] + l0[1]).digest(),
            hashlib.sha256(l0[2] + l0[2]).digest(),
        ]
        expected = hashlib.sha256(l1[0] + l1[1]).digest()
        assert root == expected

    def test_merkle_empty_and_single(self):
        assert self.trds.get_merkle_root([]) == b""
        assert self.trds.get_merkle_root([b"solo"]) == hashlib.sha256(b"solo").digest()

    def test_verify_merkle_proof(self):
        blocks = [b"d0", b"d1", b"d2", b"d3"]
        l0 = [hashlib.sha256(b).digest() for b in blocks]
        l1 = [
            hashlib.sha256(l0[0] + l0[1]).digest(),
            hashlib.sha256(l0[2] + l0[3]).digest(),
        ]
        root = hashlib.sha256(l1[0] + l1[1]).digest()
        proof = [(l0[1], "right"), (l1[1], "right")]
        assert self.trds.verify_merkle_proof(b"d0", root, proof) is True
        assert self.trds.verify_merkle_proof(b"d9", root, proof) is False
        assert self.trds.verify_merkle_proof(b"d0", root, [(l0[1], "sideways")]) is False


# ---------------------------------------------------------------------------
# BlockchainCryptographyFunctions
# ---------------------------------------------------------------------------


class TestBlockchainCryptographyFunctions:
    def setup_method(self):
        from zyracrypt.advanced_features.blockchain_cryptography_functions import (
            BlockchainCryptographyFunctions,
        )

        self.bcf = BlockchainCryptographyFunctions()

    def test_block_hash_is_sha256_of_concatenation(self):
        expected = hashlib.sha256(b"7123.5payloadprev99").hexdigest()
        assert self.bcf.calculate_block_hash(7, 123.5, "payload", "prev", 99) == expected

    def test_proof_of_work_produces_valid_proof(self):
        proof = self.bcf.proof_of_work(42)
        assert self.bcf.valid_proof(42, proof) is True

    def test_invalid_proof_rejected(self):
        assert self.bcf.valid_proof(1, 1) is False

    def test_transaction_hash_differs_by_amount(self):
        h1 = self.bcf.create_transaction_hash("alice", "bob", 1.0)
        h2 = self.bcf.create_transaction_hash("alice", "bob", 2.0)
        assert h1 != h2
        assert len(h1) == 64


# ---------------------------------------------------------------------------
# CryptographicAuditLog
# ---------------------------------------------------------------------------


class TestCryptographicAuditLog:
    def test_log_and_retrieve(self, tmp_path: Path):
        from zyracrypt.advanced_features.cryptographic_audit_log import CryptographicAuditLog

        log = CryptographicAuditLog(str(tmp_path / "audit.log"))
        log.log_event("encrypt", user_id="alice", details={"algo": "AES-GCM"})
        log.log_event("decrypt", user_id="bob")
        entries = log.get_logs()
        assert len(entries) == 2
        assert entries[0]["event_type"] == "encrypt"
        assert entries[0]["details"] == {"algo": "AES-GCM"}
        assert entries[1]["details"] == {}

    def test_get_logs_missing_file(self, tmp_path: Path):
        from zyracrypt.advanced_features.cryptographic_audit_log import CryptographicAuditLog

        log = CryptographicAuditLog(str(tmp_path / "absent.log"))
        assert log.get_logs() == []

    def test_malformed_lines_skipped(self, tmp_path: Path):
        from zyracrypt.advanced_features.cryptographic_audit_log import CryptographicAuditLog

        path = tmp_path / "audit.log"
        good = {"timestamp": "now", "event_type": "op", "user_id": "u", "details": {}}
        path.write_text("not-json\n" + json.dumps(good) + "\n{\n")
        log = CryptographicAuditLog(str(path))
        entries = log.get_logs()
        assert len(entries) == 1
        assert entries[0]["event_type"] == "op"


# ---------------------------------------------------------------------------
# data_protection package (all subunits)
# ---------------------------------------------------------------------------


class TestDataTypeManager:
    def setup_method(self):
        from zyracrypt.data_protection.data_type_manager import DataTypeManager

        self.dtm = DataTypeManager()

    def test_str_roundtrip(self):
        assert self.dtm.deserialize(self.dtm.serialize("héllo"), "str") == "héllo"

    def test_bytes_roundtrip(self):
        raw = b"\x00\x01\xfe"
        assert self.dtm.deserialize(self.dtm.serialize(raw), "bytes") == raw

    def test_dict_roundtrip(self):
        d = {"k": [1, 2, {"nested": True}]}
        assert self.dtm.deserialize(self.dtm.serialize(d), "dict") == d

    def test_xml_roundtrip(self):
        elem = ET.Element("root", {"id": "7"})
        elem.text = "value"
        out = self.dtm.deserialize(self.dtm.serialize(elem), "xml")
        assert out.tag == "root" and out.text == "value"

    def test_unsupported_serialize_type(self):
        with pytest.raises(TypeError, match="Unsupported data type"):
            self.dtm.get_type_name(3.14)
        with pytest.raises(TypeError, match="Unsupported data type for serialization"):
            self.dtm.serialize(3.14)

    def test_unsupported_deserialize_type(self):
        with pytest.raises(ValueError, match="Unsupported original_type"):
            self.dtm.deserialize(b"x", "yaml")

    def test_detect_data_type(self):
        assert self.dtm.detect_data_type(b'{"a": 1}') == "JSON"
        assert self.dtm.detect_data_type(b"<a><b/></a>") == "XML"
        assert self.dtm.detect_data_type(b"plain text message") == "TEXT"
        assert self.dtm.detect_data_type(b"\x00\xff\x10binary") == "BINARY"


class TestCompressionAndObfuscation:
    def test_compression_roundtrip(self):
        from zyracrypt.data_protection.compression_unit import CompressionUnit

        unit = CompressionUnit()
        payload = b"repeated" * 100
        assert unit.decompress_data(unit.compress_data(payload)) == payload

    def test_obfuscation_roundtrip_and_empty_key(self):
        from zyracrypt.data_protection.data_obfuscation_unit import DataObfuscationUnit

        unit = DataObfuscationUnit()
        data = b"visible data"
        obf = unit.obfuscate_data(data, b"k1")
        assert obf != data
        assert unit.deobfuscate_data(obf, b"k1") == data
        with pytest.raises(ValueError, match="XOR key cannot be empty"):
            unit.obfuscate_data(data, b"")

    def test_default_key_used_when_omitted(self):
        from zyracrypt.data_protection.data_obfuscation_unit import DataObfuscationUnit

        unit = DataObfuscationUnit()
        data = b"same"
        assert unit.deobfuscate_data(unit.obfuscate_data(data)) == data


class TestDataProtectionManager:
    def setup_method(self):
        from zyracrypt.data_protection.data_protection_manager import DataProtectionManager

        self.dpm = DataProtectionManager()

    @pytest.mark.parametrize("data", ["text payload", b"\x01\x02raw", {"dict": True, "n": 5}])
    def test_prepare_restore_roundtrip(self, data):
        processed, original_type = self.dpm.prepare_data_for_encryption(data)
        assert self.dpm.restore_data_after_decryption(processed, original_type) == data

    def test_roundtrip_with_obfuscation_key(self):
        key = os.urandom(16)
        data = {"secret": "value", "items": [1, 2, 3]}
        processed, original_type = self.dpm.prepare_data_for_encryption(data, obfuscation_key=key)
        plain, _ = self.dpm.prepare_data_for_encryption(data)
        assert processed != plain  # obfuscation actually transforms the payload
        restored = self.dpm.restore_data_after_decryption(
            processed, original_type, obfuscation_key=key
        )
        assert restored == data

    def test_zeroize_and_secure_bytes(self):
        blob = self.dpm.make_data_secure(b"top secret")
        self.dpm.zeroize_sensitive_data(blob)
        assert all(b == 0 for b in blob)
        assert self.dpm.unsecure_data(bytearray(b"abc")) == b"abc"

    def test_zeroize_empty(self):
        blob = bytearray()
        self.dpm.zeroize_sensitive_data(blob)
        assert blob == bytearray()


# ---------------------------------------------------------------------------
# EnhancedAlgorithmManager: the optional advanced-features import block
# ---------------------------------------------------------------------------

_MISSING = object()


class _DummyKEM:
    """Stand-in for PQCKeyEncapsulation (constructor only)."""

    def __init__(self, algorithm=None):
        self.algorithm = algorithm


class _DummySig:
    """Stand-in for PQCDigitalSignature."""


class _DummyHybrid:
    """Stand-in for PQCHybridEncryption."""


class TestEnhancedAlgorithmManagerOptionalImports:
    """The module-level import block now resolves relative to the package, so
    ``ADVANCED_FEATURES_AVAILABLE`` is True in every environment. This test
    injects dummy modules at the in-package import targets
    (``zyracrypt.advanced_features.*`` / ``zyracrypt.key_management.*``) and
    reloads the module, which exercises the full wiring deterministically —
    including a liboqs-present PQC construction (the dummy classes do not
    raise ImportError like the real ones do without liboqs) — and finally
    restores the real module state. Runs last in this file because reload
    re-creates the module's class objects (the file's own earlier imports
    keep the originals).
    """

    def test_advanced_features_wired_when_importable(self):
        eam = importlib.import_module(
            "zyracrypt.core_cryptography.enhanced_algorithm_manager"
        )

        ibe_mod = types.ModuleType("zyracrypt.advanced_features.ibe_cryptography")
        ibe_mod.IBEKeyManager = type("IBEKeyManager", (), {})
        pqc_mod = types.ModuleType("zyracrypt.advanced_features.pqc_cryptography")
        pqc_mod.PQCKeyEncapsulation = _DummyKEM
        pqc_mod.PQCDigitalSignature = _DummySig
        pqc_mod.PQCHybridEncryption = _DummyHybrid
        pqc_mod.select_pqc_algorithm = lambda level: ("Kyber768", "Dilithium3")
        ekm_mod = types.ModuleType("zyracrypt.key_management.enhanced_key_manager")
        ekm_mod.EnhancedKeyManager = type("EnhancedKeyManager", (), {})

        injected = {
            "zyracrypt.advanced_features.ibe_cryptography": ibe_mod,
            "zyracrypt.advanced_features.pqc_cryptography": pqc_mod,
            "zyracrypt.key_management.enhanced_key_manager": ekm_mod,
        }
        saved = {name: sys.modules.get(name, _MISSING) for name in injected}
        # importlib.reload() re-executes the module in the SAME __dict__, so
        # reloading here rebinds every module-level name (new Enum and class
        # identities) while previously-bound methods keep looking them up in
        # this dict. A plain reload-back would leave those fresh identities
        # behind and silently break recommendation tests in files ordered
        # after this one (cross-file pollution). Snapshot the globals and
        # restore them wholesale instead.
        saved_globals = dict(eam.__dict__)
        sys.modules.update(injected)
        try:
            reloaded = importlib.reload(eam)
            assert reloaded.ADVANCED_FEATURES_AVAILABLE is True
            mgr = reloaded.EnhancedAlgorithmManager()
            assert isinstance(mgr.pqc_kem, _DummyKEM)
            assert isinstance(mgr.pqc_sig, _DummySig)
            assert isinstance(mgr.pqc_hybrid, _DummyHybrid)
            scheme = mgr.create_hybrid_encryption_scheme(
                reloaded.SecurityLevel.QUANTUM_RESISTANT
            )
            assert scheme["components"]["key_encapsulation"] == "Kyber768"
            assert scheme["components"]["digital_signature"] == "Dilithium3"
        finally:
            for name, original in saved.items():
                if original is _MISSING:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = original
            # Restore the real module state: original class identities, real
            # imported units, and the live no-liboqs degradation (PQC trio
            # None, ADVANCED_FEATURES_AVAILABLE True).
            eam.__dict__.clear()
            eam.__dict__.update(saved_globals)
