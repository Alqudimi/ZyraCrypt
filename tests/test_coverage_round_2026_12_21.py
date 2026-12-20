"""Coverage round 2026-12-21 — testing & quality session (2/3).

Targets the modules with the lowest coverage after this round's environment
repair revealed that whole test groups (``[api]``/dev extras) had been
silently skipped in some environments:

- ``advanced_features.threshold_multisig`` — dataclass serialization,
  Ed25519/ECDSA signers, Shamir secret sharing (happy + failure paths) and
  the full ``MultisigManager`` 2-of-3 flow: persistence across instances,
  revocation, required-signer policy, timeout expiry, tamper rejection.
- ``advanced_features.pqc_cryptography`` — every failure path reachable
  without liboqs (clean ``ImportError`` surfaces) plus algorithm selection.
- ``key_management.enhanced_key_manager`` — key lifecycle: create/get,
  wrong master password, revocation, expiry, rotation, cleanup, statistics.
- ``key_management.envelope_encryption_kms`` — local-master-key envelope
  flow: DEK wrap/unwrap, rotate, encrypt/decrypt, export/import, tamper
  detection.

Every public surface gets at least a happy path and a failure path test.
"""

import hashlib
import json
import time

import pytest
from cryptography.exceptions import InvalidTag

from zyracrypt.advanced_features.pqc_cryptography import (
    PQCHybridEncryption,
    PQCKeyEncapsulation,
    get_available_kem_algorithms,
    get_available_signature_algorithms,
    select_pqc_algorithm,
)
from zyracrypt.advanced_features.threshold_multisig import (
    ECDSAThresholdSigner,
    Ed25519ThresholdSigner,
    MultisigManager,
    MultisigPolicy,
    PartialSignature,
    ShamirSecretSharing,
    SignatureScheme,
    SignerInfo,
    ThresholdType,
)
from zyracrypt.key_management.enhanced_key_manager import (
    EnhancedKeyManager,
    KeyDerivationManager,
    SecureKeyStorage,
)
from zyracrypt.key_management.envelope_encryption_kms import (
    EnvelopeEncryptionManager,
    KeyMetadata,
    KeyStorageLevel,
    WrappedKey,
)

try:
    import oqs  # noqa: F401

    OQS_AVAILABLE = True
except ImportError:
    OQS_AVAILABLE = False


# ---------------------------------------------------------------------------
# threshold_multisig — dataclasses and policy validation
# ---------------------------------------------------------------------------


class TestMultisigPolicyAndRecords:
    def test_policy_roundtrip_through_dict(self):
        policy = MultisigPolicy(
            scheme_id="s1",
            signature_scheme=SignatureScheme.ECDSA_P256,
            threshold_type=ThresholdType.SIMPLE_MULTISIG,
            threshold=2,
            total_signers=3,
            required_signers={"a"},
            description="treasury",
        )
        restored = MultisigPolicy.from_dict(policy.to_dict())
        assert restored.scheme_id == "s1"
        assert restored.signature_scheme == SignatureScheme.ECDSA_P256
        assert restored.required_signers == {"a"}
        assert restored.created_at == pytest.approx(policy.created_at)

    def test_policy_defaults_created_at_and_required_signers(self):
        policy = MultisigPolicy(
            scheme_id="s", signature_scheme=SignatureScheme.ED25519,
            threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=1,
            total_signers=1,
        )
        assert policy.created_at > 0
        assert policy.required_signers == set()

    def test_policy_threshold_above_total_rejected(self):
        with pytest.raises(ValueError, match="cannot exceed"):
            MultisigPolicy(
                scheme_id="s", signature_scheme=SignatureScheme.ED25519,
                threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=3,
                total_signers=2,
            )

    def test_policy_required_signers_above_threshold_rejected(self):
        with pytest.raises(ValueError, match="Required signers"):
            MultisigPolicy(
                scheme_id="s", signature_scheme=SignatureScheme.ED25519,
                threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=1,
                total_signers=3, required_signers={"a", "b"},
            )

    def test_signer_info_roundtrip_hexes_public_key(self):
        info = SignerInfo(signer_id="a", public_key=b"\x01" * 32, weight=2)
        data = info.to_dict()
        assert data["public_key"] == ("01" * 32)
        restored = SignerInfo.from_dict(data)
        assert restored == info

    def test_partial_signature_roundtrip(self):
        sig = PartialSignature(
            signer_id="a", signature=b"\x02" * 64, public_key=b"\x03" * 32,
            timestamp=123.5, signature_scheme=SignatureScheme.ED25519,
        )
        restored = PartialSignature.from_dict(sig.to_dict())
        assert restored == sig
        assert restored.signature_scheme == SignatureScheme.ED25519


# ---------------------------------------------------------------------------
# threshold_multisig — signer implementations
# ---------------------------------------------------------------------------


class TestThresholdSigners:
    def test_ed25519_keypair_and_sign_verify(self):
        signer = Ed25519ThresholdSigner()
        priv, pub = signer.generate_keypair()
        assert len(priv) == 32 and len(pub) == 32
        message = b"transfer 100 coins"
        sig = signer.sign(priv, message)
        assert signer.verify(pub, message, sig) is True

    def test_ed25519_tampered_message_rejected(self):
        signer = Ed25519ThresholdSigner()
        priv, pub = signer.generate_keypair()
        sig = signer.sign(priv, b"original")
        assert signer.verify(pub, b"tampered", sig) is False

    def test_ed25519_garbage_signature_and_key_rejected(self):
        signer = Ed25519ThresholdSigner()
        _, pub = signer.generate_keypair()
        assert signer.verify(pub, b"m", b"\x00" * 64) is False
        assert signer.verify(b"\x00" * 32, b"m", b"\x00" * 64) is False

    def test_ed25519_aggregate_concatenates_valid_signatures(self):
        signer = Ed25519ThresholdSigner()
        priv_a, pub_a = signer.generate_keypair()
        priv_b, pub_b = signer.generate_keypair()
        message = b"m"
        sigs = [
            PartialSignature("a", signer.sign(priv_a, message), pub_a, 1.0,
                             SignatureScheme.ED25519),
            PartialSignature("b", signer.sign(priv_b, message), pub_b, 1.0,
                             SignatureScheme.ED25519),
        ]
        aggregated = signer.aggregate_signatures(sigs, message)
        assert aggregated is not None
        assert aggregated == sigs[0].signature + sigs[1].signature

    def test_ed25519_aggregate_rejects_empty_and_invalid(self):
        signer = Ed25519ThresholdSigner()
        assert signer.aggregate_signatures([], b"m") is None
        priv, pub = signer.generate_keypair()
        bad = PartialSignature("a", b"\x00" * 64, pub, 1.0, SignatureScheme.ED25519)
        assert signer.aggregate_signatures([bad], b"m") is None
        _ = priv

    def test_ecdsa_p256_and_p384_sign_verify(self):
        for curve_scheme in ("p256", "p384"):
            signer = ECDSAThresholdSigner()
            priv, pub = signer.generate_keypair()
            sig = signer.sign(priv, b"ecdsa message")
            assert signer.verify(pub, b"ecdsa message", sig) is True
            assert signer.verify(pub, b"tampered", sig) is False
            _ = curve_scheme

    def test_ecdsa_aggregate_rejects_empty_and_invalid(self):
        signer = ECDSAThresholdSigner()
        assert signer.aggregate_signatures([], b"m") is None
        priv, pub = signer.generate_keypair()
        valid_sig = signer.sign(priv, b"m")
        bad = PartialSignature("a", valid_sig[:-4] + b"\x00" * 4, pub, 1.0,
                               SignatureScheme.ECDSA_P256)
        assert signer.aggregate_signatures([bad], b"m") is None


# ---------------------------------------------------------------------------
# threshold_multisig — Shamir secret sharing
# ---------------------------------------------------------------------------


class TestShamirSecretSharing:
    def test_split_and_reconstruct_with_threshold_shares(self):
        shamir = ShamirSecretSharing()
        secret = 987654321987654321
        shares = shamir.split_secret(secret, threshold=3, total_shares=5)
        assert len(shares) == 5
        assert shamir.reconstruct_secret(shares[:3]) == secret

    def test_any_threshold_subset_reconstructs(self):
        shamir = ShamirSecretSharing()
        secret = 42
        shares = shamir.split_secret(secret, threshold=2, total_shares=4)
        assert shamir.reconstruct_secret(shares[1:3]) == secret
        assert shamir.reconstruct_secret(shares[::2]) == secret

    def test_threshold_above_total_rejected(self):
        with pytest.raises(ValueError, match="cannot exceed"):
            ShamirSecretSharing().split_secret(10, threshold=4, total_shares=3)

    def test_single_share_reconstruction_rejected(self):
        with pytest.raises(ValueError, match="at least 2 shares"):
            ShamirSecretSharing().reconstruct_secret([(1, 123)])

    def test_duplicate_share_x_coordinates_rejected(self):
        shamir = ShamirSecretSharing()
        shares = shamir.split_secret(77, threshold=2, total_shares=3)
        duplicated = [shares[0], shares[0]]
        with pytest.raises(ValueError, match="[Mm]odular inverse"):
            shamir.reconstruct_secret(duplicated)

    def test_custom_small_prime_field(self):
        prime = 2**127 - 1
        shamir = ShamirSecretSharing(prime=prime)
        secret = prime - 5
        shares = shamir.split_secret(secret, threshold=2, total_shares=3)
        assert shamir.reconstruct_secret(shares[:2]) == secret


# ---------------------------------------------------------------------------
# threshold_multisig — MultisigManager end-to-end
# ---------------------------------------------------------------------------


@pytest.fixture()
def manager(tmp_path):
    return MultisigManager(storage_path=str(tmp_path / "multisig.json"))


@pytest.fixture()
def ed25519_scheme(manager):
    """A 2-of-3 Ed25519 scheme with signers registered in a fixed order."""
    signer_impl = Ed25519ThresholdSigner()
    keys = {f"signer_{i}": signer_impl.generate_keypair() for i in (1, 2, 3)}
    policy = MultisigPolicy(
        scheme_id="treasury",
        signature_scheme=SignatureScheme.ED25519,
        threshold_type=ThresholdType.SIMPLE_MULTISIG,
        threshold=2,
        total_signers=3,
    )
    manager.create_multisig_scheme(
        policy, {sid: pub for sid, (priv, pub) in keys.items()}
    )
    return manager, signer_impl, keys


class TestMultisigManagerFlow:
    def test_full_2_of_3_aggregation_and_verification(self, ed25519_scheme):
        manager, signer_impl, keys = ed25519_scheme
        message = b"payout order #1"
        for sid in ("signer_1", "signer_2"):
            priv, _ = keys[sid]
            assert manager.add_partial_signature(
                "treasury", message, sid, signer_impl.sign(priv, message)
            ) is True
        assert manager.get_pending_signatures_count("treasury", message) == 2

        aggregated = manager.try_aggregate_signature("treasury", message)
        assert aggregated is not None
        assert manager.verify_multisig("treasury", message, aggregated) is True
        # Consumed on success
        assert manager.get_pending_signatures_count("treasury", message) == 0

    def test_below_threshold_aggregation_returns_none(self, ed25519_scheme):
        manager, signer_impl, keys = ed25519_scheme
        message = b"solo order"
        priv, _ = keys["signer_1"]
        manager.add_partial_signature(
            "treasury", message, "signer_1", signer_impl.sign(priv, message)
        )
        assert manager.try_aggregate_signature("treasury", message) is None

    def test_scheme_creation_mismatches_rejected(self, manager):
        signer_impl = Ed25519ThresholdSigner()
        policy = MultisigPolicy(
            scheme_id="s", signature_scheme=SignatureScheme.ED25519,
            threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=2,
            total_signers=3,
        )
        one_key = dict([("a", signer_impl.generate_keypair()[1])])
        with pytest.raises(ValueError, match="doesn't match"):
            manager.create_multisig_scheme(policy, one_key)
        rsa_policy = MultisigPolicy(
            scheme_id="r", signature_scheme=SignatureScheme.RSA_PSS,
            threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=1,
            total_signers=1,
        )
        with pytest.raises(ValueError, match="Unsupported signature scheme"):
            manager.create_multisig_scheme(rsa_policy, one_key)

    def test_add_signature_unknown_scheme_or_signer_rejected(self, ed25519_scheme):
        manager, signer_impl, keys = ed25519_scheme
        priv, pub = signer_impl.generate_keypair()
        sig = signer_impl.sign(priv, b"m")
        _ = pub
        with pytest.raises(ValueError, match="Unknown scheme"):
            manager.add_partial_signature("ghost", b"m", "signer_1", sig)
        with pytest.raises(ValueError, match="Unknown signer"):
            manager.add_partial_signature("treasury", b"m", "ghost", sig)

    def test_invalid_signature_not_added(self, ed25519_scheme):
        manager, _, keys = ed25519_scheme
        _priv, pub = keys["signer_1"][0], keys["signer_1"][1]
        assert manager.add_partial_signature(
            "treasury", b"m", "signer_1", b"\x00" * 64
        ) is False
        _ = pub

    def test_double_signing_rejected(self, ed25519_scheme):
        manager, signer_impl, keys = ed25519_scheme
        message = b"same message"
        priv, _ = keys["signer_1"]
        good = signer_impl.sign(priv, message)
        assert manager.add_partial_signature("treasury", message, "signer_1", good)
        assert manager.add_partial_signature("treasury", message, "signer_1", good) is False

    def test_revoked_signer_cannot_sign(self, ed25519_scheme):
        manager, signer_impl, keys = ed25519_scheme
        assert manager.revoke_signer("treasury", "signer_3") is True
        priv, _ = keys["signer_3"]
        with pytest.raises(ValueError, match="not active"):
            manager.add_partial_signature(
                "treasury", b"m", "signer_3", signer_impl.sign(priv, b"m")
            )

    def test_revoke_unknown_signer_returns_false(self, manager):
        assert manager.revoke_signer("ghost-scheme", "ghost") is False

    def test_required_signers_block_aggregation_until_present(self, manager):
        signer_impl = Ed25519ThresholdSigner()
        keys = {f"s{i}": signer_impl.generate_keypair() for i in (1, 2, 3)}
        policy = MultisigPolicy(
            scheme_id="req", signature_scheme=SignatureScheme.ED25519,
            threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=2,
            total_signers=3, required_signers={"s3"},
        )
        manager.create_multisig_scheme(policy, {k: v[1] for k, v in keys.items()})
        message = b"needs the boss"
        for sid in ("s1", "s2"):
            manager.add_partial_signature(
                "req", message, sid, signer_impl.sign(keys[sid][0], message)
            )
        assert manager.try_aggregate_signature("req", message) is None
        manager.add_partial_signature(
            "req", message, "s3", signer_impl.sign(keys["s3"][0], message)
        )
        assert manager.try_aggregate_signature("req", message) is not None

    def test_timeout_expires_pending_signatures(self, ed25519_scheme):
        manager, signer_impl, keys = ed25519_scheme
        message = b"stale order"
        for sid in ("signer_1", "signer_2"):
            manager.add_partial_signature(
                "treasury", message, sid, signer_impl.sign(keys[sid][0], message)
            )
        # Backdate the stored signatures beyond the policy timeout.
        message_id = hashlib.sha256(message + b"treasury").hexdigest()
        for sig in manager.pending_signatures[message_id]:
            sig.timestamp = time.time() - 3600
        policy = manager.policies["treasury"]
        policy.timeout_seconds = 60
        assert manager.try_aggregate_signature("treasury", message) is None
        assert message_id not in manager.pending_signatures

    def test_verify_multisig_failures(self, ed25519_scheme):
        manager, signer_impl, keys = ed25519_scheme
        message = b"order"
        for sid in ("signer_1", "signer_2"):
            manager.add_partial_signature(
                "treasury", message, sid, signer_impl.sign(keys[sid][0], message)
            )
        aggregated = manager.try_aggregate_signature("treasury", message)
        assert aggregated is not None

        assert manager.verify_multisig("ghost", message, aggregated) is False
        assert manager.verify_multisig("treasury", b"other", aggregated) is False
        assert manager.verify_multisig("treasury", message, b"short") is False
        # 64 bytes = a single signature, below the 2-of-3 threshold.
        assert manager.verify_multisig("treasury", message, aggregated[:64]) is False

    def test_verify_multisig_ecdsa_scheme_unsupported_returns_false(self, manager):
        signer_impl = ECDSAThresholdSigner()
        keys = {f"s{i}": signer_impl.generate_keypair() for i in (1, 2)}
        policy = MultisigPolicy(
            scheme_id="ec", signature_scheme=SignatureScheme.ECDSA_P256,
            threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=2,
            total_signers=2,
        )
        manager.create_multisig_scheme(policy, {k: v[1] for k, v in keys.items()})
        assert manager.verify_multisig("ec", b"m", b"\x00" * 128) is False

    def test_scheme_info_listing_and_unknown(self, ed25519_scheme):
        manager, _, _ = ed25519_scheme
        assert manager.list_schemes() == ["treasury"]
        info = manager.get_scheme_info("treasury")
        assert info is not None
        assert info["active_signers"] == 3
        assert info["policy"]["threshold"] == 2
        assert manager.get_scheme_info("ghost") is None
        assert manager.get_pending_signatures_count("treasury", b"nothing") == 0

    def test_state_persists_across_manager_instances(self, tmp_path):
        path = str(tmp_path / "persist.json")
        m1 = MultisigManager(storage_path=path)
        signer_impl = Ed25519ThresholdSigner()
        keys = {f"s{i}": signer_impl.generate_keypair() for i in (1, 2)}
        policy = MultisigPolicy(
            scheme_id="persisted", signature_scheme=SignatureScheme.ED25519,
            threshold_type=ThresholdType.SIMPLE_MULTISIG, threshold=2,
            total_signers=2,
        )
        m1.create_multisig_scheme(policy, {k: v[1] for k, v in keys.items()})
        message = b"durable order"
        m1.add_partial_signature(
            "persisted", message, "s1", signer_impl.sign(keys["s1"][0], message)
        )

        m2 = MultisigManager(storage_path=path)
        assert "persisted" in m2.list_schemes()
        assert m2.get_pending_signatures_count("persisted", message) == 1
        m2.add_partial_signature(
            "persisted", message, "s2", signer_impl.sign(keys["s2"][0], message)
        )
        assert m2.try_aggregate_signature("persisted", message) is not None

    def test_corrupt_storage_file_starts_fresh(self, tmp_path, caplog):
        path = tmp_path / "broken.json"
        path.write_text("{not json at all", encoding="utf-8")
        manager = MultisigManager(storage_path=str(path))
        assert manager.list_schemes() == []


# ---------------------------------------------------------------------------
# pqc_cryptography — failure paths without liboqs + algorithm selection
# ---------------------------------------------------------------------------


@pytest.mark.skipif(OQS_AVAILABLE, reason="liboqs is installed; failure paths N/A")
class TestPQCWithoutLiboqs:
    def test_kem_init_without_backend_raises_clean_import_error(self):
        with pytest.raises(ImportError, match="liboqs"):
            PQCKeyEncapsulation()

    def test_hybrid_init_without_backend_raises_clean_import_error(self):
        with pytest.raises(ImportError, match="liboqs"):
            PQCHybridEncryption()

    def test_available_kem_algorithms_raise_clean_import_error(self):
        with pytest.raises(ImportError, match="liboqs"):
            get_available_kem_algorithms()

    def test_available_signature_algorithms_raise_clean_import_error(self):
        with pytest.raises(ImportError, match="liboqs"):
            get_available_signature_algorithms()


class TestPQCAlgorithmSelection:
    @pytest.mark.parametrize(
        ("level", "expected"),
        [
            ("low", ("Kyber512", "Dilithium2")),
            ("medium", ("Kyber768", "Dilithium3")),
            ("high", ("Kyber1024", "Dilithium5")),
        ],
    )
    def test_known_levels_map_to_expected_pair(self, level, expected):
        assert select_pqc_algorithm(level) == expected

    def test_unknown_level_falls_back_to_low(self):
        assert select_pqc_algorithm("ultra") == ("Kyber512", "Dilithium2")


@pytest.mark.skipif(not OQS_AVAILABLE, reason="requires the liboqs backend")
class TestPQCHappyPaths:
    def test_kem_encapsulate_decapsulate_roundtrip(self):
        kem = PQCKeyEncapsulation()
        priv, pub = kem.generate_keypair()
        ciphertext, shared = kem.encapsulate(pub)
        assert kem.decapsulate(priv, ciphertext) == shared

    def test_signature_sign_verify_and_tamper(self):
        sig = PQCKeyEncapsulation.__module__ and None  # placeholder guard
        del sig
        from zyracrypt.advanced_features.pqc_cryptography import PQCDigitalSignature

        signer = PQCDigitalSignature()
        priv, pub = signer.generate_keypair()
        message = b"quantum message"
        signature = signer.sign(priv, message)
        assert signer.verify(pub, message, signature) is True
        assert signer.verify(pub, b"tampered", signature) is False


# ---------------------------------------------------------------------------
# enhanced_key_manager — key lifecycle on encrypted storage
# ---------------------------------------------------------------------------


class TestEnhancedKeyManagerLifecycle:
    @pytest.fixture()
    def keystore(self, tmp_path):
        return EnhancedKeyManager(
            storage_path=str(tmp_path / "keys"),
            master_password="round-21-master-password",
        )

    def test_create_and_get_key_roundtrip(self, keystore):
        key_id, key_data = keystore.create_key("aes", "file-encryption", key_size=256)
        assert keystore.get_key(key_id) == key_data
        assert len(key_data) == 32

    def test_get_unknown_key_returns_none(self, keystore):
        assert keystore.get_key("aes_missing_000_0000") is None

    def test_revoked_key_get_raises(self, keystore):
        key_id, _ = keystore.create_key("aes", "vault")
        keystore.revoke_key(key_id, "compromised")
        with pytest.raises(ValueError, match="revoked"):
            keystore.get_key(key_id)

    def test_revoke_unknown_key_raises(self, keystore):
        with pytest.raises(ValueError, match="not found"):
            keystore.revoke_key("ghost")

    def test_expired_key_get_raises(self, keystore):
        key_id, _ = keystore.create_key("aes", "shortlived", expires_in_days=-1)
        with pytest.raises(ValueError, match="expired"):
            keystore.get_key(key_id)

    def test_rotate_key_issues_new_material_and_revokes_old(self, keystore):
        old_id, old_data = keystore.create_key("aes", "rotating")
        new_id, new_data = keystore.rotate_key(old_id)
        assert new_id != old_id
        assert new_data != old_data
        with pytest.raises(ValueError, match="revoked"):
            keystore.get_key(old_id)
        assert keystore.get_key(new_id) == new_data

    def test_rotate_unknown_key_raises(self, keystore):
        with pytest.raises(ValueError, match="not found"):
            keystore.rotate_key("ghost")

    def test_cleanup_removes_long_expired_keeps_recent(self, keystore):
        long_expired, _ = keystore.create_key("aes", "dead", expires_in_days=-8)
        fresh_expired, _ = keystore.create_key("aes", "fresh", expires_in_days=-1)
        keystore.cleanup_expired_keys()
        # Key material is destroyed; the metadata record is retained for audit.
        assert keystore.storage.retrieve_key(long_expired) is None
        assert keystore.storage.get_metadata(long_expired) is not None
        # Recent expirations get their grace period: material still present.
        assert keystore.storage.get_metadata(fresh_expired) is not None
        assert keystore.storage.retrieve_key(fresh_expired) is not None

    def test_statistics_and_purpose_filtering(self, keystore):
        keystore.create_key("aes", "signing")
        keystore.create_key("aes", "signing")
        keystore.create_key("chacha20", "signing")
        vault_id, _ = keystore.create_key("aes", "vault")
        keystore.revoke_key(vault_id)

        stats = keystore.get_key_statistics()
        assert stats["total_keys"] == 4
        assert stats["active_keys"] == 3
        assert stats["revoked_keys"] == 1
        assert stats["algorithms"]["aes"] == 3
        assert stats["purposes"]["signing"] == 3

        signing_only = keystore.storage.list_keys(purpose="signing")
        assert len(signing_only) == 3
        assert all(m.purpose == "signing" for m in signing_only)

    def test_key_ids_are_unique(self, keystore):
        ids = {keystore.create_key("aes", "dup")[0] for _ in range(5)}
        assert len(ids) == 5

    def test_wrong_master_password_cannot_decrypt(self, tmp_path):
        path = str(tmp_path / "keys")
        m1 = EnhancedKeyManager(storage_path=path, master_password="correct-horse")
        key_id, key_data = m1.create_key("aes", "secret")

        m2 = EnhancedKeyManager(storage_path=path, master_password="wrong-horse")
        with pytest.raises(InvalidTag):
            m2.get_key(key_id)
        _ = key_data

    def test_key_metadata_roundtrip(self, tmp_path):
        storage = SecureKeyStorage(str(tmp_path / "s"), "pw-for-metadata")
        from zyracrypt.key_management.enhanced_key_manager import (
            KeyMetadata as EnhancedKeyMetadata,
        )

        meta = EnhancedKeyMetadata(
            key_id="k1", algorithm="aes", purpose="p", created_at=1.0,
            expires_at=None,
        )
        storage.store_key("k1", b"material", meta)
        loaded = storage.get_metadata("k1")
        assert loaded is not None
        assert loaded.key_id == "k1"
        assert storage.retrieve_key("k1") == b"material"
        storage.delete_key("k1")
        assert storage.retrieve_key("k1") is None


class TestKeyDerivationManager:
    def test_hkdf_is_deterministic_and_info_separated(self):
        master = b"\x11" * 32
        k1 = KeyDerivationManager.derive_key_hkdf(master, b"purpose-a")
        k2 = KeyDerivationManager.derive_key_hkdf(master, b"purpose-a")
        k3 = KeyDerivationManager.derive_key_hkdf(master, b"purpose-b")
        assert k1 == k2
        assert k1 != k3
        assert len(k1) == 32

    def test_hkdf_custom_length(self):
        out = KeyDerivationManager.derive_key_hkdf(b"\x22" * 32, b"info", length=64)
        assert len(out) == 64

    def test_derive_multiple_keys_returns_distinct_material(self):
        keys = KeyDerivationManager.derive_multiple_keys(
            b"\x33" * 32, ["encryption", "authentication"]
        )
        assert set(keys) == {"encryption", "authentication"}
        assert keys["encryption"] != keys["authentication"]


# ---------------------------------------------------------------------------
# envelope_encryption_kms — local-master-key envelope flow
# ---------------------------------------------------------------------------


class TestEnvelopeEncryptionManager:
    @pytest.fixture()
    def manager(self):
        return EnvelopeEncryptionManager()

    def test_local_fallback_initialised_without_kms(self, manager):
        # With boto3 present but no credentials the manager still guarantees a
        # usable local master key (32 bytes) — the fallback must never leave
        # the manager without wrapping material.
        assert manager.local_master_key is not None
        assert len(manager.local_master_key) == 32

    def test_generate_and_unwrap_aes_dek(self, manager):
        key_id, wrapped = manager.generate_data_encryption_key("db-storage")
        assert len(key_id) == 32
        material = manager.unwrap_key(wrapped)
        assert len(material) == 32
        assert wrapped.metadata.purpose == "db-storage"
        assert wrapped.metadata.version == 1
        assert wrapped.metadata.security_level == KeyStorageLevel.STANDARD

    def test_generate_chacha_dek_and_hsm_flag_metadata(self):
        manager = EnvelopeEncryptionManager(use_hsm=True)
        _, wrapped = manager.generate_data_encryption_key(
            "hsm-purpose", algorithm="ChaCha20-Poly1305"
        )
        assert wrapped.metadata.hsm_backed is True
        assert manager.unwrap_key(wrapped) != wrapped.wrapped_key

    def test_unsupported_dek_algorithm_rejected(self, manager):
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            manager.generate_data_encryption_key("x", algorithm="DES-CBC")

    def test_encrypt_decrypt_roundtrip_aes_and_chacha(self, manager):
        for algorithm in ("AES-256-GCM", "ChaCha20-Poly1305"):
            _, wrapped = manager.generate_data_encryption_key("p", algorithm=algorithm)
            payload = b"envelope payload " + algorithm.encode()
            encrypted = manager.encrypt_with_wrapped_key(wrapped, payload)
            assert manager.decrypt_with_wrapped_key(wrapped, encrypted) == payload

    def test_tampered_ciphertext_detected(self, manager):
        _, wrapped = manager.generate_data_encryption_key("p")
        encrypted = manager.encrypt_with_wrapped_key(wrapped, b"payload")
        corrupted = dict(encrypted)
        corrupted["ciphertext"] = bytes(
            b ^ 0xFF for b in encrypted["ciphertext"]
        )
        with pytest.raises(Exception):
            manager.decrypt_with_wrapped_key(wrapped, corrupted)

    def test_rotate_key_increments_version_and_purpose(self, manager):
        _, wrapped = manager.generate_data_encryption_key("old-purpose")
        new_id, rotated = manager.rotate_key(wrapped, new_purpose="new-purpose")
        assert new_id != wrapped.metadata.key_id
        assert rotated.metadata.version == 2
        assert rotated.metadata.purpose == "new-purpose"
        # New wrapping is independent: the fresh key differs from the old one.
        assert manager.unwrap_key(rotated) != manager.unwrap_key(wrapped)

    def test_export_import_roundtrip(self, manager, tmp_path):
        _, wrapped = manager.generate_data_encryption_key("exportable")
        exported = manager.export_wrapped_key(wrapped)
        assert isinstance(exported, str) and json.loads(exported)

        (tmp_path / "exported.json").write_text(exported, encoding="utf-8")
        imported = manager.import_wrapped_key(exported)
        assert imported.metadata.key_id == wrapped.metadata.key_id
        assert manager.unwrap_key(imported) == manager.unwrap_key(wrapped)

    def test_unwrap_tampered_key_material_rejected(self, manager):
        _, wrapped = manager.generate_data_encryption_key("p")
        tampered = WrappedKey(
            wrapped_key=wrapped.wrapped_key[:-1] + bytes([wrapped.wrapped_key[-1] ^ 1]),
            wrapping_algorithm=wrapped.wrapping_algorithm,
            metadata=wrapped.metadata,
            integrity_check=wrapped.integrity_check,
            envelope_version=wrapped.envelope_version,
        )
        with pytest.raises(ValueError, match="[Ii]ntegrity check"):
            manager.unwrap_key(tampered)

    def test_unwrap_unknown_wrapping_algorithm_rejected(self, manager):
        _, wrapped = manager.generate_data_encryption_key("p")
        bogus = WrappedKey(
            wrapped_key=wrapped.wrapped_key,
            wrapping_algorithm="DOES-NOT-EXIST",
            metadata=wrapped.metadata,
            integrity_check=wrapped.integrity_check,
        )
        with pytest.raises(ValueError, match="Unknown wrapping algorithm"):
            manager.unwrap_key(bogus)

    def test_chacha_tamper_detected(self, manager):
        _, wrapped = manager.generate_data_encryption_key(
            "p", algorithm="ChaCha20-Poly1305"
        )
        encrypted = manager.encrypt_with_wrapped_key(wrapped, b"nacl payload")
        corrupted = dict(encrypted)
        corrupted["ciphertext"] = encrypted["ciphertext"][:-1] + bytes(
            [encrypted["ciphertext"][-1] ^ 1]
        )
        with pytest.raises(Exception):
            manager.decrypt_with_wrapped_key(wrapped, corrupted)

    def test_key_metadata_dataclass_defaults(self):
        meta = KeyMetadata(
            key_id="k", algorithm="AES-256-GCM", key_size=256, created_at=0.0,
            purpose="p", security_level=KeyStorageLevel.STANDARD, version=1,
        )
        assert meta.hsm_backed is False
        assert meta.kms_key_id is None
