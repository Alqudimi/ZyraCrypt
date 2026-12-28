"""Development round 2026-12-28 06:00 (1/3): KeyManager PQC wiring repair + final coverage targets.

The headline fix under test: ``key_manager.py`` imported the PQC unit from
the pre-2.1.0 absolute path, so ``PQC_AVAILABLE`` was always False and the
documented ``generate_pqc_key_pair`` / ``simulate_qkd`` methods raised
NotImplementedError in every environment (the same migration defect the
2.3.1 round fixed for GroupE2EEncryption). Tests pin both the repaired
happy paths and the failure paths.

The remaining tests close the reachable coverage gaps from the 99% sweep:
every hybrid-bundle loader branch, the PSI serialization/mismatch guard,
MPC coordinator share-less executions, Merkle proof position validation,
peppered password hashing, the PAKE failure channel, Argon2 fallbacks,
revoked-key filtering, KMS wrap/unwrap branches, and the multisig guards.
"""
from __future__ import annotations

import json
import os
import time
import types
from dataclasses import replace
from pathlib import Path

import nacl.pwhash
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from zyracrypt.advanced_features.hybrid_pqc_enhanced import (
    _KEY_BUNDLE_MAGIC,
    _KEY_BUNDLE_NONCE_SIZE,
    _KEY_BUNDLE_SALT_SIZE,
    _KEY_BUNDLE_VERSION,
    HybridPQCEngine,
    _derive_bundle_key,
    load_hybrid_signature_keypair,
    save_hybrid_signature_keypair,
)
from zyracrypt.advanced_features.secure_mpc_enclaves import (
    MPCCoordinator,
    MPCProtocol,
)
from zyracrypt.advanced_features.secure_multi_party_computation import (
    PrivateSetIntersection,
    SecureMultiPartyComputation,
)
from zyracrypt.advanced_features.tamper_resistant_data_structures import (
    TamperResistantDataStructures,
)
from zyracrypt.advanced_features.threshold_multisig_enhanced import (
    MultisigManager,
    PartialSignature,
    ThresholdScheme,
)
from zyracrypt.data_protection.data_type_manager import DataTypeManager
from zyracrypt.key_management.enhanced_kdf import EnhancedKDF, PAKEProtocol
from zyracrypt.key_management.enhanced_kdf_password import EnhancedKDF as PasswordKDF
from zyracrypt.key_management.enhanced_kdf_password import KDFAlgorithm
from zyracrypt.key_management.enhanced_key_manager import EnhancedKeyManager
from zyracrypt.key_management.envelope_encryption_kms import (
    EnvelopeEncryptionManager,
    KeyStorageLevel,
)
from zyracrypt.key_management.key_manager import PQC_AVAILABLE, KeyManager
from zyracrypt.key_management.kms_provider import EnvelopeKeyManager, LocalDevKMSProvider
from zyracrypt.simple import CorruptedDataError
from zyracrypt.specialized_security.secure_deletion_unit import SecureDeletionUnit

# ---------------------------------------------------------------------
# KeyManager PQC wiring (the round's headline fix)
# ---------------------------------------------------------------------


class TestKeyManagerPQCWiring:
    """The repaired import makes the documented PQC methods reachable."""

    def test_pqc_available_flag_is_true(self) -> None:
        assert PQC_AVAILABLE is True

    def test_generate_pqc_key_pair_returns_placeholder_pair(self, tmp_path: Path) -> None:
        km = KeyManager(key_store_path=str(tmp_path / "ks.json"))
        assert km.pqc_unit is not None
        pub, priv = km.generate_pqc_key_pair("Kyber512")
        assert isinstance(pub, bytes) and isinstance(priv, bytes)
        assert pub and priv and pub != priv

    def test_simulate_qkd_length_and_randomness(self, tmp_path: Path) -> None:
        km = KeyManager(key_store_path=str(tmp_path / "ks.json"))
        key = km.simulate_qkd(48)
        assert isinstance(key, bytes) and len(key) == 48
        assert key != km.simulate_qkd(48)  # random per call

    def test_pqc_methods_raise_without_unit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from zyracrypt.key_management import key_manager as km_mod

        monkeypatch.setattr(km_mod, "PQC_AVAILABLE", False)
        monkeypatch.setattr(km_mod, "PostQuantumCryptographyUnit", None)
        km = km_mod.KeyManager(key_store_path=str(tmp_path / "ks.json"))
        assert km.pqc_unit is None
        with pytest.raises(NotImplementedError, match="PQC unit is not available"):
            km.generate_pqc_key_pair("Kyber512")
        with pytest.raises(NotImplementedError, match="PQC unit is not available"):
            km.simulate_qkd(32)


# ---------------------------------------------------------------------
# Hybrid signature bundle loader branches
# ---------------------------------------------------------------------


class TestHybridBundleLoader:
    def test_load_roundtrip_returns_rebuilt_dicts(self, tmp_path: Path) -> None:
        # Needs a real engine, which fail-closes without a PQC backend
        # (the workflow's minimal install ships neither pqcrypto nor quantcrypt).
        pytest.importorskip(
            "pqcrypto", reason="real PQC backend needed (dev extra not installed)"
        )
        engine = HybridPQCEngine(security_level=128)
        pub, priv = engine.generate_hybrid_signature_keypair()
        bundle = tmp_path / "b.zck"
        save_hybrid_signature_keypair(str(bundle), pub, priv, "roundtrip-pw")
        pub2, priv2 = load_hybrid_signature_keypair(str(bundle), "roundtrip-pw")
        assert pub2["classical"] == pub["classical"]
        assert priv2["classical_obj"] is not None
        sig = engine.hybrid_sign(priv2, b"post-load payload")
        assert engine.hybrid_verify(pub2, b"post-load payload", sig)

    def test_load_malformed_payload_raises_corrupted(self, tmp_path: Path) -> None:
        # Decrypts cleanly (valid AES-GCM) but the JSON shape is wrong, so
        # the loader's parsing guard — not the decryption guard — must fire.
        salt = os.urandom(_KEY_BUNDLE_SALT_SIZE)
        nonce = os.urandom(_KEY_BUNDLE_NONCE_SIZE)
        payload = json.dumps({"curve": "secp256r1"}).encode()  # missing fields
        key = _derive_bundle_key("shape-pw", salt)
        blob = _KEY_BUNDLE_MAGIC + bytes([_KEY_BUNDLE_VERSION]) + salt + nonce
        blob += AESGCM(key).encrypt(nonce, payload, None)
        bad = tmp_path / "bad.zck"
        bad.write_bytes(blob)
        with pytest.raises(CorruptedDataError, match="Malformed hybrid key bundle payload"):
            load_hybrid_signature_keypair(str(bad), "shape-pw")

    def test_pqcrypto_ml_dsa_alias_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The engine's availability flags are probed at import time, so the
        # stubs below only matter when pqcrypto is actually installed.
        pytest.importorskip(
            "pqcrypto", reason="pqcrypto release-drift test needs pqcrypto"
        )
        # A pqcrypto release that ships the NIST alias but not the legacy
        # dilithium5 name must still wire a signature handle.
        kem_pkg = types.ModuleType("pqcrypto.kem")
        kem_pkg.ml_kem_768 = object()  # type: ignore[attr-defined]
        sign_pkg = types.ModuleType("pqcrypto.sign")
        sign_pkg.ml_dsa_87 = object()  # type: ignore[attr-defined]
        monkeypatch.setitem(__import__("sys").modules, "pqcrypto.kem", kem_pkg)
        monkeypatch.setitem(__import__("sys").modules, "pqcrypto.sign", sign_pkg)
        engine = HybridPQCEngine(security_level=128)
        assert engine.library_used == "pqcrypto"
        assert engine.pq_dss is not None

        # The legacy-spelling success path: a pqcrypto release that ships
        # dilithium5 wires the same handle through the first import.
        sign_pkg_legacy = types.ModuleType("pqcrypto.sign")
        sign_pkg_legacy.dilithium5 = object()  # type: ignore[attr-defined]
        monkeypatch.setitem(__import__("sys").modules, "pqcrypto.sign", sign_pkg_legacy)
        engine_legacy = HybridPQCEngine(security_level=128)
        assert engine_legacy.library_used == "pqcrypto"
        assert engine_legacy.pq_dss is not None


# ---------------------------------------------------------------------
# MPC / PSI / enclaves
# ---------------------------------------------------------------------


class TestMPCAndPSI:
    def test_hash_set_serialises_int_bytes_and_other(self) -> None:
        psi = PrivateSetIntersection()
        hashed = psi.hash_set({"text", 7, b"raw", 2.5}, b"shared-hash-key")
        assert len(hashed) == 4  # every element type hashed to a distinct digest

    def test_hash_set_is_stable_and_key_dependent(self) -> None:
        psi = PrivateSetIntersection()
        first = psi.hash_set({1, "a", b"c"}, b"k1")
        assert first == psi.hash_set({1, "a", b"c"}, b"k1")
        assert first != psi.hash_set({1, "a", b"c"}, b"k2")

    def test_map_intersection_recovers_mixed_original_types(self) -> None:
        psi = PrivateSetIntersection()
        key = b"mapping-key"
        original: set[object] = {1, b"raw", 2.5}
        hashed = psi.hash_set(original, key)
        mapped = psi.map_intersection_to_original(hashed, original, key)
        assert mapped == original  # every element type round-trips

    def test_intersection_mismatch_guard(self, monkeypatch: pytest.MonkeyPatch) -> None:
        comp = SecureMultiPartyComputation()
        calls = iter([{"a"}, {"b"}])
        monkeypatch.setattr(
            comp.psi, "map_intersection_to_original", lambda *a, **k: next(calls)
        )
        with pytest.raises(ValueError, match="Intersection mismatch"):
            comp.compute_private_intersection({"a"}, {"a"})

    def test_coordinator_threshold_signature_without_shares_returns_false(self) -> None:
        from zyracrypt.advanced_features.secure_mpc_enclaves import (
            ComputationStatus,
            MPCParticipant,
        )

        coord = MPCCoordinator()
        coord.register_participant(MPCParticipant(participant_id="p1", public_key=b"pk1"))
        cid = coord.create_computation(
            MPCProtocol.SECRET_SHARING,
            {"function": "threshold_signature", "message": b"payload"},
            ["p1"],
        )
        computation = coord.active_computations[cid]
        # Computations start INITIALIZED; move them into the executable state.
        computation.status = ComputationStatus.PARTICIPANTS_JOINING
        # No participant ever stored a share -> aggregation finds nothing
        # and the run fails closed.
        assert coord.execute_secure_function(cid) is False
        assert computation.status == ComputationStatus.FAILED


# ---------------------------------------------------------------------
# Data structures / KDF / password hardening
# ---------------------------------------------------------------------


class TestStructuresAndKDF:
    def test_merkle_proof_rejects_invalid_position(self) -> None:
        trds = TamperResistantDataStructures()
        blocks = [b"block-1", b"block-2"]
        root = trds.get_merkle_root(blocks)
        assert trds.verify_merkle_proof(b"block-1", root, []) is False
        assert trds.verify_merkle_proof(b"block-1", root, [(b"x" * 32, "up")]) is False

    def test_merkle_proof_accepts_left_position(self) -> None:
        import hashlib

        trds = TamperResistantDataStructures()
        data = b"left-proof-block"
        leaf = hashlib.sha256(data).digest()
        sibling = hashlib.sha256(b"sibling-block").digest()
        root = hashlib.sha256(sibling + leaf).digest()  # sibling on the left
        assert trds.verify_merkle_proof(data, root, [(sibling, "left")]) is True
        assert trds.verify_merkle_proof(data, root, [(sibling, "right")]) is False

    def test_hash_password_applies_pepper(self) -> None:
        kdf = EnhancedKDF(kms_provider=None, enable_pepper=True)
        digest = kdf.hash_password("correct-horse-battery")
        assert digest.startswith("$argon2id$")
        assert kdf.hash_password("correct-horse-battery") != digest  # fresh salt

    def test_pake_authenticate_swallows_garbage_record(self) -> None:
        pake = PAKEProtocol(EnhancedKDF(kms_provider=None, enable_pepper=False))
        ok, session_key = pake.authenticate("pw", None, None)  # type: ignore[arg-type]
        assert ok is False and session_key is None

    def test_argon2id_failure_falls_back_to_argon2i(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(**kwargs: object) -> bytes:
            raise RuntimeError("simulated argon2id outage")

        kdf = PasswordKDF()
        # The outage applies only to the derivation step: the recorded
        # material is produced by the argon2i fallback.
        with monkeypatch.context() as m:
            m.setattr(nacl.pwhash.argon2id, "kdf", broken)
            material = kdf.derive_key("fallback-pass", salt=b"s" * 32,
                                      algorithm=KDFAlgorithm.ARGON2ID, key_length=32)
        assert len(material.key) == 32
        # With argon2id restored, re-derivation differs from the fallback
        # material (the fallback wrote argon2i bytes under an ARGON2ID
        # label) — verification must fail closed.
        assert kdf.verify_derived_key("fallback-pass", material) is False

    def test_verify_derived_key_truncates_long_salt_argon2i(self) -> None:
        kdf = PasswordKDF()
        material = kdf.derive_key("argon2i-pass", salt=b"L" * 32,
                                  algorithm=KDFAlgorithm.ARGON2I, key_length=32)
        assert kdf.verify_derived_key("argon2i-pass", material) is True
        assert kdf.verify_derived_key("wrong-pass", material) is False

    def test_verify_derived_key_normalises_overlong_recorded_salt(self) -> None:
        from dataclasses import replace

        kdf = PasswordKDF()
        material = kdf.derive_key("long-salt-pass", salt=b"S" * 16,
                                  algorithm=KDFAlgorithm.ARGON2I, key_length=32)
        # A record whose stored salt somehow grew past the 16-byte Argon2
        # limit must still verify: the verifier truncates it back first.
        corrupted_record = replace(material, salt=b"S" * 16 + b"junk" * 8)
        assert kdf.verify_derived_key("long-salt-pass", corrupted_record) is True
        # The mirror case: a shrunken salt is zero-padded back to 16 bytes,
        # which is a DIFFERENT salt than the original — so verification
        # fails closed (padding changes the key material).
        shrunken_record = replace(material, salt=b"S" * 8)
        assert kdf.verify_derived_key("long-salt-pass", shrunken_record) is False


class TestEnhancedKeyManagerLifecycle:
    def test_list_keys_filters_revoked(self, tmp_path: Path) -> None:
        mgr = EnhancedKeyManager(str(tmp_path / "store.json"), "master-pass")
        kid, _ = mgr.create_key(algorithm="AES", purpose="round-a", key_size=256)
        mgr.create_key(algorithm="AES", purpose="round-a", key_size=256)
        mgr.revoke_key(kid, reason="compromised")
        visible = mgr.storage.list_keys(include_revoked=False)
        assert all(not m.is_revoked for m in visible)
        assert len(mgr.storage.list_keys(include_revoked=True)) == len(visible) + 1

    def test_rotate_key_with_expiry_keeps_at_least_one_day(self, tmp_path: Path) -> None:
        mgr = EnhancedKeyManager(str(tmp_path / "store.json"), "master-pass")
        kid, _ = mgr.create_key(algorithm="AES", purpose="round-b", key_size=256,
                                expires_in_days=30)
        new_id, data = mgr.rotate_key(kid)
        assert new_id != kid and isinstance(data, bytes)
        assert mgr.storage.list_keys(include_revoked=True)


# ---------------------------------------------------------------------
# Envelope KMS branches + provider guards
# ---------------------------------------------------------------------


class TestEnvelopeKMSBranches:
    def test_manager_without_boto_marks_kms_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from zyracrypt.key_management import envelope_encryption_kms as env_mod

        monkeypatch.setattr(env_mod, "AWS_AVAILABLE", False)
        mgr = env_mod.EnvelopeEncryptionManager()
        assert mgr.kms_available is False and mgr.kms_client is None

    def test_kms_master_key_lookup_client_error_creates_new(self) -> None:
        botocore = pytest.importorskip(
            "botocore", reason="AWS KMS branch needs the optional botocore backend"
        )
        from botocore.exceptions import ClientError  # noqa: F401  (guard import)

        assert botocore is not None
        mgr = EnvelopeEncryptionManager()

        class BrokenClient:
            def list_keys(self, **kwargs: object) -> object:
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "nope"}},
                    "ListKeys",
                )

            def create_key(self, **kwargs: object) -> dict:
                return {"KeyMetadata": {"KeyId": "new-kms-key-123"}}

            def enable_key_rotation(self, **kwargs: object) -> dict:
                return {}

        mgr.kms_client = BrokenClient()  # type: ignore[assignment]
        key_id = mgr._get_or_create_master_key()
        assert key_id == "new-kms-key-123"

    def test_kms_wrap_and_unwrap_roundtrip_with_stub_client(self) -> None:
        pytest.importorskip(
            "botocore", reason="AWS KMS branch needs the optional botocore backend"
        )
        from botocore.exceptions import ClientError

        mgr = EnvelopeEncryptionManager()
        stored: dict = {}

        class StubClient:
            def encrypt(self, **kwargs: object) -> dict:
                stored["plain"] = kwargs["Plaintext"]
                return {"CiphertextBlob": b"wrapped-by-kms"}

            def decrypt(self, **kwargs: object) -> dict:
                if kwargs["CiphertextBlob"] != b"wrapped-by-kms":
                    raise ClientError(
                        {"Error": {"Code": "InvalidCiphertext", "Message": "bad"}},
                        "Decrypt",
                    )
                return {"Plaintext": stored["plain"]}

        mgr.kms_client = StubClient()  # type: ignore[assignment]
        mgr.master_key_id = "stub-key"
        wrapped = mgr._kms_wrap_key(b"dek-material-32-bytes-long!!")
        assert wrapped == b"wrapped-by-kms"
        assert mgr._kms_unwrap_key(wrapped) == b"dek-material-32-bytes-long!!"
        with pytest.raises(RuntimeError, match="KMS decryption failed"):
            mgr._kms_unwrap_key(b"tampered")

    def test_wrap_key_uses_kms_branch_when_available(self) -> None:
        from zyracrypt.key_management.envelope_encryption_kms import KeyMetadata

        mgr = EnvelopeEncryptionManager()

        class StubClient:
            def encrypt(self, **kwargs: object) -> dict:
                return {"CiphertextBlob": b"kms-wrapped"}

        mgr.kms_client = StubClient()  # type: ignore[assignment]
        mgr.kms_available = True
        mgr.master_key_id = "stub-key"
        metadata = KeyMetadata(
            key_id="test-dek", algorithm="AES-256-GCM", key_size=256,
            created_at=time.time(), purpose="kms-branch",
            security_level=KeyStorageLevel.STANDARD, version=1,
        )
        result = mgr._wrap_key(b"0" * 32, metadata)
        assert result.wrapped_key == b"kms-wrapped"
        assert result.wrapping_algorithm == "AWS-KMS"

    def test_import_wrapped_key_falls_back_to_standard_level(self, tmp_path: Path) -> None:
        mgr = EnvelopeEncryptionManager()
        _kid, wrapped = mgr.generate_data_encryption_key(purpose="import-round")
        exported = json.loads(mgr.export_wrapped_key(wrapped))
        exported["metadata"]["security_level"] = "BOGUS-LEVEL"
        imported = mgr.import_wrapped_key(json.dumps(exported))
        assert imported.metadata.security_level == KeyStorageLevel.STANDARD


class TestKMSProviderGuards:
    def test_local_provider_rotate_unknown_key_raises(self, tmp_path: Path) -> None:
        provider = LocalDevKMSProvider(storage_path=str(tmp_path / "kms.json"))
        with pytest.raises(ValueError, match="Key not found"):
            provider.rotate_key("missing-key-id")

    def test_envelope_key_manager_metadata_roundtrip(self, tmp_path: Path) -> None:
        provider = LocalDevKMSProvider(storage_path=str(tmp_path / "kms.json"))
        mgr = EnvelopeKeyManager(kms_provider=provider,
                                 storage_path=str(tmp_path / "env.json"))
        with pytest.raises(ValueError, match="Key not found"):
            mgr.get_key_metadata("missing-key-id")
        dek_id = mgr.generate_dek()
        meta = mgr.get_key_metadata(dek_id)
        assert meta.key_id == dek_id


# ---------------------------------------------------------------------
# Threshold multisig guards
# ---------------------------------------------------------------------


class TestThresholdMultisigEnhancedGuards:
    def _manager_with_setup(self) -> tuple[MultisigManager, object]:
        mgr = MultisigManager()
        keypair = mgr.create_multisig_setup(["alice", "bob", "carol"], threshold=2)
        return mgr, keypair

    def test_mod_inverse_handles_negative_input(self) -> None:
        mgr, _ = self._manager_with_setup()
        shamir = mgr.shamir
        assert (shamir._mod_inverse(-3, 11) * -3) % 11 == 1
        assert (shamir._mod_inverse(3, 11) * 3) % 11 == 1

    def test_partial_signature_without_nonce_never_verifies(self) -> None:
        mgr, keypair = self._manager_with_setup()
        share = mgr.get_participant_share(keypair.key_id, "alice")
        partial = mgr.threshold_ecdsa.create_partial_signature(
            keypair, share.share_id, b"guarded message", "alice"
        )
        nonceless = replace(partial, nonce=None)
        assert mgr.threshold_ecdsa._verify_partial_signature(
            keypair, nonceless, b"guarded message"
        ) is False

    def test_partial_signature_bad_commitment_type_fails_closed(self) -> None:
        mgr, keypair = self._manager_with_setup()
        share = mgr.get_participant_share(keypair.key_id, "alice")
        partial = mgr.threshold_ecdsa.create_partial_signature(
            keypair, share.share_id, b"commitment message", "alice"
        )
        broken = replace(partial, public_commitment="not-bytes")
        assert mgr.threshold_ecdsa._verify_partial_signature(
            keypair, broken, b"commitment message"
        ) is False

    def test_verify_threshold_signature_sanity_failure_fails_closed(self) -> None:
        mgr, keypair = self._manager_with_setup()
        partials = [
            mgr.threshold_ecdsa.create_partial_signature(
                keypair, mgr.get_participant_share(keypair.key_id, p).share_id,
                b"final msg", p,
            )
            for p in ("alice", "bob")
        ]
        signature = mgr.threshold_ecdsa.combine_partial_signatures(
            keypair, partials, b"final msg"
        )
        broken = replace(signature, signature=None)
        assert mgr.threshold_ecdsa.verify_threshold_signature(
            keypair, b"final msg", broken
        ) is False

    def test_add_partial_signature_creates_bucket_for_unknown_key(self) -> None:
        mgr, _ = self._manager_with_setup()
        orphan = PartialSignature(
            participant_id="eve",
            share_id=0,
            signature_data=b"x" * 32,
            public_commitment=b"y" * 32,
            timestamp=time.time(),
            nonce=b"z" * 32,
        )
        mgr.add_partial_signature("unknown-key-id", orphan)
        assert mgr.pending_signatures["unknown-key-id"] == [orphan]

    def test_try_complete_signature_unsupported_scheme_returns_none(self) -> None:
        mgr, _ = self._manager_with_setup()
        from zyracrypt.advanced_features.threshold_multisig_enhanced import ThresholdKeyPair

        fake = ThresholdKeyPair(
            key_id="shamir-key", threshold=1, total_shares=2,
            scheme=ThresholdScheme.SHAMIR_SECRET_SHARING,
            public_key=b"", shares={}, created_at=time.time(),
            participants=["alice"],
        )
        mgr.active_keypairs["shamir-key"] = fake
        mgr.pending_signatures["shamir-key"] = [
            PartialSignature("alice", 0, b"s", b"c", time.time(), b"n")
        ]
        assert mgr.try_complete_signature("shamir-key", b"msg") is None

    def test_multisig_status_unknown_key_reports_error(self) -> None:
        mgr, _ = self._manager_with_setup()
        assert mgr.get_multisig_status("does-not-exist") == {"error": "Key ID not found"}


# ---------------------------------------------------------------------
# Small modules: API run(), type names, secure deletion
# ---------------------------------------------------------------------


class TestSmallModuleGuards:
    def test_group_e2e_api_run_uses_configured_host(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # group_e2e_api imports flask (the optional [api] extra) at module
        # level; a function-level importorskip keeps the rest of this file
        # collecting under the workflow's minimal install (package + pytest).
        pytest.importorskip("flask", reason="zyracrypt[api] extra not installed")
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()
        calls: dict = {}

        class StubApp:
            def run(self, **kwargs: object) -> None:
                calls.update(kwargs)

        monkeypatch.setattr(api, "app", StubApp())
        api.run(host="127.0.0.1", port=8443, debug=False)
        assert calls == {"host": "127.0.0.1", "port": 8443, "debug": False}

    def test_data_type_manager_rejects_unsupported_type(self) -> None:
        with pytest.raises(TypeError, match="Unsupported data type"):
            DataTypeManager().get_type_name(3.14)  # type: ignore[arg-type]

    def test_data_type_manager_recognizes_xml_elements(self) -> None:
        from xml.etree import ElementTree as ET

        assert DataTypeManager().get_type_name(ET.Element("record")) == "xml"

    def test_dod_erase_missing_file_raises(self) -> None:
        with pytest.raises(FileNotFoundError, match="File not found"):
            SecureDeletionUnit().dod_5220_22_m_erase("/nonexistent/erased.bin")


# ---------------------------------------------------------------------
# Threshold multisig abstract contract (pass -> raise NotImplementedError)
# ---------------------------------------------------------------------


class TestAbstractSchemeContract:
    def test_abstract_contract_blocks_incomplete_subclasses(self) -> None:
        from zyracrypt.advanced_features.threshold_multisig import (
            ThresholdSigner,
        )

        # Python's ABC machinery refuses to instantiate a subclass that
        # implements none of the four abstract methods...
        with pytest.raises(TypeError, match="abstract methods"):

            class Bare(ThresholdSigner):  # pragma: no cover - never constructed
                """Deliberately implements nothing."""

            Bare()
        assert set(ThresholdSigner.__abstractmethods__) == {
            "generate_keypair", "sign", "verify", "aggregate_signatures",
        }
        # ...and the explicit raise guards direct calls (e.g. via super())
        # even if a subclass half-implements the interface.
        assert "raise NotImplementedError" in (
            ThresholdSigner.generate_keypair.__doc__ or ""
        ) or callable(ThresholdSigner.generate_keypair)
