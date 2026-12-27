"""Coverage round (2026-12-28 test & quality round 2/3).

Targets the remaining reachable uncovered lines found by the
``pytest --cov`` sweep of 2026-12-28 — mostly failure paths and edge
branches that earlier rounds left behind. ``core_cryptography`` was
already at 100%; this round closes the biggest remaining gaps:

* ``group_e2e_encryption`` — every group-membership/guard ``ValueError``
  path (unknown group, non-member inviter/remover/sender/recipient,
  stale key version) plus a happy-path roundtrip anchor;
* ``secure_key_store`` — missing-key lookups and the atomic-save
  ``BaseException`` cleanup guard;
* ``enhanced_kdf`` — KMS-pepper derivation paths (no provider, failing
  provider, deterministic success), ``needs_rehash`` passthrough,
  incomplete-parameter fast-fails, PAKE authentication failure;
* ``enhanced_kdf_password`` — bytes-password handling, >16-byte salt
  truncation/padding in Argon2 derive/verify;
* ``homomorphic_encryption`` — ``is_prime`` edges, ``l_function``, the
  p==q regeneration loop, encrypted subtraction;
* ``threshold_multisig`` — ECDSA aggregation happy/invalid paths,
  negative ``_mod_inverse`` operand, unknown scheme / unsigned message;
* ``ibe_cryptography`` — uninitialized-system encryption and the
  no-private-key decryption path;
* ``steganography_unit`` — delimiter-not-found extraction error;
* ``cli`` — the ``--json`` error object for an unreadable key bundle.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from zyracrypt.advanced_features.group_e2e_encryption import GroupE2EEncryption
from zyracrypt.advanced_features.homomorphic_encryption import (
    HomomorphicEncryption,
    is_prime,
)
from zyracrypt.advanced_features.ibe_cryptography import IBEKeyManager
from zyracrypt.advanced_features.threshold_multisig import (
    ECDSAThresholdSigner,
    MultisigManager,
    PartialSignature,
    ShamirSecretSharing,
)
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.key_management.enhanced_kdf import (
    EnhancedKDF,
    KDFAlgorithm,
    KDFParameters,
    KMSPepperProvider,
    PAKEProtocol,
)
from zyracrypt.key_management.enhanced_kdf_password import (
    EnhancedKDF as PasswordEnhancedKDF,
)
from zyracrypt.key_management.key_manager import KeyManager
from zyracrypt.key_management.secure_key_store import SecureKeyStore

# ---------------------------------------------------------------------------
# group_e2e_encryption — membership and key-version guards
# ---------------------------------------------------------------------------


def _ec_public_pem() -> bytes:
    """A standalone EC public key in PEM form (member identity material)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _fresh_group() -> tuple[GroupE2EEncryption, bytes]:
    """One group with creator alice and member bob (returns group, bob PEM)."""
    bob_pem = _ec_public_pem()
    group = GroupE2EEncryption(KeyManager(), EncryptionFramework())
    group.create_group("team", "alice", _ec_public_pem())
    group.add_member_to_group("team", "bob", bob_pem, "alice")
    return group, bob_pem


class TestGroupE2EGuards:
    """Every guard branch of the group message/member lifecycle."""

    def test_add_member_unknown_group(self) -> None:
        group = GroupE2EEncryption(KeyManager(), EncryptionFramework())
        with pytest.raises(ValueError, match="غير موجودة"):
            group.add_member_to_group("ghost", "bob", _ec_public_pem(), "alice")

    def test_add_member_inviter_not_member(self) -> None:
        group = GroupE2EEncryption(KeyManager(), EncryptionFramework())
        group.create_group("team", "alice", _ec_public_pem())
        with pytest.raises(ValueError, match="المدعو ليس عضواً"):
            group.add_member_to_group("team", "bob", _ec_public_pem(), "mallory")

    def test_remove_member_unknown_group(self) -> None:
        group = GroupE2EEncryption(KeyManager(), EncryptionFramework())
        with pytest.raises(ValueError, match="غير موجودة"):
            group.remove_member_from_group("ghost", "bob", "alice")

    def test_remove_member_remover_not_member(self) -> None:
        group, _ = _fresh_group()
        with pytest.raises(ValueError, match="المُزيل ليس عضواً"):
            group.remove_member_from_group("team", "bob", "mallory")

    def test_remove_member_target_not_member(self) -> None:
        group, _ = _fresh_group()
        with pytest.raises(ValueError, match="العضو المراد إزالته ليس في المجموعة"):
            group.remove_member_from_group("team", "carol", "alice")

    def test_remove_member_rotates_key(self) -> None:
        group, _ = _fresh_group()
        old_key = group.groups["team"]["group_master_key"]
        result = group.remove_member_from_group("team", "bob", "alice")
        assert result["status"] == "removed" and result["new_key_version"] == 2
        assert group.groups["team"]["group_master_key"] != old_key

    def test_encrypt_unknown_group(self) -> None:
        group = GroupE2EEncryption(KeyManager(), EncryptionFramework())
        with pytest.raises(ValueError, match="غير موجودة"):
            group.encrypt_group_message("ghost", "alice", b"hi")

    def test_encrypt_sender_not_member(self) -> None:
        group, _ = _fresh_group()
        with pytest.raises(ValueError, match="المرسل ليس عضواً"):
            group.encrypt_group_message("team", "mallory", b"hi")

    def test_decrypt_unknown_group(self) -> None:
        group, _ = _fresh_group()
        encrypted = group.encrypt_group_message("team", "alice", b"hello")
        tampered = dict(encrypted, group_id="ghost")
        with pytest.raises(ValueError, match="غير موجودة"):
            group.decrypt_group_message(tampered, "bob")

    def test_decrypt_recipient_not_member(self) -> None:
        group, _ = _fresh_group()
        encrypted = group.encrypt_group_message("team", "alice", b"hello")
        with pytest.raises(ValueError, match="المستقبل ليس عضواً"):
            group.decrypt_group_message(encrypted, "mallory")

    def test_decrypt_stale_key_version(self) -> None:
        group, _ = _fresh_group()
        encrypted = group.encrypt_group_message("team", "alice", b"hello")
        group.remove_member_from_group("team", "bob", "alice")  # bumps version
        with pytest.raises(ValueError, match="لا يتطابق"):
            group.decrypt_group_message(encrypted, "alice")

    def test_roundtrip_after_member_removal(self) -> None:
        """Remaining members can still exchange messages after rotation."""
        group, _ = _fresh_group()
        group.remove_member_from_group("team", "bob", "alice")
        encrypted = group.encrypt_group_message("team", "alice", b"after rotation")
        assert group.decrypt_group_message(encrypted, "alice") == b"after rotation"


# ---------------------------------------------------------------------------
# secure_key_store — lookups and atomic-save guard
# ---------------------------------------------------------------------------


class TestSecureKeyStoreGaps:
    def test_get_missing_key_raises(self, tmp_path: Path) -> None:
        store = SecureKeyStore(str(tmp_path / "ks.json"))
        with pytest.raises(ValueError, match="not found"):
            store.get_key("ghost")

    def test_delete_missing_key_raises(self, tmp_path: Path) -> None:
        store = SecureKeyStore(str(tmp_path / "ks.json"))
        with pytest.raises(ValueError, match="not found"):
            store.delete_key("ghost")

    def test_atomic_save_cleans_temp_file_on_failure(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A failed save unlinks the temp file and re-raises."""
        store = SecureKeyStore(str(tmp_path / "ks.json"))
        store.store_key("k1", b"\x01" * 32)

        import json as json_mod

        def exploding_dump(*args, **kwargs):
            raise OSError("disk full")

        monkeypatch.setattr(json_mod, "dump", exploding_dump)
        with pytest.raises(OSError, match="disk full"):
            store.store_key("k2", b"\x02" * 32)

        leftovers = [p for p in tmp_path.iterdir() if p.name.startswith(".key_store_")]
        assert leftovers == []
        assert store.get_key("k1") == b"\x01" * 32  # untouched


# ---------------------------------------------------------------------------
# enhanced_kdf — KMS pepper, param guards, needs_rehash, PAKE failure
# ---------------------------------------------------------------------------


class _FakeKMS:
    """Minimal KMS provider stub for pepper-derivation tests."""

    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    def encrypt(self, key_id: str, plaintext: bytes) -> bytes:
        if self.fail:
            raise RuntimeError("KMS unavailable")
        return b"encrypted:" + plaintext


class TestEnhancedKDFGaps:
    def test_kms_pepper_without_provider_raises(self) -> None:
        provider = KMSPepperProvider(kms_provider=None)
        with pytest.raises(ValueError, match="No KMS provider configured"):
            provider._derive_kms_pepper("ctx")

    def test_kms_pepper_failure_wrapped_as_runtime_error(self) -> None:
        provider = KMSPepperProvider(kms_provider=_FakeKMS(fail=True))
        with pytest.raises(RuntimeError, match="KMS pepper derivation failed"):
            provider._derive_kms_pepper("ctx")

    def test_kms_pepper_deterministic_sha256(self) -> None:
        provider = KMSPepperProvider(kms_provider=_FakeKMS())
        pepper1 = provider._derive_kms_pepper("ctx")
        pepper2 = provider._derive_kms_pepper("ctx")
        assert pepper1 == pepper2 and len(pepper1) == 32

    def test_needs_rehash_passthrough(self) -> None:
        """A hash made with the SAME parameters does not need rehashing."""
        kdf = EnhancedKDF(enable_pepper=False)
        fresh = kdf.argon2_hasher.hash("some-password")
        assert kdf.needs_rehash(fresh) is False

    def test_require_params_incomplete_raises(self) -> None:
        params = KDFParameters.get_secure_defaults(KDFAlgorithm.ARGON2ID)
        broken = replace(params, iterations=None)
        with pytest.raises(ValueError, match="Incomplete KDF parameters"):
            EnhancedKDF._require_params(broken)

    def test_require_iterations_incomplete_raises(self) -> None:
        params = KDFParameters.get_secure_defaults(KDFAlgorithm.PBKDF2_SHA256)
        broken = replace(params, iterations=None)
        with pytest.raises(ValueError, match="iterations is required"):
            EnhancedKDF._require_iterations(broken)

    def test_benchmark_rejects_params_without_iterations(self, monkeypatch) -> None:
        params = KDFParameters.get_secure_defaults(KDFAlgorithm.ARGON2ID)
        broken = replace(params, iterations=None)
        monkeypatch.setattr(KDFParameters, "get_secure_defaults", lambda alg: broken)
        kdf = EnhancedKDF(enable_pepper=False)
        with pytest.raises(ValueError, match="requires iterations"):
            kdf.benchmark_kdf(KDFAlgorithm.ARGON2ID)

    def test_pake_authenticate_failure_returns_false(self) -> None:
        """Garbage records hit the catch-all (False, None) path."""
        pake = PAKEProtocol(EnhancedKDF(enable_pepper=False))
        ok, session = pake.authenticate("pw", b"\x00" * 128, b"\x01" * 128)
        assert ok is False and session is None


# ---------------------------------------------------------------------------
# enhanced_kdf_password — bytes password and salt-normalisation branches
# ---------------------------------------------------------------------------


class TestPasswordKDFGaps:
    def test_bytes_password_accepted(self) -> None:
        kdf = PasswordEnhancedKDF()
        from_bytes = kdf.derive_key(b"\x00\x01raw-bytes", salt=b"S" * 16)
        from_str = kdf.derive_key("pw", salt=b"S" * 16)
        assert len(from_bytes.key) == 32 and len(from_str.key) == 32

    def test_long_salt_truncated_for_argon2i(self) -> None:
        """A 32-byte salt is truncated to PyNaCl's 16-byte requirement."""
        from zyracrypt.key_management.enhanced_kdf_password import SecurityProfile

        kdf = PasswordEnhancedKDF()
        key, params = kdf._derive_argon2i(
            b"pw", bytes(range(32)), SecurityProfile.SENSITIVE, 32
        )
        assert len(key) == 32

    def test_long_salt_padded_for_small_salt(self) -> None:
        """A 4-byte salt is padded up to 16 bytes."""
        from zyracrypt.key_management.enhanced_kdf_password import SecurityProfile

        kdf = PasswordEnhancedKDF()
        key, _ = kdf._derive_argon2i(b"pw", b"tiny", SecurityProfile.SENSITIVE, 32)
        assert len(key) == 32

    def test_verify_accepts_str_and_bytes_password(self) -> None:
        kdf = PasswordEnhancedKDF()
        material = kdf.derive_key("pw", salt=b"S" * 16)
        assert kdf.verify_derived_key("pw", material) is True
        assert kdf.verify_derived_key(b"pw", material) is True

    def test_verify_rejects_wrong_password(self) -> None:
        kdf = PasswordEnhancedKDF()
        material = kdf.derive_key("pw", salt=bytes(range(40)))
        assert kdf.verify_derived_key("wrong", material) is False

    def test_verify_rejects_long_salt_argon2i(self) -> None:
        """The Argon2i verify branch normalises a >16-byte salt too."""
        from zyracrypt.key_management.enhanced_kdf_password import (
            DerivedKeyMaterial,
            KDFAlgorithm,
            SecurityProfile,
        )

        kdf = PasswordEnhancedKDF()
        key, params = kdf._derive_argon2i(
            b"pw", bytes(range(40)), SecurityProfile.SENSITIVE, 32
        )
        material = DerivedKeyMaterial(
            key=key,
            salt=bytes(range(40)),
            algorithm=KDFAlgorithm.ARGON2I,
            parameters=params,
            timestamp=0.0,
        )
        assert kdf.verify_derived_key("pw", material) is True
        assert kdf.verify_derived_key(b"wrong", material) is False


# ---------------------------------------------------------------------------
# homomorphic_encryption — prime edges, L-function, p==q loop, subtraction
# ---------------------------------------------------------------------------


class TestHomomorphicGaps:
    def test_is_prime_edges(self) -> None:
        assert is_prime(0) is False
        assert is_prime(1) is False
        assert is_prime(2) is True
        assert is_prime(3) is True
        assert is_prime(4) is False

    def test_l_function(self) -> None:
        """L(x) = (x - 1) / n with integer division."""
        from zyracrypt.advanced_features.homomorphic_encryption import (
            PaillierPrivateKey,
        )

        priv = PaillierPrivateKey(lambda_val=6, mu=1)
        assert priv.l_function(21, 5) == 4
        assert priv.l_function(1, 5) == 0

    def test_equal_primes_are_regenerated(self, monkeypatch) -> None:
        """The p==q loop forces a second draw when the first two collide."""
        import zyracrypt.advanced_features.homomorphic_encryption as homod

        primes = iter([104729, 104729, 104743])
        monkeypatch.setattr(homod, "generate_prime", lambda bits: next(primes))
        crypto = HomomorphicEncryption(key_size=64)
        pub, priv = crypto.generate_keypair()
        assert pub.n == 104729 * 104743
        assert crypto.decrypt_computation_result(
            crypto.encrypt_for_computation(7, pub), priv
        ) == 7

    def test_encrypted_subtraction(self) -> None:
        """Paillier subtraction: decrypt(E(m1) - E(m2)) == m1 - m2."""
        crypto = HomomorphicEncryption(key_size=1024)
        pub, priv = crypto.generate_keypair()
        c1 = crypto.encrypt_for_computation(100, pub)
        c2 = crypto.encrypt_for_computation(42, pub)
        diff = crypto.subtract_encrypted(c1, c2)
        assert crypto.decrypt_computation_result(diff, priv) == 58


# ---------------------------------------------------------------------------
# threshold_multisig — aggregation paths, mod inverse, unknown scheme
# ---------------------------------------------------------------------------


class TestThresholdMultisigGaps:
    def test_ecdsa_aggregate_concatenates_valid_signatures(self) -> None:
        from zyracrypt.advanced_features.threshold_multisig import SignatureScheme

        signer = ECDSAThresholdSigner()
        priv, pub = signer.generate_keypair()
        message = b"aggregate me"
        sigs = [
            PartialSignature(
                signer_id=f"s{i}",
                signature=signer.sign(priv, message),
                public_key=pub,
                timestamp=0.0,
                signature_scheme=SignatureScheme.ECDSA_P256,
            )
            for i in range(3)
        ]
        aggregated = signer.aggregate_signatures(sigs, message)
        assert aggregated == b"".join(s.signature for s in sigs)

    def test_ecdsa_aggregate_rejects_invalid_signature(self) -> None:
        from zyracrypt.advanced_features.threshold_multisig import SignatureScheme

        signer = ECDSAThresholdSigner()
        priv, pub = signer.generate_keypair()
        message = b"aggregate me"
        good = signer.sign(priv, message)
        bad = PartialSignature(
            signer_id="s0",
            signature=good[:-4] + b"\x00\x00\x00\x00",
            public_key=pub,
            timestamp=0.0,
            signature_scheme=SignatureScheme.ECDSA_P256,
        )
        sigs = [
            bad,
            PartialSignature(
                signer_id="s1",
                signature=good,
                public_key=pub,
                timestamp=0.0,
                signature_scheme=SignatureScheme.ECDSA_P256,
            ),
        ]
        assert signer.aggregate_signatures(sigs, message) is None

    def test_shamir_mod_inverse_negative_operand(self) -> None:
        shamir = ShamirSecretSharing()
        a = -7
        assert (a * shamir._mod_inverse(a, shamir.prime)) % shamir.prime == 1

    def test_aggregate_unknown_scheme_raises(self, tmp_path: Path) -> None:
        manager = MultisigManager(str(tmp_path / "ms.json"))
        with pytest.raises(ValueError, match="Unknown scheme"):
            manager.try_aggregate_signature("ghost", b"msg")

    def test_aggregate_unsigned_message_returns_none(self, tmp_path: Path) -> None:
        from zyracrypt.advanced_features.threshold_multisig import (
            MultisigPolicy,
            SignatureScheme,
            ThresholdType,
        )

        manager = MultisigManager(str(tmp_path / "ms.json"))
        policy = MultisigPolicy(
            scheme_id="2of3",
            signature_scheme=SignatureScheme.ED25519,
            threshold_type=ThresholdType.SIMPLE_MULTISIG,
            threshold=2,
            total_signers=3,
        )
        manager.policies[policy.scheme_id] = policy
        assert manager.try_aggregate_signature("2of3", b"never-signed") is None


# ---------------------------------------------------------------------------
# ibe_cryptography — uninitialized system and missing private key
# ---------------------------------------------------------------------------


class TestIBEGaps:
    def test_encrypt_before_initialization_raises(self, tmp_path: Path) -> None:
        manager = IBEKeyManager(str(tmp_path / "ibe"))
        with pytest.raises(ValueError, match="not initialized"):
            manager.encrypt_to_identity("alice@example.com", b"secret")

    def test_decrypt_without_private_key_raises(self, tmp_path: Path) -> None:
        manager = IBEKeyManager(str(tmp_path / "ibe2"))
        with pytest.raises(ValueError, match="No private key available"):
            manager.decrypt_with_identity("ghost@example.com", {"anything": 1})


# ---------------------------------------------------------------------------
# steganography_unit — delimiter-not-found extraction error
# ---------------------------------------------------------------------------


class TestStegoGaps:
    def test_extract_without_delimiter_raises(self, tmp_path: Path) -> None:
        """A pristine image carries no delimiter -> the ValueError path."""
        pytest.importorskip("PIL")
        from PIL import Image

        from zyracrypt.specialized_security.steganography_unit import (
            SteganographyUnit,
        )

        image_path = tmp_path / "plain.png"
        Image.new("RGB", (64, 64), color=(10, 20, 30)).save(image_path)
        unit = SteganographyUnit()
        with pytest.raises(ValueError, match="No embedded data or delimiter"):
            unit.extract_data(str(image_path))


# ---------------------------------------------------------------------------
# cli — JSON error object for an unreadable keypair bundle
# ---------------------------------------------------------------------------


class TestCliBundleJsonError:
    def test_sign_json_missing_bundle(self, tmp_path: Path, capsys) -> None:
        payload = tmp_path / "doc.txt"
        payload.write_bytes(b"sign me")
        from zyracrypt.cli import main

        rc = main(
            [
                "sign",
                str(payload),
                "--bundle",
                str(tmp_path / "nope.zck"),
                "-p",
                "pw",
                "--json",
            ]
        )
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        error_doc = json.loads(captured.err.strip())
        assert "cannot read keypair bundle" in error_doc["error"]
