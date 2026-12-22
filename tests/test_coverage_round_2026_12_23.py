"""Coverage round 2026-12-23: KMS provider, envelope KMS, side channels, homomorphic.

Targets the four modules that sat below the 90% coverage bar after the
2.10.0 release round:

* ``key_management/kms_provider.py`` (82%) — serialization roundtrips,
  AEAD context handling, wrap/unwrap/rotate/delete flows, EnvelopeKeyManager.
* ``key_management/envelope_encryption_kms.py`` (87%) — the AWS-KMS code
  paths (exercised with a fake ``kms_client``) and local-fallback errors.
* ``advanced_features/side_channel_protection.py`` (82%) — RSA blinding,
  constant-time table lookup, guard context managers and decorators.
* ``advanced_features/homomorphic_encryption.py`` (86%) — ciphertext
  arithmetic errors, range/no-key failures, voting and analytics examples.

Everything here runs in plain CI (no liboqs, no cloud credentials); the
three AWS-shaped tests skip gracefully when ``boto3`` is absent.
"""

import hashlib
import json
import time
from dataclasses import asdict

import pytest
from cryptography.exceptions import InvalidTag

from zyracrypt.advanced_features.homomorphic_encryption import (
    HomomorphicEncryption,
    PrivateDataAnalytics,
    SecureVotingSystem,
    create_homomorphic_system,
    mod_inverse,
)
from zyracrypt.advanced_features.side_channel_protection import (
    CacheAttackProtection,
    PowerAnalysisProtection,
    RSABlindingProtection,
    SideChannelGuard,
    TimingAttackProtection,
    cache_safe,
    power_analysis_safe,
    timing_safe,
)
from zyracrypt.key_management.envelope_encryption_kms import (
    EnvelopeEncryptionManager,
    KeyStorageLevel,
)
from zyracrypt.key_management.envelope_encryption_kms import KeyMetadata as EnvelopeKeyMetadata
from zyracrypt.key_management.envelope_encryption_kms import WrappedKey as EnvelopeWrappedKey
from zyracrypt.key_management.kms_provider import (
    EnvelopeKeyManager,
    KeyMetadata,
    KeyPurpose,
    KeyType,
    KMSProvider,
    LocalDevKMSProvider,
    WrappedKey,
)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _envelope_metadata(key_id: str, algorithm: str = "AES-256-GCM") -> EnvelopeKeyMetadata:
    """Build envelope KeyMetadata matching the manager's own layout."""
    return EnvelopeKeyMetadata(
        key_id=key_id,
        algorithm=algorithm,
        key_size=256,
        created_at=time.time(),
        purpose="unit-test",
        security_level=KeyStorageLevel.STANDARD,
        version=1,
    )


def _recompute_envelope_integrity(wrapped_key: EnvelopeWrappedKey) -> None:
    """Recompute the integrity tag after a test mutates the wrapped key.

    ``unwrap_key`` verifies the SHA-256 tag before anything else, so tests
    that deliberately swap ``wrapping_algorithm`` must refresh the tag to
    reach the branch under test.
    """
    metadata_dict = asdict(wrapped_key.metadata)
    metadata_dict["security_level"] = wrapped_key.metadata.security_level.value
    metadata_json = json.dumps(metadata_dict, sort_keys=True).encode()
    wrapped_key.integrity_check = hashlib.sha256(wrapped_key.wrapped_key + metadata_json).digest()


class _FakeKMSClient:
    """In-memory stand-in for the AWS KMS client used by the envelope manager."""

    def __init__(self) -> None:
        self.descriptions: dict[str, str] = {}
        self.encrypted: dict[bytes, bytes] = {}
        self.fail_list = False
        self.fail_create = False
        self.fail_encrypt = False
        self.created_ids: list[str] = []

    def list_keys(self, Limit: int = 100) -> dict:  # noqa: ARG002 - signature parity
        if self.fail_list:
            raise _client_error("list", "AccessDenied")
        return {"Keys": [{"KeyId": kid} for kid in self.descriptions]}

    def describe_key(self, KeyId: str) -> dict:
        return {"KeyMetadata": {"Description": self.descriptions[KeyId]}}

    def create_key(self, Description: str, KeyUsage: str, Origin: str) -> dict:
        if self.fail_create:
            raise _client_error("create", "LimitExceeded")
        kid = f"fake-key-{len(self.created_ids)}"
        self.created_ids.append(kid)
        self.descriptions[kid] = Description
        return {"KeyMetadata": {"KeyId": kid}}

    def enable_key_rotation(self, KeyId: str) -> dict:
        return {"Rotate": True, "KeyId": KeyId}

    def encrypt(self, KeyId: str, Plaintext: bytes) -> dict:
        if self.fail_encrypt:
            raise _client_error("encrypt", "Disabled")
        blob = b"blob-" + Plaintext[:8] + b"-" + bytes([len(self.encrypted) % 251])
        self.encrypted[blob] = Plaintext
        return {"CiphertextBlob": blob, "KeyId": KeyId}

    def decrypt(self, CiphertextBlob: bytes) -> dict:
        return {"Plaintext": self.encrypted[CiphertextBlob]}


def _client_error(operation: str, code: str):
    """Build a real ``ClientError`` (boto3 is required for these tests)."""
    pytest.importorskip("boto3", reason="AWS-shaped test needs boto3")
    from botocore.exceptions import ClientError

    return ClientError(
        {"Error": {"Code": code, "Message": f"{operation} denied by test double"}},
        operation,
    )


# ---------------------------------------------------------------------------
# kms_provider: serialization + LocalDevKMSProvider + EnvelopeKeyManager
# ---------------------------------------------------------------------------


class TestKMSSerialization:
    """KeyMetadata / WrappedKey roundtrips through their dict forms."""

    def test_key_metadata_roundtrip(self):
        meta = KeyMetadata(
            key_id="kid-1",
            key_type=KeyType.SYMMETRIC,
            purpose=KeyPurpose.ENCRYPTION,
            algorithm="AES-256",
            key_size=256,
            created_at=1234.5,
            expires_at=9999.0,
            owner="qa",
            description="roundtrip",
            tags={"env": "test"},
            usage_count=3,
            last_used=1234.6,
        )
        restored = KeyMetadata.from_dict(meta.to_dict())
        assert restored == meta

    def test_key_metadata_defaults_roundtrip(self):
        meta = KeyMetadata(
            key_id="kid-2",
            key_type=KeyType.SYMMETRIC,
            purpose=KeyPurpose.KEY_WRAPPING,
            algorithm="AES-256",
            key_size=256,
            created_at=1.0,
        )
        restored = KeyMetadata.from_dict(meta.to_dict())
        assert restored.expires_at is None
        assert restored.tags == {}
        assert restored.usage_count == 0

    def test_wrapped_key_roundtrip(self):
        meta = KeyMetadata(
            key_id="kid-3",
            key_type=KeyType.SYMMETRIC,
            purpose=KeyPurpose.KEY_WRAPPING,
            algorithm="AES-256",
            key_size=256,
            created_at=2.0,
        )
        wrapped = WrappedKey(
            key_id="wk-1",
            wrapped_key=b"\x01" * 32,
            kek_id="kid-3",
            algorithm="AES-256-GCM",
            metadata=meta,
            wrapped_at=3.0,
        )
        restored = WrappedKey.from_dict(wrapped.to_dict())
        # ``tags=None`` serializes as {} by design, so compare field-wise.
        assert restored.wrapped_key == wrapped.wrapped_key
        assert restored.kek_id == wrapped.kek_id
        assert restored.algorithm == wrapped.algorithm
        assert restored.wrapped_at == wrapped.wrapped_at
        assert restored.metadata.key_id == wrapped.metadata.key_id
        assert restored.metadata.purpose == wrapped.metadata.purpose


class TestAbstractKMSProviderBodies:
    """The ABC method bodies are plain ``pass`` stubs; exercise them via super()."""

    class _Probe(KMSProvider):
        """Calls every abstract body through ``super()`` to document no-op stubs."""

        def generate_key(self, key_spec, key_usage, metadata=None):
            return super().generate_key(key_spec, key_usage, metadata)

        def encrypt(self, key_id, plaintext, context=None):
            return super().encrypt(key_id, plaintext, context)

        def decrypt(self, key_id, ciphertext, context=None):
            return super().decrypt(key_id, ciphertext, context)

        def wrap_key(self, kek_id, key_material):
            return super().wrap_key(kek_id, key_material)

        def unwrap_key(self, kek_id, wrapped_key):
            return super().unwrap_key(kek_id, wrapped_key)

        def rotate_key(self, key_id):
            return super().rotate_key(key_id)

        def delete_key(self, key_id, schedule_days=7):
            return super().delete_key(key_id, schedule_days)

        def get_key_metadata(self, key_id):
            return super().get_key_metadata(key_id)

    def test_all_abstract_bodies_are_noops(self):
        probe = self._Probe()
        assert probe.generate_key("AES-256", KeyPurpose.ENCRYPTION) is None
        assert probe.encrypt("k", b"data") is None
        assert probe.decrypt("k", b"data") is None
        assert probe.wrap_key("k", b"mat") is None
        assert probe.unwrap_key("k", b"wrap") is None
        assert probe.rotate_key("k") is None
        assert probe.delete_key("k") is None
        assert probe.get_key_metadata("k") is None


class TestLocalDevKMSProvider:
    """AEAD behaviour, error paths and storage robustness of the dev KMS."""

    def _provider(self, tmp_path):
        return LocalDevKMSProvider(storage_path=str(tmp_path / "dev_kms.json"))

    def test_generate_chacha20_key(self, tmp_path):
        provider = self._provider(tmp_path)
        key_id = provider.generate_key("ChaCha20", KeyPurpose.ENCRYPTION)
        assert key_id in provider.keys
        material = provider.keys[key_id]["key_material"]
        import base64

        assert len(base64.b64decode(material)) == 32

    def test_generate_unsupported_spec_raises(self, tmp_path):
        provider = self._provider(tmp_path)
        with pytest.raises(ValueError, match="Unsupported key spec"):
            provider.generate_key("DES", KeyPurpose.ENCRYPTION)

    def test_encrypt_decrypt_with_context(self, tmp_path):
        provider = self._provider(tmp_path)
        key_id = provider.generate_key("AES-256", KeyPurpose.ENCRYPTION)
        ciphertext = provider.encrypt(key_id, b"secret payload", context={"tenant": "acme"})
        plaintext = provider.decrypt(key_id, ciphertext, context={"tenant": "acme"})
        assert plaintext == b"secret payload"

    def test_decrypt_with_wrong_context_fails(self, tmp_path):
        provider = self._provider(tmp_path)
        key_id = provider.generate_key("AES-256", KeyPurpose.ENCRYPTION)
        ciphertext = provider.encrypt(key_id, b"secret payload", context={"tenant": "acme"})
        with pytest.raises(InvalidTag):
            provider.decrypt(key_id, ciphertext, context={"tenant": "evil"})

    def test_encrypt_decrypt_unknown_key_raises(self, tmp_path):
        provider = self._provider(tmp_path)
        with pytest.raises(ValueError, match="Key not found"):
            provider.encrypt("nope", b"data")
        with pytest.raises(ValueError, match="Key not found"):
            provider.decrypt("nope", b"data")

    def test_wrap_unwrap_roundtrip(self, tmp_path):
        provider = self._provider(tmp_path)
        kek_id = provider.generate_key("AES-256", KeyPurpose.KEY_WRAPPING)
        wrapped = provider.wrap_key(kek_id, b"raw-dek-material")
        assert provider.unwrap_key(kek_id, wrapped) == b"raw-dek-material"

    def test_wrap_unwrap_unknown_kek_raises(self, tmp_path):
        provider = self._provider(tmp_path)
        with pytest.raises(ValueError, match="KEK not found"):
            provider.wrap_key("no-kek", b"mat")
        with pytest.raises(ValueError, match="KEK not found"):
            provider.unwrap_key("no-kek", b"\x00" * 28)

    def test_unwrap_tampered_blob_fails(self, tmp_path):
        provider = self._provider(tmp_path)
        kek_id = provider.generate_key("AES-256", KeyPurpose.KEY_WRAPPING)
        wrapped = provider.wrap_key(kek_id, b"raw-dek-material")
        tampered = wrapped[:12] + bytes([wrapped[12] ^ 0xFF]) + wrapped[13:]
        with pytest.raises(InvalidTag):
            provider.unwrap_key(kek_id, tampered)

    def test_rotate_and_delete_key(self, tmp_path):
        provider = self._provider(tmp_path)
        key_id = provider.generate_key("AES-256", KeyPurpose.ENCRYPTION)
        new_id = provider.rotate_key(key_id)
        assert "-rotated-" in new_id
        assert provider.delete_key(key_id) is True
        assert provider.keys[key_id]["status"] == "scheduled_for_deletion"
        assert provider.delete_key("ghost-key") is False

    def test_rotate_aes128_and_unsupported_algorithm(self, tmp_path):
        provider = self._provider(tmp_path)
        aes128 = provider.generate_key("AES-128", KeyPurpose.ENCRYPTION)
        rotated = provider.rotate_key(aes128)
        assert provider.keys[rotated]["algorithm"] == "AES-128"
        chacha = provider.generate_key("ChaCha20", KeyPurpose.ENCRYPTION)
        provider.keys[chacha]["algorithm"] = "3DES"
        with pytest.raises(ValueError, match="Cannot rotate"):
            provider.rotate_key(chacha)

    def test_get_key_metadata_strips_key_material(self, tmp_path):
        provider = self._provider(tmp_path)
        key_id = provider.generate_key("AES-256", KeyPurpose.ENCRYPTION)
        info = provider.get_key_metadata(key_id)
        assert "key_material" not in info
        assert info["algorithm"] == "AES-256"
        with pytest.raises(ValueError, match="Key not found"):
            provider.get_key_metadata("ghost")

    def test_corrupt_storage_file_is_tolerated(self, tmp_path):
        storage = tmp_path / "broken_kms.json"
        storage.write_text("{ this is not json")
        provider = LocalDevKMSProvider(storage_path=str(storage))
        # The corrupt content is discarded and only the auto-created master
        # KEK is present — loading must not raise.
        assert list(provider.keys) == ["master_kek"]

    def test_load_wrapped_keys_corrupt_file_is_tolerated(self, tmp_path):
        storage = tmp_path / "broken_envelope.json"
        storage.write_text("[not a dict")
        manager = EnvelopeKeyManager(self._provider(tmp_path), storage_path=str(storage))
        assert manager.wrapped_keys == {}


class TestEnvelopeKeyManager:
    """DEK lifecycle on top of the local dev KMS."""

    def _manager(self, tmp_path):
        return EnvelopeKeyManager(
            LocalDevKMSProvider(storage_path=str(tmp_path / "kms.json")),
            storage_path=str(tmp_path / "envelope.json"),
        )

    def test_master_kek_created_once(self, tmp_path):
        manager = self._manager(tmp_path)
        kek_id = manager._ensure_master_kek()
        assert manager._ensure_master_kek() == kek_id

    def test_generate_and_get_dek_roundtrip(self, tmp_path):
        manager = self._manager(tmp_path)
        key_id = manager.generate_dek("AES-256")
        assert manager.get_dek(key_id) == manager.get_dek(key_id)
        assert len(manager.get_dek(key_id)) == 32

    def test_generate_dek_aes128(self, tmp_path):
        manager = self._manager(tmp_path)
        key_id = manager.generate_dek("AES-128")
        assert len(manager.get_dek(key_id)) == 16

    def test_get_and_rotate_unknown_dek_raises(self, tmp_path):
        manager = self._manager(tmp_path)
        with pytest.raises(ValueError, match="Key not found"):
            manager.get_dek("ghost")
        with pytest.raises(ValueError, match="Key not found"):
            manager.rotate_dek("ghost")

    def test_generate_dek_chacha20_and_unsupported(self, tmp_path):
        manager = self._manager(tmp_path)
        key_id = manager.generate_dek("ChaCha20")
        assert manager.wrapped_keys[key_id].metadata.algorithm == "ChaCha20"
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            manager.generate_dek("3DES")

    def test_get_dek_expired_raises(self, tmp_path):
        manager = self._manager(tmp_path)
        key_id = manager.generate_dek("AES-256")
        manager.wrapped_keys[key_id].metadata.expires_at = time.time() - 10
        with pytest.raises(ValueError, match="Key expired"):
            manager.get_dek(key_id)

    def test_rotate_dek(self, tmp_path):
        manager = self._manager(tmp_path)
        old_id = manager.generate_dek("AES-256")
        new_id = manager.rotate_dek(old_id)
        assert new_id != old_id
        assert len(manager.get_dek(new_id)) == 32

    def test_delete_key_secure_delete_zeroes_material(self, tmp_path):
        manager = self._manager(tmp_path)
        key_id = manager.generate_dek("AES-256")
        wrapped = manager.wrapped_keys[key_id]
        assert manager.delete_key(key_id, secure_delete=True) is True
        assert wrapped.wrapped_key == b"\x00" * len(wrapped.wrapped_key)
        assert key_id not in manager.wrapped_keys
        assert manager.delete_key("ghost") is False

    def test_list_keys_metadata_flag(self, tmp_path):
        manager = self._manager(tmp_path)
        manager.generate_dek("AES-256")
        manager.generate_dek("ChaCha20")
        full = manager.list_keys(include_metadata=True)
        minimal = manager.list_keys(include_metadata=False)
        assert len(full) == len(minimal) == 2
        assert "metadata" in full[0]
        assert "metadata" not in minimal[0]
        assert minimal[0]["algorithm"] in {"AES-256", "ChaCha20"}

    def test_get_key_metadata_unknown_raises(self, tmp_path):
        manager = self._manager(tmp_path)
        with pytest.raises(ValueError, match="Key not found"):
            manager.get_key_metadata("ghost")


# ---------------------------------------------------------------------------
# envelope_encryption_kms: local fallback errors + AWS-shaped paths
# ---------------------------------------------------------------------------


class TestEnvelopeEncryptionLocalFallback:
    """Local wrapping paths of EnvelopeEncryptionManager (no cloud)."""

    def _manager(self):
        return EnvelopeEncryptionManager()

    def test_generate_and_roundtrip(self):
        manager = self._manager()
        key_id, wrapped = manager.generate_data_encryption_key("unit-test")
        material = manager.unwrap_key(wrapped)
        assert wrapped.metadata.key_id == key_id
        assert len(material) == 32

    def test_encrypt_decrypt_data_roundtrip(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        encrypted = manager.encrypt_with_wrapped_key(wrapped, b"payload for the vault")
        plaintext = manager.decrypt_with_wrapped_key(wrapped, encrypted)
        assert plaintext == b"payload for the vault"

    def test_unwrap_cache_hit_returns_same_material(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        first = manager.unwrap_key(wrapped)
        second = manager.unwrap_key(wrapped)
        assert first == second

    def test_local_unwrap_without_master_key_raises(self):
        manager = self._manager()
        manager.local_master_key = None
        with pytest.raises(RuntimeError, match="No local master key"):
            manager._local_unwrap_key(b"\x00" * 44)

    def test_local_wrap_without_master_key_raises(self):
        manager = self._manager()
        manager.local_master_key = None
        with pytest.raises(RuntimeError, match="No local master key"):
            manager._local_wrap_key(b"k" * 32)

    def test_unwrap_aws_kms_unavailable_raises(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        wrapped.wrapping_algorithm = "AWS-KMS"
        _recompute_envelope_integrity(wrapped)
        manager.kms_available = False
        manager.kms_client = None
        with pytest.raises(RuntimeError, match="KMS not available"):
            manager.unwrap_key(wrapped)

    def test_unwrap_unknown_algorithm_raises(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        wrapped.wrapping_algorithm = "bogus-wrapping"
        _recompute_envelope_integrity(wrapped)
        with pytest.raises(ValueError, match="Unknown wrapping algorithm"):
            manager.unwrap_key(wrapped)

    def test_unwrap_tampered_integrity_raises(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        wrapped.wrapped_key = wrapped.wrapped_key + b"\x00"
        with pytest.raises(ValueError, match="Integrity check failed"):
            manager.unwrap_key(wrapped)

    def test_encrypt_decrypt_unsupported_algorithm_raises(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        wrapped.metadata.algorithm = "DES"
        _recompute_envelope_integrity(wrapped)  # reach the branch, not the tag check
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            manager.encrypt_with_wrapped_key(wrapped, b"data")
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            manager.decrypt_with_wrapped_key(wrapped, {"nonce": b"\x00" * 12})

    def test_finally_clears_bytearray_key_material(self, monkeypatch):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        real_material = manager.unwrap_key(wrapped)

        # Encrypt path: the guard zeroes the buffer it was handed.
        buffer = bytearray(real_material)
        monkeypatch.setattr(manager, "unwrap_key", lambda _wk: buffer)
        encrypted = manager.encrypt_with_wrapped_key(wrapped, b"clear-me")
        assert all(byte == 0 for byte in buffer)

        # Decrypt path: same zeroing guarantee on a fresh copy.
        buffer2 = bytearray(real_material)
        monkeypatch.setattr(manager, "unwrap_key", lambda _wk: buffer2)
        plaintext = manager.decrypt_with_wrapped_key(wrapped, encrypted)
        assert plaintext == b"clear-me"
        assert all(byte == 0 for byte in buffer2)

    def test_export_import_roundtrip(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        exported = manager.export_wrapped_key(wrapped)
        imported = manager.import_wrapped_key(exported)
        assert imported.metadata.key_id == wrapped.metadata.key_id
        assert imported.wrapped_key == wrapped.wrapped_key

    def test_export_with_plain_string_security_level(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        wrapped.metadata.security_level = "hsm_backed"
        exported = manager.export_wrapped_key(wrapped)
        assert json.loads(exported)["metadata"]["security_level"] == "hsm_backed"

    def test_import_valid_string_security_level_maps_to_enum(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        exported = json.loads(manager.export_wrapped_key(wrapped))
        exported["metadata"]["security_level"] = "hsm_backed"
        imported = manager.import_wrapped_key(json.dumps(exported))
        assert imported.metadata.security_level == KeyStorageLevel.HSM_BACKED

    def test_import_unknown_security_level_falls_back_to_standard(self):
        manager = self._manager()
        _, wrapped = manager.generate_data_encryption_key("unit-test")
        exported = json.loads(manager.export_wrapped_key(wrapped))
        exported["metadata"]["security_level"] = "not-a-level"
        imported = manager.import_wrapped_key(json.dumps(exported))
        assert imported.metadata.security_level == KeyStorageLevel.STANDARD


class TestEnvelopeEncryptionKMSPaths:
    """AWS-KMS code paths driven by the fake client (skipped without boto3)."""

    def test_master_key_reuse_then_create(self):
        pytest.importorskip("boto3", reason="needs boto3")
        manager = EnvelopeEncryptionManager()
        fake = _FakeKMSClient()
        manager.kms_client = fake
        manager.kms_available = True

        first = manager._get_or_create_master_key()
        assert fake.created_ids == [first]

        second = manager._get_or_create_master_key()
        assert second == first  # found via list+describe, not re-created
        assert len(fake.created_ids) == 1

    def test_master_key_creation_failure_raises_runtime_error(self):
        pytest.importorskip("boto3", reason="needs boto3")
        manager = EnvelopeEncryptionManager()
        fake = _FakeKMSClient()
        fake.fail_create = True
        manager.kms_client = fake
        manager.kms_available = True
        with pytest.raises(RuntimeError, match="Failed to create master key"):
            manager._get_or_create_master_key()

    def test_kms_wrap_unwrap_roundtrip(self):
        pytest.importorskip("boto3", reason="needs boto3")
        manager = EnvelopeEncryptionManager()
        fake = _FakeKMSClient()
        manager.kms_client = fake
        manager.kms_available = True
        manager.master_key_id = manager._get_or_create_master_key()

        material = b"\x11" * 32
        blob = manager._kms_wrap_key(material)
        wrapped = EnvelopeWrappedKey(
            wrapped_key=blob,
            wrapping_algorithm="AWS-KMS",
            metadata=_envelope_metadata("kms-dek"),
            integrity_check=b"\x00" * 32,
        )
        _recompute_envelope_integrity(wrapped)
        assert manager.unwrap_key(wrapped) == material

    def test_kms_wrap_failure_raises_runtime_error(self):
        pytest.importorskip("boto3", reason="needs boto3")
        manager = EnvelopeEncryptionManager()
        fake = _FakeKMSClient()
        fake.fail_encrypt = True
        manager.kms_client = fake
        manager.kms_available = True
        manager.master_key_id = "fake-master"
        with pytest.raises(RuntimeError, match="KMS encryption failed"):
            manager._kms_wrap_key(b"\x22" * 32)


# ---------------------------------------------------------------------------
# side_channel_protection
# ---------------------------------------------------------------------------


class TestRSABlinding:
    """Blind/unblind roundtrip equals the raw RSA signature."""

    def _rsa_keypair(self):
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = key.private_numbers()
        n = numbers.public_numbers.n
        e = numbers.public_numbers.e
        d = numbers.d
        return n, e, d

    def test_blind_unblind_roundtrip(self):
        n, e, d = self._rsa_keypair()
        protection = RSABlindingProtection()
        blinding = protection.generate_blinding_factor(e, n.bit_length())
        assert len(blinding) == (n.bit_length() + 7) // 8

        message = b"\x04" * 16
        blinded = protection.blind_message(message, blinding, n, e)
        blinded_int = int.from_bytes(blinded, "big")
        blind_signature = pow(blinded_int, d, n).to_bytes((n.bit_length() + 7) // 8, "big")
        unblinded = protection.unblind_signature(blind_signature, blinding, n)

        expected = pow(int.from_bytes(message, "big"), d, n)
        assert int.from_bytes(unblinded, "big") == expected

    def test_blinding_factor_is_random_per_call(self):
        n, e, _ = self._rsa_keypair()
        protection = RSABlindingProtection()
        first = protection.generate_blinding_factor(e, n.bit_length())
        second = protection.generate_blinding_factor(e, n.bit_length())
        assert first != second


class TestConstantTimeHelpers:
    """Timing-attack helpers behave correctly on both branches."""

    def test_constant_time_table_lookup(self):
        table = [b"alpha-", b"beta--", b"gamma="]
        assert CacheAttackProtection.constant_time_table_lookup(table, 0) == b"alpha-"
        assert CacheAttackProtection.constant_time_table_lookup(table, 1) == b"beta--"
        assert CacheAttackProtection.constant_time_table_lookup(table, 2) == b"gamma="

    def test_constant_time_table_lookup_errors(self):
        table = [b"aa", b"bb"]
        with pytest.raises(ValueError, match="Empty table"):
            CacheAttackProtection.constant_time_table_lookup([], 0)
        with pytest.raises(ValueError, match="out of bounds"):
            CacheAttackProtection.constant_time_table_lookup(table, 2)
        with pytest.raises(ValueError, match="same length"):
            CacheAttackProtection.constant_time_table_lookup([b"aa", b"bbbb"], 0)

    def test_timing_safe_hmac_verify(self):
        key = b"shared-hmac-key"
        expected = b"authentic-message"
        assert TimingAttackProtection.timing_safe_hmac_verify(expected, expected, key) is True
        assert TimingAttackProtection.timing_safe_hmac_verify(expected, b"tampered!!", key) is False

    def test_secure_random_delay_returns_quickly(self):
        start = time.monotonic()
        TimingAttackProtection.secure_random_delay(min_ms=0, max_ms=1)
        assert time.monotonic() - start < 0.5

    def test_constant_time_string_compare(self):
        assert TimingAttackProtection.constant_time_compare(b"abc", b"abc") is True
        assert TimingAttackProtection.constant_time_compare(b"abc", b"abd") is False


class TestSideChannelGuard:
    """Guard context managers, comparison branches and decorators."""

    def test_guard_context_manager_runs_cleanup(self):
        guard = SideChannelGuard(
            protect_timing=True, protect_cache=True, secure_memory=True, random_delay=False
        )
        with guard as entered:
            assert entered is guard
            assert guard.secure_compare(b"same", b"same") is True
            assert guard.secure_compare(b"same", b"diff") is False

    def test_guard_without_timing_uses_plain_compare(self):
        guard = SideChannelGuard(protect_timing=False, protect_cache=False, secure_memory=False)
        assert guard.secure_compare(b"x", b"x") is True
        assert guard.secure_compare(b"x", b"y") is False

    def test_guard_as_decorator(self):
        guard = SideChannelGuard(protect_timing=True, protect_cache=False, secure_memory=False)

        @guard
        def double(value: int) -> int:
            return value * 2

        assert double(21) == 42

    def test_timing_safe_decorator(self):
        @timing_safe
        def add(a: int, b: int) -> int:
            return a + b

        assert add(2, 3) == 5
        assert add.__name__ == "add"

    def test_cache_safe_decorator(self):
        @cache_safe
        def echo(value: bytes) -> bytes:
            return value

        assert echo(b"cached") == b"cached"

    def test_power_analysis_safe_decorator(self):
        @power_analysis_safe
        def secret_op(value: int) -> int:
            return value + 1

        assert secret_op(41) == 42
        assert secret_op.__name__ == "secret_op"

    def test_power_analysis_helpers_run(self):
        PowerAnalysisProtection.dummy_operations(count=1)
        PowerAnalysisProtection.randomize_execution_path()

    def test_guard_random_delay_exit(self):
        guard = SideChannelGuard(
            protect_timing=False, protect_cache=False, secure_memory=False, random_delay=True
        )
        with guard:
            pass  # __exit__ runs the bounded random delay

    def test_secure_memory_manager_zeroizes(self):
        from zyracrypt.advanced_features.side_channel_protection import SecureMemoryManager

        manager = SecureMemoryManager()
        buffer = manager.allocate_secure(16)
        buffer[:5] = b"aaa" + b"\x00" * 2
        manager.secure_free(buffer)
        assert all(byte == 0 for byte in buffer)
        manager.cleanup_all()


# ---------------------------------------------------------------------------
# homomorphic_encryption
# ---------------------------------------------------------------------------


class TestPaillierHelpers:
    """Math helper failure paths."""

    def test_mod_inverse_non_coprime_raises(self):
        with pytest.raises(ValueError, match="Modular inverse does not exist"):
            mod_inverse(2, 4)

    def test_mod_inverse_roundtrip(self):
        inverse = mod_inverse(3, 11)
        assert (3 * inverse) % 11 == 1


class TestPaillierCiphertextArithmetic:
    """Homomorphic addition, scalar multiplication and subtraction."""

    @pytest.fixture(scope="class")
    def system(self):
        return create_homomorphic_system(key_size=512)

    def test_addition_roundtrip(self, system):
        ciphertext_a = system.encrypt_for_computation(120, system.public_key)
        ciphertext_b = system.encrypt_for_computation(55, system.public_key)
        total = system.decrypt_computation_result(ciphertext_a + ciphertext_b)
        assert total == 175

    def test_subtraction_roundtrip(self, system):
        ciphertext_a = system.encrypt_for_computation(500, system.public_key)
        ciphertext_b = system.encrypt_for_computation(123, system.public_key)
        difference = system.decrypt_computation_result(ciphertext_a - ciphertext_b)
        assert difference == 377

    def test_scalar_multiplication_both_sides(self, system):
        ciphertext = system.encrypt_for_computation(21, system.public_key)
        assert system.decrypt_computation_result(ciphertext * 4) == 84
        assert system.decrypt_computation_result(3 * ciphertext) == 63

    def test_mixed_key_arithmetic_raises(self, system):
        other = create_homomorphic_system(key_size=512)
        mine = system.encrypt_for_computation(10, system.public_key)
        theirs = other.encrypt_for_computation(10, other.public_key)
        with pytest.raises(ValueError, match="different keys"):
            _ = mine + theirs
        with pytest.raises(ValueError, match="different keys"):
            _ = mine - theirs


class TestHomomorphicEncryptionErrors:
    """Encrypt/decrypt guard rails."""

    def test_encrypt_without_public_key_raises(self):
        system = HomomorphicEncryption(key_size=512)
        with pytest.raises(ValueError, match="No public key available"):
            system.encrypt_for_computation(1)

    def test_decrypt_without_private_key_raises(self):
        system = HomomorphicEncryption(key_size=512)
        system.generate_keypair()
        ciphertext = system.encrypt_for_computation(7, system.public_key)
        system.private_key = None
        with pytest.raises(ValueError, match="No private key available"):
            system.decrypt_computation_result(ciphertext)

    def test_encrypt_out_of_range_raises(self):
        system = create_homomorphic_system(key_size=512)
        with pytest.raises(ValueError, match="range"):
            system.encrypt_for_computation(-1)
        with pytest.raises(ValueError, match="range"):
            system.encrypt_for_computation(system.public_key.n)


class TestSecureVotingSystem:
    """End-to-end encrypted tally."""

    def test_tally_and_vote_count(self):
        voting = SecureVotingSystem(key_size=512)
        assert voting.tally_votes() == 0
        assert voting.get_vote_count() == 0
        for vote in (1, 0, 1, 1, 0, 1):
            voting.cast_vote(vote)
        assert voting.get_vote_count() == 6
        assert voting.tally_votes() == 4


class TestPrivateDataAnalytics:
    """Privacy-preserving analytics helpers."""

    def test_encrypted_sum_and_average(self):
        analytics = PrivateDataAnalytics(key_size=512)
        assert analytics.compute_encrypted_sum([10, 20, 30]) == 60
        assert analytics.compute_encrypted_average([10, 20, 30, 40]) == 25.0

    def test_weighted_sum_roundtrip(self):
        analytics = PrivateDataAnalytics(key_size=512)
        assert analytics.compute_weighted_sum([2, 4, 6], [1, 2, 3]) == 28

    def test_weighted_sum_length_mismatch_raises(self):
        analytics = PrivateDataAnalytics(key_size=512)
        with pytest.raises(ValueError, match="same length"):
            analytics.compute_weighted_sum([1, 2], [1])


class TestCoreCryptographyDefensiveGuards:
    """The two fail-loud defensive branches left in core_cryptography."""

    def test_streaming_instance_without_key_or_password_fails_loudly(self):
        import io

        from zyracrypt.core_cryptography.streaming_encryption import (
            StreamFormatError,
            StreamingEncryption,
        )

        stream = StreamingEncryption.from_password("guard-check-password")
        stream._key = None
        stream._password = None
        with pytest.raises(StreamFormatError, match="holds a raw key"):
            stream.encrypt_stream(b"guard payload", io.BytesIO())

    def test_unhandled_symmetric_recommendation_fails_loudly(self, monkeypatch):
        from types import SimpleNamespace

        from zyracrypt.core_cryptography.enhanced_algorithm_manager import (
            CryptographicPurpose,
            EnhancedAlgorithmManager,
            SecurityLevel,
        )

        manager = EnhancedAlgorithmManager()
        fake_recommendation = SimpleNamespace(algorithm="3DES", rationale="guard probe")
        monkeypatch.setattr(
            manager,
            "recommend_algorithm",
            lambda *args, **kwargs: fake_recommendation,
        )
        with pytest.raises(RuntimeError, match="No encryption path"):
            manager.encrypt_with_recommended_algorithm(b"guard payload", SecurityLevel.HIGH)
        # The real recommendation path stays intact for supported algorithms.
        real = EnhancedAlgorithmManager().encrypt_with_recommended_algorithm(
            b"real payload", SecurityLevel.HIGH
        )
        assert real["method"] == "Symmetric"
        assert real["algorithm"] in {"AES-GCM", "ChaCha20-Poly1305"}
