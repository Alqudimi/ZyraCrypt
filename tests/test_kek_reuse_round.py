"""Cross-instance master-KEK reuse for ``EnvelopeKeyManager``.

Dev round 2026-12-23: the 2.10.1 fix made the master KEK stable *within*
one manager instance, but a fresh instance on the same provider/storage
still minted another KEK because the historical ``wrapped_keys`` lookup
can never match a generated KEK. ``_ensure_master_kek`` now reuses a
``role: master_kek`` key from the provider's own store when it exposes
one — preferring the KEK that the stored DEKs actually reference, then
the oldest — and only mints when nothing reusable exists.
"""

import secrets
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from zyracrypt.key_management.kms_provider import (
    EnvelopeKeyManager,
    KeyMetadata,
    KeyPurpose,
    KeyType,
    KMSProvider,
    LocalDevKMSProvider,
    WrappedKey,
)


def make_provider(tmp: Path) -> LocalDevKMSProvider:
    """Fresh dev KMS provider bound to an isolated storage file."""
    return LocalDevKMSProvider(str(tmp / "dev_kms_keys.json"))


def master_kek_ids(provider: LocalDevKMSProvider) -> list[str]:
    """Ids of every role=master_kek key currently in the provider store."""
    return [
        key_id
        for key_id, entry in provider.keys.items()
        if entry.get("metadata", {}).get("role") == "master_kek"
    ]


class StorelessKMS(KMSProvider):
    """Minimal KMS stub without a queryable key store (``keys`` attr).

    Wraps key material with AES-256-GCM under per-id keys held in a
    private store, so wrap/unwrap round trips are real; the store is
    deliberately not exposed as ``keys`` to exercise the no-store path.
    """

    def __init__(self) -> None:
        self._store: dict[str, bytes] = {}
        self._counter = 0

    def generate_key(
        self, key_spec: str, key_usage: KeyPurpose, metadata: dict | None = None
    ) -> str:
        self._counter += 1
        key_id = f"stub-{self._counter}"
        self._store[key_id] = secrets.token_bytes(32)
        return key_id

    def encrypt(self, key_id: str, plaintext: bytes, context: dict | None = None) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._store[key_id]).encrypt(nonce, plaintext, None)

    def decrypt(self, key_id: str, ciphertext: bytes, context: dict | None = None) -> bytes:
        return AESGCM(self._store[key_id]).decrypt(ciphertext[:12], ciphertext[12:], None)

    def wrap_key(self, kek_id: str, key_material: bytes) -> bytes:
        return self.encrypt(kek_id, key_material)

    def unwrap_key(self, kek_id: str, wrapped_key: bytes) -> bytes:
        return self.decrypt(kek_id, wrapped_key)

    def rotate_key(self, key_id: str) -> str:
        new_id = self.generate_key("AES-256", KeyPurpose.KEY_WRAPPING)
        self._store[new_id] = self._store[key_id]
        return new_id

    def delete_key(self, key_id: str, schedule_days: int = 7) -> bool:
        return self._store.pop(key_id, None) is not None

    def get_key_metadata(self, key_id: str) -> dict:
        return {"key_id": key_id, "algorithm": "AES-256"}


class TestCrossInstanceReuse:
    """Happy paths: a fresh instance reuses the provider's master KEK."""

    def test_fresh_instance_reuses_provider_master_kek(self, tmp_path: Path) -> None:
        provider = make_provider(tmp_path)
        first = EnvelopeKeyManager(provider, storage_path=str(tmp_path / "e1.json"))
        second = EnvelopeKeyManager(provider, storage_path=str(tmp_path / "e2.json"))

        assert second.master_kek_id == first.master_kek_id
        assert master_kek_ids(provider) == [first.master_kek_id]

    def test_reuse_keeps_holding_across_many_instances(self, tmp_path: Path) -> None:
        provider = make_provider(tmp_path)
        managers = [
            EnvelopeKeyManager(provider, storage_path=str(tmp_path / f"e{i}.json"))
            for i in range(4)
        ]
        kek_ids = {manager.master_kek_id for manager in managers}
        assert len(kek_ids) == 1
        assert len(master_kek_ids(provider)) == 1

    def test_prefers_kek_referenced_by_stored_deks(self, tmp_path: Path) -> None:
        provider = make_provider(tmp_path)
        first = EnvelopeKeyManager(provider, storage_path=str(tmp_path / "e.json"))
        dek_id = first.generate_dek("AES-256")

        # A later master-KEK rotation leaves two role=master_kek keys in the
        # provider store; a fresh instance must pick the KEK the DEKs use.
        provider.generate_key(
            "AES-256",
            KeyPurpose.KEY_WRAPPING,
            {"description": "Rotated KEK", "role": "master_kek"},
        )
        second = EnvelopeKeyManager(provider, storage_path=str(tmp_path / "e.json"))

        assert second.master_kek_id == first.master_kek_id
        assert second.get_dek(dek_id) == first.get_dek(dek_id)

    def test_dek_roundtrip_across_instances(self, tmp_path: Path) -> None:
        provider = make_provider(tmp_path)
        storage = str(tmp_path / "e.json")
        first = EnvelopeKeyManager(provider, storage_path=storage)
        dek_id = first.generate_dek("AES-256", metadata={"service": "orders"})
        material = first.get_dek(dek_id)

        # A fresh manager over the same storage sees the same KEK and DEKs.
        second = EnvelopeKeyManager(provider, storage_path=storage)
        assert second.master_kek_id == first.master_kek_id
        assert second.get_dek(dek_id) == material
        assert len(material) == 32

        # A DEK minted by the second instance is readable from storage by
        # a manager constructed afterwards (in-memory views do not auto-sync).
        other_id = second.generate_dek("AES-256")
        third = EnvelopeKeyManager(provider, storage_path=storage)
        assert third.get_dek(other_id) == second.get_dek(other_id)


class TestLegacyAndFallbackPaths:
    """Failure/guard paths: legacy storage and providers without a store."""

    def test_legacy_wrapped_master_kek_entry_wins(self, tmp_path: Path) -> None:
        provider = make_provider(tmp_path)
        first = EnvelopeKeyManager(provider, storage_path=str(tmp_path / "e.json"))

        # Storage migrated from an older setup: a wrapped "Master KEK"
        # entry whose own id no longer exists in the provider store. The
        # legacy scan must win over the provider-store reuse path.
        legacy_meta = KeyMetadata(
            key_id="legacy-master-kek",
            key_type=KeyType.SYMMETRIC,
            purpose=KeyPurpose.KEY_WRAPPING,
            algorithm="AES-256",
            key_size=256,
            created_at=1.0,
            description="Master KEK",
        )
        first.wrapped_keys["legacy-master-kek"] = WrappedKey(
            key_id="legacy-master-kek",
            wrapped_key=b"\x00" * 32,
            kek_id=first.master_kek_id,
            algorithm="AES-256",
            metadata=legacy_meta,
            wrapped_at=1.0,
        )
        first._save_wrapped_keys()

        second = EnvelopeKeyManager(provider, storage_path=str(tmp_path / "e.json"))
        assert second.master_kek_id == "legacy-master-kek"

    def test_storeless_provider_mints_kek_and_round_trips(self, tmp_path: Path) -> None:
        manager = EnvelopeKeyManager(StorelessKMS(), storage_path=str(tmp_path / "e.json"))
        assert manager.master_kek_id.startswith("stub-")

        # The minted KEK actually works for DEK wrapping/unwrapping.
        dek_id = manager.generate_dek("AES-256")
        material = manager.get_dek(dek_id)
        assert len(material) == 32

    def test_storeless_provider_cannot_dedupe_across_instances(self, tmp_path: Path) -> None:
        kms = StorelessKMS()
        first = EnvelopeKeyManager(kms, storage_path=str(tmp_path / "e1.json"))
        second = EnvelopeKeyManager(kms, storage_path=str(tmp_path / "e2.json"))

        # Without a queryable store there is nothing to reuse, so each
        # instance mints its own KEK — the documented boundary of reuse.
        assert first.master_kek_id != second.master_kek_id

    def test_stale_cached_kek_falls_back_to_provider_reuse(self, tmp_path: Path) -> None:
        provider = make_provider(tmp_path)
        first = EnvelopeKeyManager(provider, storage_path=str(tmp_path / "e.json"))
        stale_id = first.master_kek_id

        # Simulate the KEK actually vanishing from the provider store
        # (delete_key only schedules deletion in the dev provider).
        del provider.keys[stale_id]
        provider._save_keys()

        # Same instance, cached id no longer in the provider store: the
        # lookup must not return the dead id — it reuses what remains.
        fresh_kek = provider.generate_key(
            "AES-256",
            KeyPurpose.KEY_WRAPPING,
            {"description": "Replacement KEK", "role": "master_kek"},
        )
        assert first._ensure_master_kek() == fresh_kek
        assert first.master_kek_id == fresh_kek

    def test_reuse_survives_provider_store_reload(self, tmp_path: Path) -> None:
        storage = str(tmp_path / "dev_kms_keys.json")
        first = EnvelopeKeyManager(
            LocalDevKMSProvider(storage), storage_path=str(tmp_path / "e.json")
        )
        # A brand-new provider object (re-loaded store) plus a brand-new
        # manager: still one master KEK overall.
        second = EnvelopeKeyManager(
            LocalDevKMSProvider(storage), storage_path=str(tmp_path / "e2.json")
        )
        assert second.master_kek_id == first.master_kek_id
        assert len(master_kek_ids(LocalDevKMSProvider(storage))) == 1


@pytest.mark.parametrize("algorithm", ["AES-128", "ChaCha20"])
def test_reused_kek_wraps_other_algorithms(tmp_path: Path, algorithm: str) -> None:
    """DEKs of different sizes wrap and unwrap under the shared KEK."""
    provider = make_provider(tmp_path)
    storage = str(tmp_path / "e.json")
    writer = EnvelopeKeyManager(provider, storage_path=storage)
    dek_id = writer.generate_dek(algorithm)

    # A manager constructed after the write reads it from shared storage.
    reader = EnvelopeKeyManager(provider, storage_path=storage)
    expected_len = 16 if algorithm == "AES-128" else 32
    assert len(reader.get_dek(dek_id)) == expected_len
