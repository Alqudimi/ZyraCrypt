"""Tests for the SecureKeyStore key-rotation round (rotate + versioned history).

Covers the happy paths (auto-generated and explicit rotation, bounded
history, re-encryption migration window, persistence, legacy files) and
the failure paths (unknown key, invalid new_key/keep_history/
expiration_days, unavailable versions).
"""

import json

import pytest

from zyracrypt.key_management.secure_key_store import SecureKeyStore


@pytest.fixture()
def store(tmp_path):
    """A keystore with one stored 32-byte key."""
    s = SecureKeyStore(str(tmp_path / "keys.json"))
    s.store_key("db-key", b"\x01" * 32)
    return s


# ---------------------------------------------------------------- happy --
def test_rotate_generates_fresh_material_same_length(store):
    old = store.get_key("db-key")
    meta = store.rotate("db-key")
    new = store.get_key("db-key")

    assert new != old
    assert meta["key_length"] == len(old) == 32
    assert meta["version"] == 2
    assert meta["key_id"] == "db-key"
    assert meta["previous_versions"] == [1]
    assert "key_material" not in meta and "material" not in str(meta)


def test_rotate_with_explicit_new_key(store):
    meta = store.rotate("db-key", new_key=b"\xAB" * 32)
    assert store.get_key("db-key") == b"\xAB" * 32
    assert meta["key_length"] == 32


def test_history_and_reencryption_migration_window(store):
    old = store.get_key("db-key")
    store.rotate("db-key", new_key=b"\x02" * 32)

    # old version still retrievable for the re-encryption migration
    assert store.get_key_version("db-key", 1) == old
    assert store.get_key_version("db-key", 2) == b"\x02" * 32
    # current version equals what get_key returns
    assert store.get_key_version("db-key", 2) == store.get_key("db-key")


def test_history_is_bounded_by_keep_history(store):
    store.rotate("db-key", new_key=b"\x02" * 32, keep_history=1)
    store.rotate("db-key", new_key=b"\x03" * 32, keep_history=1)

    assert store.get_key("db-key") == b"\x03" * 32
    assert store.get_key_version("db-key", 2) == b"\x02" * 32
    with pytest.raises(ValueError, match="not available"):
        store.get_key_version("db-key", 1)  # aged out


def test_keep_history_zero_drops_previous_material(store):
    store.rotate("db-key", keep_history=0)
    meta = store.list_keys()["db-key"]
    assert meta["version"] == 2
    with pytest.raises(ValueError, match="not available"):
        store.get_key_version("db-key", 1)


def test_rotation_is_persisted_to_disk(tmp_path):
    path = str(tmp_path / "keys.json")
    s = SecureKeyStore(path)
    s.store_key("db-key", b"\x01" * 32)
    s.rotate("db-key", new_key=b"\x05" * 16)

    reopened = SecureKeyStore(path)
    assert reopened.get_key("db-key") == b"\x05" * 16
    assert reopened.get_key_version("db-key", 1) == b"\x01" * 32


def test_rotation_leaves_no_temp_files(store, tmp_path):
    store.rotate("db-key")
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_list_keys_reports_version(store):
    store.rotate("db-key")
    assert store.list_keys()["db-key"]["version"] == 2


def test_rotate_updates_expiration_only_when_requested(store):
    before = store.list_keys()["db-key"]["expiration_date"]
    meta = store.rotate("db-key")  # keep policy
    assert meta["expiration_date"] == before

    meta2 = store.rotate("db-key", expiration_days=7)
    assert meta2["expiration_date"] is not None
    assert meta2["expiration_date"] != before


def test_rotate_works_on_legacy_store_files(tmp_path):
    """Entries written before the rotation round have no version/history."""
    legacy = {
        "legacy-key": {
            "key_material": (b"\x09" * 24).hex(),
            "expiration_date": None,
            "created_at": "2026-01-01T00:00:00",
        }
    }
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(legacy))

    s = SecureKeyStore(str(path))
    meta = s.rotate("legacy-key")
    assert meta["version"] == 2
    assert s.get_key_version("legacy-key", 1) == b"\x09" * 24
    assert len(s.get_key("legacy-key")) == 24  # length preserved


# --------------------------------------------------------------- failure --
def test_rotate_unknown_key_raises(store):
    with pytest.raises(ValueError, match="not found"):
        store.rotate("no-such-key")


def test_rotate_rejects_empty_new_key(store):
    with pytest.raises(ValueError, match="empty"):
        store.rotate("db-key", new_key=b"")


def test_rotate_rejects_non_bytes_new_key(store):
    with pytest.raises(TypeError, match="bytes"):
        store.rotate("db-key", new_key="not-bytes")
    with pytest.raises(TypeError, match="bytes"):
        store.rotate("db-key", new_key=123)


def test_rotate_rejects_invalid_keep_history(store):
    with pytest.raises(ValueError, match="keep_history"):
        store.rotate("db-key", keep_history=-1)
    with pytest.raises(TypeError, match="keep_history"):
        store.rotate("db-key", keep_history="1")


def test_rotate_rejects_non_positive_expiration_days(store):
    with pytest.raises(ValueError, match="expiration_days"):
        store.rotate("db-key", expiration_days=0)
    with pytest.raises(ValueError, match="expiration_days"):
        store.rotate("db-key", expiration_days=-3)


def test_get_key_version_rejects_bad_version_argument(store):
    with pytest.raises(TypeError, match="int"):
        store.get_key_version("db-key", "2")
    with pytest.raises(TypeError, match="int"):
        store.get_key_version("db-key", True)
    with pytest.raises(ValueError, match="not found"):
        store.get_key_version("ghost", 1)


def test_get_key_version_unavailable_version_raises(store):
    with pytest.raises(ValueError, match="not available"):
        store.get_key_version("db-key", 99)  # never existed
    with pytest.raises(ValueError, match="not available"):
        store.get_key_version("db-key", -1)


def test_expired_current_key_still_rejected(store):
    """Rotation does not weaken get_key's expiration enforcement."""
    s = SecureKeyStore(str(store.storage_path))
    s.store_key("short-lived", b"\x07" * 16, expiration_days=-1)  # already past
    with pytest.raises(ValueError, match="expired"):
        s.get_key("short-lived")


# ------------------------------------------- security hardening (12-14) --
def test_get_key_version_rejects_expired_current_version(store):
    """The current version is subject to the same expiration check as get_key."""
    s = SecureKeyStore(str(store.storage_path))
    s.store_key("short-lived", b"\x07" * 16, expiration_days=-1)  # already past
    with pytest.raises(ValueError, match="expired"):
        s.get_key_version("short-lived", 1)


def test_expired_key_history_stays_available_for_migration(store):
    """Historical versions remain retrievable for the migration window even
    when the current version's policy has expired."""
    s = SecureKeyStore(str(store.storage_path))
    s.store_key("legacy", b"\x0A" * 16, expiration_days=-1)
    s.rotate("legacy", new_key=b"\x0B" * 16)
    # current version: expired -> rejected
    with pytest.raises(ValueError, match="expired"):
        s.get_key_version("legacy", 2)
    # history: still retrievable for re-encryption migration
    assert s.get_key_version("legacy", 1) == b"\x0A" * 16


def test_rotate_failure_keeps_in_memory_state(store, monkeypatch):
    """A failed save must not leave the memory store half-rotated."""

    def boom(self):
        raise OSError("disk full")

    monkeypatch.setattr(SecureKeyStore, "_save_keys", boom)
    old = store.get_key("db-key")
    with pytest.raises(OSError, match="disk full"):
        store.rotate("db-key", new_key=b"\xEE" * 32)
    # memory still holds the pre-rotation material and version
    assert store.get_key("db-key") == old
    assert store.keys["db-key"]["version"] == 1
    assert store.keys["db-key"]["history"] == []
    # the on-disk store is untouched as well
    reopened = SecureKeyStore(str(store.storage_path))
    assert reopened.get_key("db-key") == old


def test_rotate_retries_after_failed_save(store, monkeypatch):
    """A rotation that first failed can be retried cleanly afterwards."""

    def boom(self):
        raise OSError("disk full")

    monkeypatch.setattr(SecureKeyStore, "_save_keys", boom)
    with pytest.raises(OSError):
        store.rotate("db-key", new_key=b"\xEE" * 32)
    monkeypatch.undo()
    meta = store.rotate("db-key", new_key=b"\xEE" * 32)
    assert meta["version"] == 2
    assert store.get_key("db-key") == b"\xEE" * 32


def test_corrupted_keystore_file_raises_clear_error(tmp_path):
    """A store file that is not valid JSON fails with a clear message."""
    path = tmp_path / "broken.json"
    path.write_text("{not valid json at all")
    with pytest.raises(ValueError, match="corrupted"):
        SecureKeyStore(str(path))


def test_non_object_keystore_file_raises_clear_error(tmp_path):
    """A store file whose top level is not a JSON object is rejected."""
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]")
    with pytest.raises(ValueError, match="corrupted"):
        SecureKeyStore(str(path))
