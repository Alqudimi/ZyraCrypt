"""Development round 2026-12-30 06:00 — fail-closed hardening of the
data_protection and specialized_security surfaces.

Fixes covered (each with happy + failure paths where both exist):

1. DataProtectionManager no longer treats an explicit empty obfuscation key
   (``b""``) as "no key" — that silently disabled the obfuscation layer
   (fail-open) where its own DataObfuscationUnit refuses the same input with
   a documented ``ValueError``. ``None`` still means "skip obfuscation".
2. ``restore_data_after_decryption`` re-raises the raw ``zlib.error`` of the
   decompression step as the documented ``ValueError`` (wrong key / corrupted
   data), for both the obfuscated and the plain path.
3. ``FileEncryptionManager._unpack_field`` guards the truncated-length-prefix
   case *before* ``struct.unpack_from`` runs, so a container shorter than the
   minimum raises the documented ``ValueError`` instead of a raw
   ``struct.error`` (which is NOT a ``ValueError`` subclass).
4. ``SecureDeletionUnit.dod_5220_22_m_erase`` stops swallowing the ``OSError``
   of the final unlink: reporting success while the file still exists was a
   fail-open in a security tool.
5. ``SecureSessionManager.create_session`` stores a wall-clock epoch
   timestamp (``time.time()``) instead of ``os.times().elapsed`` (process
   uptime) in ``created_at``.
6. ``SteganographyUnit.embed_data`` fails closed on (a) lossy output formats
   (.jpg/.jpeg — JPEG destroys LSB bits, corrupting the payload silently) and
   (b) payloads containing the reserved end-of-payload delimiter (extraction
   would silently truncate at it).
7. docs/07 session-API contract: the reference now documents the real
   ``SecureSessionManager`` surface (create_session/get_session_data/
   set_session_data/destroy_session), not the fictional
   ``get_session``/``delete_session``/``expiry_minutes`` API.
"""

from __future__ import annotations

import os
import struct
import time
from pathlib import Path

import pytest

from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.data_protection.data_protection_manager import DataProtectionManager
from zyracrypt.specialized_security.file_encryption_manager import FileEncryptionManager
from zyracrypt.specialized_security.secure_deletion_unit import SecureDeletionUnit
from zyracrypt.specialized_security.secure_session_manager import SecureSessionManager
from zyracrypt.specialized_security.steganography_unit import SteganographyUnit

# ------------------------------------------------------------------ 1 + 2: DataProtectionManager


def test_prepare_with_empty_obfuscation_key_raises() -> None:
    """An explicit empty key must fail closed, not silently skip obfuscation."""
    dpm = DataProtectionManager()
    with pytest.raises(ValueError, match="XOR key cannot be empty"):
        dpm.prepare_data_for_encryption("payload", obfuscation_key=b"")


def test_restore_with_empty_obfuscation_key_raises() -> None:
    dpm = DataProtectionManager()
    with pytest.raises(ValueError, match="XOR key cannot be empty"):
        dpm.restore_data_after_decryption(b"whatever", "bytes", obfuscation_key=b"")


def test_none_key_skips_obfuscation_and_real_key_applies_it() -> None:
    """``None`` keeps its documented meaning: skip the obfuscation layer."""
    dpm = DataProtectionManager()
    plain, plain_type = dpm.prepare_data_for_encryption("round-trip payload")
    plain_again, _ = dpm.prepare_data_for_encryption("round-trip payload",
                                                     obfuscation_key=None)
    assert plain == plain_again

    obfuscated, obfuscated_type = dpm.prepare_data_for_encryption("round-trip payload",
                                                                 obfuscation_key=b"k" * 8)
    assert obfuscated != plain  # the obfuscation layer actually transformed the bytes
    assert plain_type == obfuscated_type


def test_restore_roundtrip_with_obfuscation_key() -> None:
    dpm = DataProtectionManager()
    processed, original_type = dpm.prepare_data_for_encryption({"user": "أحمد"},
                                                              obfuscation_key=b"key-1234")
    assert dpm.restore_data_after_decryption(processed, original_type,
                                             obfuscation_key=b"key-1234") == {"user": "أحمد"}


def test_restore_with_wrong_obfuscation_key_raises_documented_valueerror() -> None:
    """The raw zlib.error must surface as the documented ValueError."""
    dpm = DataProtectionManager()
    processed, original_type = dpm.prepare_data_for_encryption("secret-message",
                                                              obfuscation_key=b"right-key")
    with pytest.raises(ValueError, match="wrong obfuscation key or corrupted data"):
        dpm.restore_data_after_decryption(processed, original_type,
                                          obfuscation_key=b"wrong-key")


def test_restore_of_corrupted_plaintext_pipeline_output_raises_documented_valueerror() -> None:
    """Same contract on the no-obfuscation path (zlib.error wrapped, not leaked)."""
    dpm = DataProtectionManager()
    with pytest.raises(ValueError, match="wrong obfuscation key or corrupted data"):
        dpm.restore_data_after_decryption(b"not-a-zlib-stream-at-all", "bytes")

# ------------------------------------------------------------------ 3: FileEncryptionManager container framing


@pytest.fixture()
def fem() -> FileEncryptionManager:
    return FileEncryptionManager(EncryptionFramework())


def _assert_malformed_valueerror(fem: FileEncryptionManager, blob: bytes, tmp_path: Path,
                                 label: str) -> None:
    src = tmp_path / f"{label}.zc"
    src.write_bytes(blob)
    with pytest.raises(ValueError, match="Malformed file container"):
        fem.decrypt_file(str(src), str(tmp_path / f"{label}.out"), b"k" * 32)


def test_container_zero_byte_file_raises_valueerror(
    fem: FileEncryptionManager, tmp_path: Path
) -> None:
    """A 0-byte container raises the documented ValueError, not struct.error."""
    _assert_malformed_valueerror(fem, b"", tmp_path, "zero")


def test_container_below_minimum_raises_valueerror(
    fem: FileEncryptionManager, tmp_path: Path
) -> None:
    """2 bytes: shorter than one length prefix (struct.error would leak here before the fix)."""
    _assert_malformed_valueerror(fem, b"\x00\x01", tmp_path, "two")


def test_container_with_truncated_second_prefix_raises_valueerror(
    fem: FileEncryptionManager, tmp_path: Path
) -> None:
    """A valid first prefix whose declared field runs past the end raises ValueError too."""
    # first field claims 16 bytes of algorithm name, only 6 bytes follow
    _assert_malformed_valueerror(fem, struct.pack(">I", 16) + b"alg-na", tmp_path, "truncfield")


def test_container_roundtrip_still_works_after_framing_guard(
    fem: FileEncryptionManager, tmp_path: Path
) -> None:
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"container framing guard must not break the happy path")
    enc = tmp_path / "enc.zc"
    key = b"container-framing-guard-roundtrip-key-32-bytes"[:32]
    assert len(key) == 32
    fem.encrypt_file(str(plain), str(enc), key)
    out = tmp_path / "restored.bin"
    fem.decrypt_file(str(enc), str(out), key)
    assert out.read_bytes() == plain.read_bytes()


# ------------------------------------------------------------------ 4: SecureDeletionUnit unlink contract


def test_dod_erase_removes_the_file(tmp_path: Path) -> None:
    target = tmp_path / "erase-me.bin"
    target.write_bytes(os.urandom(512))
    SecureDeletionUnit().dod_5220_22_m_erase(str(target))
    assert not target.exists()


def test_dod_erase_failed_unlink_raises_oserror_and_keeps_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing unlink is a hard failure: the caller must learn the file survived."""
    target = tmp_path / "protected.bin"
    target.write_bytes(os.urandom(64))

    def failing_remove(path: str) -> None:
        raise OSError(13, "Permission denied (simulated)")

    monkeypatch.setattr(os, "remove", failing_remove)
    with pytest.raises(OSError, match="Permission denied"):
        SecureDeletionUnit().dod_5220_22_m_erase(str(target))
    assert target.exists()  # honest outcome: the overwrite ran, the unlink did not


def test_dod_erase_missing_file_raises_filenotfound() -> None:
    with pytest.raises(FileNotFoundError):
        SecureDeletionUnit().dod_5220_22_m_erase("/nonexistent/erased.bin")

# ------------------------------------------------------------------ 5: SecureSessionManager created_at


def test_created_at_is_wall_clock_epoch() -> None:
    manager = SecureSessionManager()
    sid = manager.create_session()
    created_at = manager.get_session_data(sid)["created_at"]
    now = time.time()
    assert isinstance(created_at, float)
    assert abs(now - created_at) < 5.0  # epoch seconds, not os.times().elapsed uptime


def test_session_lifecycle_uses_the_real_api() -> None:
    manager = SecureSessionManager()
    sid = manager.create_session()
    manager.set_session_data(sid, {"user": "ahmed", "role": "admin"})
    data = manager.get_session_data(sid)
    assert data["user"] == "ahmed" and data["role"] == "admin"
    manager.destroy_session(sid)
    assert sid not in manager.sessions
    with pytest.raises(KeyError):
        manager.get_session_data(sid)

# ------------------------------------------------------------------ 6: SteganographyUnit fail-closed guards


def test_embed_rejects_non_lossless_output_format() -> None:
    """Updated 2026-12-31: the lossy blocklist became a lossless whitelist.

    The rejection contract broadened (any non-whitelisted suffix is refused
    up front, not just .jpg/.jpeg), so this pin tracks the new message.
    """
    unit = SteganographyUnit()
    with pytest.raises(ValueError, match="proven-lossless"):
        unit.embed_data("in.png", b"payload", "out.jpg")
    with pytest.raises(ValueError, match="proven-lossless"):
        unit.embed_data("in.png", b"payload", "OUT.JPEG")


def test_embed_rejects_payload_containing_the_delimiter() -> None:
    unit = SteganographyUnit()
    poison = b"legit-prefix" + unit._END_DELIMITER + b"would-be-truncated"
    with pytest.raises(ValueError, match="reserved end-of-payload delimiter"):
        unit.embed_data("in.png", poison, "out.png")


def test_stego_roundtrip_normal_payload_still_works(tmp_path: Path) -> None:
    """Happy path unchanged: a delimiter-free payload survives the round trip."""
    pytest.importorskip("PIL", reason="zyracrypt[stego] extra not installed")
    from PIL import Image

    src = tmp_path / "in.png"
    Image.new("RGB", (64, 64), color=(12, 34, 56)).save(src)
    out = tmp_path / "out.png"
    payload = b"normal payload without the reserved delimiter"
    unit = SteganographyUnit()
    unit.embed_data(str(src), payload, str(out))
    assert unit.extract_data(str(out)) == payload

# ------------------------------------------------------------------ 7: docs/07 session-API contract


def test_docs07_session_api_matches_code() -> None:
    """The API reference must document the real SecureSessionManager surface."""
    docs = Path(__file__).resolve().parents[1] / "docs" / "07-api-reference.md"
    text = docs.read_text(encoding="utf-8")
    start = text.index("### SecureSessionManager")
    end = text.index("## data_protection", start)
    section = text[start:end]
    # the real API is documented
    assert "#### `create_session() -> str`" in section
    assert "get_session_data" in section and "set_session_data" in section
    assert "destroy_session" in section
    # the fictional API is gone (it raised TypeError/AttributeError for docs-driven users)
    assert "expiry_minutes" not in section
    assert "#### `get_session(" not in section
    assert "#### `delete_session(" not in section
