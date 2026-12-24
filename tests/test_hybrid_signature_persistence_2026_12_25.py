"""Hybrid signature persistence and level-agnostic verification (dev round 2026-12-25).

Three behaviours are pinned here on top of the 2.11.1 level-curve fix:

1. ``hybrid_verify`` reads the classical curve the SIGNATURE declares
   (``algorithm_info['classical']``), so a signature generated at one
   security level verifies under an engine configured at any other level.
2. The engine drives the DSS adapter through its uniform
   ``generate_keypair``/``sign``/``verify`` surface without re-probing
   attribute spellings (the dead ``keygen()`` fallback branch behind an
   always-true ``hasattr`` was removed this round), and keygen-only scheme
   modules work end to end through the adapters.
3. Signature keypairs round-trip through ``save_hybrid_signature_keypair``
   / ``load_hybrid_signature_keypair`` (scrypt + AES-256-GCM, mode 0600)
   so signing can resume in another process.
"""

from __future__ import annotations

import os
import stat
import sys
import types
from typing import Any

import pytest

pytest.importorskip("pqcrypto")

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

import zyracrypt.advanced_features.hybrid_pqc_enhanced as hpe  # noqa: E402
from zyracrypt.advanced_features.hybrid_pqc_enhanced import (  # noqa: E402
    _KEY_BUNDLE_MAGIC,
    _KEY_BUNDLE_MIN_LENGTH,
    HybridPQCEngine,
    load_hybrid_signature_keypair,
    save_hybrid_signature_keypair,
)
from zyracrypt.simple import CorruptedDataError, WrongPasswordError  # noqa: E402

_PASSPHRASE = "correct horse battery staple"
_MESSAGE = b"hybrid signing usability round message"


def _make_keypair(level: int) -> tuple[HybridPQCEngine, dict[str, Any], dict[str, Any]]:
    """Return (engine, public_keys, private_keys) generated at ``level``."""
    engine = HybridPQCEngine(level)
    public_keys, private_keys = engine.generate_hybrid_signature_keypair()
    return engine, public_keys, private_keys


class _DssSpy:
    """Minimal DSS handle exposing only the uniform adapter surface."""

    def __init__(self) -> None:
        self.keypair_calls = 0
        self.sign_calls = 0
        self.verify_calls = 0

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return a fixed (public_key, secret_key) pair."""
        self.keypair_calls += 1
        return b"pk-spy-32-bytes-0000000000000000000", b"sk-spy-32-bytes-0000000000000000000"

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Return a fixed signature blob."""
        self.sign_calls += 1
        return b"pq-sig-spy"

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> None:
        """Verify the fixed signature; raises on anything else."""
        self.verify_calls += 1
        if signature != b"pq-sig-spy":
            raise ValueError("signature mismatch")


class _KeygenOnlyDssModule:
    """Signature scheme module exposing only the pqcrypto >= 1.0 spelling."""

    def keygen(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the modern spelling."""
        return (
            b"pk-modern-keygen-only-00000000000000000",
            b"sk-modern-keygen-only-00000000000000000",
        )

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Return a deterministic signature over ``message``."""
        return b"modern-pq-signature"

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> None:
        """Verify the deterministic signature; raises on mismatch."""
        if signature != b"modern-pq-signature":
            raise ValueError("signature mismatch")


class _KeygenOnlyKemModule:
    """KEM scheme module exposing only the pqcrypto >= 1.0 spelling."""

    _SECRET = b"stub-kem-shared-secret-000000000000000"

    def keygen(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the modern spelling."""
        return (
            b"pk-kem-modern-000000000000000000000000000",
            b"sk-kem-modern-000000000000000000000000000",
        )

    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Encapsulate: return (ciphertext, shared_secret)."""
        return b"ct-kem-modern-00000000000000000000000", self._SECRET

    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate back to the shared secret."""
        return self._SECRET


def _install_keygen_only_pqcrypto(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the engine's pqcrypto probes at keygen-only fake modules."""
    kem_pkg = types.ModuleType("pqcrypto.kem")
    kem_pkg.ml_kem_768 = _KeygenOnlyKemModule()
    sign_pkg = types.ModuleType("pqcrypto.sign")
    sign_pkg.ml_dsa_87 = _KeygenOnlyDssModule()
    monkeypatch.setitem(sys.modules, "pqcrypto.kem", kem_pkg)
    monkeypatch.setitem(sys.modules, "pqcrypto.sign", sign_pkg)
    monkeypatch.setattr(hpe, "PQCRYPTO_AVAILABLE", True)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", False)


# ---------------------------------------------------------------------------
# Level-agnostic verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sign_level", [128, 192, 256])
@pytest.mark.parametrize("verify_level", [128, 192, 256])
def test_signature_verifies_across_security_levels(
    sign_level: int, verify_level: int
) -> None:
    """A signature made at one level verifies under any engine level."""
    signer, public_keys, private_keys = _make_keypair(sign_level)
    signature = signer.hybrid_sign(private_keys, _MESSAGE)
    verifier = HybridPQCEngine(verify_level)
    assert verifier.hybrid_verify(public_keys, _MESSAGE, signature) is True


@pytest.mark.parametrize("sign_level,verify_level", [(128, 256), (192, 128), (256, 192)])
def test_cross_level_verification_rejects_tampering(
    sign_level: int, verify_level: int
) -> None:
    """Tampered messages or signatures fail closed across levels too."""
    signer, public_keys, private_keys = _make_keypair(sign_level)
    signature = signer.hybrid_sign(private_keys, _MESSAGE)
    verifier = HybridPQCEngine(verify_level)
    assert verifier.hybrid_verify(public_keys, _MESSAGE + b"x", signature) is False
    tampered = dict(signature)
    tampered["pq"] = bytes(signature["pq"])[:-1] + bytes([signature["pq"][-1] ^ 0x01])
    assert verifier.hybrid_verify(public_keys, _MESSAGE, tampered) is False


def test_missing_algorithm_info_falls_back_to_engine_curve() -> None:
    """Keypairs without algorithm_info keep the legacy engine-curve behaviour."""
    signer, public_keys, private_keys = _make_keypair(128)
    signature = signer.hybrid_sign(private_keys, _MESSAGE)
    legacy_public = {k: v for k, v in public_keys.items() if k != "algorithm_info"}
    assert signer.hybrid_verify(legacy_public, _MESSAGE, signature) is True
    # Without a declared curve the verifier falls back to ITS OWN config,
    # so a cross-level check still fails closed (level 256 uses P-521).
    assert HybridPQCEngine(256).hybrid_verify(legacy_public, _MESSAGE, signature) is False


def test_unknown_declared_curve_falls_back_to_engine_curve() -> None:
    """An unrecognised curve name is ignored (engine curve wins)."""
    signer, public_keys, private_keys = _make_keypair(128)
    signature = signer.hybrid_sign(private_keys, _MESSAGE)
    public_keys["algorithm_info"]["classical"] = "ECDSA-P999"
    assert signer.hybrid_verify(public_keys, _MESSAGE, signature) is True


def test_declared_curve_with_mismatched_blob_fails_closed() -> None:
    """A lying curve declaration cannot make a bad blob verify."""
    signer, public_keys, private_keys = _make_keypair(128)
    signature = signer.hybrid_sign(private_keys, _MESSAGE)
    # The real blob is P-256-sized (64 bytes); declaring P-521 (66-byte
    # coords) shifts the coordinate split and the point fails on-curve.
    public_keys["algorithm_info"]["classical"] = "ECDSA-P521"
    assert signer.hybrid_verify(public_keys, _MESSAGE, signature) is False


# ---------------------------------------------------------------------------
# Adapter uniform-surface contract (dead branch removal)
# ---------------------------------------------------------------------------


def test_engine_uses_adapter_uniform_api_without_spelling_probe() -> None:
    """The engine calls adapter.generate_keypair once; no keygen fallback."""
    engine, _, _ = _make_keypair(128)
    spy = _DssSpy()
    engine.pq_dss = spy
    public_keys, private_keys = engine.generate_hybrid_signature_keypair()
    assert spy.keypair_calls == 1
    assert public_keys["pq"] == b"pk-spy-32-bytes-0000000000000000000"
    signature = engine.hybrid_sign(private_keys, _MESSAGE)
    assert spy.sign_calls == 1
    assert signature["pq"] == b"pq-sig-spy"
    assert engine.hybrid_verify(public_keys, _MESSAGE, signature) is True
    assert spy.verify_calls == 1


def test_engine_fails_closed_on_pq_signature_mismatch() -> None:
    """A PQ-side verification failure collapses to False, not an exception."""
    engine, _, _ = _make_keypair(128)
    spy = _DssSpy()
    engine.pq_dss = spy
    public_keys, private_keys = engine.generate_hybrid_signature_keypair()
    signature = engine.hybrid_sign(private_keys, _MESSAGE)
    forged = dict(signature)
    forged["pq"] = b"forged-pq-signature"
    assert engine.hybrid_verify(public_keys, _MESSAGE, forged) is False


def test_engine_signs_via_keygen_only_scheme_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pqcrypto >= 1.0 (keygen-only) module works end to end at engine level."""
    _install_keygen_only_pqcrypto(monkeypatch)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "pqcrypto"
    assert engine.pq_dss is not None
    public_keys, private_keys = engine.generate_hybrid_signature_keypair()
    assert public_keys["pq"] == b"pk-modern-keygen-only-00000000000000000"
    signature = engine.hybrid_sign(private_keys, _MESSAGE)
    assert signature["pq"] == b"modern-pq-signature"
    assert engine.hybrid_verify(public_keys, _MESSAGE, signature) is True
    assert engine.hybrid_verify(public_keys, _MESSAGE + b"x", signature) is False


def test_engine_key_exchange_roundtrips_via_keygen_only_modules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Key exchange round trips through keygen-only KEM modules."""
    _install_keygen_only_pqcrypto(monkeypatch)
    initiator = HybridPQCEngine(128)
    recipient = HybridPQCEngine(128)
    recipient_public, recipient_private = recipient.generate_hybrid_keypair()
    material = initiator.hybrid_key_exchange(recipient_public)
    decapsulated = recipient.hybrid_key_decapsulation(
        recipient_private, material.classical_public_key, material.pq_ciphertext
    )
    assert decapsulated.combined_shared_secret == material.combined_shared_secret


# ---------------------------------------------------------------------------
# Persistence: happy paths
# ---------------------------------------------------------------------------


def test_save_load_roundtrip_restores_public_keys(tmp_path: Any) -> None:
    """Loaded public keys are byte-identical to the originals."""
    engine, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    loaded_public, loaded_private = load_hybrid_signature_keypair(path, _PASSPHRASE)
    assert loaded_public["classical"] == public_keys["classical"]
    assert loaded_public["pq"] == public_keys["pq"]
    assert loaded_public["algorithm_info"] == public_keys["algorithm_info"]
    assert loaded_private["pq"] == private_keys["pq"]
    assert loaded_private["classical"] == private_keys["classical"]


def test_loaded_keypair_signs_in_a_fresh_engine(tmp_path: Any) -> None:
    """Signing resumes in another engine (simulated process) after loading."""
    signer, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    loaded_public, loaded_private = load_hybrid_signature_keypair(path, _PASSPHRASE)
    worker = HybridPQCEngine(192)
    signature = worker.hybrid_sign(loaded_private, _MESSAGE)
    assert worker.hybrid_verify(loaded_public, _MESSAGE, signature) is True
    # The ORIGINAL public keys also verify the loaded-key signature.
    assert signer.hybrid_verify(public_keys, _MESSAGE, signature) is True


@pytest.mark.parametrize("level", [128, 192, 256])
def test_persistence_roundtrip_at_every_level(level: int, tmp_path: Any) -> None:
    """P-256, P-384 and P-521 scalars/blobs all survive the bundle."""
    engine, public_keys, private_keys = _make_keypair(level)
    path = tmp_path / f"signer-{level}.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    loaded_public, loaded_private = load_hybrid_signature_keypair(path, _PASSPHRASE)
    signature = engine.hybrid_sign(loaded_private, _MESSAGE)
    assert engine.hybrid_verify(loaded_public, _MESSAGE, signature) is True


def test_bundle_starts_with_zchsk1_magic(tmp_path: Any) -> None:
    """The on-disk format starts with the documented magic header."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    assert path.read_bytes()[: len(_KEY_BUNDLE_MAGIC)] == _KEY_BUNDLE_MAGIC


def test_bundle_uses_fresh_salt_and_nonce_per_save(tmp_path: Any) -> None:
    """Two saves of the same keypair produce different ciphertexts."""
    _, public_keys, private_keys = _make_keypair(128)
    first = tmp_path / "one.zck"
    second = tmp_path / "two.zck"
    save_hybrid_signature_keypair(first, public_keys, private_keys, _PASSPHRASE)
    save_hybrid_signature_keypair(second, public_keys, private_keys, _PASSPHRASE)
    assert first.read_bytes() != second.read_bytes()


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_bundle_file_created_owner_only(tmp_path: Any) -> None:
    """The bundle lands with mode 0600 (it contains secret key material)."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_bytes_passphrase_roundtrip(tmp_path: Any) -> None:
    """Bytes passphrases work on both sides of the bundle."""
    engine, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, b"raw-passphrase")
    loaded_public, loaded_private = load_hybrid_signature_keypair(
        path, b"raw-passphrase"
    )
    signature = engine.hybrid_sign(loaded_private, _MESSAGE)
    assert engine.hybrid_verify(loaded_public, _MESSAGE, signature) is True


def test_str_and_bytes_passphrase_interoperable(tmp_path: Any) -> None:
    """Str and bytes passphrases name the same key (utf-8 normalised)."""
    engine, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, "text passphrase")
    loaded_public, loaded_private = load_hybrid_signature_keypair(
        path, b"text passphrase"
    )
    signature = engine.hybrid_sign(loaded_private, _MESSAGE)
    assert engine.hybrid_verify(loaded_public, _MESSAGE, signature) is True


# ---------------------------------------------------------------------------
# Persistence: failure paths
# ---------------------------------------------------------------------------


def test_save_rejects_empty_passphrase(tmp_path: Any) -> None:
    """Empty passphrases are refused on save."""
    _, public_keys, private_keys = _make_keypair(128)
    for bad in ("", b""):
        with pytest.raises(ValueError, match="passphrase"):
            save_hybrid_signature_keypair(tmp_path / "x.zck", public_keys, private_keys, bad)


def test_load_rejects_empty_passphrase(tmp_path: Any) -> None:
    """Empty passphrases are refused on load."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    for bad in ("", b""):
        with pytest.raises(ValueError, match="passphrase"):
            load_hybrid_signature_keypair(path, bad)


def test_save_rejects_missing_classical_obj(tmp_path: Any) -> None:
    """A private half without the live EC object cannot be persisted."""
    _, public_keys, private_keys = _make_keypair(128)
    del private_keys["classical_obj"]
    with pytest.raises(ValueError, match="classical_obj"):
        save_hybrid_signature_keypair(
            tmp_path / "x.zck", public_keys, private_keys, _PASSPHRASE
        )


def test_save_rejects_missing_pq_public(tmp_path: Any) -> None:
    """A public half without the PQ key cannot be persisted."""
    _, public_keys, private_keys = _make_keypair(128)
    del public_keys["pq"]
    with pytest.raises(ValueError, match="'pq'"):
        save_hybrid_signature_keypair(
            tmp_path / "x.zck", public_keys, private_keys, _PASSPHRASE
        )


def test_save_rejects_missing_algorithm_info(tmp_path: Any) -> None:
    """Keypair dicts without algorithm_info cannot be persisted."""
    _, public_keys, private_keys = _make_keypair(128)
    del public_keys["algorithm_info"]
    with pytest.raises(ValueError, match="algorithm_info"):
        save_hybrid_signature_keypair(
            tmp_path / "x.zck", public_keys, private_keys, _PASSPHRASE
        )


def test_save_rejects_unsupported_classical_curve(tmp_path: Any) -> None:
    """Only P-256/P-384/P-521 signing keys can be persisted."""
    _, public_keys, private_keys = _make_keypair(128)
    private_keys["classical_obj"] = ec.generate_private_key(ec.SECP256K1())
    with pytest.raises(ValueError, match="unsupported classical curve"):
        save_hybrid_signature_keypair(
            tmp_path / "x.zck", public_keys, private_keys, _PASSPHRASE
        )


def test_load_rejects_wrong_passphrase(tmp_path: Any) -> None:
    """A wrong passphrase surfaces as WrongPasswordError."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    with pytest.raises(WrongPasswordError):
        load_hybrid_signature_keypair(path, "not the passphrase")


def test_load_rejects_tampered_bundle(tmp_path: Any) -> None:
    """Any ciphertext modification breaks AES-GCM authentication."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    blob = bytearray(path.read_bytes())
    blob[-1] ^= 0x01
    path.write_bytes(bytes(blob))
    with pytest.raises(WrongPasswordError):
        load_hybrid_signature_keypair(path, _PASSPHRASE)


def test_load_rejects_bad_magic(tmp_path: Any) -> None:
    """Files without the ZCHSK1 magic are rejected as corrupted."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    blob = bytearray(path.read_bytes())
    blob[: len(_KEY_BUNDLE_MAGIC)] = b"NOTMAG"
    path.write_bytes(bytes(blob))
    with pytest.raises(CorruptedDataError, match="bad magic or truncated"):
        load_hybrid_signature_keypair(path, _PASSPHRASE)


def test_load_rejects_truncated_bundle(tmp_path: Any) -> None:
    """Bundles shorter than the fixed header are rejected."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    path.write_bytes(path.read_bytes()[: _KEY_BUNDLE_MIN_LENGTH - 1])
    with pytest.raises(CorruptedDataError, match="bad magic or truncated"):
        load_hybrid_signature_keypair(path, _PASSPHRASE)


def test_load_rejects_empty_file(tmp_path: Any) -> None:
    """An empty file is rejected as corrupted."""
    path = tmp_path / "empty.zck"
    path.write_bytes(b"")
    with pytest.raises(CorruptedDataError):
        load_hybrid_signature_keypair(path, _PASSPHRASE)


def test_load_rejects_unknown_bundle_version(tmp_path: Any) -> None:
    """Future bundle versions fail loudly instead of misparsing."""
    _, public_keys, private_keys = _make_keypair(128)
    path = tmp_path / "signer.zck"
    save_hybrid_signature_keypair(path, public_keys, private_keys, _PASSPHRASE)
    blob = bytearray(path.read_bytes())
    blob[len(_KEY_BUNDLE_MAGIC)] = 0x09
    path.write_bytes(bytes(blob))
    with pytest.raises(CorruptedDataError, match="version"):
        load_hybrid_signature_keypair(path, _PASSPHRASE)


def test_load_missing_file_raises_filenotfound(tmp_path: Any) -> None:
    """A missing bundle surfaces the plain FileNotFoundError."""
    with pytest.raises(FileNotFoundError):
        load_hybrid_signature_keypair(tmp_path / "absent.zck", _PASSPHRASE)
