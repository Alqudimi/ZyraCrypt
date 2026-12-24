"""Real quantcrypt backend coverage (development round 2026-12-25).

The engine's quantcrypt branch was written against an API quantcrypt never
shipped in current releases: it probed ``MlKem768``/``Kyber1024`` class names
(current releases expose the NIST names ``MLKEM_*``), called
``generate_keypair``/``encapsulate``/``decapsulate`` with ``encapsulate``
returning ``(shared_secret, ciphertext)`` (current releases expose
``keygen``/``encaps``/``decaps`` with ``encaps`` returning ``(ciphertext,
shared_secret)``), and never wired a signature handle, so the branch never
engaged at all with a real quantcrypt installed and signatures silently
degraded to the placeholder. This file pins the fixed behaviour against the
REAL backend (skipped when quantcrypt is absent) and against stub handles
for the legacy spellings, with the adapters normalizing everything onto the
uniform surface the engine drives.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("quantcrypt")

import zyracrypt.advanced_features.hybrid_pqc_enhanced as hpe  # noqa: E402
from zyracrypt.advanced_features.hybrid_pqc_enhanced import (  # noqa: E402
    HybridPQCEngine,
    _QuantcryptDssAdapter,
    _QuantcryptKemAdapter,
)

_KEM_SECRET = b"stub-quantcrypt-shared-secret-0000000000000"
_MESSAGE = b"quantcrypt backend round message"


def _block_pqcrypto(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force the engine onto the quantcrypt branch."""
    monkeypatch.setitem(sys.modules, "pqcrypto.kem", None)
    monkeypatch.setitem(sys.modules, "pqcrypto.sign", None)


class _LegacyQuantcryptKem:
    """KEM handle exposing only the pre-1.0 attribute names."""

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the legacy spelling."""
        return (
            b"legacy-pk-32-bytes-00000000000000000000000000",
            b"legacy-sk-32-bytes-00000000000000000000000000",
        )

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Legacy encapsulate: returns (shared_secret, ciphertext)."""
        return _KEM_SECRET, b"legacy-ciphertext-1088-bytes"

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Legacy decapsulate."""
        return _KEM_SECRET


class _LegacyQuantcryptDss:
    """DSS handle with legacy spelling and a bool-returning verify."""

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the legacy spelling."""
        return (
            b"legacy-dss-pk-000000000000000000000000000000",
            b"legacy-dss-sk-000000000000000000000000000000",
        )

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Return a deterministic signature."""
        return b"legacy-dss-signature"

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify; returns False on mismatch (bool convention)."""
        return signature == b"legacy-dss-signature"


class _ModernQuantcryptKem:
    """KEM handle exposing only the 1.0+ attribute names."""

    def keygen(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the modern spelling."""
        return (
            b"modern-pk-32-bytes-000000000000000000000000000",
            b"modern-sk-32-bytes-000000000000000000000000000",
        )

    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Modern encapsulate: returns (ciphertext, shared_secret)."""
        return b"modern-ciphertext-1088-bytes", _KEM_SECRET

    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Modern decapsulate."""
        return _KEM_SECRET


class _ModernQuantcryptDss:
    """DSS handle exposing only the 1.0+ spelling (raises on failure)."""

    def keygen(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the modern spelling."""
        return (
            b"modern-dss-pk-0000000000000000000000000000000",
            b"modern-dss-sk-0000000000000000000000000000000",
        )

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Return a deterministic signature."""
        return b"modern-dss-signature"

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> None:
        """Verify; raises on mismatch (quantcrypt's default convention)."""
        if signature != b"modern-dss-signature":
            raise ValueError("signature mismatch")


# ---------------------------------------------------------------------------
# Real backend (quantcrypt installed — CI via the dev extra on linux)
# ---------------------------------------------------------------------------


def test_real_quantcrypt_backend_signs_and_verifies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With quantcrypt installed the engine signs with real ML-DSA-87."""
    _block_pqcrypto(monkeypatch)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "quantcrypt"
    assert isinstance(engine.pq_kem, _QuantcryptKemAdapter)
    assert isinstance(engine.pq_dss, _QuantcryptDssAdapter)

    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    # Real ML-DSA-87 public key (2592 bytes), not the 64-byte placeholder.
    assert len(sig_public["pq"]) == 2592
    sigs = engine.hybrid_sign(sig_private, _MESSAGE)
    assert engine.hybrid_verify(sig_public, _MESSAGE, sigs) is True
    assert engine.hybrid_verify(sig_public, _MESSAGE + b"x", sigs) is False


def test_real_quantcrypt_kem_exchange_roundtrips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real ML-KEM-768 encapsulation/decapsulation round trips."""
    _block_pqcrypto(monkeypatch)
    engine = HybridPQCEngine(128)
    public_keys, private_keys = engine.generate_hybrid_keypair()
    assert len(public_keys["pq"]) == 1184  # real ML-KEM-768 public key
    material = engine.hybrid_key_exchange(public_keys)
    decapsulated = engine.hybrid_key_decapsulation(
        private_keys, material.classical_public_key, material.pq_ciphertext
    )
    assert decapsulated.pq_shared_secret == material.pq_shared_secret
    assert decapsulated.combined_shared_secret == material.combined_shared_secret


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------


def test_kem_adapter_normalizes_legacy_spellings_and_order() -> None:
    """Legacy method names and the (secret, ciphertext) order are normalized."""
    adapter = _QuantcryptKemAdapter(_LegacyQuantcryptKem())
    public_key, secret_key = adapter.generate_keypair()
    assert public_key == b"legacy-pk-32-bytes-00000000000000000000000000"
    ciphertext, shared_secret = adapter.encrypt(public_key)
    assert ciphertext == b"legacy-ciphertext-1088-bytes"
    assert shared_secret == _KEM_SECRET
    assert adapter.decrypt(secret_key, ciphertext) == _KEM_SECRET
    # The adapter exposes both spellings itself.
    assert adapter.keygen() == adapter.generate_keypair()
    assert adapter.encapsulate(public_key) == (ciphertext, shared_secret)


def test_kem_adapter_normalizes_modern_spellings() -> None:
    """Modern method names pass through with the documented order."""
    adapter = _QuantcryptKemAdapter(_ModernQuantcryptKem())
    public_key, secret_key = adapter.generate_keypair()
    assert public_key == b"modern-pk-32-bytes-000000000000000000000000000"
    ciphertext, shared_secret = adapter.encrypt(public_key)
    assert ciphertext == b"modern-ciphertext-1088-bytes"
    assert shared_secret == _KEM_SECRET
    assert adapter.decrypt(secret_key, ciphertext) == _KEM_SECRET


def test_dss_adapter_converts_false_verify_into_error() -> None:
    """A bool-returning verify is normalized to raise-on-failure."""
    adapter = _QuantcryptDssAdapter(_LegacyQuantcryptDss())
    public_key, secret_key = adapter.generate_keypair()
    signature = adapter.sign(secret_key, _MESSAGE)
    adapter.verify(public_key, _MESSAGE, signature)  # True → success
    with pytest.raises(ValueError, match="verification failed"):
        adapter.verify(public_key, _MESSAGE, b"forged-signature")


def test_dss_adapter_normalizes_legacy_keygen_spelling() -> None:
    """A legacy DSS handle without keygen still works and round trips."""
    adapter = _QuantcryptDssAdapter(_LegacyQuantcryptDss())
    public_key, secret_key = adapter.generate_keypair()
    assert public_key == b"legacy-dss-pk-000000000000000000000000000000"
    signature = adapter.sign(secret_key, _MESSAGE)
    assert signature == b"legacy-dss-signature"
    adapter.verify(public_key, _MESSAGE, signature)


# ---------------------------------------------------------------------------
# Engine end-to-end over stub handles (legacy + modern spellings)
# ---------------------------------------------------------------------------


def test_engine_signs_via_legacy_quantcrypt_stubs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Legacy class/method spellings work end to end through the adapters."""
    _block_pqcrypto(monkeypatch)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", True)
    monkeypatch.setattr(
        hpe, "kem", SimpleNamespace(MlKem768=_LegacyQuantcryptKem), raising=False
    )
    monkeypatch.setattr(
        hpe, "dss", SimpleNamespace(Dilithium5=_LegacyQuantcryptDss), raising=False
    )
    engine = HybridPQCEngine(128)
    assert engine.library_used == "quantcrypt"
    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    assert sig_public["pq"] == b"legacy-dss-pk-000000000000000000000000000000"
    sigs = engine.hybrid_sign(sig_private, _MESSAGE)
    assert engine.hybrid_verify(sig_public, _MESSAGE, sigs) is True
    tampered = dict(sigs)
    tampered["pq"] = b"forged-signature"
    assert engine.hybrid_verify(sig_public, _MESSAGE, tampered) is False


def test_engine_exchanges_keys_via_modern_quantcrypt_stubs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Modern NIST class names work end to end through the adapters."""
    _block_pqcrypto(monkeypatch)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", True)
    monkeypatch.setattr(
        hpe, "kem", SimpleNamespace(MLKEM_768=_ModernQuantcryptKem), raising=False
    )
    engine = HybridPQCEngine(128)
    assert engine.library_used == "quantcrypt"
    public_keys, private_keys = engine.generate_hybrid_keypair()
    assert public_keys["pq"] == b"modern-pk-32-bytes-000000000000000000000000000"
    material = engine.hybrid_key_exchange(public_keys)
    decapsulated = engine.hybrid_key_decapsulation(
        private_keys, material.classical_public_key, material.pq_ciphertext
    )
    assert decapsulated.combined_shared_secret == material.combined_shared_secret


def test_engine_falls_back_to_placeholder_without_dss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Quantcrypt without a DSS module: real KEM, placeholder signatures."""
    _block_pqcrypto(monkeypatch)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", True)
    monkeypatch.setattr(
        hpe, "kem", SimpleNamespace(MLKEM_768=_ModernQuantcryptKem), raising=False
    )
    monkeypatch.setattr(hpe, "dss", SimpleNamespace(), raising=False)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "quantcrypt"
    assert engine.pq_dss is None
    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    sigs = engine.hybrid_sign(sig_private, _MESSAGE)
    assert engine.hybrid_verify(sig_public, _MESSAGE, sigs) is True
    assert engine.hybrid_verify(sig_public, _MESSAGE + b"x", sigs) is False
