"""Degraded-mode coverage for the hybrid PQC engine (quality round 2026-12-25).

The 2026-12-18 coverage round exercised the real pqcrypto backend end to
end, leaving the engine's degraded paths uncovered: the two constructor
RuntimeErrors, the pre-1.0 adapter spellings, the quantcrypt branch, the
signature placeholder used when no scheme handle exists and the no-library
simulation. This file pins that behaviour with stub handles and import
blocking so the degraded modes stay deterministic and documented.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("pqcrypto")

import zyracrypt.advanced_features.hybrid_pqc_enhanced as hpe  # noqa: E402
from zyracrypt.advanced_features.hybrid_pqc_enhanced import (  # noqa: E402
    HybridPQCEngine,
    _PqcryptoDssAdapter,
    _PqcryptoKemAdapter,
    _QuantcryptKemAdapter,
)

_KEM_SECRET = b"stub-shared-secret-0000000000000000000000000000"


class _StubQuantcryptKem:
    """Stub quantcrypt KEM handle following the quantcrypt call convention."""

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return a fixed (public_key, secret_key) pair."""
        return (
            b"stub-public-key-32-bytes-0000000000000000",
            b"stub-secret-key-32-bytes-0000000000000000",
        )

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Encapsulate: quantcrypt returns (shared_secret, ciphertext)."""
        return _KEM_SECRET, b"stub-ciphertext-1088-bytes"

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate back to the shared secret."""
        return _KEM_SECRET


class _LegacyKemModule:
    """KEM backend exposing only the pre-1.0 attribute names."""

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the legacy spelling."""
        return b"pk-legacy", b"sk-legacy"

    def encrypt(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Encapsulate via the legacy spelling."""
        return b"ct-legacy", b"ss-legacy"

    def decrypt(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate via the legacy spelling."""
        return b"ss-legacy"


class _ModernKemModule:
    """KEM backend exposing only the pqcrypto >= 1.0 attribute names."""

    def keygen(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the modern spelling."""
        return b"pk-modern", b"sk-modern"

    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Encapsulate via the modern spelling."""
        return b"ct-modern", b"ss-modern"

    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate via the modern spelling."""
        return b"ss-modern"


class _LegacyDssModule:
    """Signature backend exposing only the legacy attribute names."""

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) via the legacy spelling."""
        return b"pk-legacy", b"sk-legacy"


def test_kem_adapter_routes_to_legacy_attr_names() -> None:
    """The adapter uses generate_keypair/encrypt/decrypt when keygen is absent."""
    adapter = _PqcryptoKemAdapter(_LegacyKemModule())
    assert adapter.generate_keypair() == (b"pk-legacy", b"sk-legacy")
    assert adapter.keygen() == (b"pk-legacy", b"sk-legacy")
    assert adapter.encrypt(b"pk") == (b"ct-legacy", b"ss-legacy")
    assert adapter.encapsulate(b"pk") == (b"ct-legacy", b"ss-legacy")
    assert adapter.decrypt(b"sk", b"ct") == b"ss-legacy"
    assert adapter.decapsulate(b"sk", b"ct") == b"ss-legacy"


def test_kem_adapter_routes_to_modern_attr_names() -> None:
    """The adapter falls back to keygen/encaps/decaps on pqcrypto >= 1.0."""
    adapter = _PqcryptoKemAdapter(_ModernKemModule())
    assert adapter.generate_keypair() == (b"pk-modern", b"sk-modern")
    assert adapter.encrypt(b"pk") == (b"ct-modern", b"ss-modern")
    assert adapter.decrypt(b"sk", b"ct") == b"ss-modern"


def test_dss_adapter_routes_to_legacy_attr_names() -> None:
    """The signature adapter uses generate_keypair when keygen is absent."""
    adapter = _PqcryptoDssAdapter(_LegacyDssModule())
    assert adapter.generate_keypair() == (b"pk-legacy", b"sk-legacy")
    assert adapter.keygen() == (b"pk-legacy", b"sk-legacy")


def test_engine_rejects_missing_pq_libraries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Constructing an engine with no PQ backend available raises RuntimeError."""
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", False)
    monkeypatch.setattr(hpe, "PQCRYPTO_AVAILABLE", False)
    with pytest.raises(RuntimeError, match="No post-quantum cryptography library"):
        HybridPQCEngine(128)


def test_engine_rejects_failed_handle_initialisation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A constructor whose algorithm handles stay unset raises RuntimeError."""
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", False)
    monkeypatch.setattr(hpe, "PQCRYPTO_AVAILABLE", True)
    monkeypatch.setattr(hpe.HybridPQCEngine, "_init_pq_algorithms", lambda self: None)
    with pytest.raises(RuntimeError, match="Failed to initialize post-quantum"):
        HybridPQCEngine(128)


def test_quantcrypt_backend_via_stub_handle(monkeypatch: pytest.MonkeyPatch) -> None:
    """The quantcrypt branch is taken with a MlKem768 stub and round trips."""
    monkeypatch.setitem(sys.modules, "pqcrypto.kem", None)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", True)
    monkeypatch.setattr(hpe, "kem", SimpleNamespace(MlKem768=_StubQuantcryptKem), raising=False)
    # No signature module either: the DSS probe must stay empty so this test
    # pins the degraded placeholder mode deterministically even on machines
    # where a real quantcrypt (with MLDSA_87) is importable.
    monkeypatch.setattr(hpe, "dss", SimpleNamespace(), raising=False)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "quantcrypt"

    public_keys, private_keys = engine.generate_hybrid_keypair()
    assert public_keys["algorithm_info"]["library"] == "quantcrypt"
    material = engine.hybrid_key_exchange(public_keys)
    decapsulated = engine.hybrid_key_decapsulation(
        private_keys, material.classical_public_key, material.pq_ciphertext
    )
    assert decapsulated.classical_shared_secret == material.classical_shared_secret
    assert decapsulated.pq_shared_secret == _KEM_SECRET
    assert decapsulated.combined_shared_secret == material.combined_shared_secret

    # No signature handle in the quantcrypt branch: keygen falls back to
    # random bytes and sign/verify use the matching hash placeholder.
    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    sigs = engine.hybrid_sign(sig_private, b"quantcrypt-mode message")
    assert engine.hybrid_verify(sig_public, b"quantcrypt-mode message", sigs) is True
    assert engine.hybrid_verify(sig_public, b"a different message", sigs) is False


def test_quantcrypt_backend_accepts_kyber1024_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The quantcrypt branch falls back to Kyber1024 when MlKem768 is absent."""
    monkeypatch.setitem(sys.modules, "pqcrypto.kem", None)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", True)
    monkeypatch.setattr(hpe, "kem", SimpleNamespace(Kyber1024=_StubQuantcryptKem), raising=False)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "quantcrypt"
    # The KEM handle is wrapped in the uniform quantcrypt adapter, which
    # normalizes legacy method names and the (shared_secret, ciphertext)
    # encapsulation order onto the engine's surface.
    assert isinstance(engine.pq_kem, _QuantcryptKemAdapter)
    assert isinstance(engine.pq_kem._handle, _StubQuantcryptKem)


def test_signing_placeholder_without_scheme_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real pqcrypto KEM but no signature scheme: placeholder sign/verify agree."""
    monkeypatch.setitem(sys.modules, "pqcrypto.sign", None)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "pqcrypto"
    assert engine.pq_dss is None

    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    message = b"degraded signing mode"
    sigs = engine.hybrid_sign(sig_private, message)
    assert engine.hybrid_verify(sig_public, message, sigs) is True

    tampered = dict(sigs)
    tampered["pq"] = sigs["pq"][:-1] + bytes([sigs["pq"][-1] ^ 0x01])
    assert engine.hybrid_verify(sig_public, message, tampered) is False


def test_fallback_simulation_key_exchange_does_not_round_trip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no PQ backend the simulation runs but PQ secrets cannot round trip."""
    monkeypatch.setitem(sys.modules, "pqcrypto.kem", None)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", False)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "fallback"

    public_keys, private_keys = engine.generate_hybrid_keypair()
    assert public_keys["algorithm_info"]["library"] == "fallback"
    material = engine.hybrid_key_exchange(public_keys)
    decapsulated = engine.hybrid_key_decapsulation(
        private_keys, material.classical_public_key, material.pq_ciphertext
    )
    # The classical ECDH half is real; the simulated PQ half is random per
    # side, so only the classical secret is expected to agree.
    assert decapsulated.classical_shared_secret == material.classical_shared_secret
    assert decapsulated.pq_shared_secret != material.pq_shared_secret


def test_fallback_signature_placeholder_roundtrip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The fallback engine's hash placeholder signature verifies and rejects."""
    monkeypatch.setitem(sys.modules, "pqcrypto.kem", None)
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", False)
    engine = HybridPQCEngine(128)
    assert engine.library_used == "fallback"

    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    sigs = engine.hybrid_sign(sig_private, b"fallback message")
    assert engine.hybrid_verify(sig_public, b"fallback message", sigs) is True
    assert engine.hybrid_verify(sig_public, b"another message", sigs) is False


def test_deserialize_unknown_curve_defaults_to_p256() -> None:
    """An unknown configured curve falls back to secp256r1 parsing."""
    from cryptography.hazmat.primitives.asymmetric import ec

    engine = HybridPQCEngine(128)
    engine.security_config.classical_curve = "x25519"  # not in the curve map
    private_key = ec.generate_private_key(ec.SECP256R1())
    numbers = private_key.public_key().public_numbers()
    blob = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    public_key = engine._deserialize_classical_public_key(blob)
    assert public_key.curve.name == "secp256r1"


def test_keygen_unknown_curve_defaults_to_p256() -> None:
    """An unknown configured curve also defaults key generation to secp256r1."""
    from cryptography.hazmat.primitives.asymmetric import ec

    engine = HybridPQCEngine(128)
    engine.security_config.classical_curve = "x25519"  # not in the curve map
    public_keys, private_keys = engine.generate_hybrid_keypair()
    private_key = ec.derive_private_key(
        int.from_bytes(private_keys["classical"], "big"), ec.SECP256R1()
    )
    numbers = private_key.public_key().public_numbers()
    blob = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    assert public_keys["classical"] == blob
