"""Coverage round 2026-12-18: HybridPQCEngine with a real pqcrypto backend.

The hybrid engine was previously tested only for its import guards (32%
coverage) because the availability probe used pre-1.0 ``pqcrypto`` scheme
names (``kyber1024``/``mceliece8192128``), so modern releases were never
detected. This file exercises the real ML-KEM-768 / ML-DSA-87 paths:

- hybrid key exchange + decapsulation MUST agree on classical, PQ and
  combined secrets at every security level (regression for the level-256
  bug: the ephemeral ECDH key lived on secp384r1 while the peer
  deserialised against secp521r1 — point-not-on-curve ValueError);
- hybrid signatures are genuinely post-quantum (ML-DSA-87) now that the
  engine loads ``ml_dsa_87`` when ``dilithium5`` is absent;
- the SideChannelResistant helpers.

Skipped cleanly (PQC-suite style) when ``pqcrypto`` is absent; CI installs
it, so the regression tests above run there too.
"""

import pytest

pytest.importorskip(
    "pqcrypto", reason="hybrid PQC tests need pqcrypto (pip install pqcrypto)"
)

from zyracrypt.advanced_features.hybrid_pqc_enhanced import (  # noqa: E402
    HybridKeyMaterial,
    HybridPQCEngine,
    SideChannelResistant,
)


def test_engine_initialises_with_pqcrypto_backend() -> None:
    """The engine detects pqcrypto and loads both KEM and DSS handles."""
    engine = HybridPQCEngine(128)
    assert engine.library_used == "pqcrypto"
    assert engine.pq_kem is not None
    assert engine.pq_dss is not None

    info = engine.get_algorithm_info()
    assert info["library_used"] == "pqcrypto"
    assert info["pqcrypto_available"] is True
    assert info["security_level"] == 128
    assert info["classical_algorithm"] == "secp256r1"


def test_engine_rejects_unknown_security_level() -> None:
    """Only 128/192/256 are configured."""
    with pytest.raises(ValueError, match="Unsupported security level"):
        HybridPQCEngine(77)


@pytest.mark.parametrize("level", [128, 192, 256])
def test_hybrid_exchange_and_decapsulation_agree(level: int) -> None:
    """Both sides derive identical classical/PQ/combined secrets.

    Regression test for the level-256 curve mismatch (ephemeral ECDH key
    generated on secp384r1 while the recipient deserialised it against
    secp521r1, raising ValueError before any secret existed).
    """
    engine = HybridPQCEngine(level)
    recipient_public, recipient_private = engine.generate_hybrid_keypair()

    material = engine.hybrid_key_exchange(recipient_public)
    decapsulated = engine.hybrid_key_decapsulation(
        recipient_private, material.classical_public_key, material.pq_ciphertext
    )

    assert decapsulated.classical_shared_secret == material.classical_shared_secret
    assert decapsulated.pq_shared_secret == material.pq_shared_secret
    assert decapsulated.combined_shared_secret == material.combined_shared_secret
    assert len(material.combined_shared_secret) == 32  # HKDF-SHA256 output


@pytest.mark.parametrize("level", [128, 192, 256])
def test_hybrid_exchange_is_randomized_per_run(level: int) -> None:
    """Fresh ephemeral + fresh KEM encapsulation -> different secrets."""
    engine = HybridPQCEngine(level)
    recipient_public, _ = engine.generate_hybrid_keypair()
    one = engine.hybrid_key_exchange(recipient_public)
    two = engine.hybrid_key_exchange(recipient_public)
    assert one.combined_shared_secret != two.combined_shared_secret
    assert one.pq_ciphertext != two.pq_ciphertext


def test_hybrid_keypair_structure() -> None:
    """Public/private bundles carry classical + PQ material and metadata."""
    engine = HybridPQCEngine(128)
    public_keys, private_keys = engine.generate_hybrid_keypair()

    assert len(public_keys["classical"]) == 64  # P-256 x||y
    assert len(public_keys["pq"]) > 0
    assert public_keys["algorithm_info"]["library"] == "pqcrypto"

    assert "classical_obj" in private_keys  # live EC object for ECDH
    assert len(private_keys["classical"]) == 32
    assert private_keys["algorithm_info"]["pq"] == "ML-KEM-768"


def test_hybrid_sign_and_verify_with_real_ml_dsa() -> None:
    """Hybrid signatures are classical ECDSA + genuine ML-DSA-87."""
    engine = HybridPQCEngine(128)
    public_keys, private_keys = engine.generate_hybrid_signature_keypair()

    message = "hybrid signature payload — توقيع هجين".encode("utf-8")
    signatures = engine.hybrid_sign(private_keys, message)

    assert signatures["algorithm_info"]["pq"] == "ML-DSA-87"
    assert engine.hybrid_verify(public_keys, message, signatures) is True

    # Wrong message: classical still validates, PQ must reject.
    assert engine.hybrid_verify(public_keys, b"tampered message", signatures) is False

    # Flipped PQ signature byte must fail verification.
    pq_bad = bytearray(signatures["pq"])
    pq_bad[0] ^= 0x01
    tampered = dict(signatures, pq=bytes(pq_bad))
    assert engine.hybrid_verify(public_keys, message, tampered) is False

    # Flipped classical signature byte must fail verification.
    classical_bad = bytearray(signatures["classical"])
    classical_bad[0] ^= 0x01
    tampered = dict(signatures, classical=bytes(classical_bad))
    assert engine.hybrid_verify(public_keys, message, tampered) is False


def test_hybrid_sign_produces_verifying_signatures() -> None:
    """ML-DSA is hedged (fresh randomness per signature), so ciphertexts
    differ between runs — what must hold is that every produced signature
    verifies against the same key pair."""
    engine = HybridPQCEngine(128)
    public_keys, private_keys = engine.generate_hybrid_signature_keypair()
    sig_a = engine.hybrid_sign(private_keys, b"deterministic input")
    sig_b = engine.hybrid_sign(private_keys, b"deterministic input")
    # Hedged signing: different signature bytes, same validity.
    assert engine.hybrid_verify(public_keys, b"deterministic input", sig_a) is True
    assert engine.hybrid_verify(public_keys, b"deterministic input", sig_b) is True


def test_verify_returns_false_for_structurally_broken_input() -> None:
    """Malformed classical public key or signatures -> False, not a crash."""
    engine = HybridPQCEngine(128)
    public_keys, private_keys = engine.generate_hybrid_signature_keypair()
    signatures = engine.hybrid_sign(private_keys, b"payload")

    broken_pub = dict(public_keys, classical=b"\x00" * 64)
    assert engine.hybrid_verify(broken_pub, b"payload", signatures) is False

    empty_sig = dict(signatures, classical=b"")
    assert engine.hybrid_verify(public_keys, b"payload", empty_sig) is False


def test_side_channel_resistant_helpers() -> None:
    """Constant-time compare, secure random and memory zeroisation."""
    assert SideChannelResistant.constant_time_compare(b"secret", b"secret") is True
    assert SideChannelResistant.constant_time_compare(b"secret", b"secreT") is False
    assert SideChannelResistant.constant_time_compare(b"", b"") is True

    data = SideChannelResistant.secure_random(32)
    assert len(data) == 32
    assert data != SideChannelResistant.secure_random(32)

    buffer = bytearray(b"wipe me please")
    SideChannelResistant.secure_zero_memory(buffer)
    assert all(b == 0 for b in buffer)


def test_hybrid_key_material_container_fields() -> None:
    """HybridKeyMaterial is a dataclass carrying the full exchange record."""
    engine = HybridPQCEngine(128)
    recipient_public, _ = engine.generate_hybrid_keypair()
    material = engine.hybrid_key_exchange(recipient_public)

    assert isinstance(material, HybridKeyMaterial)
    assert material.algorithm_info["security_level"] == "128"
    assert material.pq_public_key == recipient_public["pq"]
    assert material.timestamp > 0
