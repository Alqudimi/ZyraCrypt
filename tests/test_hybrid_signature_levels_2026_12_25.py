"""Level-consistency regression for hybrid signatures (docs round 2026-12-25).

Found while re-running the docs/05 signing example against the installed
package: ``generate_hybrid_signature_keypair`` hardcoded a P-256 classical
key (64-byte blob) while ``hybrid_verify`` deserialises the classical
public key against the ENGINE's configured curve — P-384 at level 192
(48-byte coords) and P-521 at level 256 (66-byte coords). Every signature
generated at those levels failed its own verification. The keypair now
uses the level's curve; these tests pin sign/verify agreement at every
level, cross-instance verification at the same level, and the
algorithm_info curve naming.
"""

from __future__ import annotations

import pytest

pytest.importorskip("pqcrypto")

from zyracrypt.advanced_features.hybrid_pqc_enhanced import (  # noqa: E402
    HybridPQCEngine,
)


@pytest.mark.parametrize("level", [128, 192, 256])
def test_hybrid_signature_round_trip_at_every_level(level: int) -> None:
    """A signature verifies on the same engine at every security level."""
    engine = HybridPQCEngine(level)
    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    message = b"level consistency payload"
    signatures = engine.hybrid_sign(sig_private, message)

    assert engine.hybrid_verify(sig_public, message, signatures) is True
    assert engine.hybrid_verify(sig_public, b"other message", signatures) is False

    pq_bad = bytearray(signatures["pq"])
    pq_bad[0] ^= 0x01
    tampered = dict(signatures, pq=bytes(pq_bad))
    assert engine.hybrid_verify(sig_public, message, tampered) is False

    classical_bad = bytearray(signatures["classical"])
    classical_bad[0] ^= 0x01
    tampered = dict(signatures, classical=bytes(classical_bad))
    assert engine.hybrid_verify(sig_public, message, tampered) is False


@pytest.mark.parametrize("level", [128, 192, 256])
def test_hybrid_signature_verifies_across_engine_instances(level: int) -> None:
    """Verifier and signer agree as long as they run the same level."""
    signer = HybridPQCEngine(level)
    verifier = HybridPQCEngine(level)
    sig_public, sig_private = signer.generate_hybrid_signature_keypair()
    signatures = signer.hybrid_sign(sig_private, b"cross-instance payload")
    assert verifier.hybrid_verify(sig_public, b"cross-instance payload", signatures) is True


@pytest.mark.parametrize(
    "level, expected_name, expected_blob_len",
    [(128, "ECDSA-P256", 64), (192, "ECDSA-P384", 96), (256, "ECDSA-P521", 132)],
)
def test_signature_algorithm_info_matches_level(
    level: int, expected_name: str, expected_blob_len: int
) -> None:
    """The classical curve follows the level (P-256/P-384/P-521)."""
    engine = HybridPQCEngine(level)
    sig_public, sig_private = engine.generate_hybrid_signature_keypair()
    assert sig_public["algorithm_info"]["classical"] == expected_name
    assert sig_private["algorithm_info"]["classical"] == expected_name
    # Public blob is x||y (2 coords); the private blob is the scalar (1 coord).
    assert len(sig_public["classical"]) == expected_blob_len
    assert len(sig_private["classical"]) == expected_blob_len // 2


def test_unknown_curve_signature_defaults_to_p256() -> None:
    """An unknown configured curve falls back to P-256 for signatures."""
    engine = HybridPQCEngine(128)
    engine.security_config.classical_curve = "x25519"  # not in the curve map
    sig_public, _ = engine.generate_hybrid_signature_keypair()
    assert sig_public["algorithm_info"]["classical"] == "ECDSA-P256"
    assert len(sig_public["classical"]) == 64


def test_security_config_is_isolated_per_instance() -> None:
    """Tuning one engine's curve must not rewire the shared level table.

    SECURITY_LEVELS is class-level mutable state; the constructor hands each
    engine a copy, so a caller's local tweak cannot rewire every engine.
    """
    first = HybridPQCEngine(128)
    first.security_config.classical_curve = "x25519"
    second = HybridPQCEngine(128)
    assert second.security_config.classical_curve == "secp256r1"
    assert HybridPQCEngine.SECURITY_LEVELS[128].classical_curve == "secp256r1"
