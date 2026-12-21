"""Secure-signing contract round (2026-12-22 development round 1/3).

Covers the commitment-verified ``secure_signing`` contract in
``zyracrypt.advanced_features.secure_mpc_enclaves``:

- ``distributed_key_generation`` records a SHA-256 key commitment in the
  coordinator's enclave (raw key stays split across participants only).
- ``secure_signing`` transfers every listed participant's actual share
  (any index, not just index 1), reconstructs the key via XOR and verifies
  it against the commitment before producing the 32-byte signature.
- Incomplete or tampered participant sets fail soft (``None``) instead of
  producing an unverified digest.

Every new behaviour gets at least one happy-path and one failure-path test,
per the AGENTS.md quality bar.
"""

from __future__ import annotations

import time

import pytest

from zyracrypt.advanced_features.secure_mpc_enclaves import (
    ComputationStatus,
    MPCProtocol,
    SecretShare,
    SecureKeyGeneration,
    create_secure_computation_session,
)

PARTICIPANTS = ["p1", "p2", "p3", "p4"]


def _four_party_keygen() -> tuple[SecureKeyGeneration, str]:
    """Fresh 4-party distributed key with threshold 3 (ECDSA)."""
    key_gen = SecureKeyGeneration()
    computation_id = key_gen.distributed_key_generation(
        participants=PARTICIPANTS, threshold=3, key_type="ecdsa"
    )
    assert computation_id is not None
    return key_gen, computation_id


class TestSigningHappyPath:
    """Signatures are produced when the share set reconstructs the key."""

    def test_signing_with_all_participants_returns_signature(self) -> None:
        """Full signing list reconstructs the committed key and signs.

        Before the 2026-12-22 contract, any multi-participant signing list
        returned ``None`` because only index-1 shares were transferred and
        ``_check_computation_ready`` never saw all participants contribute.
        """
        key_gen, computation_id = _four_party_keygen()
        signature = key_gen.secure_signing(computation_id, b"order-42", PARTICIPANTS)

        assert signature is not None
        assert len(signature) == 32

    def test_signature_deterministic_and_message_bound(self) -> None:
        """Same inputs -> same digest; a different message -> different one.

        The signature is derived from the reconstructed key, so it is
        reproducible for the same computation and message.
        """
        key_gen, computation_id = _four_party_keygen()

        first = key_gen.secure_signing(computation_id, b"order-42", PARTICIPANTS)
        second = key_gen.secure_signing(computation_id, b"order-42", PARTICIPANTS)
        other = key_gen.secure_signing(computation_id, b"order-43", PARTICIPANTS)

        assert first is not None and second is not None and other is not None
        assert first == second
        assert first != other

    def test_single_participant_computation_still_signs(self) -> None:
        """The 2.10.0-era single-participant happy path is preserved."""
        key_gen = SecureKeyGeneration()
        computation_id = key_gen.distributed_key_generation(["a"], 2, "ecdsa")
        signature = key_gen.secure_signing(computation_id, b"message", ["a"])

        assert signature is not None
        assert len(signature) == 32


class TestSigningFailurePaths:
    """Incomplete or inconsistent share sets must never yield a signature."""

    def test_partial_participant_subset_returns_none(self) -> None:
        """A 2-of-4 signing list fails soft: XOR of the subset misses the
        committed key."""
        key_gen, computation_id = _four_party_keygen()
        assert key_gen.secure_signing(computation_id, b"order-42", PARTICIPANTS[:2]) is None

    def test_single_non_reconstructing_participant_returns_none(self) -> None:
        """One participant of a multi-party computation cannot sign alone."""
        key_gen, computation_id = _four_party_keygen()
        assert key_gen.secure_signing(computation_id, b"order-42", [PARTICIPANTS[3]]) is None

    def test_empty_signing_list_returns_none(self) -> None:
        """An empty signing list transfers no shares and never executes."""
        key_gen, computation_id = _four_party_keygen()
        assert key_gen.secure_signing(computation_id, b"order-42", []) is None

    def test_tampered_share_is_detected(self) -> None:
        """Overwriting a source share in the enclave breaks reconstruction,
        so the commitment check rejects the signature."""
        key_gen, computation_id = _four_party_keygen()

        # Corrupt p1's share (the only holder of share index 1).
        assert (
            key_gen.mpc_coordinator.enclave.store_secret(f"share_{computation_id}_p1_1", b"T" * 32)
            is True
        )

        assert key_gen.secure_signing(computation_id, b"order-42", PARTICIPANTS) is None

    def test_missing_commitment_fails_closed(self) -> None:
        """A threshold_signature spec carrying a source id without a stored
        commitment produces no signature (fail closed).

        Direct (manual) computations without a source id keep the
        historical combine-and-hash behaviour — this test pins the new
        fail-closed branch for SecureKeyGeneration-originated flows.
        """
        coordinator = create_secure_computation_session(["alice", "bob"])
        computation_id = coordinator.create_computation(
            MPCProtocol.SECRET_SHARING,
            {
                "function": "threshold_signature",
                "message": b"hello",
                "source_computation_id": "ghost-source",
            },
            ["alice", "bob"],
        )
        for participant_id, index in (("alice", 1), ("bob", 2)):
            coordinator.submit_secret_share(
                computation_id,
                SecretShare(
                    party_id=participant_id,
                    share_value=b"s" * 32,
                    share_index=index,
                    total_shares=2,
                    computation_id=computation_id,
                    timestamp=time.time(),
                ),
            )

        assert coordinator.execute_secure_function(computation_id) is False
        comp = coordinator.active_computations[computation_id]
        assert comp.status == ComputationStatus.FAILED
        assert coordinator.get_computation_result(computation_id) is None


class TestKeyCommitmentStorage:
    """The commitment is recorded at generation time, never the raw key."""

    def test_commitment_stored_raw_key_absent(self) -> None:
        """The enclave holds sha256(key); the raw key is not stored."""
        key_gen, computation_id = _four_party_keygen()

        commitment = key_gen.mpc_coordinator.enclave.retrieve_secret(
            f"key_commitment_{computation_id}"
        )
        assert commitment is not None
        assert len(commitment) == 32

        for probe in ("key", f"key_{computation_id}", "raw_key"):
            assert key_gen.mpc_coordinator.enclave.retrieve_secret(probe) is None

    def test_commitment_differs_per_computation(self) -> None:
        """Fresh generations commit to fresh keys."""
        key_gen_a, cid_a = _four_party_keygen()
        key_gen_b, cid_b = _four_party_keygen()

        commit_a = key_gen_a.mpc_coordinator.enclave.retrieve_secret(f"key_commitment_{cid_a}")
        commit_b = key_gen_b.mpc_coordinator.enclave.retrieve_secret(f"key_commitment_{cid_b}")

        assert commit_a is not None and commit_b is not None
        assert commit_a != commit_b


@pytest.mark.parametrize("key_type", ["ecdsa", "symmetric"])
def test_signing_works_for_both_key_types(key_type: str) -> None:
    """The commitment contract is key-type agnostic."""
    key_gen = SecureKeyGeneration()
    computation_id = key_gen.distributed_key_generation(["s1", "s2", "s3"], 2, key_type)
    signature = key_gen.secure_signing(computation_id, b"payload", ["s1", "s2", "s3"])

    assert signature is not None
    assert len(signature) == 32
