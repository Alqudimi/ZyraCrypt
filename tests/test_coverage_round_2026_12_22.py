"""Coverage round 2026-12-22 (testing & quality round 2/3).

Happy-path and failure-path tests for the five lowest-covered dependency-free
modules after the 2026-12-22 clean-environment verification:

- ``advanced_features.secure_mpc_enclaves`` (65%)
- ``advanced_features.secure_multi_party_computation`` (75%)
- ``advanced_features.threshold_multisig_enhanced`` (79%)
- ``key_management.envelope_encryption_kms`` (79%)
- ``key_management.enhanced_kdf_password`` (81%)

Every public flow gets at least one success and one failure test, per the
AGENTS.md quality bar.
"""

from __future__ import annotations

import json
import time

import pytest

from zyracrypt.advanced_features.secure_mpc_enclaves import (
    ComputationStatus,
    EnclaveType,
    MPCParticipant,
    MPCProtocol,
    SecretShare,
    SecureEnclave,
    SecureKeyGeneration,
    create_secure_computation_session,
    secure_memory_operation,
)
from zyracrypt.advanced_features.secure_multi_party_computation import (
    AdditiveSecretSharing,
    PrivateSetIntersection,
    SecureAggregation,
    SecureComparison,
    SecureMultiPartyComputation,
    private_average,
    private_intersection,
    private_sum,
)
from zyracrypt.advanced_features.threshold_multisig_enhanced import (
    MultisigManager,
    PartialSignature,
    ShamirSecretSharing,
    SignatureStatus,
    ThresholdECDSA,
    ThresholdScheme,
)
from zyracrypt.key_management.enhanced_kdf_password import (
    EnhancedKDF,
    KDFAlgorithm,
    PasswordPolicy,
    PasswordValidator,
    SecurePasswordStore,
    SecurityProfile,
)
from zyracrypt.key_management.envelope_encryption_kms import (
    EnvelopeEncryptionManager,
    KeyMetadata,
    KeyStorageLevel,
    SecureKeyStore,
    WrappedKey,
)

# ---------------------------------------------------------------------------
# secure_mpc_enclaves.SecureEnclave
# ---------------------------------------------------------------------------


class TestSecureEnclave:
    """Store / retrieve / seal / clear behaviour of the software enclave."""

    def test_store_and_retrieve_roundtrip(self) -> None:
        """A stored secret comes back byte-for-byte."""
        enclave = SecureEnclave()
        assert enclave.store_secret("k1", b"payload-123") is True
        assert enclave.retrieve_secret("k1") == b"payload-123"

    def test_retrieve_missing_secret_returns_none(self) -> None:
        """An unknown key is a clean ``None``, not an exception."""
        enclave = SecureEnclave()
        assert enclave.retrieve_secret("nope") is None

    def test_tampered_storage_returns_none(self) -> None:
        """A corrupted ciphertext fails to decrypt and yields ``None``."""
        enclave = SecureEnclave()
        enclave.store_secret("k", b"secret")
        enclave._secure_memory["k"] = b"\x00" * 40
        assert enclave.retrieve_secret("k") is None

    def test_store_rejected_after_seal(self) -> None:
        """A sealed enclave refuses new secrets (failure path)."""
        enclave = SecureEnclave()
        enclave.seal_enclave()
        assert enclave.store_secret("k2", b"late") is False
        assert enclave.retrieve_secret("k2") is None

    def test_attestation_reflects_state(self) -> None:
        """Attestation exposes id, type, measurement and seal state."""
        enclave = SecureEnclave()
        att = enclave.get_attestation()
        assert att["enclave_type"] == "software_enclave"
        assert att["is_sealed"] is False
        assert len(att["measurement"]) > 0
        enclave.seal_enclave()
        assert enclave.get_attestation()["is_sealed"] is True

    def test_clear_secrets_wipes_memory(self) -> None:
        """After a clear, nothing can be retrieved any more."""
        enclave = SecureEnclave()
        enclave.store_secret("a", b"1")
        enclave.store_secret("b", b"2")
        enclave.clear_secrets()
        assert enclave.retrieve_secret("a") is None
        assert enclave.retrieve_secret("b") is None

    def test_access_log_trims_beyond_1000(self) -> None:
        """The audit log keeps itself bounded instead of growing forever."""
        enclave = SecureEnclave()
        for i in range(1001):
            enclave.store_secret(f"k{i}", b"x")
        assert len(enclave._access_log) <= 1000

    def test_secure_computation_roundtrip(self) -> None:
        """In-enclave computation stores its result under the output key."""
        enclave = SecureEnclave()
        enclave.store_secret("in", b"abc")
        ok = enclave.secure_computation(lambda data: data.upper(), "in", "out")
        assert ok is True
        assert enclave.retrieve_secret("out") == b"ABC"

    def test_secure_computation_missing_input(self) -> None:
        """A computation on a missing input key reports failure."""
        enclave = SecureEnclave()
        assert enclave.secure_computation(lambda d: d, "ghost", "out") is False

    def test_secure_computation_function_raises(self) -> None:
        """A raising function surfaces as ``False``, not an exception."""
        enclave = SecureEnclave()
        enclave.store_secret("in", b"abc")

        def boom(data: bytes) -> bytes:
            raise RuntimeError("boom")

        assert enclave.secure_computation(boom, "in", "out") is False

    def test_enclave_types_other_than_software(self) -> None:
        """Other enclave types construct and attest with their own label."""
        enclave = SecureEnclave(EnclaveType.TEE_ENCLAVE)
        assert enclave.get_attestation()["enclave_type"] == "tee_enclave"


# ---------------------------------------------------------------------------
# secure_mpc_enclaves.MPCCoordinator
# ---------------------------------------------------------------------------


def _ready_coordinator(
    participants: list[str], function_spec: dict, protocol: MPCProtocol = MPCProtocol.SECRET_SHARING
) -> tuple:
    """Build a coordinator with all participants registered and shares in."""
    coordinator = create_secure_computation_session(participants, protocol)
    computation_id = coordinator.create_computation(protocol, function_spec, participants)
    for i, pid in enumerate(participants):
        share = SecretShare(
            party_id=pid,
            share_value=bytes([i + 1]) * 16,
            share_index=i + 1,
            total_shares=len(participants),
            computation_id=computation_id,
            timestamp=time.time(),
        )
        assert coordinator.submit_secret_share(computation_id, share) is True
    return coordinator, computation_id


class TestMPCCoordinator:
    """Full MPC session lifecycle: creation, shares, execution, results."""

    def test_unregistered_participant_rejected(self) -> None:
        """Creating a computation for unknown participants raises."""
        coordinator = create_secure_computation_session(["alice"])
        with pytest.raises(ValueError, match="not registered"):
            coordinator.create_computation(
                MPCProtocol.SECRET_SHARING, {"function": "x"}, ["alice", "mallory"]
            )

    def test_submit_share_unknown_computation(self) -> None:
        """Shares for a non-existent computation are rejected."""
        coordinator = create_secure_computation_session(["alice"])
        share = SecretShare("alice", b"x" * 16, 1, 1, "ghost", time.time())
        assert coordinator.submit_secret_share("ghost", share) is False

    def test_submit_share_unauthorized_party(self) -> None:
        """A party outside the computation cannot submit shares."""
        coordinator, computation_id = _ready_coordinator(
            ["alice", "bob"], {"function": "threshold_signature", "message": "m"}
        )
        intruder = SecretShare("eve", b"y" * 16, 1, 2, computation_id, time.time())
        assert coordinator.submit_secret_share(computation_id, intruder) is False

    def test_threshold_signature_end_to_end(self) -> None:
        """Happy path: shares -> ready -> execute -> completed result."""
        coordinator, computation_id = _ready_coordinator(
            ["alice", "bob"], {"function": "threshold_signature", "message": "hello"}
        )
        comp = coordinator.active_computations[computation_id]
        assert comp.status == ComputationStatus.PARTICIPANTS_JOINING
        assert coordinator.execute_secure_function(computation_id) is True
        assert comp.status == ComputationStatus.COMPLETED
        result = coordinator.get_computation_result(computation_id)
        assert result is not None and len(result) == 32
        status = coordinator.get_computation_status(computation_id)
        assert status is not None
        assert status["status"] == "completed"
        assert status["participants"] == ["alice", "bob"]
        assert status["has_result"] is True

    def test_execute_before_ready_fails(self) -> None:
        """Executing with no shares submitted reports failure."""
        coordinator = create_secure_computation_session(["alice"])
        computation_id = coordinator.create_computation(
            MPCProtocol.SECRET_SHARING, {"function": "threshold_signature"}, ["alice"]
        )
        assert coordinator.execute_secure_function(computation_id) is False

    def test_execute_unknown_computation(self) -> None:
        """Executing a non-existent computation reports failure."""
        coordinator = create_secure_computation_session(["alice"])
        assert coordinator.execute_secure_function("ghost") is False

    def test_unsupported_protocol_fails_cleanly(self) -> None:
        """A GARBLED_CIRCUITS session reaches FAILED, not a crash."""
        coordinator, computation_id = _ready_coordinator(
            ["alice", "bob"],
            {"function": "threshold_signature"},
            protocol=MPCProtocol.GARBLED_CIRCUITS,
        )
        assert coordinator.execute_secure_function(computation_id) is False
        comp = coordinator.active_computations[computation_id]
        assert comp.status == ComputationStatus.FAILED
        assert "Unsupported protocol" in comp.error_message

    def test_unknown_function_name_fails(self) -> None:
        """An unknown function name yields FAILED instead of a result."""
        coordinator, computation_id = _ready_coordinator(
            ["alice", "bob"], {"function": "not_a_real_function"}
        )
        assert coordinator.execute_secure_function(computation_id) is False
        comp = coordinator.active_computations[computation_id]
        assert comp.status == ComputationStatus.FAILED

    def test_secret_reconstruction_end_to_end(self) -> None:
        """Threshold-2 reconstruction XORs the collected shares."""
        coordinator, computation_id = _ready_coordinator(
            ["alice", "bob"], {"function": "secret_reconstruction", "threshold": 2}
        )
        assert coordinator.execute_secure_function(computation_id) is True
        comp = coordinator.active_computations[computation_id]
        expected = bytes(a ^ b for a, b in zip(bytes([1]) * 16, bytes([2]) * 16))
        assert comp.result == expected

    def test_secret_reconstruction_below_threshold(self) -> None:
        """Fewer shares than the threshold means FAILED, not a leak."""
        coordinator = create_secure_computation_session(["alice", "bob"])
        computation_id = coordinator.create_computation(
            MPCProtocol.SECRET_SHARING,
            {"function": "secret_reconstruction", "threshold": 3},
            ["alice", "bob"],
        )
        for i, pid in enumerate(["alice", "bob"]):
            share = SecretShare(pid, bytes([i + 1]) * 16, i + 1, 2, computation_id, time.time())
            coordinator.submit_secret_share(computation_id, share)
        assert coordinator.execute_secure_function(computation_id) is False
        comp = coordinator.active_computations[computation_id]
        assert comp.status == ComputationStatus.FAILED

    def test_result_and_status_for_unknown_id(self) -> None:
        """Unknown computation ids give ``None`` on both queries."""
        coordinator = create_secure_computation_session(["alice"])
        assert coordinator.get_computation_result("ghost") is None
        assert coordinator.get_computation_status("ghost") is None


# ---------------------------------------------------------------------------
# secure_mpc_enclaves.SecureKeyGeneration + helpers
# ---------------------------------------------------------------------------


class TestSecureKeyGeneration:
    """Distributed key generation and threshold signing helpers."""

    def test_distributed_key_generation_ecdsa(self) -> None:
        """ECDSA distributed generation yields a ready computation."""
        skg = SecureKeyGeneration()
        computation_id = skg.distributed_key_generation(["a", "b", "c"], 2, "ecdsa")
        assert computation_id is not None
        status = skg.mpc_coordinator.get_computation_status(computation_id)
        assert status["status"] == "participants_joining"
        info = skg.get_key_info(computation_id)
        assert info is not None
        assert info["available_for_signing"] is False

    def test_distributed_key_generation_symmetric(self) -> None:
        """The non-ECDSA branch generates symmetric shares as well."""
        skg = SecureKeyGeneration()
        computation_id = skg.distributed_key_generation(["a", "b"], 2, "aes")
        assert computation_id is not None
        assert skg.get_key_info(computation_id)["participants"] == ["a", "b"]

    def test_get_key_info_unknown_computation(self) -> None:
        """Unknown key ids produce ``None`` info."""
        skg = SecureKeyGeneration()
        assert skg.get_key_info("ghost") is None

    def test_secure_signing_end_to_end(self) -> None:
        """Signing reuses index-1 shares and returns a 32-byte digest."""
        skg = SecureKeyGeneration()
        computation_id = skg.distributed_key_generation(["a"], 2, "ecdsa")
        signature = skg.secure_signing(computation_id, b"message", ["a"])
        assert signature is not None
        assert len(signature) == 32

    def test_secure_signing_with_all_participants(self) -> None:
        """A full signing list transfers every participant's share, so the
        committed key reconstructs and the signature is produced (2026-12-22
        commitment-verified contract; previously only index-1 shares were
        transferred and every multi-participant list failed soft)."""
        skg = SecureKeyGeneration()
        computation_id = skg.distributed_key_generation(["a", "b"], 2, "ecdsa")
        signature = skg.secure_signing(computation_id, b"message", ["a", "b"])
        assert signature is not None
        assert len(signature) == 32

    def test_secure_signing_without_shares(self) -> None:
        """Signing with registered but share-less participants fails soft."""
        skg = SecureKeyGeneration()
        skg.mpc_coordinator.register_participant(
            MPCParticipant(participant_id="a", public_key=b"k")
        )
        skg.mpc_coordinator.register_participant(
            MPCParticipant(participant_id="b", public_key=b"k")
        )
        assert skg.secure_signing("ghost-key", b"message", ["a", "b"]) is None

    def test_split_key_into_shares_xor_property(self) -> None:
        """XOR of all shares reconstructs the original key material."""
        skg = SecureKeyGeneration()
        key = bytes(range(32))
        shares = skg._split_key_into_shares(key, 2, 3)
        assert len(shares) == 3
        combined = shares[0]
        for share in shares[1:]:
            combined = bytes(a ^ b for a, b in zip(combined, share))
        assert combined == key

    def test_secure_memory_operation_returns_result(self) -> None:
        """The context helper returns the operation's value."""
        assert secure_memory_operation(lambda: 42, clear_after=True) == 42

    def test_secure_memory_operation_propagates_errors(self) -> None:
        """Exceptions pass through; the enclave is still torn down."""

        def boom() -> int:
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            secure_memory_operation(boom, clear_after=True)

    def test_session_coordinator_registers_everyone(self) -> None:
        """A fresh session has every requested participant registered."""
        coordinator = create_secure_computation_session(["x", "y", "z"])
        assert set(coordinator.registered_participants) == {"x", "y", "z"}


# ---------------------------------------------------------------------------
# secure_multi_party_computation
# ---------------------------------------------------------------------------


class TestAdditiveSecretSharing:
    """Additive sharing over a prime field."""

    def test_share_and_reconstruct_roundtrip(self) -> None:
        """Shares sum back to the original secret."""
        sharing = AdditiveSecretSharing()
        secret = 123456789
        shares = sharing.share_secret(secret, 5)
        assert len(shares) == 5
        assert sharing.reconstruct_secret(shares) == secret

    def test_fewer_than_two_parties_rejected(self) -> None:
        """A single-party MPC makes no sense and is refused."""
        sharing = AdditiveSecretSharing()
        with pytest.raises(ValueError, match="at least 2"):
            sharing.share_secret(10, 1)

    def test_add_and_multiply_shares(self) -> None:
        """Share arithmetic stays inside the field."""
        sharing = AdditiveSecretSharing()
        a, b = 12345, 67890
        sa = sharing.share_secret(a, 2)
        sb = sharing.share_secret(b, 2)
        added = sharing.add_shares(sa[0], sb[0])
        assert 0 <= added < sharing.modulus
        scaled = sharing.multiply_share_by_constant(sa[0], 7)
        assert 0 <= scaled < sharing.modulus


class TestPrivateSetIntersection:
    """PSI hashing, intersection and mapping back to originals."""

    def test_hash_set_handles_mixed_types(self) -> None:
        """str / int / bytes / float elements all hash deterministically."""
        psi = PrivateSetIntersection()
        key = psi.setup_protocol()
        assert len(key) == 32
        hashed = psi.hash_set({"a", 1, b"raw", 2.5}, key)
        assert len(hashed) == 4
        assert hashed == psi.hash_set({"a", 1, b"raw", 2.5}, key)

    def test_compute_and_map_intersection(self) -> None:
        """Common elements surface, private ones stay hidden."""
        psi = PrivateSetIntersection()
        key = psi.setup_protocol()
        mine = {"alice@x.com", "bob@x.com", "carol@x.com"}
        theirs = {"bob@x.com", "carol@x.com", "dave@x.com"}
        intersection = psi.compute_intersection(psi.hash_set(mine, key), psi.hash_set(theirs, key))
        assert len(intersection) == 2
        mapped = psi.map_intersection_to_original(intersection, mine, key)
        assert mapped == {"bob@x.com", "carol@x.com"}

    def test_psi_protocol_end_to_end(self) -> None:
        """``psi_protocol`` agrees with the manual pipeline."""
        psi = PrivateSetIntersection()
        key = psi.setup_protocol()
        mine = {1, 2, 3}
        other_hashed = psi.hash_set({3, 4, 5}, key)
        result = psi.psi_protocol(mine, other_hashed, key)
        assert psi.compute_intersection(psi.hash_set(mine, key), other_hashed) == result


class TestSecureComparisonAndAggregation:
    """MPC comparisons and private aggregation flows."""

    def test_compare_greater_than(self) -> None:
        """Reconstructed shares compare against a public threshold."""
        comparison = SecureComparison()
        sharing = comparison.sharing
        shares = sharing.share_secret(150, 2)
        assert comparison.compare_greater_than(shares[0], shares[1], 100) is True
        shares = sharing.share_secret(50, 2)
        assert comparison.compare_greater_than(shares[0], shares[1], 100) is False

    def test_millionaires_problem_shape(self) -> None:
        """The millionaire helper returns shares plus a computation id."""
        comparison = SecureComparison()
        shares, computation_id = comparison.millionaires_problem(9000, 3, 0)
        assert len(shares) == 3
        assert len(computation_id) == 32

    def test_secure_aggregation_end_to_end(self) -> None:
        """Registered parties contribute; the aggregate equals the total."""
        aggregation = SecureAggregation()
        for pid in ("p1", "p2", "p3"):
            aggregation.register_participant(pid)
        all_shares = []
        for i, pid in enumerate(("p1", "p2", "p3")):
            all_shares.append(aggregation.contribute_value(pid, 100 + i, f"comp-{i}"))
        total = aggregation.aggregate_shares("comp", all_shares)
        assert total == 100 + 101 + 102
        assert aggregation.compute_average("comp", all_shares) == pytest.approx(101.0)

    def test_aggregate_unknown_participant_rejected(self) -> None:
        """Unregistered parties cannot contribute values."""
        aggregation = SecureAggregation()
        with pytest.raises(ValueError, match="Unknown participant"):
            aggregation.contribute_value("ghost", 5, "comp")

    def test_aggregate_empty_is_zero(self) -> None:
        """An empty share set aggregates to zero, not a crash."""
        aggregation = SecureAggregation()
        assert aggregation.aggregate_shares("comp", []) == 0


class TestSecureMultiPartyComputation:
    """The main coordinator and its convenience functions."""

    def test_private_sum_and_average(self) -> None:
        """Private sums and averages agree with public arithmetic."""
        mpc = SecureMultiPartyComputation()
        assert mpc.compute_private_sum([10, 20, 30]) == 60
        assert mpc.secure_average([10, 20, 30]) == pytest.approx(20.0)

    def test_private_sum_needs_two_parties(self) -> None:
        """A one-party private sum is refused."""
        mpc = SecureMultiPartyComputation()
        with pytest.raises(ValueError, match="at least 2"):
            mpc.compute_private_sum([10])

    def test_private_intersection(self) -> None:
        """Both parties learn only the common elements."""
        mpc = SecureMultiPartyComputation()
        assert mpc.compute_private_intersection({1, 2, 3}, {2, 3, 4}) == {2, 3}

    def test_secure_voting_counts(self) -> None:
        """Secure voting returns per-candidate counts."""
        mpc = SecureMultiPartyComputation()
        counts = mpc.secure_voting([0, 0, 1, 2, 0], ["a", "b", "c"])
        assert counts == {"a": 3, "b": 1, "c": 1}

    def test_computation_info_and_listing(self) -> None:
        """Finished computations are listed; unknown ids give ``None``."""
        mpc = SecureMultiPartyComputation()
        mpc.compute_private_sum([1, 2, 3])
        listed = mpc.list_computations()
        assert listed, "compute_private_sum must register a computation"
        info = mpc.get_computation_info(listed[0])
        assert info is not None
        assert info["num_parties"] == 3
        assert mpc.get_computation_info("ghost") is None

    def test_convenience_functions(self) -> None:
        """Module-level helpers mirror the class behaviour."""
        assert private_sum(5, 7, 8) == 20
        assert private_intersection({"a", "b"}, {"b", "c"}) == {"b"}
        assert private_average(2, 4, 9) == pytest.approx(5.0)


# ---------------------------------------------------------------------------
# threshold_multisig_enhanced
# ---------------------------------------------------------------------------


class TestShamirSecretSharingEnhanced:
    """Field-arithmetic Shamir splitting with its failure paths."""

    def test_split_and_reconstruct_roundtrip(self) -> None:
        """Any threshold-sized subset reconstructs the secret."""
        sss = ShamirSecretSharing()
        secret = b"precious-group-secret"
        shares = sss.split_secret(secret, threshold=3, total_shares=5)
        assert len(shares) == 5
        assert sss.reconstruct_secret(shares[:3]) == secret
        assert sss.reconstruct_secret(shares[2:]) == secret

    def test_threshold_exceeds_total_rejected(self) -> None:
        """threshold > total_shares is impossible and refused."""
        sss = ShamirSecretSharing()
        with pytest.raises(ValueError, match="cannot exceed"):
            sss.split_secret(b"s", threshold=5, total_shares=3)

    def test_threshold_below_two_rejected(self) -> None:
        """A 1-of-N scheme is not threshold cryptography."""
        sss = ShamirSecretSharing()
        with pytest.raises(ValueError, match="at least 2"):
            sss.split_secret(b"s", threshold=1, total_shares=3)

    def test_oversized_secret_rejected(self) -> None:
        """Secrets beyond the field prime are refused."""
        sss = ShamirSecretSharing()
        with pytest.raises(ValueError, match="too large"):
            sss.split_secret(b"\xff" * 40, threshold=2, total_shares=3)

    def test_reconstruct_with_too_few_shares(self) -> None:
        """Below the threshold, reconstruction is refused."""
        sss = ShamirSecretSharing()
        shares = sss.split_secret(b"s", threshold=3, total_shares=5)
        with pytest.raises(ValueError, match="Need at least"):
            sss.reconstruct_secret(shares[:2])

    def test_reconstruct_inconsistent_shares_rejected(self) -> None:
        """Shares from different schemes cannot be mixed."""
        sss = ShamirSecretSharing()
        shares = sss.split_secret(b"s", threshold=2, total_shares=4)
        stray = shares[0]
        object.__setattr__(stray, "scheme", ThresholdScheme.MULTISIG_SCHNORR)
        with pytest.raises(ValueError, match="Inconsistent"):
            sss.reconstruct_secret([shares[0], shares[1], stray])

    def test_mod_inverse_non_coprime_rejected(self) -> None:
        """A modular inverse only exists for coprime inputs."""
        sss = ShamirSecretSharing()
        with pytest.raises(ValueError, match="does not exist"):
            sss._mod_inverse(4, 8)


class TestThresholdECDSA:
    """Threshold ECDSA key generation, partial signing and combination."""

    def _keypair(self) -> tuple:
        engine = ThresholdECDSA()
        participants = ["alice", "bob", "carol"]
        keypair = engine.generate_threshold_keypair(2, 3, participants)
        return engine, keypair, participants

    def _partials(self, engine, keypair, participants, count: int, message: bytes) -> list:
        """Create honest partial signatures for the first ``count`` shares."""
        return [
            engine.create_partial_signature(keypair, i + 1, message, participants[i])
            for i in range(count)
        ]

    def test_keypair_participant_mismatch_rejected(self) -> None:
        """The participant list length must match total_participants."""
        engine = ThresholdECDSA()
        with pytest.raises(ValueError, match="must match"):
            engine.generate_threshold_keypair(2, 3, ["only-one"])

    def test_keypair_happy_path(self) -> None:
        """Generated keypairs carry public key and per-participant shares."""
        _, keypair, participants = self._keypair()
        assert keypair.public_key and len(keypair.public_key) > 30
        assert set(keypair.shares) == {1, 2, 3}
        assert keypair.participants == participants
        assert keypair.threshold == 2

    def test_partial_signature_unknown_share(self) -> None:
        """Signing with a share id that does not exist is refused."""
        engine, keypair, _ = self._keypair()
        with pytest.raises(ValueError, match="not found"):
            engine.create_partial_signature(keypair, 99, b"msg", "alice")

    def test_combine_below_threshold_returns_partial(self) -> None:
        """One of two required signatures stays PARTIAL and unsigned."""
        engine, keypair, participants = self._keypair()
        partials = self._partials(engine, keypair, participants, 1, b"payload")
        signature = engine.combine_partial_signatures(keypair, partials, b"payload")
        assert signature.signature_status == SignatureStatus.PARTIAL
        assert signature.signature == b""

    def test_combine_with_tampered_partial_stays_partial(self) -> None:
        """Forged partial signatures are filtered out by verification."""
        engine, keypair, participants = self._keypair()
        partials = self._partials(engine, keypair, participants, 2, b"payload")
        tampered = PartialSignature(
            participant_id=participants[0],
            share_id=1,
            signature_data=b"\x00" * 32,
            public_commitment=partials[0].public_commitment,
            timestamp=partials[0].timestamp,
            nonce=partials[0].nonce,
        )
        signature = engine.combine_partial_signatures(keypair, [tampered, partials[1]], b"payload")
        # The tampered partial is filtered out by verification, leaving one
        # valid signature below the threshold: the result is INVALID.
        assert signature.signature_status == SignatureStatus.INVALID

    def test_combine_and_verify_end_to_end(self) -> None:
        """Two honest partials produce a COMPLETE, verifiable signature."""
        engine, keypair, participants = self._keypair()
        partials = self._partials(engine, keypair, participants, 2, b"payload")
        signature = engine.combine_partial_signatures(keypair, partials, b"payload")
        assert signature.signature_status == SignatureStatus.COMPLETE
        assert len(signature.signature) == 32
        assert engine.verify_threshold_signature(keypair, signature, b"payload") is True

    def test_verify_rejects_tampered_hash(self) -> None:
        """A signature whose message hash was altered fails verification."""
        engine, keypair, participants = self._keypair()
        partials = self._partials(engine, keypair, participants, 2, b"payload")
        signature = engine.combine_partial_signatures(keypair, partials, b"payload")
        object.__setattr__(signature, "message_hash", b"\x00" * 32)
        assert engine.verify_threshold_signature(keypair, signature, b"payload") is False

    def test_verify_rejects_incomplete_signature(self) -> None:
        """PARTIAL signatures never verify as complete."""
        engine, keypair, participants = self._keypair()
        partials = self._partials(engine, keypair, participants, 1, b"payload")
        signature = engine.combine_partial_signatures(keypair, partials, b"payload")
        assert engine.verify_threshold_signature(keypair, signature, b"payload") is False

    def test_verify_rejects_insufficient_participants(self) -> None:
        """A COMPLETE-looking signature with too few shares fails."""
        engine, keypair, _ = self._keypair()
        from zyracrypt.advanced_features.threshold_multisig_enhanced import ThresholdSignature

        signature = ThresholdSignature(
            message_hash=__import__("hashlib").sha256(b"payload").digest(),
            signature=b"\x01" * 32,
            participating_shares=[1],
            threshold=keypair.threshold,
            signature_status=SignatureStatus.COMPLETE,
            created_at=time.time(),
        )
        assert engine.verify_threshold_signature(keypair, signature, b"payload") is False


class TestMultisigManager:
    """Manager-level multisig lifecycle and housekeeping."""

    def test_setup_rejects_unsupported_scheme(self) -> None:
        """Only THRESHOLD_ECDSA is wired; other schemes say so."""
        manager = MultisigManager()
        with pytest.raises(ValueError, match="Unsupported scheme"):
            manager.create_multisig_setup(["a", "b"], 2, ThresholdScheme.MULTISIG_SCHNORR)

    def test_setup_rejects_threshold_above_participants(self) -> None:
        """3-of-2 multisig is impossible and refused."""
        manager = MultisigManager()
        with pytest.raises(ValueError, match="cannot exceed"):
            manager.create_multisig_setup(["a", "b"], 3, ThresholdScheme.THRESHOLD_ECDSA)

    def test_setup_and_status_happy_path(self) -> None:
        """A fresh 2-of-3 setup reports zero pending signatures."""
        manager = MultisigManager()
        keypair = manager.create_multisig_setup(["a", "b", "c"], 2, ThresholdScheme.THRESHOLD_ECDSA)
        assert keypair.key_id in manager.active_keypairs
        status = manager.get_multisig_status(keypair.key_id)
        assert status["threshold"] == 2
        assert status["total_participants"] == 3
        assert status["pending_signatures"] == 0
        assert status["signatures_needed"] == 2

    def test_participant_share_lookup(self) -> None:
        """Known participants get shares; unknown ones get ``None``."""
        manager = MultisigManager()
        keypair = manager.create_multisig_setup(["a", "b", "c"], 2, ThresholdScheme.THRESHOLD_ECDSA)
        share = manager.get_participant_share(keypair.key_id, "a")
        assert share is not None and share.share_id == 1
        assert manager.get_participant_share(keypair.key_id, "mallory") is None
        assert manager.get_participant_share("ghost", "a") is None

    def test_duplicate_partial_signature_is_replaced(self) -> None:
        """A participant re-signing updates their entry, not appends."""
        manager = MultisigManager()
        keypair = manager.create_multisig_setup(["a", "b", "c"], 2, ThresholdScheme.THRESHOLD_ECDSA)
        engine = manager.threshold_ecdsa
        first = engine.create_partial_signature(keypair, 1, b"m", "a")
        second = engine.create_partial_signature(keypair, 1, b"m", "a")
        manager.add_partial_signature(keypair.key_id, first)
        manager.add_partial_signature(keypair.key_id, second)
        assert len(manager.pending_signatures[keypair.key_id]) == 1
        assert manager.pending_signatures[keypair.key_id][0] is second

    def test_try_complete_signature_end_to_end(self) -> None:
        """Collecting threshold partials completes the signature."""
        manager = MultisigManager()
        keypair = manager.create_multisig_setup(["a", "b", "c"], 2, ThresholdScheme.THRESHOLD_ECDSA)
        engine = manager.threshold_ecdsa
        for share_id in (1, 2):
            partial = engine.create_partial_signature(
                keypair, share_id, b"txn", keypair.participants[share_id - 1]
            )
            manager.add_partial_signature(keypair.key_id, partial)
        signature = manager.try_complete_signature(keypair.key_id, b"txn")
        assert signature is not None
        assert signature.signature_status == SignatureStatus.COMPLETE

    def test_try_complete_unknown_key(self) -> None:
        """Completion attempts on unknown keys are ``None``."""
        manager = MultisigManager()
        assert manager.try_complete_signature("ghost", b"txn") is None

    def test_export_keypair_roundtrip_shape(self) -> None:
        """Exports are JSON without private share material."""
        manager = MultisigManager()
        keypair = manager.create_multisig_setup(["a", "b"], 2, ThresholdScheme.THRESHOLD_ECDSA)
        exported = manager.export_keypair(keypair.key_id)
        assert exported is not None
        data = json.loads(exported)
        assert data["key_id"] == keypair.key_id
        assert "shares" not in data
        assert manager.export_keypair("ghost") is None

    def test_cleanup_expired_signatures(self) -> None:
        """Stale partials are pruned so completion can no longer run."""
        manager = MultisigManager()
        keypair = manager.create_multisig_setup(["a", "b"], 2, ThresholdScheme.THRESHOLD_ECDSA)
        engine = manager.threshold_ecdsa
        partial = engine.create_partial_signature(keypair, 1, b"m", "a")
        manager.add_partial_signature(keypair.key_id, partial)
        manager.cleanup_expired_signatures(max_age_seconds=0)
        assert manager.pending_signatures[keypair.key_id] == []
        assert manager.try_complete_signature(keypair.key_id, b"m") is None


# ---------------------------------------------------------------------------
# envelope_encryption_kms
# ---------------------------------------------------------------------------


class TestEnvelopeEncryptionManager:
    """Local-fallback envelope encryption flows."""

    def test_local_master_key_always_available(self) -> None:
        """Whether or not boto3 is installed, a local master key backs the
        envelope (directly, or as fallback when KMS setup fails)."""
        manager = EnvelopeEncryptionManager()
        if not manager.kms_available:
            assert manager.kms_client is None
        assert manager.local_master_key is not None
        assert len(manager.local_master_key) == 32

    def test_generate_and_unwrap_roundtrip(self) -> None:
        """Generated DEKs unwrap to 32 bytes of key material."""
        manager = EnvelopeEncryptionManager()
        key_id, wrapped = manager.generate_data_encryption_key("db-backup")
        assert key_id
        material = manager.unwrap_key(wrapped)
        assert len(material) == 32

    def test_generate_rejects_unknown_algorithm(self) -> None:
        """Only the two AEAD algorithms are supported for DEKs."""
        manager = EnvelopeEncryptionManager()
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            manager.generate_data_encryption_key("x", algorithm="ROT13")

    def test_encrypt_unknown_metadata_algorithm(self) -> None:
        """A wrapped DEK labelled with a bogus algorithm is refused by the
        encrypt path (built with matching integrity, so the refusal comes
        from the algorithm check, not the integrity check)."""
        manager = EnvelopeEncryptionManager()
        metadata = KeyMetadata(
            key_id="bogus-alg",
            algorithm="VIGENERE",
            key_size=256,
            created_at=time.time(),
            purpose="bad",
            security_level=KeyStorageLevel.STANDARD,
            version=1,
        )
        wrapped = manager._wrap_key(b"x" * 32, metadata)
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            manager.encrypt_with_wrapped_key(wrapped, b"data")

    def test_integrity_check_catches_metadata_tampering(self) -> None:
        """Editing metadata after wrapping breaks the integrity check."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("tamper-me")
        wrapped.metadata.algorithm = "VIGENERE"
        with pytest.raises(ValueError, match="Integrity check failed"):
            manager.encrypt_with_wrapped_key(wrapped, b"data")

    def test_encrypt_decrypt_with_wrapped_key(self) -> None:
        """Data encrypted under a wrapped DEK decrypts unchanged."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("blob-store")
        data = b"top secret blob" * 10
        encrypted = manager.encrypt_with_wrapped_key(wrapped, data)
        assert manager.decrypt_with_wrapped_key(wrapped, encrypted) == data

    def test_encrypt_chacha20_variant(self) -> None:
        """The ChaCha20-Poly1305 DEK path round-trips as well."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("stream", algorithm="ChaCha20-Poly1305")
        encrypted = manager.encrypt_with_wrapped_key(wrapped, b"chacha")
        assert manager.decrypt_with_wrapped_key(wrapped, encrypted) == b"chacha"

    def test_unwrap_unknown_algorithm_rejected(self) -> None:
        """Unknown wrapping algorithms are refused on unwrap."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("x")
        object.__setattr__(wrapped, "wrapping_algorithm", "CAESAR")
        with pytest.raises(ValueError, match="Unknown wrapping"):
            manager.unwrap_key(wrapped)

    def test_unwrap_aws_algorithm_without_kms(self) -> None:
        """AWS-wrapped payloads cannot be opened without a KMS client."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("x")
        object.__setattr__(wrapped, "wrapping_algorithm", "AWS-KMS")
        from zyracrypt.key_management.envelope_encryption_kms import AWS_AVAILABLE

        if AWS_AVAILABLE:
            # boto3 is installed but has no usable credentials: the decrypt
            # call raises a botocore error (e.g. NoCredentialsError).
            import botocore.exceptions

            with pytest.raises((RuntimeError, botocore.exceptions.BotoCoreError)):
                manager.unwrap_key(wrapped)
        else:
            with pytest.raises(RuntimeError, match="KMS not available"):
                manager.unwrap_key(wrapped)

    def test_rotate_key(self) -> None:
        """Rotation issues a new key id and honours a new purpose."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("old-purpose")
        new_id, new_wrapped = manager.rotate_key(wrapped, new_purpose="new-purpose")
        assert new_id != wrapped.metadata.key_id
        assert new_wrapped.metadata.purpose == "new-purpose"

    def test_export_import_roundtrip(self) -> None:
        """Exported JSON imports back into an equivalent wrapped key."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("export-me")
        exported = manager.export_wrapped_key(wrapped)
        imported = manager.import_wrapped_key(exported)
        assert imported.metadata.key_id == wrapped.metadata.key_id
        assert imported.wrapped_key == wrapped.wrapped_key

    def test_import_unknown_security_level_falls_back(self) -> None:
        """Unparseable security levels degrade to STANDARD, not a crash."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key(
            "x", security_level=KeyStorageLevel.HSM_BACKED
        )
        exported = json.loads(manager.export_wrapped_key(wrapped))
        exported["metadata"]["security_level"] = "GOLD-LEVEL"
        imported = manager.import_wrapped_key(json.dumps(exported))
        assert imported.metadata.security_level == KeyStorageLevel.STANDARD

    def test_cache_cleanup_expires_entries(self) -> None:
        """Expired cache entries disappear on cleanup."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("cached")
        manager.unwrap_key(wrapped)
        cache_key = wrapped.metadata.key_id
        assert cache_key in manager._key_cache
        manager._key_cache[cache_key] = (b"x", 0)
        manager.cleanup_cache()
        assert cache_key not in manager._key_cache

    def test_get_key_info_fields(self) -> None:
        """Key info reports metadata without leaking material."""
        manager = EnvelopeEncryptionManager()
        _, wrapped = manager.generate_data_encryption_key("info")
        info = manager.get_key_info(wrapped)
        assert info["key_id"] == wrapped.metadata.key_id
        assert info["algorithm"] == "AES-256-GCM"
        assert "wrapped_key" not in info


class TestSecureKeyStore:
    """File-backed wrapped-key store lifecycle."""

    def test_store_load_list_delete_lifecycle(self, tmp_path) -> None:
        """Full lifecycle: store, load, list, delete."""
        store = SecureKeyStore(storage_path=str(tmp_path / "keys"))
        manager = store.envelope_manager
        _, wrapped = manager.generate_data_encryption_key("lifecycle")
        store.store_key("alpha", wrapped)
        assert store.list_keys() == ["alpha"]
        loaded = store.load_key("alpha")
        assert loaded.metadata.key_id == wrapped.metadata.key_id
        store.delete_key("alpha")
        assert store.list_keys() == []

    def test_load_missing_key_raises(self, tmp_path) -> None:
        """Loading a non-existent key raises a clear ValueError."""
        store = SecureKeyStore(storage_path=str(tmp_path / "keys"))
        with pytest.raises(ValueError, match="not found"):
            store.load_key("ghost")

    def test_delete_missing_key_is_noop(self, tmp_path) -> None:
        """Deleting a non-existent key does not raise."""
        store = SecureKeyStore(storage_path=str(tmp_path / "keys"))
        store.delete_key("ghost")


# ---------------------------------------------------------------------------
# enhanced_kdf_password
# ---------------------------------------------------------------------------


class TestEnhancedKDF:
    """All KDF backends plus verification failure paths."""

    @pytest.mark.parametrize(
        "algorithm",
        [
            KDFAlgorithm.ARGON2ID,
            KDFAlgorithm.ARGON2I,
            KDFAlgorithm.SCRYPT,
            KDFAlgorithm.PBKDF2_SHA256,
            KDFAlgorithm.PBKDF2_SHA512,
        ],
    )
    def test_derive_and_verify_all_algorithms(self, algorithm) -> None:
        """Each password-hashing backend derives keys the verifier accepts."""
        kdf = EnhancedKDF()
        derived = kdf.derive_key(
            password="correct-horse-42", algorithm=algorithm, salt=b"0123456789abcdef"
        )
        assert len(derived.key) >= 32
        assert kdf.verify_derived_key("correct-horse-42", derived) is True
        assert kdf.verify_derived_key("wrong-password", derived) is False

    def test_hkdf_derives_but_is_not_verifiable(self) -> None:
        """HKDF is a key-expansion KDF: derive works, verification is by
        design out of scope and ``verify_derived_key`` returns ``False``."""
        kdf = EnhancedKDF()
        derived = kdf.derive_key(
            "master-secret", algorithm=KDFAlgorithm.HKDF_SHA256, salt=b"0123456789abcdef"
        )
        assert len(derived.key) == 32
        assert derived.parameters["hash_algorithm"] == "SHA256"
        assert kdf.verify_derived_key("master-secret", derived) is False

    def test_argon2id_salt_normalisation(self) -> None:
        """Short and long salts are normalised to the required 16 bytes."""
        kdf = EnhancedKDF()
        short = kdf.derive_key("pw-for-test-123", algorithm=KDFAlgorithm.ARGON2ID, salt=b"short")
        long_salt = kdf.derive_key(
            "pw-for-test-123", algorithm=KDFAlgorithm.ARGON2ID, salt=b"L" * 64
        )
        assert len(short.key) == 32
        assert len(long_salt.key) == 32

    def test_unsupported_algorithm_rejected(self) -> None:
        """A non-enum algorithm value is refused outright."""
        kdf = EnhancedKDF()
        with pytest.raises(ValueError, match="Unsupported algorithm"):
            kdf.derive_key("pw-for-test-123", algorithm="rot13")

    def test_verify_with_malformed_parameters(self) -> None:
        """Malformed parameter dicts fail closed (False), not crash."""
        kdf = EnhancedKDF()
        from zyracrypt.key_management.enhanced_kdf_password import DerivedKeyMaterial

        broken = DerivedKeyMaterial(
            key=b"\x00" * 32,
            salt=b"salt",
            algorithm=KDFAlgorithm.ARGON2ID,
            parameters={"time_cost": "not-an-int", "memory_cost": None},
            timestamp=time.time(),
        )
        assert kdf.verify_derived_key("whatever", broken) is False

    def test_verify_unknown_algorithm_is_false(self) -> None:
        """An algorithm outside the enum verifies to ``False``."""
        from zyracrypt.key_management.enhanced_kdf_password import DerivedKeyMaterial

        kdf = EnhancedKDF()
        weird = DerivedKeyMaterial(
            key=b"\x00" * 32,
            salt=b"0123456789abcdef",
            algorithm="md5",
            parameters={},
            timestamp=time.time(),
        )
        assert kdf.verify_derived_key("pw-for-test-123", weird) is False


class TestPasswordValidator:
    """Policy validation, entropy and secure generation."""

    def test_strong_password_passes(self) -> None:
        """A strong password passes the default policy."""
        validator = PasswordValidator()
        result = validator.validate_password("Str0ng-Passw0rd!2026")
        assert result["valid"] is True
        assert result["errors"] == []

    def test_policy_violations_are_enumerated(self) -> None:
        """Each violated rule produces exactly one error message."""
        validator = PasswordValidator()
        result = validator.validate_password("short")
        assert result["valid"] is False
        assert any("at least" in error.lower() for error in result["errors"])
        assert any("uppercase" in error.lower() for error in result["errors"])
        assert any("digit" in error.lower() for error in result["errors"])
        assert any("symbol" in error.lower() for error in result["errors"])

    def test_max_length_enforced(self) -> None:
        """Passwords beyond the policy maximum are rejected."""
        policy = PasswordPolicy(min_length=8, max_length=12)
        validator = PasswordValidator(policy=policy)
        result = validator.validate_password("Abcdefgh!1234567890")
        assert result["valid"] is False
        assert any("no more than" in error for error in result["errors"])

    def test_entropy_zero_for_empty_password(self) -> None:
        """The empty string has zero entropy."""
        validator = PasswordValidator()
        assert validator._calculate_entropy("") == 0.0

    def test_generate_secure_password_meets_policy(self) -> None:
        """Generated passwords satisfy the policy they were built for."""
        validator = PasswordValidator()
        generated = validator.generate_secure_password(length=20)
        assert len(generated) == 20
        assert validator.validate_password(generated)["valid"] is True


class TestSecurePasswordStore:
    """Hash / verify convenience layer over the KDF."""

    def test_hash_and_verify_roundtrip(self) -> None:
        """Correct passwords verify; wrong ones do not."""
        store = SecurePasswordStore()
        stored = store.hash_password("Str0ng-Passw0rd!2026")
        assert isinstance(stored, str) and stored
        assert store.verify_password("Str0ng-Passw0rd!2026", stored) is True
        assert store.verify_password("Str0ng-Wrong!9999", stored) is False

    def test_verify_tampered_hash_fails_closed(self) -> None:
        """A corrupted stored hash verifies to ``False``."""
        store = SecurePasswordStore()
        stored = store.hash_password("Str0ng-Passw0rd!2026")
        assert store.verify_password("Str0ng-Passw0rd!2026", stored[::-1]) is False

    def test_hash_rejects_policy_violations(self) -> None:
        """Hashing a policy-violating password raises, never stores."""
        store = SecurePasswordStore()
        with pytest.raises(ValueError, match="validation failed"):
            store.hash_password("short")
