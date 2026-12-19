"""Post-quantum placeholder unit: KEM/signature surface with dummy outputs (no liboqs)."""


import logging

logger = logging.getLogger(__name__)

OQS_AVAILABLE = False # Force disable OQS for now

class PostQuantumCryptographyUnit:
    """Placeholder KEM/signature API mirroring liboqs; returns dummy values."""
    def __init__(self) -> None:
        # Supported KEMs by liboqs-python (example, actual list might vary)
        """Initialize the unit and record the supported post-quantum algorithm names."""
        self.supported_kems = [
            "Kyber512", "Kyber768", "Kyber1024", # Lattice-based
        ]

    def generate_kem_key_pair(self, algorithm_name: str) -> tuple[bytes, bytes]:
        """Generates a key pair for a specified Post-Quantum KEM algorithm."""
        logger.info("Placeholder: Generating dummy key pair for %s", algorithm_name)
        return b"dummy_public_key", b"dummy_private_key"

    def encapsulate_kem(self, algorithm_name: str, public_key: bytes) -> tuple[bytes, bytes]:
        """Encapsulates a shared secret using the public key of the recipient."""
        logger.info("Placeholder: Encapsulating dummy shared secret for %s", algorithm_name)
        return b"dummy_ciphertext", b"dummy_shared_secret"

    def decapsulate_kem(self, algorithm_name: str, private_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulates the shared secret using the private key."""
        logger.info("Placeholder: Decapsulating dummy shared secret for %s", algorithm_name)
        return b"dummy_shared_secret"

    def simulate_qkd(self, length: int = 32) -> bytes:
        """Simulates Quantum Key Distribution (QKD) by generating a random key.

        Note: This is a simulation, not a true QKD implementation.
        """
        import os
        return os.urandom(length)


