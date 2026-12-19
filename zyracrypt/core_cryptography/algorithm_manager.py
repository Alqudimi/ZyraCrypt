"""Algorithm agility layer: pick symmetric/asymmetric primitives by data size and security level."""


from collections.abc import Callable
from typing import Literal

from .asymmetric_encryption import AsymmetricEncryption
from .symmetric_encryption import SymmetricEncryption


class AlgorithmManager:
    """Maps data size and security level to concrete cryptographic primitives."""
    def __init__(self) -> None:
        """Initialize the registry with the built-in symmetric and asymmetric primitives."""
        self.symmetric_algorithms: dict[str, Callable[..., tuple[bytes, ...]]] = {
            "AES-GCM": SymmetricEncryption().encrypt_aes_gcm,
            "ChaCha20-Poly1305": SymmetricEncryption().encrypt_chacha20_poly1305,
        }
        self.asymmetric_algorithms: dict[str, Callable[..., bytes]] = {
            "RSA": AsymmetricEncryption().encrypt_rsa_oaep,
            "ECC": AsymmetricEncryption().sign_ecc,  # Use consistent signing function for ECC
        }

    def select_symmetric_algorithm(self, data_size: int, security_level: Literal["high",
        "medium", "low"] = "high") -> str:
        """Selects a symmetric algorithm based on data size and security level."""
        # For large data or high security, prefer AES-GCM
        if security_level == "high" or data_size > 1024 * 1024:
            return "AES-GCM"
        else:
            return "ChaCha20-Poly1305"

    def select_asymmetric_algorithm(self, security_level: Literal["high", "medium",
        "low"] = "high") -> str:
        """Selects an asymmetric algorithm based on security level."""
        if security_level == "high":
            return "ECC"
        else:
            return "RSA"

    def get_symmetric_encryptor(
        self, algorithm_name: str
    ) -> Callable[..., tuple[bytes, ...]] | None:
        """Return the symmetric encryptor for ``algorithm_name``, or ``None``."""
        return self.symmetric_algorithms.get(algorithm_name)

    def get_asymmetric_encryptor(
        self, algorithm_name: str
    ) -> Callable[..., bytes] | None:
        """Return the asymmetric encryptor for ``algorithm_name``, or ``None``."""
        return self.asymmetric_algorithms.get(algorithm_name)


