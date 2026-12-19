
"""EncryptionFramework - the central orchestrator of ZyraCrypt encryption."""

import warnings
from collections.abc import Callable

from .algorithm_manager import AlgorithmManager
from .asymmetric_encryption import AsymmetricEncryption
from .plausible_deniability import PlausibleDeniability
from .symmetric_encryption import SymmetricEncryption

try:
    from ..post_quantum_cryptography.post_quantum_cryptography_unit import (
        PostQuantumCryptographyUnit,
    )
    PQC_IMPORT_AVAILABLE = True
except ImportError:
    PQC_IMPORT_AVAILABLE = False


class EncryptionFramework:
    """Facade over algorithm selection, symmetric/asymmetric encryption and PQC."""
    def __init__(self) -> None:
        """Initialize the framework components and the PQC unit when liboqs is available."""
        self.algo_manager = AlgorithmManager()
        self.symmetric_enc = SymmetricEncryption()
        self.asymmetric_enc = AsymmetricEncryption()
        self.plausible_deniability = PlausibleDeniability()
        # Registered custom (user-provided) algorithms
        self.custom_symmetric_algorithms: dict = {}
        self.custom_asymmetric_algorithms: dict = {}
        # Initialize PQC unit
        self.pqc_unit: PostQuantumCryptographyUnit | None = None
        if PQC_IMPORT_AVAILABLE:
            try:
                self.pqc_unit = PostQuantumCryptographyUnit()
            except Exception as e:
                warnings.warn(f"PQC unit initialization failed: {e}")
                self.pqc_unit = None

    def encrypt(self, data: bytes, key: bytes, encryption_type: str = "auto",
        associated_data: bytes | None = None) -> tuple[str, bytes, bytes, bytes]:
        """Encrypts data using selected algorithm.

        Returns the algorithm name, IV/nonce, ciphertext, and tag (for GCM).
        """
        if encryption_type == "auto":
            algo_name = self.algo_manager.select_symmetric_algorithm(len(data))
        elif encryption_type in ["AES-GCM", "ChaCha20"]:
            algo_name = encryption_type
        else:
            raise ValueError("Invalid encryption_type. Must be 'auto', 'AES-GCM', or 'ChaCha20'.")

        if algo_name == "AES-GCM":
            iv, ciphertext, tag = self.symmetric_enc.encrypt_aes_gcm(key, data, associated_data)
            return algo_name, iv, ciphertext, tag
        elif algo_name == "ChaCha20":
            nonce, ciphertext = self.symmetric_enc.encrypt_chacha20_poly1305(key, data,
                associated_data)
            return algo_name, nonce, ciphertext, b"" # No tag for ChaCha20
        else:
            raise NotImplementedError(f"Encryption algorithm {algo_name} not implemented.")

    def decrypt(self, algo_name: str, key: bytes, iv_nonce: bytes, ciphertext: bytes,
        tag: bytes = b"", associated_data: bytes | None = None) -> bytes:
        """Decrypts data using the specified algorithm."""
        if algo_name == "AES-GCM":
            return self.symmetric_enc.decrypt_aes_gcm(key, iv_nonce, ciphertext, tag,
                associated_data)
        elif algo_name == "ChaCha20":
            return self.symmetric_enc.decrypt_chacha20_poly1305(key, iv_nonce,
                ciphertext, associated_data)
        else:
            raise NotImplementedError(f"Decryption algorithm {algo_name} not implemented.")

    def create_plausible_deniability_layer(self, real_data: bytes, fake_data: bytes,
        key: bytes) -> bytes:
        """Creates a plausible deniability layer."""
        return self.plausible_deniability.create_hidden_layer(real_data, fake_data, key)

    def reveal_plausible_deniability_layer(self, combined_data: bytes, key: bytes,
        fake_data_length: int) -> bytes:
        """Reveals the real data from a plausible deniability layer."""
        return self.plausible_deniability.reveal_hidden_layer(combined_data, key, fake_data_length)

    @staticmethod
    def _derive_hkdf_key(shared_secret: bytes, length: int = 32,
        info: bytes = b"zyracrypt-hybrid") -> bytes:
        """Derive a symmetric key from a KEM shared secret using HKDF-SHA256.

        Using a KDF (instead of raw truncation) means the full entropy of the
        shared secret is spread over the derived key and the key length no
        longer depends on the KEM secret size.
        """
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        return HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=None,
            info=info,
        ).derive(shared_secret)

    def encrypt_hybrid(self, data: bytes, recipient_pqc_public_key: bytes, pqc_algorithm: str,
        symmetric_key_length: int = 32) -> tuple[str, bytes, str, bytes, bytes, bytes]:
        """Encrypts data using a hybrid approach: PQC KEM for key exchange, symmetric for data."""
        if self.pqc_unit is None:
            raise NotImplementedError(
                "Post-quantum cryptography unit is not available. "
                "Use standard symmetric/asymmetric encryption instead."
            )

        # 1. Generate ephemeral PQC key pair and encapsulate a shared secret
        encapsulated_key, shared_secret = self.pqc_unit.encapsulate_kem(pqc_algorithm,
            recipient_pqc_public_key)

        # 2. Derive a strong symmetric key from the shared secret using HKDF
        symmetric_key = self._derive_hkdf_key(shared_secret, symmetric_key_length)

        # 3. Encrypt the actual data with the symmetric key
        algo_name, iv, ciphertext, tag = self.encrypt(data, symmetric_key,
            encryption_type="AES-GCM") # Always use AES-GCM for hybrid

        return pqc_algorithm, encapsulated_key, algo_name, iv, ciphertext, tag

    def decrypt_hybrid(self, pqc_algorithm: str, encapsulated_key: bytes,
        symmetric_algo_name: str, iv: bytes, ciphertext: bytes, tag: bytes,
        pqc_private_key: bytes, symmetric_key_length: int = 32) -> bytes:
        """Decrypts data encrypted with the hybrid approach.

        ``symmetric_key_length`` must match the value used when encrypting
        (default 32). It is NOT inferred from the IV length.
        """
        if self.pqc_unit is None:
            raise NotImplementedError(
                "Post-quantum cryptography unit is not available. "
                "Use standard symmetric/asymmetric encryption instead."
            )

        # 1. Decapsulate the shared secret using the recipient's PQC private key
        shared_secret = self.pqc_unit.decapsulate_kem(pqc_algorithm, pqc_private_key,
            encapsulated_key)

        # 2. Derive the symmetric key (must match the encryption side)
        symmetric_key = self._derive_hkdf_key(shared_secret, symmetric_key_length)

        # 3. Decrypt the actual data with the symmetric key
        plaintext = self.decrypt(symmetric_algo_name, symmetric_key, iv, ciphertext, tag)

        return plaintext

    # ------------------------------------------------------------------
    # Custom (user-provided) algorithms
    # ------------------------------------------------------------------
    def add_custom_symmetric_algorithm(self, name: str, encrypt_func: Callable,
        decrypt_func: Callable) -> None:
        """Register a custom symmetric algorithm (both directions are kept).

        Args:
            name: algorithm name (must not collide with built-ins).
            encrypt_func: callable(key, plaintext) -> (iv, ciphertext, tag).
            decrypt_func: callable(key, iv, ciphertext, tag) -> plaintext.

        """
        if not callable(encrypt_func) or not callable(decrypt_func):
            raise TypeError("encrypt_func and decrypt_func must be callable")
        if name in ("AES-GCM", "ChaCha20"):
            raise ValueError("Cannot override built-in algorithms")
        self.custom_symmetric_algorithms[name] = (encrypt_func, decrypt_func)

    def add_custom_asymmetric_algorithm(self, name: str, encrypt_func: Callable,
        decrypt_func: Callable, generate_key_pair_func: Callable) -> None:
        """Register a custom asymmetric algorithm.

        The encrypt, decrypt and key-generation callables are all kept.
        """
        for f in (encrypt_func, decrypt_func, generate_key_pair_func):
            if not callable(f):
                raise TypeError(
                    "encrypt_func, decrypt_func and generate_key_pair_func must be callable"
                )
        self.custom_asymmetric_algorithms[name] = (encrypt_func, decrypt_func,
            generate_key_pair_func)

    def list_custom_algorithms(self) -> list:
        """Return the sorted names of all registered custom algorithms."""
        return sorted(
            set(self.custom_symmetric_algorithms) | set(self.custom_asymmetric_algorithms)
        )

    def remove_custom_algorithm(self, name: str) -> None:
        """Remove a previously registered custom algorithm."""
        self.custom_symmetric_algorithms.pop(name, None)
        self.custom_asymmetric_algorithms.pop(name, None)


