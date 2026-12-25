"""ZyraCrypt - Enterprise-Grade Cryptographic Library.

===================================================

A comprehensive cryptographic library providing advanced encryption services including:

- Symmetric and Asymmetric Encryption (AES-256-GCM, ChaCha20-Poly1305, RSA, ECDSA)
- Post-Quantum Cryptography (PQC) - Kyber KEM and Dilithium signatures
- Key Management and Key Derivation (Argon2id, Scrypt, PBKDF2)
- Threshold Signatures and Multi-Party Computation (MPC)
- Secure Enclaves and Memory Protection
- Steganography and Data Obfuscation
- Blockchain Cryptography Functions
- SimpleCrypt: the easiest way to encrypt anything with a password
- FernetEnvelope: genuine Fernet-token interop (``cryptography.fernet``)
- Command-line interface: ``zyracrypt`` (installed automatically)
- Environment diagnostics: ``zyracrypt doctor`` / ``collect_diagnostics()``

Example usage (the easy way - one password, one call):

    >>> from zyracrypt import SimpleCrypt
    >>> crypt = SimpleCrypt("my-secret-password")
    >>> blob = crypt.encrypt_text("Sensitive information")
    >>> crypt.decrypt_text(blob)
    'Sensitive information'

Example usage (the classic way - full control):

    >>> from zyracrypt import EncryptionFramework
    >>> framework = EncryptionFramework()
    >>> key = b"your-32-byte-key-here-for-aes256"
    >>> data = b"Sensitive information"
    >>> algo, iv, ciphertext, tag = framework.encrypt(data, key, "AES-GCM")
    >>> decrypted = framework.decrypt(algo, key, iv, ciphertext, tag)

For more information, see: https://github.com/Alqudimi/ZyraCrypt
"""

__version__ = "2.12.0"
__author__ = "Abdulaziz Mohammed Alqudimi"
__author_email__ = "abodx1234freey@gmail.com"
__license__ = "MIT"
__url__ = "https://github.com/Alqudimi/ZyraCrypt"


def get_version() -> str:
    """Return the current ZyraCrypt version string."""
    return __version__


# Easy-to-use API (errors are part of the documented public API)
from zyracrypt.core_cryptography.algorithm_manager import AlgorithmManager
from zyracrypt.core_cryptography.asymmetric_encryption import AsymmetricEncryption

# Core Cryptography
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.core_cryptography.streaming_encryption import StreamingEncryption
from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

# Data Protection
from zyracrypt.data_protection.data_protection_manager import DataProtectionManager
from zyracrypt.data_protection.secure_memory_handling import SecureMemoryHandling

# Environment diagnostics
from zyracrypt.doctor import collect_diagnostics, format_diagnostics

# Fernet interop
from zyracrypt.fernet_compat import FernetEnvelope
from zyracrypt.key_management.key_generator import KeyGenerator

# Key Management
from zyracrypt.key_management.key_manager import KeyManager
from zyracrypt.key_management.secure_key_store import SecureKeyStore
from zyracrypt.simple import CorruptedDataError, SimpleCrypt, WrongPasswordError

# Make commonly used classes easily accessible
__all__ = [
    # Version info
    "__version__",
    "__author__",
    "__license__",
    "get_version",
    # Easy API
    "SimpleCrypt",
    "WrongPasswordError",
    "CorruptedDataError",
    # Diagnostics
    "collect_diagnostics",
    "format_diagnostics",
    # Fernet interop
    "FernetEnvelope",
    # Core Cryptography
    "EncryptionFramework",
    "SymmetricEncryption",
    "AsymmetricEncryption",
    "AlgorithmManager",
    "StreamingEncryption",
    # Key Management
    "KeyManager",
    "KeyGenerator",
    "SecureKeyStore",
    # Data Protection
    "DataProtectionManager",
    "SecureMemoryHandling",
]
