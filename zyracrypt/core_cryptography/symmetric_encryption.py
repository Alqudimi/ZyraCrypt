"""Authenticated symmetric primitives: AES-GCM and ChaCha20-Poly1305 helpers."""



import os

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


class SymmetricEncryption:
    """AES-GCM and ChaCha20-Poly1305 authenticated encryption built on ``cryptography``."""
    def __init__(self) -> None:
        """Initialize the symmetric encryption helpers."""
        pass

    def encrypt_aes_gcm(self, key: bytes, plaintext: bytes,
        associated_data: bytes | None = None) -> tuple[bytes, bytes, bytes]:
        """Encrypt with AES-GCM.

        Args:
            key: 16, 24 or 32 byte AES key.
            plaintext: Data to encrypt.
            associated_data: Optional additional authenticated data.

        Returns:
            Tuple ``(iv, ciphertext, tag)``.

        Raises:
            ValueError: If the key length is not 16, 24 or 32 bytes.
        """
        if len(key) not in [16, 24, 32]:
            raise ValueError("AES key must be 128, 192, or 256 bits long (16, 24, or 32 bytes).")

        iv = os.urandom(12)  # GCM recommended IV size is 12 bytes
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        if associated_data:
            encryptor.authenticate_additional_data(associated_data)
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        tag = encryptor.tag
        return iv, ciphertext, tag

    def decrypt_aes_gcm(self, key: bytes, iv: bytes, ciphertext: bytes, tag: bytes,
        associated_data: bytes | None = None) -> bytes:
        """Decrypt AES-GCM output produced by :meth:`encrypt_aes_gcm`.

        Args:
            key: The AES key used at encryption time.
            iv: The 12-byte nonce returned by encryption.
            ciphertext: The encrypted payload.
            tag: The authentication tag returned by encryption.
            associated_data: Additional authenticated data used at encryption time.

        Returns:
            The decrypted plaintext.

        Raises:
            ValueError: If the key length is invalid.
            InvalidTag: When authentication fails (wrong key, tampering, or
                mismatched associated data).
        """
        if len(key) not in [16, 24, 32]:
            raise ValueError("AES key must be 128, 192, or 256 bits long (16, 24, or 32 bytes).")

        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        if associated_data:
            decryptor.authenticate_additional_data(associated_data)
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        return plaintext

    def encrypt_chacha20_poly1305(self, key: bytes, plaintext: bytes,
        associated_data: bytes | None = None) -> tuple[bytes, bytes]:
        """Encrypt using ChaCha20-Poly1305 (authenticated encryption)."""
        if len(key) != 32:
            raise ValueError("ChaCha20-Poly1305 key must be 256 bits long (32 bytes).")

        nonce = os.urandom(12)  # ChaCha20-Poly1305 uses 12-byte nonce
        cipher = ChaCha20Poly1305(key)
        ciphertext = cipher.encrypt(nonce, plaintext, associated_data)
        return nonce, ciphertext

    def decrypt_chacha20_poly1305(self, key: bytes, nonce: bytes, ciphertext: bytes,
        associated_data: bytes | None = None) -> bytes:
        """Decrypt using ChaCha20-Poly1305 (authenticated decryption)."""
        if len(key) != 32:
            raise ValueError("ChaCha20-Poly1305 key must be 256 bits long (32 bytes).")
        if len(nonce) != 12:
            raise ValueError("ChaCha20-Poly1305 nonce must be 96 bits long (12 bytes).")

        cipher = ChaCha20Poly1305(key)
        plaintext = cipher.decrypt(nonce, ciphertext, associated_data)
        return plaintext



