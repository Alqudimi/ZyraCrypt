"""Plausible-deniability hidden layer.

A hidden "real" payload is carried inside an innocuous-looking ``fake``
byte string. The real payload is encrypted with AES-CBC under a per-call
random IV and **authenticated** with HMAC-SHA256, so tampering with any
part of the hidden layer (IV, ciphertext, or MAC) is detected instead of
silently decrypting to garbage.

Wire format produced by :meth:`PlausibleDeniability.create_hidden_layer`::

    fake_data | iv (16 bytes) | ciphertext (AES-CBC, PKCS7) | mac (32 bytes)

The caller-provided key is stretched with HKDF-SHA256 into two independent
subkeys (encryption + MAC), so the same key can safely drive both.

Note: the fake layer is stored in cleartext by design (it must look like
plausible, accessible data). Do not put secrets in it.
"""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_IV_LEN = 16  # AES-CBC block size / IV length
_MAC_LEN = 32  # HMAC-SHA256 digest length
_MIN_CIPHER_LEN = 16  # PKCS7 padding always yields at least one block

_KDF_SALT = b"zyracrypt/plausible-deniability/v2"
_INFO_ENC = b"enc-key"
_INFO_MAC = b"mac-key"

_KEY_ERR = "AES key must be 128, 192, or 256 bits long (16, 24, or 32 bytes)."


def _derive_subkeys(key: bytes) -> tuple[bytes, bytes]:
    """HKDF-derive (encryption_key, mac_key) from the caller's key."""
    enc_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_KDF_SALT,
        info=_INFO_ENC,
    ).derive(key)
    mac_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_KDF_SALT,
        info=_INFO_MAC,
    ).derive(key)
    return enc_key, mac_key


class PlausibleDeniability:
    """Hide a real payload inside fake data with authenticated encryption."""

    def create_hidden_layer(self, real_data: bytes, fake_data: bytes, key: bytes) -> bytes:
        """Create a hidden layer of encrypted real data inside fake data.

        Args:
            real_data: The secret payload to hide (any length; PKCS7-padded).
            fake_data: Innocuous carrier data kept in cleartext at the front.
            key: AES key (16, 24, or 32 bytes). Stretched via HKDF into
                independent encryption and MAC subkeys.

        Returns:
            ``fake_data | iv | ciphertext | mac`` where ``iv`` is a fresh
            random value per call and ``mac`` authenticates ``iv || ct``.

        Raises:
            TypeError: If any argument is not bytes-like.
            ValueError: If ``key`` is not 16/24/32 bytes long.

        """
        for name, value in (("real_data", real_data), ("fake_data", fake_data), ("key", key)):
            if not isinstance(value, (bytes, bytearray)):
                raise TypeError(f"{name} must be bytes")
        if len(key) not in (16, 24, 32):
            raise ValueError(_KEY_ERR)

        enc_key, mac_key = _derive_subkeys(bytes(key))
        iv = os.urandom(_IV_LEN)

        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_real_data = padder.update(bytes(real_data)) + padder.finalize()

        encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(padded_real_data) + encryptor.finalize()

        mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
        return bytes(fake_data) + iv + ciphertext + mac

    def reveal_hidden_layer(self, combined_data: bytes, key: bytes, fake_data_length: int) -> bytes:
        """Reveal and verify the hidden real data inside combined data.

        Args:
            combined_data: Output of :meth:`create_hidden_layer`.
            key: The same AES key (16, 24, or 32 bytes) used to create it.
            fake_data_length: Length of the leading fake-data segment.

        Returns:
            The original ``real_data`` bytes (padding removed).

        Raises:
            TypeError: If arguments have the wrong types.
            ValueError: If ``key`` length is invalid, the data is truncated,
                or the HMAC does not verify (wrong key or tampered data).

        """
        if not isinstance(combined_data, (bytes, bytearray)):
            raise TypeError("combined_data must be bytes")
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("key must be bytes")
        if not isinstance(fake_data_length, int) or isinstance(fake_data_length, bool):
            raise TypeError("fake_data_length must be int")
        if len(key) not in (16, 24, 32):
            raise ValueError(_KEY_ERR)
        if fake_data_length < 0:
            raise ValueError("fake_data_length must not be negative")

        combined = bytes(combined_data)
        needed = fake_data_length + _IV_LEN + _MIN_CIPHER_LEN + _MAC_LEN
        if len(combined) < needed:
            raise ValueError(
                "Hidden layer payload is truncated: expected at least "
                f"{needed} bytes (fake data + IV + ciphertext + MAC), got {len(combined)}."
            )

        start = fake_data_length
        iv = combined[start : start + _IV_LEN]
        mac = combined[-_MAC_LEN:]
        ciphertext = combined[start + _IV_LEN : -_MAC_LEN]

        _, mac_key = _derive_subkeys(bytes(key))
        expected_mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("Hidden layer authentication failed: wrong key or tampered data.")

        enc_key, _ = _derive_subkeys(bytes(key))
        decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
        decrypted_padded = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        try:
            return unpadder.update(decrypted_padded) + unpadder.finalize()
        except ValueError:
            raise ValueError(
                "Hidden layer payload has invalid padding despite a valid MAC."
            ) from None
