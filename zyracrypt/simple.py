r"""SimpleCrypt - the easiest way to encrypt anything with ZyraCrypt.

================================================================

SimpleCrypt gives everyday users military-grade encryption with a single
password. It combines:

* AES-256-GCM authenticated encryption (confidentiality + integrity),
* scrypt memory-hard key derivation (protection against GPU brute force),
* random salt and nonce for every single message (no key reuse, ever),
* a self-describing, versioned container format ("ZC1").

The container format (all fields raw bytes, in this order):

============  ========  =============================================
Field         Size      Notes
============  ========  =============================================
magic         3 bytes   b"ZC1"
version       1 byte    format version (currently 1)
salt          16 bytes  random per message (scrypt salt)
nonce         12 bytes  random per message (GCM nonce/IV)
ciphertext    rest      AES-256-GCM output (tag appended)
============  ========  =============================================

Every encrypted value carries its own salt and nonce, so encrypting the
same text twice produces different outputs and keys are never reused.

Typical usage::

    from zyracrypt import SimpleCrypt

    crypt = SimpleCrypt("my-very-strong-password")

    # Text
    blob = crypt.encrypt_text("Top secret message")
    assert crypt.decrypt_text(blob) == "Top secret message"

    # Binary
    data = crypt.encrypt_bytes(b"\\x00\\x01\\x02")
    assert crypt.decrypt_bytes(data) == b"\\x00\\x01\\x02"

    # Files
    crypt.encrypt_file("report.pdf")            # -> report.pdf.zc
    crypt.decrypt_file("report.pdf.zc")         # -> report.pdf

This module is intentionally small: for key-based control (custom
algorithms, associated data, PQC hybrid encryption) use
:class:`zyracrypt.core_cryptography.encryption_framework.EncryptionFramework`.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

__all__ = [
    "SimpleCrypt",
    "WrongPasswordError",
    "CorruptedDataError",
    "FILE_SUFFIX",
]

# ---------------------------------------------------------------------------
# Container format constants
# ---------------------------------------------------------------------------
_MAGIC = b"ZC1"
_VERSION = 1

_SALT_LEN = 16
_NONCE_LEN = 12
_KEY_LEN = 32  # AES-256
_TAG_LEN = 16  # AES-GCM tag (appended to ciphertext)

# scrypt parameters (memory-hard; ~16 MiB of RAM per derivation)
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1

FILE_SUFFIX = ".zc"  # suffix used by encrypt_file / decrypt_file

_MIN_PASSWORD_LEN = 8


class WrongPasswordError(Exception):
    """Raised when decryption fails.

    The password is wrong or the data was tampered with.
    """


class CorruptedDataError(Exception):
    """Raised when the encrypted container is malformed.

    Bad magic, wrong length, or unsupported version.
    """


class SimpleCrypt:
    """Password-based authenticated encryption for everyone.

    Args:
        password: The password (str or bytes). Keep it long and unique;
            a warning is emitted for passwords shorter than 8 characters.
        scrypt_n: scrypt CPU/memory cost factor (default 2**14 = 16 MiB).
        scrypt_r: scrypt block size parameter (default 8).
        scrypt_p: scrypt parallelisation parameter (default 1).

    All parameters are safe defaults; you normally only pass ``password``.

    """

    def __init__(
        self,
        password: str | bytes,
        *,
        scrypt_n: int = _SCRYPT_N,
        scrypt_r: int = _SCRYPT_R,
        scrypt_p: int = _SCRYPT_P,
    ) -> None:
        """Validate and store the password and scrypt parameters.

        Raises:
            TypeError: If ``password`` is not str or bytes.
            ValueError: If ``password`` is empty.
        """
        if isinstance(password, str):
            password = password.encode("utf-8")
        if not isinstance(password, (bytes, bytearray)):
            raise TypeError("password must be str or bytes")
        if len(password) == 0:
            raise ValueError("password must not be empty")
        if len(password) < _MIN_PASSWORD_LEN:
            import warnings

            warnings.warn(
                f"Password is only {len(password)} characters long; "
                "use at least 12 random characters.",
                stacklevel=2,
            )
        self._password: bytes = bytes(password)
        self._scrypt_n = scrypt_n
        self._scrypt_r = scrypt_r
        self._scrypt_p = scrypt_p

    # ------------------------------------------------------------------
    # Key derivation
    # ------------------------------------------------------------------
    def _derive_key(self, salt: bytes) -> bytes:
        kdf = Scrypt(
            salt=salt,
            length=_KEY_LEN,
            n=self._scrypt_n,
            r=self._scrypt_r,
            p=self._scrypt_p,
        )
        return kdf.derive(self._password)

    # ------------------------------------------------------------------
    # Bytes API
    # ------------------------------------------------------------------
    def encrypt_bytes(self, data: bytes) -> bytes:
        """Encrypt raw bytes and return the ZC1 container (binary)."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        data = bytes(data)

        salt = os.urandom(_SALT_LEN)
        nonce = os.urandom(_NONCE_LEN)
        key = self._derive_key(salt)

        ciphertext = AESGCM(key).encrypt(nonce, data, associated_data=_MAGIC)
        return _MAGIC + bytes([_VERSION]) + salt + nonce + ciphertext

    def decrypt_bytes(self, blob: bytes) -> bytes:
        """Decrypt a ZC1 container produced by :meth:`encrypt_bytes`."""
        if not isinstance(blob, (bytes, bytearray)):
            raise TypeError("blob must be bytes")
        blob = bytes(blob)

        header = _SALT_LEN + _NONCE_LEN
        if len(blob) < len(_MAGIC) + 1 + header + _TAG_LEN:
            raise CorruptedDataError("Container is too short to be valid")
        if blob[: len(_MAGIC)] != _MAGIC:
            raise CorruptedDataError("Bad magic bytes: not a ZC1 container")
        version = blob[len(_MAGIC)]
        if version != _VERSION:
            raise CorruptedDataError(
                f"Unsupported container version {version} (expected {_VERSION})"
            )

        offset = len(_MAGIC) + 1
        salt = blob[offset : offset + _SALT_LEN]
        nonce = blob[offset + _SALT_LEN : offset + header]
        ciphertext = blob[offset + header :]

        key = self._derive_key(salt)
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, associated_data=_MAGIC)
        except InvalidTag:
            raise WrongPasswordError(
                "Decryption failed: wrong password or data was modified."
            ) from None

    # ------------------------------------------------------------------
    # Text API
    # ------------------------------------------------------------------
    def encrypt_text(self, text: str) -> str:
        """Encrypt a string; return a base64 (armored) string.

        Safe to store in config files, databases, or transmit as text.
        """
        import base64

        return base64.b64encode(self.encrypt_bytes(text.encode("utf-8"))).decode("ascii")

    def decrypt_text(self, armored: str) -> str:
        """Decrypt a base64 string produced by :meth:`encrypt_text`."""
        import base64

        try:
            blob = base64.b64decode(armored.encode("ascii"), validate=True)
        except Exception as exc:
            raise CorruptedDataError("Not valid base64: " + str(exc)) from None
        return self.decrypt_bytes(blob).decode("utf-8")

    # ------------------------------------------------------------------
    # File API
    # ------------------------------------------------------------------
    def encrypt_file(
        self, path: str | os.PathLike, *, output: str | os.PathLike | None = None
    ) -> Path:
        """Encrypt a file.

        Default output: ``<path>.zc``. Returns the encrypted file path. The
        original file is left untouched.
        """
        source = Path(path)
        if not source.is_file():
            raise FileNotFoundError(f"No such file: {source}")

        encrypted = self.encrypt_bytes(source.read_bytes())

        out = Path(output) if output is not None else source.with_name(source.name + FILE_SUFFIX)
        out.write_bytes(encrypted)
        return out

    def decrypt_file(
        self, path: str | os.PathLike, *, output: str | os.PathLike | None = None
    ) -> Path:
        """Decrypt a file produced by :meth:`encrypt_file`.

        Default output: the input name without the ``.zc`` suffix (or with
        ``.decrypted`` appended if it has no suffix). Returns the plaintext
        file path.
        """
        source = Path(path)
        if not source.is_file():
            raise FileNotFoundError(f"No such file: {source}")

        plaintext = self.decrypt_bytes(source.read_bytes())

        if output is not None:
            out = Path(output)
        elif source.name.endswith(FILE_SUFFIX):
            out = source.with_name(source.name[: -len(FILE_SUFFIX)])
        else:
            out = source.with_name(source.name + ".decrypted")
        out.write_bytes(plaintext)
        return out

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def generate_password(length: int = 24, alphabet: str | None = None) -> str:
        """Generate a cryptographically random password.

        Args:
            length: number of characters (default 24).
            alphabet: allowed characters (default URL-safe: A-Z a-z 0-9 - _).

        """
        if length < 8:
            raise ValueError("length must be >= 8")
        alphabet = alphabet or (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ" "abcdefghijklmnopqrstuvwxyz" "0123456789-_"
        )
        return "".join(secrets.choice(alphabet) for _ in range(length))

    @staticmethod
    def generate_key() -> bytes:
        """Generate a random 256-bit (32-byte) key."""
        return os.urandom(_KEY_LEN)
