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

    # Large files (streamed, constant memory)
    with open("big.bin", "rb") as src, open("big.bin.zcs", "wb") as dst:
        crypt.encrypt_stream(src, dst)
    with open("big.bin.zcs", "rb") as src, open("big.bin.out", "wb") as dst:
        crypt.decrypt_stream(src, dst)

This module is intentionally small: for key-based control (custom
algorithms, associated data, PQC hybrid encryption) use
:class:`zyracrypt.core_cryptography.encryption_framework.EncryptionFramework`.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .core_cryptography.streaming_encryption import (
    StreamAuthenticationError,
    StreamFormatError,
    StreamingEncryption,
)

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

    Example:
        >>> from zyracrypt import SimpleCrypt
        >>> crypt = SimpleCrypt("correct horse battery staple")
        >>> crypt.decrypt_text(crypt.encrypt_text("Attack at dawn"))
        'Attack at dawn'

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

        Example:
            >>> SimpleCrypt("")
            Traceback (most recent call last):
                ...
            ValueError: password must not be empty
            >>> SimpleCrypt(123)
            Traceback (most recent call last):
                ...
            TypeError: password must be str or bytes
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
        """Encrypt raw bytes and return the ZC1 container (binary).

        Example:
            >>> crypt = SimpleCrypt("correct horse battery staple")
            >>> blob = crypt.encrypt_bytes(b"payload")
            >>> blob[:3]
            b'ZC1'
            >>> len(blob) >= 48  # 3 magic + 1 version + 16 salt + 12 nonce + tag
            True
            >>> crypt.decrypt_bytes(blob)
            b'payload'
        """
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        data = bytes(data)

        salt = os.urandom(_SALT_LEN)
        nonce = os.urandom(_NONCE_LEN)
        key = self._derive_key(salt)

        ciphertext = AESGCM(key).encrypt(nonce, data, associated_data=_MAGIC)
        return _MAGIC + bytes([_VERSION]) + salt + nonce + ciphertext

    def decrypt_bytes(self, blob: bytes) -> bytes:
        """Decrypt a ZC1 container produced by :meth:`encrypt_bytes`.

        Example:
            >>> crypt = SimpleCrypt("correct horse battery staple")
            >>> crypt.decrypt_bytes(b"not a container at all, too short")
            Traceback (most recent call last):
                ...
            zyracrypt.simple.CorruptedDataError: Container is too short to be valid
        """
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

        Example:
            >>> crypt = SimpleCrypt("correct horse battery staple")
            >>> armored = crypt.encrypt_text("top secret")
            >>> isinstance(armored, str)
            True
        """
        import base64

        return base64.b64encode(self.encrypt_bytes(text.encode("utf-8"))).decode("ascii")

    def decrypt_text(self, armored: str) -> str:
        """Decrypt a base64 string produced by :meth:`encrypt_text`.

        Example:
            >>> crypt = SimpleCrypt("correct horse battery staple")
            >>> crypt.decrypt_text(crypt.encrypt_text("round trip"))
            'round trip'
            >>> crypt.decrypt_text("definitely not base64!!!")
            Traceback (most recent call last):
                ...
            zyracrypt.simple.CorruptedDataError: Not valid base64: ...
        """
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

        Example:
            >>> import os, tempfile
            >>> with tempfile.TemporaryDirectory() as tmp:
            ...     src = os.path.join(tmp, "report.pdf")
            ...     _ = open(src, "wb").write(b"demo payload")
            ...     crypt = SimpleCrypt("correct horse battery staple")
            ...     out = crypt.encrypt_file(src)
            ...     (os.path.basename(str(out)), os.path.exists(src))
            ('report.pdf.zc', True)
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

        Example:
            >>> import os, tempfile
            >>> with tempfile.TemporaryDirectory() as tmp:
            ...     src = os.path.join(tmp, "note.txt")
            ...     _ = open(src, "wb").write(b"round two")
            ...     crypt = SimpleCrypt("correct horse battery staple")
            ...     back = crypt.decrypt_file(crypt.encrypt_file(src))
            ...     (open(back, "rb").read(), os.path.basename(str(back)))
            (b'round two', 'note.txt')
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
    # Streaming API (ZCS v1 convenience wrappers)
    # ------------------------------------------------------------------
    def encrypt_stream(
        self,
        reader: BinaryIO,
        writer: BinaryIO,
        *,
        algorithm: str | None = None,
        chunk_size: int | None = None,
    ) -> dict:
        """Stream-encrypt from ``reader`` to ``writer`` with constant memory.

        A convenience wrapper over
        :class:`zyracrypt.core_cryptography.streaming_encryption.StreamingEncryption`
        that reuses this instance's password. Every stream is a fresh
        `ZCS v1` message: a new 256-bit key is derived from the password
        with scrypt under a random per-message salt, and every chunk is
        authenticated independently, so no key or nonce material is ever
        reused. Best suited for large files that should not be buffered
        in memory — use :meth:`encrypt_file` for small files.

        Args:
            reader: A blocking binary input stream (anything with a
                ``read()`` method; seekable or not).
            writer: A binary output stream (anything with a ``write()``
                method).
            algorithm: Optional cipher name (``"aes-256-gcm"`` or
                ``"chacha20-poly1305"``); the streaming module's default
                (AES-256-GCM) is used when omitted.
            chunk_size: Optional plaintext bytes per authenticated chunk
                (1 to 64 MiB); the streaming module's 1 MiB default is
                used when omitted. Note the streaming path always uses
                the streaming module's own scrypt parameters
                (n=2**14, r=8, p=1) and salt handling — the instance's
                ``scrypt_n``/``scrypt_r``/``scrypt_p`` options apply to
                the ZC1 container API only.

        Returns:
            A metadata dict with ``algorithm``, ``kdf`` (``"scrypt"``),
            ``chunks`` and ``plaintext_bytes``.

        Raises:
            TypeError: If ``reader`` has no ``read()``, ``writer`` has no
                ``write()``, or an option has the wrong type.
            ValueError: If ``chunk_size`` is out of range or
                ``algorithm`` is unknown.
        """
        self._validate_stream_args(reader, writer)
        options: dict[str, Any] = {}
        if algorithm is not None:
            options["algorithm"] = algorithm
        if chunk_size is not None:
            options["chunk_size"] = chunk_size
        return self._stream_encryptor().encrypt_stream(reader, writer, **options)

    def decrypt_stream(self, reader: BinaryIO, writer: BinaryIO) -> dict:
        """Decrypt a ZCS stream from ``reader`` into ``writer``.

        The counterpart of :meth:`encrypt_stream`. Every chunk is
        verified before its plaintext is written, so tampering,
        reordering and truncation are rejected with an error and no
        unverified data is ever written. Failures surface as this
        class's usual beginner-friendly exceptions (see Raises),
        mirroring :meth:`decrypt_bytes`.

        Decryption is streamed, so on a mid-stream failure the chunks
        verified before the failure are already in ``writer``: discard
        whatever the writer received whenever this method raises (a
        wrong password always fails on the first chunk, leaving the
        writer empty).

        Args:
            reader: A blocking binary input stream over the ZCS stream.
            writer: A binary output stream receiving the plaintext.

        Returns:
            A metadata dict with ``algorithm``, ``kdf``, ``chunks`` and
            ``plaintext_bytes``.

        Raises:
            TypeError: If ``reader`` has no ``read()`` or ``writer`` has
                no ``write()``.
            WrongPasswordError: If the password is wrong or any chunk
                fails authentication.
            CorruptedDataError: If the stream is malformed (bad magic,
                truncated, unsupported version or chunk layout).
        """
        self._validate_stream_args(reader, writer)
        try:
            return self._stream_encryptor().decrypt_stream(reader, writer)
        except StreamAuthenticationError as exc:
            raise WrongPasswordError(
                "Decryption failed: wrong password or data was modified."
            ) from exc
        except StreamFormatError as exc:
            raise CorruptedDataError(f"Malformed ZCS stream: {exc}") from exc

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_stream_args(reader: BinaryIO, writer: BinaryIO) -> None:
        """Validate that reader/writer look like blocking binary streams.

        Raises:
            TypeError: If ``reader`` lacks a callable ``read()`` or
                ``writer`` lacks a callable ``write()``.
        """
        if not (hasattr(reader, "read") and callable(reader.read)):
            raise TypeError("reader must be a binary stream with a read() method")
        if not (hasattr(writer, "write") and callable(writer.write)):
            raise TypeError("writer must be a binary stream with a write() method")

    def _stream_encryptor(self) -> StreamingEncryption:
        """Build the password-based streaming encryptor for this password.

        Returns:
            A password-mode :class:`StreamingEncryption` bound to the
            same password as this instance (scrypt per message, ZCS v1).
        """
        return StreamingEncryption.from_password(self._password.decode("utf-8"))

    @staticmethod
    def generate_password(length: int = 24, alphabet: str | None = None) -> str:
        """Generate a cryptographically random password.

        Args:
            length: number of characters (default 24).
            alphabet: allowed characters (default URL-safe: A-Z a-z 0-9 - _).

        Example:
            >>> pw = SimpleCrypt.generate_password(length=16)
            >>> len(pw)
            16
            >>> SimpleCrypt.generate_password(4)
            Traceback (most recent call last):
                ...
            ValueError: length must be >= 8
        """
        if length < 8:
            raise ValueError("length must be >= 8")
        alphabet = alphabet or (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ" "abcdefghijklmnopqrstuvwxyz" "0123456789-_"
        )
        return "".join(secrets.choice(alphabet) for _ in range(length))

    @staticmethod
    def generate_key() -> bytes:
        """Generate a random 256-bit (32-byte) key.

        Example:
            >>> key = SimpleCrypt.generate_key()
            >>> len(key)
            32
        """
        return os.urandom(_KEY_LEN)
