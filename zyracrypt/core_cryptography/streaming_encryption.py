"""Chunked authenticated streaming encryption for very large files.

The module implements the ``ZCS`` (ZyraCrypt Streaming) version-1 wire
format: a fixed-size self-describing header followed by independently
authenticated chunks. It is built exclusively on the authenticated
encryption primitives of the ``cryptography`` package (AES-256-GCM and
ChaCha20-Poly1305) — no hand-rolled ciphers or authenticators.

Wire format (all integers big-endian)::

    magic(3) = b"ZCS" | version(1) = 1 | kdf_id(1) | algo_id(1) |
    flags(1) = 0 | chunk_size(4) | nonce_seed(16) | [kdf_salt(16)]

``kdf_id`` is 0 for raw-key mode and 1 for password mode (scrypt, the
salt then being present). Each chunk is framed as ``len(4) ||
ciphertext||tag`` and authenticated with::

    chunk_nonce = HKDF-SHA256(ikm=key, salt=nonce_seed,
                              info=b"ZCS1-nonce" || index(4), length=12)
    aad         = b"ZCS1-chunk" || header || index(8) || final(1)

Binding the header, the chunk index and the final flag into every
chunk's AAD makes chunk reordering, substitution and truncation
(including truncation down to the bare header) fail authentication
instead of silently decrypting partial data.
"""

import os
import struct
import warnings
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"ZCS"
VERSION = 1

KDF_RAW_KEY = 0
KDF_SCRYPT = 1

_ALGO_IDS = {"aes-256-gcm": 1, "chacha20-poly1305": 2}
_ALGO_NAMES = {value: key for key, value in _ALGO_IDS.items()}

SUPPORTED_ALGORITHMS = tuple(_ALGO_IDS)

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_KEY_LEN = 32
_NONCE_SEED_LEN = 16
_SALT_LEN = 16
_TAG_LEN = 16
_MAX_INDEX = 0xFFFFFFFF
_AAD_PREFIX = b"ZCS1-chunk"
_NONCE_INFO_PREFIX = b"ZCS1-nonce"
_HEADER_FIXED_LEN = 27  # magic 3 + version 1 + kdf 1 + algo 1 + flags 1 + size 4 + seed 16
_FLAGS_OFFSET = 6
_CHUNK_SIZE_OFFSET = 7
_CHUNK_SIZE_LEN = 4
_NONCE_SEED_OFFSET = 11

# AAD layout: prefix || header || index(8) || final(1)
_INDEX_LEN = 8


class StreamingError(Exception):
    """Base class for all streaming-encryption errors."""


class StreamFormatError(StreamingError):
    """Raised when the input is not a valid ZCS stream (bad header or framing)."""


class StreamAuthenticationError(StreamingError):
    """Raised when a chunk fails authentication (wrong key or tampered data)."""


class StreamingEncryption:
    """Chunked AES-256-GCM / ChaCha20-Poly1305 streaming AEAD (ZCS v1).

    Encrypts and decrypts unbounded binary streams with constant memory:
    the input is processed in fixed-size chunks and every chunk is
    independently authenticated against the header, its index and the
    final-chunk flag, so partial or reordered streams are rejected.

    Use :meth:`from_password` for password-based instances; otherwise a
    raw 256-bit key is expected.

    Args:
        key: Raw 256-bit key (exactly 32 bytes). Required unless the
            instance is created through :meth:`from_password`.

    Raises:
        ValueError: If the key is not exactly 32 bytes.
    """

    DEFAULT_CHUNK_SIZE = 1024 * 1024
    MIN_CHUNK_SIZE = 1
    MAX_CHUNK_SIZE = 64 * 1024 * 1024
    SCRYPT_N = _SCRYPT_N
    SCRYPT_R = _SCRYPT_R
    SCRYPT_P = _SCRYPT_P

    def __init__(self, key: bytes) -> None:
        """Initialize the streaming cipher with a raw 256-bit key.

        Args:
            key: Exactly 32 bytes of key material; see :meth:`from_password`
                for password-based usage.

        Raises:
            TypeError: If ``key`` is not bytes.
            ValueError: If ``key`` is not exactly 32 bytes.
        """
        self._validate_key(key)
        self._key: bytes | None = key
        self._password: bytes | None = None

    @classmethod
    def from_password(cls, password: str) -> "StreamingEncryption":
        """Create a password-based streaming encrypter (scrypt per message).

        Every encryption derives a fresh 256-bit key from the password
        with scrypt (n=2**14, r=8, p=1) under a random 16-byte salt that
        is stored in the stream header, so two streams of the same
        plaintext never share a key or nonce material.

        Args:
            password: The password string (non-empty; shorter than 8
                characters emits a ``UserWarning`` like ``SimpleCrypt``).

        Returns:
            A password-based :class:`StreamingEncryption` instance.

        Raises:
            TypeError: If the password is not a string.
            ValueError: If the password is empty.
        """
        if not isinstance(password, str):
            raise TypeError("password must be a str.")
        if not password:
            raise ValueError("password must not be empty.")
        if len(password) < 8:
            warnings.warn(
                "Password is shorter than 8 characters: passphrases this weak "
                "are easy to brute-force.",
                UserWarning,
                stacklevel=2,
            )
        instance = cls.__new__(cls)
        instance._key = None
        instance._password = password.encode("utf-8")
        return instance

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def encrypt_stream(
        self,
        reader: BinaryIO,
        writer: BinaryIO,
        *,
        algorithm: str = "aes-256-gcm",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> dict[str, Any]:
        """Encrypt ``reader`` into ``writer`` chunk by chunk.

        Reads exactly ``chunk_size`` bytes at a time (accumulating short
        reads), authenticates and writes them one by one, and always
        terminates the stream with a final chunk — so even an empty
        input produces a complete, verifiable message. The input is
        never buffered in full.

        Args:
            reader: A blocking binary input stream (needs ``read`` only;
                it does not need to be seekable).
            writer: A binary output stream (needs ``write`` only).
            algorithm: ``"aes-256-gcm"`` or ``"chacha20-poly1305"``.
            chunk_size: Plaintext bytes per chunk (1 to 64 MiB).

        Returns:
            A metadata dict with ``algorithm``, ``kdf``, ``chunk_size``,
            ``chunks`` and ``plaintext_bytes``.

        Raises:
            TypeError: If ``algorithm`` is not a string or ``chunk_size``
                is not an integer.
            ValueError: If ``algorithm`` or ``chunk_size`` is invalid.
            StreamFormatError: If the message would exceed 2**32 chunks.
        """
        algo_id = self._validate_algorithm(algorithm)
        self._validate_chunk_size(chunk_size)
        key, kdf_id, kdf_name = self._resolve_encrypt_key()
        nonce_seed = os.urandom(_NONCE_SEED_LEN)
        header = self._build_header(kdf_id, algo_id, chunk_size, nonce_seed)
        if kdf_id == KDF_SCRYPT:
            if self._password is None:
                raise StreamFormatError(
                    "stream is password-based but this instance holds a raw key."
                )
            salt = os.urandom(_SALT_LEN)
            header += salt
            key = self._scrypt_derive(self._password, salt)
        aead = self._aead(algo_id, key)
        writer.write(header)

        chunks = 0
        total = 0
        while True:
            buf = self._fill_chunk(reader, chunk_size)
            final = len(buf) < chunk_size
            aad = _AAD_PREFIX + header + chunks.to_bytes(_INDEX_LEN, "big")
            aad += b"\x01" if final else b"\x00"
            nonce = self._chunk_nonce(key, nonce_seed, chunks)
            ciphertext = aead.encrypt(nonce, bytes(buf), aad)
            writer.write(struct.pack(">I", len(ciphertext)))
            writer.write(ciphertext)
            chunks += 1
            total += len(buf)
            if final:
                break
            if chunks > _MAX_INDEX:
                raise StreamFormatError(
                    "message too large: ZCS1 supports at most 2**32 chunks."
                )
        return {
            "algorithm": _ALGO_NAMES[algo_id],
            "kdf": kdf_name,
            "chunk_size": chunk_size,
            "chunks": chunks,
            "plaintext_bytes": total,
        }

    def decrypt_stream(self, reader: BinaryIO, writer: BinaryIO) -> dict[str, Any]:
        """Decrypt a ZCS stream from ``reader`` into ``writer``.

        Verifies every chunk against the header, its index and the
        final-chunk flag before its plaintext is written, so tampering,
        reordering and truncation (down to the bare header) are all
        rejected with a clear error and no unverified data is ever
        written.

        Because decryption is streamed, the chunks verified *before* a
        failure are already in ``writer`` when the error is raised: on
        mid-stream tampering or truncation the writer holds exactly the
        plaintext of the chunks preceding the failing one, and nothing
        more. Discard whatever the writer received whenever this method
        raises (e.g. decrypt to a temporary file and rename it into
        place only on success). A wrong key fails on the first chunk,
        leaving the writer empty.

        Args:
            reader: A blocking binary input stream over a ZCS stream.
            writer: A binary output stream receiving the plaintext.

        Returns:
            A metadata dict with ``algorithm``, ``kdf``, ``chunks`` and
            ``plaintext_bytes``.

        Raises:
            StreamFormatError: On malformed headers, bad framing,
                truncated streams or trailing data.
            StreamAuthenticationError: If any chunk fails authentication
                (wrong key or tampered data).
        """
        header = self._read_exact(reader, _HEADER_FIXED_LEN)
        kdf_id, algo_id, chunk_size, nonce_seed = self._parse_header(header)
        if kdf_id == KDF_SCRYPT:
            if self._password is None:
                raise StreamFormatError(
                    "stream is password-based but this instance holds a raw key."
                )
            salt = self._read_exact(reader, _SALT_LEN)
            header += salt
            key = self._scrypt_derive(self._password, salt)
        elif self._key is None:
            raise StreamFormatError(
                "stream is raw-key based but this instance was created with "
                "from_password()."
            )
        else:
            key = self._key
        aead = self._aead(algo_id, key)

        chunks = 0
        total = 0
        while True:
            try:
                prefix = self._read_exact(reader, 4)
            except StreamFormatError as exc:
                raise StreamFormatError(
                    f"stream ended before the final chunk after {chunks} chunks "
                    "(truncated?)."
                ) from exc
            (payload_len,) = struct.unpack(">I", prefix)
            if payload_len < _TAG_LEN:
                raise StreamFormatError(f"chunk {chunks} is too short to carry a tag.")
            if payload_len - _TAG_LEN > chunk_size:
                raise StreamFormatError(
                    f"chunk {chunks} exceeds the header chunk_size of {chunk_size}."
                )
            final = payload_len - _TAG_LEN < chunk_size
            try:
                ciphertext = self._read_exact(reader, payload_len)
            except StreamFormatError as exc:
                raise StreamFormatError(
                    f"stream truncated inside chunk {chunks}."
                ) from exc
            aad = _AAD_PREFIX + header + chunks.to_bytes(_INDEX_LEN, "big")
            aad += b"\x01" if final else b"\x00"
            nonce = self._chunk_nonce(key, nonce_seed, chunks)
            try:
                plaintext = aead.decrypt(nonce, ciphertext, aad)
            except InvalidTag as exc:
                raise StreamAuthenticationError(
                    f"chunk {chunks} failed authentication: wrong key or tampered data."
                ) from exc
            writer.write(plaintext)
            chunks += 1
            total += len(plaintext)
            if final:
                if reader.read(1):
                    raise StreamFormatError("trailing data after the final chunk.")
                break
            if chunks > _MAX_INDEX:
                raise StreamFormatError(
                    "stream too large: ZCS1 supports at most 2**32 chunks."
                )
        return {
            "algorithm": _ALGO_NAMES[algo_id],
            "kdf": "scrypt" if kdf_id == KDF_SCRYPT else "raw-key",
            "chunks": chunks,
            "plaintext_bytes": total,
        }

    def encrypt_file(
        self,
        src_path: str | Path,
        dst_path: str | Path,
        *,
        algorithm: str = "aes-256-gcm",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> dict[str, Any]:
        """Encrypt a file to another file without loading it into memory.

        Args:
            src_path: Path of the plaintext source file.
            dst_path: Path of the ZCS output file (overwritten).
            algorithm: ``"aes-256-gcm"`` or ``"chacha20-poly1305"``.
            chunk_size: Plaintext bytes per chunk (1 to 64 MiB).

        Returns:
            The metadata dict of :meth:`encrypt_stream`.

        Raises:
            OSError: Propagated from the underlying files.
            ValueError: As raised by :meth:`encrypt_stream` for invalid
                options.
        """
        with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
            try:
                return self.encrypt_stream(src, dst, algorithm=algorithm, chunk_size=chunk_size)
            except Exception:
                dst.close()
                self._remove_quietly(dst_path)
                raise

    def decrypt_file(self, src_path: str | Path, dst_path: str | Path) -> dict[str, Any]:
        """Decrypt a ZCS file to another file without loading it into memory.

        Args:
            src_path: Path of the ZCS input file.
            dst_path: Path of the plaintext output file (overwritten).

        Returns:
            The metadata dict of :meth:`decrypt_stream`.

        Raises:
            OSError: Propagated from the underlying files.
            StreamFormatError: On malformed or truncated streams.
            StreamAuthenticationError: On wrong key or tampered data.
        """
        with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
            try:
                return self.decrypt_stream(src, dst)
            except Exception:
                dst.close()
                self._remove_quietly(dst_path)
                raise

    @staticmethod
    def _remove_quietly(path: str | Path) -> None:
        try:
            os.unlink(path)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_key(key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("key must be bytes.")
        if len(key) != _KEY_LEN:
            raise ValueError(
                f"key must be exactly {_KEY_LEN} bytes (256 bits), got {len(key)}."
            )

    @staticmethod
    def _validate_algorithm(algorithm: str) -> int:
        if not isinstance(algorithm, str):
            raise TypeError("algorithm must be a string.")
        if algorithm not in _ALGO_IDS:
            supported = ", ".join(sorted(_ALGO_IDS))
            raise ValueError(f"unknown algorithm {algorithm!r}; supported: {supported}.")
        return _ALGO_IDS[algorithm]

    @staticmethod
    def _validate_chunk_size(chunk_size: int) -> None:
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int):
            raise TypeError("chunk_size must be an integer.")
        if chunk_size < StreamingEncryption.MIN_CHUNK_SIZE:
            raise ValueError(
                f"chunk_size must be >= {StreamingEncryption.MIN_CHUNK_SIZE} byte."
            )
        if chunk_size > StreamingEncryption.MAX_CHUNK_SIZE:
            raise ValueError(
                f"chunk_size must be <= {StreamingEncryption.MAX_CHUNK_SIZE} bytes."
            )

    def _resolve_encrypt_key(self) -> tuple[bytes, int, str]:
        if self._key is not None:
            return self._key, KDF_RAW_KEY, "raw-key"
        return b"", KDF_SCRYPT, "scrypt"  # key derived per message in encrypt_stream

    @staticmethod
    def _build_header(kdf_id: int, algo_id: int, chunk_size: int, nonce_seed: bytes) -> bytes:
        return (
            MAGIC
            + bytes((VERSION, kdf_id, algo_id, 0))
            + struct.pack(">I", chunk_size)
            + nonce_seed
        )

    @staticmethod
    def _parse_header(header: bytes) -> tuple[int, int, int, bytes]:
        if header[:3] != MAGIC:
            raise StreamFormatError("bad magic: this is not a ZCS stream.")
        if header[3] != VERSION:
            raise StreamFormatError(f"unsupported ZCS version {header[3]}.")
        kdf_id, algo_id, flags = header[4], header[5], header[_FLAGS_OFFSET]
        if kdf_id not in (KDF_RAW_KEY, KDF_SCRYPT):
            raise StreamFormatError(f"unsupported kdf id {kdf_id}.")
        if algo_id not in _ALGO_NAMES:
            raise StreamFormatError(f"unsupported algorithm id {algo_id}.")
        if flags != 0:
            raise StreamFormatError(f"unsupported header flags {flags:#04x}.")
        raw_size = header[_CHUNK_SIZE_OFFSET:_CHUNK_SIZE_OFFSET + _CHUNK_SIZE_LEN]
        (chunk_size,) = struct.unpack(">I", raw_size)
        StreamingEncryption._validate_chunk_size(chunk_size)
        nonce_seed = header[_NONCE_SEED_OFFSET:_NONCE_SEED_OFFSET + _NONCE_SEED_LEN]
        return kdf_id, algo_id, chunk_size, nonce_seed

    @staticmethod
    def _aead(algo_id: int, key: bytes) -> AESGCM | ChaCha20Poly1305:
        if algo_id == 1:
            return AESGCM(key)
        return ChaCha20Poly1305(key)

    @staticmethod
    def _chunk_nonce(key: bytes, nonce_seed: bytes, index: int) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=12,
            salt=nonce_seed,
            info=_NONCE_INFO_PREFIX + index.to_bytes(4, "big"),
        )
        return hkdf.derive(key)

    @staticmethod
    def _scrypt_derive(password: bytes, salt: bytes) -> bytes:
        kdf = Scrypt(salt=salt, length=_KEY_LEN, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
        return kdf.derive(password)

    @staticmethod
    def _fill_chunk(reader: BinaryIO, chunk_size: int) -> bytes:
        """Read up to ``chunk_size`` bytes, tolerating short reads."""
        buf = bytearray()
        while len(buf) < chunk_size:
            piece = reader.read(chunk_size - len(buf))
            if not piece:
                break
            buf += piece
        return bytes(buf)

    @staticmethod
    def _read_exact(reader: BinaryIO, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            piece = reader.read(size - len(buf))
            if not piece:
                raise StreamFormatError(
                    f"unexpected end of stream (needed {size} bytes, got {len(buf)})."
                )
            buf += piece
        return bytes(buf)
