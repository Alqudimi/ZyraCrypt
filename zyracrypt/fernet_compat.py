r"""Fernet-compatible envelope — genuine ``cryptography.fernet`` interop.

=======================================================================

``FernetEnvelope`` is a thin bridge between ZyraCrypt and the widely
deployed ``cryptography.fernet`` format. It produces and consumes
*genuine* Fernet tokens — every token it emits can be decrypted by any
other Fernet implementation, and every standard token it receives is
verified with the real ``cryptography.fernet`` engine (the library
delegates to ``Fernet`` itself, so the wire format matches the spec
byte-for-byte in both directions).

The token layout (all integers big-endian, the whole token
base64url-encoded as one unit):

============  ========  =============================================
Field         Size      Notes
============  ========  =============================================
version       1 byte    always 0x80
timestamp     8 bytes   seconds since the epoch (UTC)
IV            16 bytes  fresh random IV per token
ciphertext    16+       AES-128-CBC with PKCS7 padding
HMAC          32 bytes  HMAC-SHA256 over everything above (encrypt-then-MAC)
============  ========  =============================================

On top of the raw Fernet surface, the envelope adds two things the
``cryptography.fernet`` API does not offer:

* password-derived keys via memory-hard scrypt
  (:meth:`FernetEnvelope.key_from_password` returns the key *and* the
  salt, because re-deriving without the salt is impossible), and
* ``extract_timestamp`` that returns a timezone-aware
  :class:`datetime.datetime` instead of the raw integer seconds.

Failure semantics are deliberately identical to ``cryptography.fernet``:
any failed verification — wrong key, tampering, expired TTL, malformed
token — raises ``cryptography.fernet.InvalidToken``, so existing Fernet
error handling keeps working unchanged. Note that Fernet is AES-128-CBC
plus HMAC-SHA256 (encrypt-then-MAC): it exists here for interoperability
with Fernet systems, not as a replacement for ZyraCrypt's own
AES-256-GCM containers.

Typical usage::

    from zyracrypt import FernetEnvelope

    # Random key (the classic Fernet way)
    env = FernetEnvelope(FernetEnvelope.generate_key())
    token = env.encrypt(b"payload")
    assert env.decrypt(token) == b"payload"

    # Password-derived key (scrypt, fresh salt)
    key, salt = FernetEnvelope.key_from_password("correct horse")
    again, _ = FernetEnvelope.key_from_password("correct horse", salt=salt)
    assert again == key

This module is intentionally small: for ZyraCrypt's own container
formats (AES-256-GCM, streaming, PQC) use :class:`zyracrypt.simple.SimpleCrypt`
or :class:`zyracrypt.core_cryptography.encryption_framework.EncryptionFramework`.
"""

from __future__ import annotations

import base64
import datetime
import secrets
import warnings

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

__all__ = ["FernetEnvelope"]

_MIN_PASSWORD_LEN = 8


class FernetEnvelope:
    """Produce and consume genuine Fernet tokens with ZyraCrypt ergonomics.

    The class wraps a single ``cryptography.fernet.Fernet`` instance and
    forwards every cryptographic operation to it, so tokens are standard
    and interoperable by construction. Keys are 32 bytes: the first
    16 bytes sign (HMAC-SHA256) and the last 16 encrypt (AES-128-CBC).
    """

    def __init__(self, key: str | bytes) -> None:
        """Validate the key and prepare the underlying Fernet engine.

        Args:
            key: A Fernet key. ``str`` and ``bytes`` of any length other
                than 32 must be the base64url-encoded key text (exactly
                what :meth:`generate_key` / :meth:`key_from_password`
                return). ``bytes`` of length exactly 32 are treated as raw
                key material (16-byte HMAC key followed by a 16-byte AES
                key) and encoded into the base64url form automatically.

        Raises:
            ValueError: If the key is not 32 bytes of usable key material
                (wrong length or not valid base64url text).
        """
        if isinstance(key, (bytes, bytearray)) and len(key) == 32:
            key = base64.urlsafe_b64encode(bytes(key))
        self._fernet = Fernet(key)

    @staticmethod
    def generate_key() -> str:
        """Return a fresh, base64url-encoded 32-byte Fernet key.

        Returns:
            The key in exactly the format ``cryptography.fernet`` expects,
            suitable for handing to :class:`FernetEnvelope` or to any other
            Fernet implementation.
        """
        return Fernet.generate_key().decode("ascii")

    @staticmethod
    def key_from_password(
        password: str | bytes,
        *,
        salt: bytes | None = None,
        scrypt_n: int = 2**14,
        scrypt_r: int = 8,
        scrypt_p: int = 1,
    ) -> tuple[str, bytes]:
        """Derive a Fernet key from a password with memory-hard scrypt.

        The derivation is deterministic for a given password, salt and
        parameter triple: store the salt next to the ciphertext (it is not
        secret) and re-derive with the same salt to recover the key. Each
        call without an explicit ``salt`` mints a fresh random one, so two
        envelopes derived from the same password still hold different keys
        unless the caller reuses the salt deliberately. As in
        ``SimpleCrypt``, an empty password is rejected and a warning is
        emitted for passwords shorter than 8 characters.

        Args:
            password: The password (str or bytes) to derive from.
            salt: Optional salt for deterministic re-derivation. ``None``
                generates a fresh 16-byte random salt.
            scrypt_n: scrypt CPU/memory cost factor (default ``2**14`` =
                16 MiB). Lowering it weakens brute-force resistance.
            scrypt_r: scrypt block size parameter (default 8).
            scrypt_p: scrypt parallelisation parameter (default 1).

        Returns:
            A ``(key, salt)`` tuple: ``key`` is the base64url-encoded
            32-byte Fernet key and ``salt`` is the salt that was used, so
            the caller can store both and re-derive later.

        Raises:
            TypeError: If ``password`` is not str/bytes or ``salt`` is not
                bytes/None.
            ValueError: If ``password`` is empty, ``salt`` is empty, or the
                scrypt parameters are invalid (for example
                ``scrypt_n < 2``).
        """
        if isinstance(password, str):
            password_bytes = password.encode("utf-8")
        elif isinstance(password, (bytes, bytearray)):
            password_bytes = bytes(password)
        else:
            raise TypeError("password must be str or bytes, not " + type(password).__name__)
        if len(password_bytes) == 0:
            raise ValueError("password must not be empty")
        if len(password) < _MIN_PASSWORD_LEN:
            warnings.warn(
                f"Password is only {len(password)} characters long; "
                "use at least 12 random characters.",
                stacklevel=2,
            )
        if salt is None:
            salt_bytes = secrets.token_bytes(16)
        elif isinstance(salt, (bytes, bytearray)):
            salt_bytes = bytes(salt)
        else:
            raise TypeError("salt must be bytes or None, not " + type(salt).__name__)
        if not salt_bytes:
            raise ValueError("salt must not be empty")
        kdf = Scrypt(salt=salt_bytes, length=32, n=scrypt_n, r=scrypt_r, p=scrypt_p)
        derived = kdf.derive(password_bytes)
        key = base64.urlsafe_b64encode(derived).decode("ascii")
        return key, salt_bytes

    def encrypt(self, data: bytes) -> bytes:
        """Encrypt ``data`` into a genuine Fernet token.

        A fresh IV and the current UTC timestamp are embedded in every
        token; encrypting the same data twice yields different tokens.

        Args:
            data: The plaintext to protect, as ``bytes``.

        Returns:
            The base64url-encoded Fernet token (as bytes), which any
            standard Fernet implementation can verify and decrypt.

        Raises:
            TypeError: If ``data`` is not bytes-like (``str`` must be
                encoded first).
        """
        return self._fernet.encrypt(data)

    def decrypt(self, token: str | bytes, *, ttl: int | None = None) -> bytes:
        """Verify and decrypt a Fernet token.

        The token is authenticated (HMAC-SHA256, constant-time comparison)
        *before* any ciphertext is touched, so nothing is returned for a
        token that fails verification.

        Args:
            token: The Fernet token in its base64url-encoded form (bytes or
                str), exactly as ``encrypt`` and every other Fernet
                implementation emit it. Raw, un-encoded token bytes are not
                accepted (identical to ``cryptography.fernet``).
            ttl: Optional maximum age of the token in seconds. ``None``
                (the default) disables expiry checking.

        Returns:
            The original plaintext.

        Raises:
            cryptography.fernet.InvalidToken: If the key is wrong, the
                token was tampered with, the token is malformed, or it is
                older than ``ttl`` seconds. Identical to the
                ``cryptography.fernet.Fernet`` contract on purpose.
        """
        return self._fernet.decrypt(token, ttl=ttl)

    def extract_timestamp(self, token: str | bytes) -> datetime.datetime:
        """Return the UTC time the token was issued, as an aware datetime.

        Unlike ``cryptography.fernet.Fernet.extract_timestamp`` (which
        returns raw integer seconds in recent releases), this method
        returns a timezone-aware :class:`datetime.datetime` so callers
        cannot mistake it for a local-time value.

        Args:
            token: The Fernet token in its base64url-encoded form (bytes
                or str).

        Returns:
            The embedded issue time, in UTC.

        Raises:
            cryptography.fernet.InvalidToken: If the token is too short or
                malformed (the timestamp cannot be read).
        """
        raw_seconds = self._fernet.extract_timestamp(token)
        return datetime.datetime.fromtimestamp(raw_seconds, tz=datetime.timezone.utc)
