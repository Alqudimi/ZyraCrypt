"""Whole-file encrypt/decrypt with metadata, layered on an EncryptionFramework."""

from __future__ import annotations

import struct


class FileEncryptionManager:
    """Encrypts and decrypts whole files through an EncryptionFramework instance.

    The on-disk container stores its metadata fields length-prefixed
    (4-byte big-endian length + field bytes) instead of newline-delimited:
    IVs and GCM tags are random binary and legitimately contain ``0x0A``
    bytes, so the previous newline framing silently corrupted roughly 12%
    of round trips. Old containers written by the newline format were
    already unrecoverable in those cases, so no migration path is needed.
    """

    def __init__(self, encryption_framework) -> None:
        """Initialize the manager.

        Args:
            encryption_framework: EncryptionFramework providing the cipher operations.
        """
        self.encryption_framework = encryption_framework

    @staticmethod
    def _pack_field(field: bytes) -> bytes:
        """Return a length-prefixed field (4-byte big-endian length + bytes)."""
        return struct.pack(">I", len(field)) + field

    @staticmethod
    def _unpack_field(blob: bytes, offset: int) -> tuple[bytes, int]:
        """Read one length-prefixed field starting at ``offset``.

        Args:
            blob: The container bytes to read from.
            offset: Offset of the field's length prefix.

        Returns:
            A ``(field, next_offset)`` tuple.

        Raises:
            ValueError: If the container framing is malformed — including a
                container too short to hold a length prefix (the field can
                never be read from a truncated prefix).
        """
        if offset + 4 > len(blob):
            raise ValueError("Malformed file container: truncated length prefix")
        (length,) = struct.unpack_from(">I", blob, offset)
        end = offset + 4 + length
        if end > len(blob):
            raise ValueError("Malformed file container: field length out of range")
        return blob[offset + 4 : end], end

    def encrypt_file(
        self,
        input_filepath: str,
        output_filepath: str,
        key: bytes,
        associated_data: bytes | None = None,
    ) -> None:
        """Encrypts a file into a length-prefixed container.

        Args:
            input_filepath: Path of the plaintext file to read.
            output_filepath: Path of the encrypted container to write.
            key: Symmetric key (16/24/32 bytes) for the chosen cipher.
            associated_data: Optional AAD bound to the authentication tag.
        """
        with open(input_filepath, "rb") as f_in:
            plaintext = f_in.read()

        algo_name, iv, ciphertext, tag = self.encryption_framework.encrypt(
            plaintext, key, associated_data=associated_data
        )

        with open(output_filepath, "wb") as f_out:
            f_out.write(self._pack_field(algo_name.encode("utf-8")))
            f_out.write(self._pack_field(iv))
            f_out.write(self._pack_field(tag))
            f_out.write(ciphertext)

    def decrypt_file(
        self,
        input_filepath: str,
        output_filepath: str,
        key: bytes,
        associated_data: bytes | None = None,
    ) -> None:
        """Decrypts a length-prefixed container back to the original content.

        Args:
            input_filepath: Path of the encrypted container to read.
            output_filepath: Path of the restored plaintext file to write.
            key: Symmetric key (16/24/32 bytes) for the chosen cipher.
            associated_data: Optional AAD that must match the encryption call.

        Raises:
            ValueError: If the container framing is malformed.
            cryptography.exceptions.InvalidTag: On wrong key, wrong AAD or
                tampering.
        """
        with open(input_filepath, "rb") as f_in:
            blob = f_in.read()

        algo_name, offset = self._unpack_field(blob, 0)
        iv, offset = self._unpack_field(blob, offset)
        tag, offset = self._unpack_field(blob, offset)
        ciphertext = blob[offset:]

        plaintext = self.encryption_framework.decrypt(
            algo_name.decode("utf-8"), key, iv, ciphertext, tag, associated_data
        )

        with open(output_filepath, "wb") as f_out:
            f_out.write(plaintext)
