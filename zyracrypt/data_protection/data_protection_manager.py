"""High-level data pipeline: type detection, serialization, compression and obfuscation."""



import zlib
from xml.etree.ElementTree import Element  # nosec B405 — type only

from .compression_unit import CompressionUnit
from .data_obfuscation_unit import DataObfuscationUnit
from .data_type_manager import DataTypeManager
from .secure_memory_handling import SecureMemoryHandling


class DataProtectionManager:
    """Prepares Python data for encryption (serialize, compress, obfuscate) and restores it."""
    def __init__(self) -> None:
        """Initialize the data protection pipeline components."""
        self.data_type_manager = DataTypeManager()
        self.compression_unit = CompressionUnit()
        self.data_obfuscation_unit = DataObfuscationUnit()
        self.secure_memory_handling = SecureMemoryHandling()

    def prepare_data_for_encryption(self, data: str | bytes | dict,
        obfuscation_key: bytes | None = None) -> tuple[bytes, str]:
        """Serializes, compresses, and optionally obfuscates data before encryption.

        Args:
            data: The original data (``str``, ``bytes`` or ``dict``).
            obfuscation_key: Optional XOR obfuscation key. ``None`` (the
                default) skips the obfuscation layer; an explicit key must be
                non-empty — an empty ``bytes`` key raises ``ValueError`` (the
                obfuscation layer refuses it) instead of being silently
                ignored.

        Returns:
            A ``(processed_bytes, original_type)`` tuple; ``original_type`` is
            the type name needed to rebuild the data after decryption.

        Raises:
            ValueError: When an explicitly provided ``obfuscation_key`` is
                empty (``b""``).
        """
        original_type = self.data_type_manager.get_type_name(data)
        serialized_data = self.data_type_manager.serialize(data)
        compressed_data = self.compression_unit.compress_data(serialized_data)

        if obfuscation_key is not None:
            obfuscated_data = self.data_obfuscation_unit.obfuscate_data(compressed_data,
                obfuscation_key)
            return obfuscated_data, original_type
        else:
            return compressed_data, original_type

    def restore_data_after_decryption(self, processed_data: bytes, original_type: str,
        obfuscation_key: bytes | None = None) -> str | bytes | dict | Element:
        """De-obfuscates, decompresses, and deserializes data after decryption.

        Args:
            processed_data: The decrypted bytes (post-decryption pipeline
                output produced by :meth:`prepare_data_for_encryption`).
            original_type: The type name returned by the prepare step.
            obfuscation_key: The XOR key used at prepare time, or ``None`` if
                the data was prepared without obfuscation.

        Returns:
            The restored original data.

        Raises:
            ValueError: When an explicitly provided ``obfuscation_key`` is
                empty (``b""``), or when de-obfuscation/decompression fails —
                which for a non-empty key means the key is wrong or the data
                is corrupted. The underlying ``zlib.error`` is re-raised as
                this documented ``ValueError`` instead of leaking raw
                compression internals.
        """
        if obfuscation_key is not None:
            deobfuscated_data = self.data_obfuscation_unit.deobfuscate_data(processed_data,
                obfuscation_key)
        else:
            deobfuscated_data = processed_data

        try:
            decompressed_data = self.compression_unit.decompress_data(deobfuscated_data)
        except zlib.error as exc:
            raise ValueError(
                "De-obfuscation or decompression failed: wrong obfuscation "
                "key or corrupted data"
            ) from exc

        restored_data = self.data_type_manager.deserialize(decompressed_data, original_type)
        return restored_data

    def zeroize_sensitive_data(self, data: bytearray) -> None:
        """Zeroizes sensitive data in memory."""
        self.secure_memory_handling.zeroize_data(data)

    def make_data_secure(self, data: bytes) -> bytearray:
        """Creates a secure bytearray that can be zeroized."""
        return bytearray(data)

    def unsecure_data(self, data: bytearray) -> bytes:
        """Converts secure bytearray back to regular bytes."""
        return bytes(data)


