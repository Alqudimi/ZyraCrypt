"""zlib compression helpers used to shrink payloads before encryption."""



import zlib


class CompressionUnit:
    """Compresses and decompresses payloads with zlib."""
    def __init__(self) -> None:
        """Initialize the compression unit."""
        pass

    def compress_data(self, data: bytes) -> bytes:
        """Compresses data using zlib."""
        return zlib.compress(data)

    def decompress_data(self, data: bytes) -> bytes:
        """Decompresses data using zlib."""
        return zlib.decompress(data)


