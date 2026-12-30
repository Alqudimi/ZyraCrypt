"""LSB steganography: hide byte payloads inside images.

The ``pillow`` package is an **optional** dependency (the ``stego`` extra,
``pip install zyracrypt[stego]``). Importing this module — and instantiating
:class:`SteganographyUnit` — never requires it; only calling
:meth:`SteganographyUnit.embed_data` or :meth:`SteganographyUnit.extract_data`
does. A missing installation raises a clear :class:`ImportError` pointing at
the install command instead of a bare ``ModuleNotFoundError``.
"""

from typing import Any

_STEGO_INSTALL_HINT = "pip install zyracrypt[stego]"


def _load_image_module() -> Any:
    """Import Pillow's ``Image`` module lazily, on first steganography use.

    Returns:
        The ``PIL.Image`` module (typed ``Any`` because Pillow is an optional
        dependency that may legitimately be absent at type-check time).

    Raises:
        ImportError: When the optional ``pillow`` dependency is not installed;
            the message tells the user exactly how to install it.
    """
    try:
        from PIL import Image
    except ImportError as exc:
        raise ImportError(
            "Steganography requires the optional 'pillow' package, which is "
            f"not installed. Install it with: {_STEGO_INSTALL_HINT}"
        ) from exc
    return Image


class SteganographyUnit:
    """Hides/extracts byte payloads in image pixels via LSB steganography."""

    def __init__(self) -> None:
        """Initialize the steganography unit."""
        pass

    _END_DELIMITER = b"#####END#####"
    # Pillow formats whose default save path round-trips RGB pixels exactly.
    # LSB payloads survive embedding only if every pixel byte comes back
    # unchanged, so output suffixes outside this proven-lossless list are
    # rejected up front (fail-closed). A lossy *blocklist* (the pre-2026-12-31
    # approach, .jpg/.jpeg only) let silently-corrupting encoders through:
    # GIF's palette quantization destroys LSB bits once the embedded image
    # holds more than 256 distinct colors, and WebP's default save uses a
    # lossy quality setting. Unknown suffixes are rejected too, so the old
    # Pillow "unknown file extension" error is replaced by this documented
    # ValueError.
    _LOSSLESS_SUFFIXES = (".png", ".bmp", ".tiff", ".tif", ".tga", ".ppm")

    def _bytes_to_binary(self, data: bytes) -> str:
        """Converts bytes to a binary string."""
        return "".join(format(byte, "08b") for byte in data)

    def _binary_to_bytes(self, binary_string: str) -> bytes:
        """Converts a binary string to bytes."""
        byte_array = bytearray()
        for i in range(0, len(binary_string), 8):
            byte_array.append(int(binary_string[i:i+8], 2))
        return bytes(byte_array)

    def embed_data(self, image_path: str, data: bytes, output_path: str) -> None:
        """Embeds data into an image using LSB (Least Significant Bit) method.

        Args:
            image_path: Path of the source image to embed into.
            data: Payload bytes. Must not contain the reserved end-of-payload
                delimiter (``b"#####END#####"``, exposed as
                ``SteganographyUnit._END_DELIMITER``).
            output_path: Path of the stego image to write. Must be a
                proven-lossless format (one of the suffixes in
                ``SteganographyUnit._LOSSLESS_SUFFIXES``: ``.png``, ``.bmp``,
                ``.tiff``/``.tif``, ``.tga``, ``.ppm``); everything else is
                rejected up front.

        Raises:
            ImportError: When the optional ``pillow`` dependency is missing
                (install it with the ``stego`` extra).
            ValueError: When the payload exceeds the image's LSB capacity,
                when the payload contains the reserved end-of-payload
                delimiter (extraction would silently truncate at it), or when
                ``output_path`` is not a proven-lossless suffix: lossy
                encoders (JPEG; WebP's default quality setting; GIF palette
                quantization at >256 distinct colors) destroy LSB bits and
                would corrupt the payload while embedding reports success.
        """
        output_lower = output_path.lower()
        if not output_lower.endswith(self._LOSSLESS_SUFFIXES):
            raise ValueError(
                "Output format must be a proven-lossless image format: LSB "
                "payloads do not survive lossy encoders (JPEG; WebP's default "
                "quality setting; GIF palette quantization above 256 distinct "
                "colors). Supported suffixes: "
                + ", ".join(self._LOSSLESS_SUFFIXES)
                + f" — got {output_path!r}"
            )
        if self._END_DELIMITER in data:
            raise ValueError(
                "Payload contains the reserved end-of-payload delimiter; "
                "extraction would silently truncate at it — remove it or "
                "compress/encrypt the payload first"
            )

        image_module = _load_image_module()
        img = image_module.open(image_path).convert("RGB")
        width, height = img.size
        pixels: Any = img.load()  # Pillow's RGB PixelAccess; stubs widen to None

        # Add a delimiter to mark the end of the data
        data_to_embed = data + self._END_DELIMITER
        binary_data = self._bytes_to_binary(data_to_embed)
        data_len = len(binary_data)

        if data_len > width * height * 3: # Each pixel has 3 color channels (R, G, B)
            raise ValueError("Data is too large to embed in the image.")

        data_index = 0
        for y in range(height):
            for x in range(width):
                r, g, b = pixels[x, y]

                if data_index < data_len:
                    r = (r & 0xFE) | int(binary_data[data_index])
                    data_index += 1
                if data_index < data_len:
                    g = (g & 0xFE) | int(binary_data[data_index])
                    data_index += 1
                if data_index < data_len:
                    b = (b & 0xFE) | int(binary_data[data_index])
                    data_index += 1

                pixels[x, y] = (r, g, b)

                if data_index >= data_len:
                    break
            if data_index >= data_len:
                break

        img.save(output_path)

    def extract_data(self, image_path: str) -> bytes:
        """Extracts embedded data from an image.

        Raises:
            ImportError: When the optional ``pillow`` dependency is missing
                (install it with the ``stego`` extra).
            ValueError: When no payload (or no end delimiter) is embedded.
        """
        image_module = _load_image_module()
        img = image_module.open(image_path).convert("RGB")
        width, height = img.size
        pixels: Any = img.load()  # Pillow's RGB PixelAccess; stubs widen to None

        extracted_binary_data = []
        for y in range(height):
            for x in range(width):
                r, g, b = pixels[x, y]
                extracted_binary_data.append(str(r & 1))
                extracted_binary_data.append(str(g & 1))
                extracted_binary_data.append(str(b & 1))
        binary_string = "".join(extracted_binary_data)
        extracted_bytes = self._binary_to_bytes(binary_string)

        # Find the delimiter
        delimiter = self._END_DELIMITER
        try:
            end_index = extracted_bytes.index(delimiter)
            return extracted_bytes[:end_index]
        except ValueError:
            raise ValueError("No embedded data or delimiter not found.")
