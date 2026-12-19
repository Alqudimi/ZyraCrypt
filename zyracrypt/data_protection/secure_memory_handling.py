"""Best-effort memory hygiene: zeroize sensitive byte buffers after use."""


class SecureMemoryHandling:
    """Zeroizes bytearrays so secrets do not linger in memory."""
    def __init__(self) -> None:
        """Initialize the memory handling helper."""
        pass

    def zeroize_data(self, data: bytearray) -> None:
        """Zeroizes a bytearray in memory to prevent sensitive data leakage."""
        for i in range(len(data)):
            data[i] = 0

    # Note: True secure memory handling (e.g., preventing swap, ensuring immediate
    # zeroization on deallocation)
    # is typically a low-level operating system or hardware feature and cannot be
    # fully guaranteed in pure Python.
    # This method provides a best-effort approach for mutable byte arrays.


