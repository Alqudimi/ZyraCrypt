#!/usr/bin/env python3
"""Encrypt and decrypt any file with one password (SimpleCrypt file API).

Run:  python examples/file_encryption.py <file-to-encrypt>
"""
import sys
from pathlib import Path

from zyracrypt import SimpleCrypt


def main() -> None:
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    src = Path(sys.argv[1])
    if not src.is_file():
        sys.exit(f"error: no such file: {src}")

    crypt = SimpleCrypt("correct-horse-battery-staple")

    encrypted = crypt.encrypt_file(src)        # -> <src>.zc
    print(f"encrypted -> {encrypted}")

    restored = crypt.decrypt_file(encrypted)  # -> back to <src>
    print(f"decrypted -> {restored}")

    assert restored.read_bytes() == src.read_bytes()
    print("round-trip verified ✔")


if __name__ == "__main__":
    main()
