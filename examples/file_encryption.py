#!/usr/bin/env python3
"""Encrypt and decrypt any file with one password (SimpleCrypt file API).

Run:  python examples/file_encryption.py [file-to-encrypt]

With no argument the script creates a sample file for you, so it can be
run standalone as a demo.
"""

import sys
import tempfile
from pathlib import Path

from zyracrypt import SimpleCrypt


def main() -> None:
    if len(sys.argv) > 2:
        print(__doc__)
        sys.exit(2)

    demo_dir = None
    if len(sys.argv) == 2:
        src = Path(sys.argv[1])
        if not src.is_file():
            sys.exit(f"error: no such file: {src}")
    else:
        # Self-demo mode: create a sample file so the example runs standalone.
        demo_dir = tempfile.TemporaryDirectory()
        src = Path(demo_dir.name) / "sample.txt"
        src.write_text("ZyraCrypt file-encryption demo payload\n" + "x" * 200)
        print(f"no file given - created sample file: {src}")

    try:
        crypt = SimpleCrypt("correct-horse-battery-staple")

        encrypted = crypt.encrypt_file(src)  # -> <src>.zc
        print(f"encrypted -> {encrypted}")

        restored = crypt.decrypt_file(encrypted)  # -> back to <src>
        print(f"decrypted -> {restored}")

        assert restored.read_bytes() == src.read_bytes()
        print("round-trip verified")
    finally:
        if demo_dir is not None:
            demo_dir.cleanup()


if __name__ == "__main__":
    main()
