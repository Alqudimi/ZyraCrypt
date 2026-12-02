#!/usr/bin/env python3
"""Quickstart: SimpleCrypt in 20 lines — the easiest encryption in Python.

Run:  python examples/quickstart.py
"""
from zyracrypt import SimpleCrypt

# 1. One password (use SimpleCrypt.generate_password() if you don't have one)
crypt = SimpleCrypt("correct-horse-battery-staple")

# 2. Encrypt text -> base64 armor (store it anywhere)
blob = crypt.encrypt_text("ZyraCrypt makes encryption easy 🚀")
print("Encrypted:", blob[:60], "...")

# 3. Decrypt it back
print("Decrypted:", crypt.decrypt_text(blob))

# 4. Encrypt bytes
data = crypt.encrypt_bytes(b"\x00\x01\x02\xff")
assert crypt.decrypt_bytes(data) == b"\x00\x01\x02\xff"

# 5. Wrong password -> clear exception, never garbage
from zyracrypt.simple import WrongPasswordError

try:
    SimpleCrypt("not-the-password").decrypt_text(blob)
except WrongPasswordError:
    print("Wrong password detected correctly.")

# 6. Generate a strong password and a raw key
print("Random password:", SimpleCrypt.generate_password())
print("Random key (hex):", SimpleCrypt.generate_key().hex())

print("\nDone — see docs/17-simplecrypt-guide.md to go further.")
