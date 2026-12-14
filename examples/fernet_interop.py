#!/usr/bin/env python3
"""Fernet interop: exchange standard Fernet tokens with ZyraCrypt.

Run:  python examples/fernet_interop.py
"""
from cryptography.fernet import Fernet, InvalidToken

from zyracrypt import FernetEnvelope

# 1. The classic way — a random Fernet key (the string Fernet itself expects)
key = FernetEnvelope.generate_key()
env = FernetEnvelope(key)
token = env.encrypt(b"message for any Fernet-speaking system")
print("Token:", token[:60], "...")

# 2. The SAME token is decrypted by ZyraCrypt AND by the raw Fernet engine
assert env.decrypt(token) == b"message for any Fernet-speaking system"
assert Fernet(key).decrypt(token) == b"message for any Fernet-speaking system"
print("Round trip OK — verified by both ZyraCrypt and raw Fernet")

# 3. Reverse direction: a token minted by raw Fernet, opened by ZyraCrypt
raw_token = Fernet(key).encrypt(b"b->a")
assert env.decrypt(raw_token) == b"b->a"
print("Interop both directions OK")

# 4. Password-derived Fernet keys (scrypt): keep the salt, re-derive later
key, salt = FernetEnvelope.key_from_password("correct horse battery staple")
again, _ = FernetEnvelope.key_from_password("correct horse battery staple", salt=salt)
assert again == key
print("Password-derived key re-derived correctly (salt stored, not secret)")

# 5. Wrong key, tampering, and expired TTL all raise InvalidToken — exactly
#    like cryptography.fernet, so existing error handling keeps working.
try:
    FernetEnvelope(FernetEnvelope.generate_key()).decrypt(token)
except InvalidToken:
    print("Wrong key detected correctly (InvalidToken)")

print("\nDone — see docs/07-api-reference.md (FernetEnvelope) to go further.")
