#!/usr/bin/env python3
"""Key management tour: generate keys, derive from passwords, store securely.

Run:  python examples/key_management_demo.py
"""
import tempfile
from pathlib import Path

from zyracrypt import KeyGenerator, SecureKeyStore
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

# 1. Random symmetric keys
gen = KeyGenerator()
key = gen.generate_symmetric_key(bit_strength=256)
print("random key (hex):", key.hex())

# 2. Derive keys from a password (three KDFs)
salt = b"16-byte-salt!!"  # demo; in production use os.urandom(16)
pbkdf2 = gen.derive_key_pbkdf2(b"password", salt)
argon2 = gen.derive_key_argon2(b"password", salt)
scrypt = gen.derive_key_scrypt(b"password", salt)
print("derived lengths:", len(pbkdf2), len(argon2), len(scrypt))

# 3. Encrypt/decrypt with the derived key (AES-256-GCM)
fw = EncryptionFramework()
algo, iv, ct, tag = fw.encrypt(b"data protected by a password-derived key",
                               key, "AES-GCM")
assert fw.decrypt(algo, key, iv, ct, tag) == b"data protected by a password-derived key"
print("AES-GCM round-trip ✔")

# 4. Secure storage of keys (JSON file, encrypted key material inside)
with tempfile.TemporaryDirectory() as td:
    store = SecureKeyStore(str(Path(td) / "keystore.json"))
    store.store_key("my-key", key)
    loaded = store.get_key("my-key")
    assert loaded == key
    print("secure key store round-trip ✔")

print("\nDone — see docs/03-key-management.md for the full guide.")
