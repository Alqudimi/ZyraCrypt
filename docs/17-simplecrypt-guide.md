# 17. SimpleCrypt Guide — the easiest encryption in Python

> 🌐 Arabic translation: [17-simplecrypt-guide-ar.md](17-simplecrypt-guide-ar.md) — this
> English file remains the source of truth.

`SimpleCrypt` is ZyraCrypt's answer to one question:

> "I have data and I have a password. Encrypt it. I don't want to learn
> crypto, and I don't want to get burned."

One class, one password, and strong authenticated encryption
(AES-256-GCM + scrypt key derivation) with safe defaults baked in.

---

## Table of contents

1. [When to use SimpleCrypt](#when-to-use-simplecrypt)
2. [Text encryption](#text-encryption)
3. [Bytes encryption](#bytes-encryption)
4. [File encryption](#file-encryption)
5. [Streaming large files](#streaming-large-files)
6. [Generating strong passwords and keys](#generating-strong-passwords-and-keys)
7. [The .zc container format](#the-zc-container-format)
8. [Error handling](#error-handling)
9. [Security model — what is and isn't protected](#security-model)
10. [Performance notes](#performance-notes)
11. [SimpleCrypt vs EncryptionFramework](#simplecrypt-vs-encryptionframework)
12. [Complete examples](#complete-examples)

---

## When to use SimpleCrypt

✅ Backups, personal archives, `.env`-style secrets, notes, images — any data
where **one password** is a reasonable trust model.

❌ Not designed for: multi-recipient messaging (use group E2E), key-based
server workflows (use `EncryptionFramework`), or hardware-backed root keys
(KMS / envelope encryption modules).

## Text encryption

```python
from zyracrypt import SimpleCrypt

crypt = SimpleCrypt("a long unique passphrase")

blob = crypt.encrypt_text("Eyes only 👀")       # -> base64 str
secret = crypt.decrypt_text(blob)                # -> "Eyes only 👀"
```

The output is *armor*: ordinary base64 text you can store in JSON, YAML, a
database cell, or send in a message. Unicode is fully supported.

## Bytes encryption

```python
blob = crypt.encrypt_bytes(b"\x89PNG...")        # binary container (bytes)
data = crypt.decrypt_bytes(blob)                 # original bytes back
```

Use this for binary data you will keep binary (images, zips, pickles).

## File encryption

```python
crypt.encrypt_file("photo.jpg")       # -> photo.jpg.zc   (original kept)
crypt.decrypt_file("photo.jpg.zc")    # -> photo.jpg
crypt.encrypt_file("a.bin", output="custom-name.zc")   # explicit output
```

Rules of the file API:

- Encryption never deletes or modifies the original file.
- Decryption default output: strip `.zc`; otherwise append `.decrypted`.
- Missing files raise `FileNotFoundError`; nothing is half-written.

## Streaming large files

For files too big to keep in memory, `encrypt_stream`/`decrypt_stream`
encrypt in constant memory (ZCS v1 format: 1 MiB authenticated chunks
by default, a fresh scrypt key per stream derived from the same
password):

```python
with open("backup.tar", "rb") as src, open("backup.tar.zcs", "wb") as dst:
    meta = crypt.encrypt_stream(src, dst)   # metadata: algorithm, kdf, chunks, plaintext_bytes

with open("backup.tar.zcs", "rb") as src, open("backup.tar.out", "wb") as dst:
    crypt.decrypt_stream(src, dst)
```

Notes:

- Tunable options: `algorithm="chacha20-poly1305"` and `chunk_size`
  (1 byte to 64 MiB).
- Every chunk is authenticated before its plaintext is written —
  tampering, reordering and truncation fail with the usual
  `WrongPasswordError` / `CorruptedDataError`. A wrong password fails
  on the first chunk, so nothing is written; on a mid-stream failure
  the chunks verified before it may already be in the writer — discard
  whatever the writer received when the call raises (e.g. decrypt to a
  temporary file and rename it into place only on success).
- Works with any binary reader/writer (sockets, pipes, `BytesIO`),
  seekable or not.
- The streaming path always uses the streaming module's own scrypt
  parameters (n=2**14, r=8, p=1); the instance's
  `scrypt_n`/`scrypt_r`/`scrypt_p` options apply to the ZC1 container
  API only.
- For small files prefer `encrypt_file`/`decrypt_file` (single-shot
  `.zc` containers).

## Generating strong passwords and keys

```python
pw = SimpleCrypt.generate_password(length=24)     # URL-safe random string
key = SimpleCrypt.generate_key()                   # 32 random bytes (hex it yourself)
```

## The `.zc` container format

Every encrypted value is a self-describing binary blob:

```
offset  size  field
0       3     magic "ZC1"
3       1     format version (1)
4       16    scrypt salt (random, per message)
20      12     AES-GCM nonce (random, per message)
32      ...    AES-256-GCM ciphertext (auth tag appended)
```

Because salt and nonce are per-message, encrypting the same text twice yields
different outputs, and key/IV reuse is structurally impossible.

## Error handling

```python
from zyracrypt import SimpleCrypt, WrongPasswordError, CorruptedDataError

crypt = SimpleCrypt("pw")
blob = crypt.encrypt_bytes(b"x")

try:
    other = SimpleCrypt("not-the-password")
    other.decrypt_bytes(blob)
except WrongPasswordError:
    ...  # wrong password OR the data was tampered with

try:
    crypt.decrypt_bytes(b"not-a-container")
except CorruptedDataError:
    ...  # bad magic / too short / unsupported version / bad base64
```

A wrong password and a tampered container raise the *same* error class —
deliberately: the error message must not leak which part failed.

## Security model

**Protected:** confidentiality and integrity of data at rest, against
attackers without the password. Brute-force resistance via scrypt
(memory-hard, ~16 MiB per guess by default).

**Not protected against:** an attacker who controls the machine *while you
are decrypting* (keyloggers, memory scrapers); a forgotten password (no
recovery exists — by design); weak passwords (a warning is emitted under 8
characters; use `generate_password`).

**KDF parameters:** scrypt with `N=2**14, r=8, p=1` (tunable via constructor
keyword arguments `scrypt_n`, `scrypt_r`, `scrypt_p`).

## Performance notes

- Key derivation dominates: expect ~50–150 ms per encrypt/decrypt on a
  typical laptop (that is the scrypt cost working as intended).
- For bulk work, reuse ONE `SimpleCrypt` instance — derivation is per-message
  by design, but instance construction is cheap.
- 1 MiB payload round-trip: well under a second (see `tests/test_simple.py`).

## SimpleCrypt vs EncryptionFramework

| | `SimpleCrypt` | `EncryptionFramework` |
|---|---|---|
| Secret material | password | raw key bytes |
| Algorithm choice | fixed safe default | AES-GCM / ChaCha20 / auto / hybrid PQC |
| Associated data | no | yes |
| Format | portable `.zc` container | raw algorithm outputs |
| Audience | everyone | developers |

## Complete examples

**Storing a secret in a config file:**

```python
import json
from zyracrypt import SimpleCrypt

cfg = {"db_password": SimpleCrypt("master").encrypt_text("hunter2!!")}
open("settings.json", "w").write(json.dumps(cfg))
```

**Encrypting a folder:**

```python
import os
from pathlib import Path
from zyracrypt import SimpleCrypt

# Read the password from your secret store (an env var is shown here as an example)
crypt = SimpleCrypt(os.environ["ZYRA_PRIVATE_PW"])
Path("./private").mkdir(exist_ok=True)
for f in Path("./private").iterdir():
    if f.is_file():
        crypt.encrypt_file(f)
```

**A tiny "password journal":**

```python
from zyracrypt import SimpleCrypt
crypt = SimpleCrypt(input("Journal password: "))
entry = crypt.encrypt_text(input("Dear diary... "))
with open("journal.txt", "a") as fh:
    fh.write(entry + "\n")
```

---

Next: back to the [documentation index](00-index.md).
