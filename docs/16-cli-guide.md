# 16. CLI Guide — the `zyracrypt` command

> 🌐 Arabic translation: [16-cli-guide-ar.md](16-cli-guide-ar.md) — this
> English file remains the source of truth.

The `zyracrypt` command-line interface ships with the package — nothing extra
to install. It lets you encrypt, decrypt, generate keys and passwords, hash
files, and inspect your installation without writing any Python.

**Prerequisite:** `pip install zyracrypt` (Python 3.10+). Verify with:

```console
$ zyracrypt --version
zyracrypt 2.2.0
```

---

## Table of contents

1. [Global conventions](#global-conventions)
2. [encrypt — encrypt a file](#encrypt--encrypt-a-file)
3. [decrypt — decrypt a file](#decrypt--decrypt-a-file)
4. [encrypt-text / decrypt-text](#encrypt-text--decrypt-text)
5. [keygen — generate a key](#keygen--generate-a-key)
6. [generate-password](#generate-password)
7. [hash — file digests](#hash--file-digests)
8. [info — capabilities](#info--capabilities)
9. [Exit codes](#exit-codes)
10. [Scripting recipes](#scripting-recipes)
11. [Troubleshooting the CLI](#troubleshooting-the-cli)

---

## Global conventions

- **Passwords:** pass with `-p/--password` (quoted!) or omit it — the CLI then
  prompts with hidden input (never echo passwords into shell history).
- **File encryption output:** default `<name>.zc`; customize with `--out/-o`.
- **Text encryption output:** base64 on stdout — safe to paste into configs.
- **Nothing is deleted:** encryption leaves the original file untouched.

## encrypt — encrypt a file

```console
$ zyracrypt encrypt secret.pdf -p "my strong password"
Encrypted -> secret.pdf.zc
```

| Option | Meaning | Default |
|---|---|---|
| `file` | path to the file to encrypt | required |
| `-p, --password` | password (or prompt) | prompt |
| `-o, --out` | output path | `<file>.zc` |

The `.zc` container is AES-256-GCM ciphertext with a random scrypt salt and
nonce — see the [SimpleCrypt guide](17-simplecrypt-guide.md) for the exact
byte layout.

## decrypt — decrypt a file

```console
$ zyracrypt decrypt secret.pdf.zc -p "my strong password"
Decrypted -> secret.pdf
```

Default output: the input name minus `.zc` (or `+ .decrypted` if there is no
suffix). A wrong password fails with exit code 1 — data is never guessed.

## encrypt-text / decrypt-text

```console
$ BLOB=$(zyracrypt encrypt-text "hello" -p "pw")
$ echo "$BLOB"
WkMxAQIcK0f...base64...
$ zyracrypt decrypt-text "$BLOB" -p "pw"
hello
```

## keygen — generate a key

```console
$ zyracrypt keygen                    # 32 bytes, hex
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
$ zyracrypt keygen --bytes 16 --base64
y5C8h1l2P9q0R3s6T9w2Z5A8==
```

## generate-password

```console
$ zyracrypt generate-password --length 32
mSsjvsD_G1VqclSly6p8T7w2xZ4n6r8v
```

Characters come from a URL-safe alphabet (A–Z a–z 0–9 `-` `_`), so the
password is safe in URLs and most config files.

## hash — file digests

```console
$ zyracrypt hash data.bin                       # sha256
$ zyracrypt hash data.bin --algo sha512
$ zyracrypt hash data.bin --algo blake2b
```

Algorithms: `sha256 sha512 sha384 sha1 md5 blake2b blake2s`. Output format is
the classic `shasum` style: `digest  filename`.

## info — capabilities

```console
$ zyracrypt info
ZyraCrypt v2.2.0
  Python         : 3.12.16
  cryptography   : 51.0.0
  Encryption     : AES-256-GCM, ChaCha20-Poly1305, RSA, ECDSA, ECDH
  KDFs           : scrypt, Argon2id, PBKDF2
  PQC (optional) : Kyber KEM, Dilithium signatures
  ...
```

Use it in bug reports — it contains exactly what maintainers ask for.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | operational error (wrong password, corrupted input, missing file) |
| `2` | usage error (unknown command/option — argparse) |

## Scripting recipes

**Encrypt then shred the original (best-effort) on Linux:**

```bash
zyracrypt encrypt "$1" -p "$PW" && shred -u "$1"
```

**Encrypt a whole folder:**

```bash
for f in ./private/*; do zyracrypt encrypt "$f" -p "$PW"; done
```

**Compare files by hash from a script:**

```bash
zyracrypt hash "$1" | cut -d' ' -f1
```

**Password from an environment variable (avoid prompts in CI):**

```bash
zyracrypt encrypt db.dump -p "$ZC_PASSWORD"
```

## Troubleshooting the CLI

| Symptom | Cause → fix |
|---|---|
| `command not found: zyracrypt` | Package not installed in this interpreter → `pip install zyracrypt`, or use `python -m zyracrypt.cli` |
| `WrongPasswordError` message | Wrong password, or file was modified after encryption |
| `CorruptedDataError: not a ZC1 container` | Input is not ZyraCrypt output (or was transferred as text and mangled — always move `.zc` files in binary mode) |
| `Error: no such file` | Path typo — check with `ls` |

More in [12-troubleshooting.md](12-troubleshooting.md).

---

Next: [17-simplecrypt-guide.md](17-simplecrypt-guide.md) — the easy Python
API behind the CLI.
