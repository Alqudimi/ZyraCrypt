"""ZyraCrypt command-line interface (CLI).

=======================================

Installed automatically with the package as the ``zyracrypt`` command.

Examples::

    zyracrypt encrypt secret.pdf -p "my password"      # -> secret.pdf.zc
    zyracrypt decrypt secret.pdf.zc -p "my password"   # -> secret.pdf

    zyracrypt encrypt-text "hello" -p pw                # prints base64 blob
    zyracrypt decrypt-text "<blob>" -p pw               # prints plaintext

    zyracrypt keygen                                    # 32-byte hex key
    zyracrypt generate-password --length 32             # random password
    zyracrypt hash file.bin                             # SHA-256 digest
    zyracrypt info                                      # version + features

If ``-p/--password`` is omitted the CLI prompts for it interactively
(input is hidden). Exit codes: 0 success, 1 operational error,
2 usage error.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import secrets
import sys

import zyracrypt
from zyracrypt.simple import CorruptedDataError, SimpleCrypt, WrongPasswordError

__all__ = ["main"]

_HASH_ALGOS = ("sha256", "sha512", "sha384", "sha1", "md5", "blake2b", "blake2s")


def _prompt_password() -> str:
    password = getpass.getpass("Password: ")
    if not password:
        raise SystemExit("Error: empty password.")
    return password


def _get_password(args: argparse.Namespace) -> str:
    password = getattr(args, "password", None)
    if password:
        return password
    return _prompt_password()


def _cmd_encrypt(args: argparse.Namespace) -> int:
    crypt = SimpleCrypt(_get_password(args))
    out = crypt.encrypt_file(args.file, output=args.out)
    print(f"Encrypted -> {out}")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    crypt = SimpleCrypt(_get_password(args))
    out = crypt.decrypt_file(args.file, output=args.out)
    print(f"Decrypted -> {out}")
    return 0


def _cmd_encrypt_text(args: argparse.Namespace) -> int:
    crypt = SimpleCrypt(_get_password(args))
    print(crypt.encrypt_text(args.text))
    return 0


def _cmd_decrypt_text(args: argparse.Namespace) -> int:
    crypt = SimpleCrypt(_get_password(args))
    print(crypt.decrypt_text(args.text))
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    key = secrets.token_bytes(args.bytes)
    if args.base64:
        import base64

        print(base64.b64encode(key).decode("ascii"))
    else:
        print(key.hex())
    return 0


def _cmd_generate_password(args: argparse.Namespace) -> int:
    print(SimpleCrypt.generate_password(length=args.length))
    return 0


def _cmd_hash(args: argparse.Namespace) -> int:
    algo = args.algo
    if algo not in _HASH_ALGOS:
        print(
            f"Error: unsupported hash algorithm '{algo}'. "
            f"Choose one of: {', '.join(_HASH_ALGOS)}",
            file=sys.stderr,
        )
        return 2
    try:
        with open(args.file, "rb") as f:
            digest = hashlib.new(algo)
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
    except FileNotFoundError:
        print(f"Error: no such file '{args.file}'", file=sys.stderr)
        return 1
    print(f"{digest.hexdigest()}  {args.file}")
    return 0


def _cmd_info(_: argparse.Namespace) -> int:
    import cryptography

    print(f"ZyraCrypt v{zyracrypt.__version__}")
    print(f"  Python         : {sys.version.split()[0]}")
    print(f"  cryptography   : {cryptography.__version__}")
    print("  Encryption     : AES-256-GCM, ChaCha20-Poly1305, RSA, ECDSA, ECDH")
    print("  KDFs           : scrypt, Argon2id, PBKDF2")
    print("  PQC (optional) : Kyber KEM, Dilithium signatures")
    print("  Extras         : threshold signatures, MPC, steganography,")
    print("                    blockchain crypto, secure enclaves, CLI")
    print(f"  Home           : {zyracrypt.__url__}")
    return 0


def _cmd_version(_: argparse.Namespace) -> int:
    print(zyracrypt.__version__)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zyracrypt",
        description="ZyraCrypt - enterprise-grade cryptography made simple.",
        epilog="Run 'zyracrypt <command> --help' for details on a command.",
    )
    parser.add_argument("--version", action="version", version=f"zyracrypt {zyracrypt.__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_password(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "-p",
            "--password",
            default=None,
            help="password (if omitted you will be prompted safely)",
        )

    p = sub.add_parser("encrypt", help="encrypt a file (adds .zc)")
    p.add_argument("file", help="file to encrypt")
    p.add_argument("--out", "-o", default=None, help="output path")
    add_password(p)
    p.set_defaults(func=_cmd_encrypt)

    p = sub.add_parser("decrypt", help="decrypt a .zc file")
    p.add_argument("file", help="encrypted file")
    p.add_argument("--out", "-o", default=None, help="output path")
    add_password(p)
    p.set_defaults(func=_cmd_decrypt)

    p = sub.add_parser("encrypt-text", help="encrypt text to base64")
    p.add_argument("text", help="the text to encrypt")
    add_password(p)
    p.set_defaults(func=_cmd_encrypt_text)

    p = sub.add_parser("decrypt-text", help="decrypt base64 text")
    p.add_argument("text", help="the encrypted base64 text")
    add_password(p)
    p.set_defaults(func=_cmd_decrypt_text)

    p = sub.add_parser("keygen", help="generate a random key")
    p.add_argument(
        "--bytes", "-b", type=int, default=32, help="key length in bytes (default 32 = 256 bits)"
    )
    p.add_argument("--base64", action="store_true", help="print key as base64 instead of hex")
    p.set_defaults(func=_cmd_keygen)

    p = sub.add_parser("generate-password", help="generate a strong password")
    p.add_argument("--length", "-l", type=int, default=24, help="password length (default 24)")
    p.set_defaults(func=_cmd_generate_password)

    p = sub.add_parser("hash", help="compute a file hash")
    p.add_argument("file", help="file to hash")
    p.add_argument(
        "--algo",
        "-a",
        default="sha256",
        choices=list(_HASH_ALGOS),
        help="hash algorithm (default sha256)",
    )
    p.set_defaults(func=_cmd_hash)

    p = sub.add_parser("info", help="show version and features")
    p.set_defaults(func=_cmd_info)

    p = sub.add_parser("version", help="print the version number")
    p.set_defaults(func=_cmd_version)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 1
    except (WrongPasswordError, CorruptedDataError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
