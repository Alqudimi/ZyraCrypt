r"""ZyraCrypt command-line interface (CLI).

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
    zyracrypt benchmark                                 # AES vs ChaCha throughput
    zyracrypt info                                      # version + features
    zyracrypt doctor                                    # environment diagnostics
    zyracrypt doctor --json                             # machine-readable report

If ``-p/--password`` is omitted the CLI prompts for it interactively
(input is hidden). ``--password-stdin`` reads the password from the
first line of standard input instead — the safe choice for scripts,
pipes and CI where there is no terminal to prompt on and ``-p`` would
leak the password through shell history and the process list. The two
options are mutually exclusive; trailing CR/LF is stripped. Exit codes:
0 success, 1 operational error, 2 usage error. ``doctor`` exits 0 when
every core check passed and 1 when the environment is broken (see
``zyracrypt.doctor``).

The module is also runnable directly (``python -m zyracrypt.cli``), so the
text round trip can be demonstrated — and regression-checked by the test
suite — with a real subprocess:

    >>> import os, subprocess, sys
    >>> import zyracrypt
    >>> repo_root = os.path.dirname(os.path.dirname(os.path.abspath(zyracrypt.__file__)))
    >>> paths = [repo_root, os.environ.get("PYTHONPATH", "")]
    >>> env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, paths)))
    >>> cli = [sys.executable, "-m", "zyracrypt.cli"]
    >>> enc = subprocess.run(
    ...     cli + ["encrypt-text", "hello", "-p", "cli-doctest-password"],
    ...     capture_output=True, text=True, env=env,
    ... )
    >>> enc.returncode
    0
    >>> dec = subprocess.run(
    ...     cli + ["decrypt-text", enc.stdout.strip(), "-p", "cli-doctest-password"],
    ...     capture_output=True, text=True, env=env,
    ... )
    >>> dec.returncode, dec.stdout
    (0, 'hello\n')
    >>> bad = subprocess.run(
    ...     cli + ["decrypt-text", enc.stdout.strip(), "-p", "a-wrong-password"],
    ...     capture_output=True, text=True, env=env,
    ... )
    >>> bad.returncode
    1

Passwords can also be piped in on stdin, which keeps them out of the
shell history and the process list:

    >>> pipe_enc = subprocess.run(
    ...     cli + ["encrypt-text", "piped message", "--password-stdin"],
    ...     input="cli-doctest-password\n", capture_output=True, text=True, env=env,
    ... )
    >>> pipe_enc.returncode
    0
    >>> pipe_dec = subprocess.run(
    ...     cli + ["decrypt-text", pipe_enc.stdout.strip(), "--password-stdin"],
    ...     input="cli-doctest-password\n", capture_output=True, text=True, env=env,
    ... )
    >>> pipe_dec.returncode, pipe_dec.stdout
    (0, 'piped message\n')

Combining ``-p`` with ``--password-stdin`` is a usage error (exit 2):

    >>> both = subprocess.run(
    ...     cli + ["encrypt-text", "x", "-p", "pw", "--password-stdin"],
    ...     input="pw\n", capture_output=True, text=True, env=env,
    ... )
    >>> both.returncode
    2
    >>> "mutually exclusive" in both.stderr
    True

An empty stdin is a usage error too:

    >>> empty = subprocess.run(
    ...     cli + ["encrypt-text", "x", "--password-stdin"],
    ...     input="", capture_output=True, text=True, env=env,
    ... )
    >>> empty.returncode
    2

The ``doctor`` subcommand runs the environment diagnostics and exits 0 on a
healthy installation; its ``--json`` variant is machine-readable:

    >>> doc = subprocess.run(cli + ["doctor"], capture_output=True, text=True, env=env)
    >>> doc.returncode
    0
    >>> "ZyraCrypt doctor" in doc.stdout
    True
    >>> doc_json = subprocess.run(
    ...     cli + ["doctor", "--json"], capture_output=True, text=True, env=env
    ... )
    >>> doc_json.returncode
    0
    >>> import json as _json
    >>> _json.loads(doc_json.stdout)["status"]
    'ok'
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import secrets
import sys
import time
from typing import Any, NoReturn

import zyracrypt
from zyracrypt.doctor import collect_diagnostics, format_diagnostics
from zyracrypt.simple import CorruptedDataError, SimpleCrypt, WrongPasswordError

__all__ = ["main"]

_HASH_ALGOS = ("sha256", "sha512", "sha384", "sha1", "md5", "blake2b", "blake2s")

_BENCHMARK_MAX_SIZE = 1 << 30  # keep buffers at or below 1 GiB
_BENCHMARK_MAX_ITERATIONS = 1_000_000


def _prompt_password() -> str:
    password = getpass.getpass("Password: ")
    if not password:
        raise SystemExit("Error: empty password.")
    return password


def _fail_usage(message: str) -> NoReturn:
    """Print a usage error and exit with the usage-error code 2."""
    print(f"Error: {message}", file=sys.stderr)
    raise SystemExit(2)


def _read_password_from_stdin() -> str:
    r"""Read the password from the first line of standard input.

    Only the first line is consumed; any remaining input is ignored.
    The trailing newline (``\n`` or ``\r\n``) is stripped so
    ``printf 'pw\n' | zyracrypt ...`` behaves like ``-p pw``.

    Raises:
        SystemExit: With the usage-error code when stdin is closed or
            the first line is empty.
    """
    line = sys.stdin.readline()
    if not line:
        _fail_usage("--password-stdin received no input on stdin.")
    password = line.rstrip("\r\n")
    if not password:
        _fail_usage("--password-stdin received an empty password.")
    return password


def _get_password(args: argparse.Namespace) -> str:
    """Resolve the password for password-taking subcommands.

    ``--password-stdin`` wins over the interactive prompt, but the
    explicit ``-p/--password`` value and ``--password-stdin`` are
    mutually exclusive so it is always unambiguous where the password
    came from.
    """
    password: str | None = getattr(args, "password", None)
    use_stdin = bool(getattr(args, "password_stdin", False))
    if password and use_stdin:
        _fail_usage("-p/--password and --password-stdin are mutually exclusive.")
    if use_stdin:
        return _read_password_from_stdin()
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


def run_cipher_benchmark(size: int, iterations: int) -> dict[str, Any]:
    """Benchmark authenticated symmetric ciphers on this machine.

    Encrypts and decrypts a random ``size``-byte buffer ``iterations``
    times with AES-256-GCM and ChaCha20-Poly1305. Every operation uses a
    fresh nonce generated inside the cipher, and a full round trip is
    verified before timing starts.

    Args:
        size: Buffer size in bytes (must be >= 1).
        iterations: Encrypt/decrypt iterations per algorithm and
            direction (must be >= 1).

    Returns:
        Dict with ``buffer_bytes``, ``iterations`` and a ``results``
        mapping per algorithm with ``encrypt_ms``, ``decrypt_ms``,
        ``encrypt_mib_s`` and ``decrypt_mib_s`` numbers.

    Raises:
        ValueError: If ``size`` or ``iterations`` is smaller than 1, or
            if a cipher round trip returns wrong plaintext.
    """
    if size < 1:
        raise ValueError("size must be >= 1 byte")
    if iterations < 1:
        raise ValueError("iterations must be >= 1")

    from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

    cipher = SymmetricEncryption()
    key = secrets.token_bytes(32)  # 256-bit key for both algorithms
    data = secrets.token_bytes(size)
    results: dict[str, Any] = {}
    ciphers = (
        ("AES-256-GCM", cipher.encrypt_aes_gcm, cipher.decrypt_aes_gcm),
        ("ChaCha20-Poly1305", cipher.encrypt_chacha20_poly1305, cipher.decrypt_chacha20_poly1305),
    )
    for name, encrypt, decrypt in ciphers:
        sealed = encrypt(key, data)  # fresh nonce/IV generated per call
        if decrypt(key, *sealed) != data:
            raise ValueError(f"{name} round trip returned wrong plaintext")
        encrypt_seconds = 0.0
        decrypt_seconds = 0.0
        for _ in range(iterations):
            start = time.perf_counter()
            sealed = encrypt(key, data)
            encrypt_seconds += time.perf_counter() - start
            start = time.perf_counter()
            decrypt(key, *sealed)
            decrypt_seconds += time.perf_counter() - start
        mib_processed = size * iterations / (1 << 20)
        results[name] = {
            "encrypt_ms": encrypt_seconds / iterations * 1000,
            "decrypt_ms": decrypt_seconds / iterations * 1000,
            "encrypt_mib_s": mib_processed / encrypt_seconds,
            "decrypt_mib_s": mib_processed / decrypt_seconds,
        }
    return {"buffer_bytes": size, "iterations": iterations, "results": results}


def _cmd_benchmark(args: argparse.Namespace) -> int:
    if args.size < 1:
        print("Error: --size must be >= 1 byte.", file=sys.stderr)
        return 2
    if args.size > _BENCHMARK_MAX_SIZE:
        print("Error: keep --size at or below 1 GiB (1073741824 bytes).", file=sys.stderr)
        return 2
    if args.iterations < 1:
        print("Error: --iterations must be >= 1.", file=sys.stderr)
        return 2
    if args.iterations > _BENCHMARK_MAX_ITERATIONS:
        print("Error: keep --iterations at or below 1000000.", file=sys.stderr)
        return 2
    report = run_cipher_benchmark(size=args.size, iterations=args.iterations)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(
        f"ZyraCrypt benchmark — {args.size}-byte buffer, "
        f"{args.iterations} iterations, fresh nonce per operation"
    )
    header = (
        f"{'algorithm':<20} {'enc ms/op':>12} {'dec ms/op':>12} "
        f"{'enc MiB/s':>12} {'dec MiB/s':>12}"
    )
    print(header)
    print("-" * len(header))
    for name, metrics in report["results"].items():
        print(
            f"{name:<20} {metrics['encrypt_ms']:>12.3f} {metrics['decrypt_ms']:>12.3f} "
            f"{metrics['encrypt_mib_s']:>12.1f} {metrics['decrypt_mib_s']:>12.1f}"
        )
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


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = collect_diagnostics()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_diagnostics(report))
    return 0 if report["status"] == "ok" else 1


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
        p.add_argument(
            "--password-stdin",
            action="store_true",
            help=(
                "read the password from the first stdin line; keeps it out "
                "of shell history and the process list (cannot be combined with -p)"
            ),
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

    p = sub.add_parser(
        "benchmark",
        help="benchmark AES-256-GCM vs ChaCha20-Poly1305 throughput",
    )
    p.add_argument(
        "--size",
        type=int,
        default=65536,
        help="buffer size in bytes per operation (default 65536, max 1 GiB)",
    )
    p.add_argument(
        "--iterations",
        type=int,
        default=200,
        help="encrypt/decrypt iterations per algorithm (default 200, max 1000000)",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON instead of the table",
    )
    p.set_defaults(func=_cmd_benchmark)

    p = sub.add_parser(
        "doctor",
        help="diagnose this installation (versions, backend, self-tests)",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON instead of the human-readable report",
    )
    p.set_defaults(func=_cmd_doctor)

    p = sub.add_parser("info", help="show version and features")
    p.set_defaults(func=_cmd_info)

    p = sub.add_parser("version", help="print the version number")
    p.set_defaults(func=_cmd_version)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``zyracrypt`` command.

    Args:
        argv: Argument vector; defaults to ``sys.argv[1:]``.

    Returns:
        The exit code of the executed subcommand handler (0 on success,
        1 on operational errors such as wrong password or missing file).
        Invalid usage exits with code 2 via argparse.
    """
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
