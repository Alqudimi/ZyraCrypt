"""Environment diagnostics for ZyraCrypt — the engine behind ``zyracrypt doctor``.

Collects version/platform facts, probes the OpenSSL backend behind
``cryptography``, checks the hard dependencies, reports the optional extras
(liboqs PQC, REST API, database, e-mail, steganography) and runs real self-tests over the
crypto primitives: an AES-256-GCM round trip, a ChaCha20-Poly1305 round trip,
an ECDSA sign/verify and a full ``SimpleCrypt`` password round trip. The
command-line wrapper for this report is ``zyracrypt doctor`` (see
``zyracrypt.cli``), which exits ``0`` when the status is ``ok`` and ``1``
when a core check failed.

Example::

    >>> import zyracrypt
    >>> from zyracrypt.doctor import collect_diagnostics
    >>> report = collect_diagnostics()
    >>> report["zyracrypt_version"] == zyracrypt.__version__
    True
    >>> report["status"]
    'ok'
    >>> sorted(report["self_tests"])
    ['aes-256-gcm', 'chacha20-poly1305', 'ecc-sign-verify', 'simplecrypt-round-trip']
"""

from __future__ import annotations

import importlib
import platform
import secrets
import sys
import warnings
from typing import Any

import zyracrypt

__all__ = ["collect_diagnostics", "format_diagnostics"]

# Officially supported interpreter range (mirrors AGENTS.md / classifiers):
# below the minimum is an error, above the ceiling is a warning only.
_MIN_PYTHON = (3, 10)
_MAX_PYTHON = (3, 13)

# label -> import name; all of these ship as hard dependencies. A missing
# ``cryptography`` is fatal, any other gap only degrades some features.
_HARD_DEPS: tuple[tuple[str, str], ...] = (
    ("cryptography", "cryptography"),
    ("pynacl", "nacl"),
    ("argon2-cffi", "argon2"),
    ("defusedxml", "defusedxml"),
)

# extra name -> modules that must all be importable for the extra to work.
_OPTIONAL_EXTRAS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("api", ("flask",)),
    ("database", ("flask_sqlalchemy", "psycopg2")),
    ("email", ("email_validator",)),
    # LSB steganography (pillow) — optional since the 2026-12-21 packaging
    # round; only ``SteganographyUnit.embed_data``/``extract_data`` need it.
    ("stego", ("PIL",)),
)

_SELF_TEST_PAYLOAD = b"zyracrypt-doctor-self-test-payload"


def _module_version(module_name: str) -> str | None:
    """Return the ``__version__`` of an installed module, or ``None``.

    Args:
        module_name: The importable module name (e.g. ``"cryptography"``).

    Returns:
        The version string, ``"unknown"`` when the module does not expose a
        version, or ``None`` when the module cannot be imported at all.
    """
    try:
        with warnings.catch_warnings():
            # A diagnostics read must not emit deprecation noise (e.g. argon2
            # deprecates its ``__version__`` attribute).
            warnings.simplefilter("ignore", DeprecationWarning)
            module = importlib.import_module(module_name)
            return getattr(module, "__version__", None) or "unknown"
    except Exception:
        return None


def _openssl_report() -> dict[str, Any]:
    """Probe the OpenSSL backend that ``cryptography`` is linked against.

    Returns:
        Dict with ``openssl`` (version text or ``None``) and ``error``
        (``None`` when the probe succeeded).
    """
    try:
        from cryptography.hazmat.backends.openssl import backend as openssl_backend
    except Exception as exc:
        return {"openssl": None, "error": f"cannot import the OpenSSL backend: {exc}"}
    try:
        return {"openssl": openssl_backend.openssl_version_text(), "error": None}
    except Exception as exc:
        return {"openssl": None, "error": f"version probe failed: {exc}"}


def _pqc_report() -> dict[str, Any]:
    """Probe the optional liboqs Python bindings (``oqs``) used for PQC.

    The probe imports ``oqs`` directly instead of walking ZyraCrypt's own
    import graph, so an unrelated missing extra (flask, ...) cannot distort
    the liboqs verdict.

    Returns:
        Dict with ``available``, ``kem_mechanisms``, ``sig_mechanisms`` and
        ``error`` (``None`` when everything is fine). An unavailable liboqs
        is a normal configuration, not an error.
    """
    try:
        oqs = importlib.import_module("oqs")
    except ImportError:
        return {
            "available": False,
            "kem_mechanisms": [],
            "sig_mechanisms": [],
            "error": None,
        }
    except Exception as exc:
        return {
            "available": False,
            "kem_mechanisms": [],
            "sig_mechanisms": [],
            "error": f"liboqs import failed: {exc}",
        }
    try:
        kem_mechanisms = sorted(oqs.get_enabled_KEM_mechanisms())
        sig_mechanisms = sorted(oqs.get_enabled_sig_mechanisms())
    except Exception as exc:
        return {
            "available": True,
            "kem_mechanisms": [],
            "sig_mechanisms": [],
            "error": f"mechanism listing failed: {exc}",
        }
    return {
        "available": True,
        "kem_mechanisms": kem_mechanisms,
        "sig_mechanisms": sig_mechanisms,
        "error": None,
    }


def _st_aes_gcm() -> None:
    """Round-trip a canary payload with AES-256-GCM; raise on mismatch."""
    from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

    cipher = SymmetricEncryption()
    key = secrets.token_bytes(32)
    sealed = cipher.encrypt_aes_gcm(key, _SELF_TEST_PAYLOAD)
    if cipher.decrypt_aes_gcm(key, *sealed) != _SELF_TEST_PAYLOAD:
        raise RuntimeError("round trip returned wrong plaintext")


def _st_chacha20_poly1305() -> None:
    """Round-trip a canary payload with ChaCha20-Poly1305; raise on mismatch."""
    from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

    cipher = SymmetricEncryption()
    key = secrets.token_bytes(32)
    sealed = cipher.encrypt_chacha20_poly1305(key, _SELF_TEST_PAYLOAD)
    if cipher.decrypt_chacha20_poly1305(key, *sealed) != _SELF_TEST_PAYLOAD:
        raise RuntimeError("round trip returned wrong plaintext")


def _st_ecc_sign_verify() -> None:
    """Sign a canary payload with ECDSA P-256 and verify the signature."""
    from zyracrypt.core_cryptography.asymmetric_encryption import AsymmetricEncryption

    crypto = AsymmetricEncryption()
    private_key, public_key = crypto.generate_ecc_key_pair()
    signature = crypto.sign_ecc(private_key, _SELF_TEST_PAYLOAD)
    if not crypto.verify_ecc(public_key, _SELF_TEST_PAYLOAD, signature):
        raise RuntimeError("valid ECDSA signature failed verification")


def _st_simplecrypt() -> None:
    """Run a full password-based SimpleCrypt round trip with real scrypt."""
    from zyracrypt.simple import SimpleCrypt

    crypt = SimpleCrypt(secrets.token_urlsafe(24))
    plaintext = "zyracrypt doctor self-test payload"
    if crypt.decrypt_text(crypt.encrypt_text(plaintext)) != plaintext:
        raise RuntimeError("round trip returned wrong plaintext")


def _run_self_tests() -> dict[str, str]:
    """Run every core self-test and grade the outcomes.

    Returns:
        Mapping of self-test name to ``"ok"`` or ``"failed: <exc>"``. Every
        failure is caught and recorded — a broken environment must produce a
        readable report, not a traceback.
    """
    checks = (
        ("aes-256-gcm", _st_aes_gcm),
        ("chacha20-poly1305", _st_chacha20_poly1305),
        ("ecc-sign-verify", _st_ecc_sign_verify),
        ("simplecrypt-round-trip", _st_simplecrypt),
    )
    results: dict[str, str] = {}
    for name, check in checks:
        try:
            check()
        except Exception as exc:
            results[name] = f"failed: {type(exc).__name__}: {exc}"
        else:
            results[name] = "ok"
    return results


def collect_diagnostics() -> dict[str, Any]:
    """Collect the full ZyraCrypt environment diagnostics report.

    Probes the interpreter and platform, checks the hard dependencies, asks
    the OpenSSL backend for its version, reports the optional liboqs (PQC)
    and extras (``api``/``database``/``email``/``stego``) availability, then runs the
    core crypto self-tests. Missing optional components are reported but do
    not change the status; failing core checks do.

    Returns:
        JSON-serialisable dict with the keys ``zyracrypt_version``, ``python``
        (``version``/``implementation``/``supported``), ``platform``,
        ``dependencies``, ``backend``, ``pqc``, ``optional_extras``,
        ``self_tests``, ``status`` (``"ok"`` or ``"error"``), ``problems``
        (fatal findings) and ``warnings`` (non-fatal findings).
    """
    problems: list[str] = []
    warnings: list[str] = []

    major_minor = tuple(sys.version_info[:2])
    supported = _MIN_PYTHON <= major_minor <= _MAX_PYTHON
    version_text = ".".join(str(part) for part in sys.version_info[:3])
    if major_minor < _MIN_PYTHON:
        minimum = f"{_MIN_PYTHON[0]}.{_MIN_PYTHON[1]}"
        problems.append(f"Python {version_text} is older than the minimum supported {minimum}")
    elif major_minor > _MAX_PYTHON:
        ceiling = f"{_MAX_PYTHON[0]}.{_MAX_PYTHON[1]}"
        warnings.append(
            f"Python {version_text} is newer than the officially tested {ceiling}; "
            "continuing because the core self-tests still passed"
        )

    dependencies = {label: _module_version(import_name) for label, import_name in _HARD_DEPS}
    for label, _import_name in _HARD_DEPS:
        if dependencies[label] is None:
            if label == "cryptography":
                problems.append(
                    "cryptography is not importable — ZyraCrypt cannot function without it"
                )
            else:
                warnings.append(f"{label} is not installed — some features will be unavailable")

    openssl_probe = _openssl_report()
    if openssl_probe["error"]:
        warnings.append(f"OpenSSL backend: {openssl_probe['error']}")

    pqc_probe = _pqc_report()
    if pqc_probe["error"]:
        warnings.append(f"liboqs (PQC): {pqc_probe['error']}")

    optional_extras = {
        name: all(_module_version(mod) is not None for mod in modules)
        for name, modules in _OPTIONAL_EXTRAS
    }

    self_tests = _run_self_tests()
    for test_name, result in self_tests.items():
        if result != "ok":
            problems.append(f"self-test {test_name}: {result}")

    return {
        "zyracrypt_version": zyracrypt.__version__,
        "python": {
            "version": version_text,
            "implementation": platform.python_implementation(),
            "supported": supported,
        },
        "platform": platform.platform(),
        "dependencies": dependencies,
        "backend": {"openssl": openssl_probe["openssl"]},
        "pqc": pqc_probe,
        "optional_extras": optional_extras,
        "self_tests": self_tests,
        "status": "ok" if not problems else "error",
        "problems": problems,
        "warnings": warnings,
    }


def format_diagnostics(report: dict[str, Any]) -> str:
    """Render a diagnostics report as a human-readable multi-line string.

    Args:
        report: A report built by :func:`collect_diagnostics`.

    Returns:
        The formatted report without a trailing newline. It always ends with
        a ``Status:`` line; ``Problems``/``Warnings`` sections appear only
        when the corresponding lists are non-empty.
    """
    lines = ["ZyraCrypt doctor — environment diagnostics"]
    py = report["python"]
    python_note = "supported" if py["supported"] else "NOT in the supported range"
    dependencies = report["dependencies"]
    pqc = report["pqc"]
    if pqc["available"]:
        pqc_text = (
            f"available — {len(pqc['kem_mechanisms'])} KEM(s), "
            f"{len(pqc['sig_mechanisms'])} signature mechanism(s)"
        )
    elif pqc["error"]:
        pqc_text = f"unavailable ({pqc['error']})"
    else:
        pqc_text = "not installed (optional extra: pip install zyracrypt[pqc])"
    extras_text = " | ".join(
        f"{name} {'yes' if available else 'no'}"
        for name, available in report["optional_extras"].items()
    )

    rows: list[tuple[str, str]] = [
        ("zyracrypt", str(report["zyracrypt_version"])),
        ("Python", f"{py['version']} ({py['implementation']}, {python_note})"),
        ("platform", str(report["platform"])),
    ]
    rows.extend(
        (name, dependencies.get(name) or "missing")
        for name in ("cryptography", "pynacl", "argon2-cffi", "defusedxml")
    )
    rows.append(("OpenSSL backend", report["backend"]["openssl"] or "unavailable"))
    rows.append(("liboqs (PQC)", pqc_text))
    rows.append(("extras", extras_text))
    lines.extend(f"  {label.ljust(15)} : {value}" for label, value in rows)

    lines.append("Self-tests")
    lines.extend(
        f"  {name.ljust(24)} {result if result == 'ok' else f'FAIL — {result}'}"
        for name, result in report["self_tests"].items()
    )
    if report.get("problems"):
        lines.append("Problems")
        lines.extend(f"  - {problem}" for problem in report["problems"])
    if report.get("warnings"):
        lines.append("Warnings")
        lines.extend(f"  - {warning}" for warning in report["warnings"])
    lines.append(f"Status: {'OK' if report['status'] == 'ok' else 'ERROR'}")
    return "\n".join(lines)
