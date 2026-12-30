"""Quality round 2026-12-31 00:00 — stego lossless whitelist + import-guard
coverage + dead-branch removal.

Work covered:

1. ``SteganographyUnit.embed_data`` output-format contract upgraded from a
   lossy *blocklist* (``.jpg``/``.jpeg`` only) to a proven-lossless
   *whitelist* (``.png``, ``.bmp``, ``.tiff``/``.tif``, ``.tga``, ``.ppm``).
   The blocklist let silently-corrupting encoders through: WebP's default
   Pillow save uses a lossy quality setting (reproduced at runtime — the
   embed reported success and extraction lost the payload) and GIF's palette
   quantization destroys LSB bits once the embedded image holds more than
   256 distinct colors (also reproduced). Unknown suffixes are now rejected
   with the documented ``ValueError`` instead of Pillow's raw "unknown file
   extension" error.
2. Import-guard availability flags are now exercised on their failure paths:
   the module-level ``try/except ImportError`` probes of
   ``hybrid_pqc_enhanced`` (quantcrypt missing, pqcrypto missing, and the
   pre-1.0 ``pqcrypto`` spelling fallback), ``envelope_encryption_kms``
   (boto3 missing) and ``enhanced_kdf_password`` (zxcvbn missing) each run in
   a fresh module namespace (``importlib.util.spec_from_file_location``) so
   the real modules and their class bindings are never mutated.
3. ``EnvelopeEncryptionManager.import_wrapped_key``: the per-member
   ``security_level`` scan was provably unreachable (a string matching a
   member's value exactly is always accepted by the enum constructor) and
   was removed; behavior is unchanged and pinned here — unknown strings
   degrade to ``KeyStorageLevel.STANDARD``, non-strings pass through.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

from zyracrypt.key_management.envelope_encryption_kms import (
    EnvelopeEncryptionManager,
    KeyStorageLevel,
)
from zyracrypt.specialized_security.steganography_unit import SteganographyUnit

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PAYLOAD = b"quality-round-2026-12-31 payload for the lossless whitelist check 0123456789"


# ------------------------------------------------------------------ 1: stego whitelist


def _make_source_image(tmp_path: Path) -> str:
    """Create a small RGB PNG source image for embedding tests."""
    pytest.importorskip("PIL", reason="zyracrypt[stego] extra not installed")
    from PIL import Image

    src = tmp_path / "source.png"
    Image.new("RGB", (96, 96), color=(10, 99, 200)).save(src)
    return str(src)


def test_lossless_suffixes_contract_pinned() -> None:
    """Pin the whitelist contents: lossy/quantizing encoders must stay out."""
    assert set(SteganographyUnit._LOSSLESS_SUFFIXES) == {
        ".png",
        ".bmp",
        ".tiff",
        ".tif",
        ".tga",
        ".ppm",
    }
    for dangerous in (".jpg", ".jpeg", ".webp", ".gif"):
        assert dangerous not in SteganographyUnit._LOSSLESS_SUFFIXES


@pytest.mark.parametrize("suffix", [".webp", ".gif", ".jpg", ".JPEG", ".dat", ""])
def test_embed_rejects_non_lossless_suffixes(tmp_path: Path, suffix: str) -> None:
    """Every suffix outside the whitelist is refused before any pixel work.

    ``.webp``/``.gif`` previously corrupted payloads silently; ``.dat``/``
    ``''`` previously surfaced Pillow's raw unknown-extension error.
    """
    src = _make_source_image(tmp_path)
    unit = SteganographyUnit()
    out = tmp_path / ("out" + suffix)
    with pytest.raises(ValueError, match="proven-lossless"):
        unit.embed_data(src, _PAYLOAD, str(out))
    assert not out.exists() or suffix == ""


@pytest.mark.parametrize("suffix", [".bmp", ".tiff", ".tif", ".tga", ".ppm"])
def test_whitelisted_lossless_formats_roundtrip(tmp_path: Path, suffix: str) -> None:
    """Each whitelist entry provably survives an embed/extract round trip."""
    src = _make_source_image(tmp_path)
    unit = SteganographyUnit()
    out = tmp_path / ("out" + suffix)
    unit.embed_data(src, _PAYLOAD, str(out))
    assert unit.extract_data(str(out)) == _PAYLOAD


def test_rejection_message_names_supported_suffixes(tmp_path: Path) -> None:
    """The ValueError tells the caller exactly which suffixes are accepted."""
    src = _make_source_image(tmp_path)
    unit = SteganographyUnit()
    with pytest.raises(ValueError, match=r"Supported suffixes: .*\.png, \.bmp"):
        unit.embed_data(src, _PAYLOAD, str(tmp_path / "out.webp"))


# ------------------------------------------------------------------ 2: import-guard probes


def _exec_probe(path: Path, probe_name: str) -> types.ModuleType:
    """Execute a module file in a fresh namespace without touching the real one.

    The real module (already imported by the suite) keeps its classes, flags
    and bindings; the probe namespace only serves to exercise the module-level
    ``try/except ImportError`` availability guards under patched ``sys.modules``.
    """
    spec = importlib.util.spec_from_file_location(probe_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _module_flag_false_when_blocked(
    module_path: Path, probe_name: str, blocked: str, flag: str
) -> None:
    """Shared assertion: with ``blocked`` masked out, ``flag`` must be False.

    Masking ``sys.modules[blocked] = None`` makes every ``import blocked``
    raise ``ImportError`` — exactly what a user without the optional
    dependency experiences on first import.
    """
    import pytest as _pytest

    seen: list[bool] = []
    with _pytest.MonkeyPatch.context() as mp:
        mp.setitem(sys.modules, blocked, None)
        probe = _exec_probe(module_path, probe_name)
        seen.append(getattr(probe, flag))
    assert seen == [False]


def test_quantcrypt_flag_false_when_quantcrypt_missing() -> None:
    """QUANTCRYPT_AVAILABLE detects a missing quantcrypt install (fail-safe)."""
    _module_flag_false_when_blocked(
        _REPO_ROOT / "zyracrypt/advanced_features/hybrid_pqc_enhanced.py",
        "_probe_hybrid_no_quantcrypt",
        "quantcrypt",
        "QUANTCRYPT_AVAILABLE",
    )


def test_pqcrypto_flag_false_when_pqcrypto_missing() -> None:
    """PQCRYPTO_AVAILABLE detects a missing pqcrypto install (fail-safe)."""
    _module_flag_false_when_blocked(
        _REPO_ROOT / "zyracrypt/advanced_features/hybrid_pqc_enhanced.py",
        "_probe_hybrid_no_pqcrypto",
        "pqcrypto",
        "PQCRYPTO_AVAILABLE",
    )


def test_pqcrypto_pre_1_0_fallback_spelling_accepted() -> None:
    """The pre-1.0 ``kyber1024``/``mceliece8192128`` spellings are detected.

    Blocks the pqcrypto >= 1.0 scheme names and stubs the whole ``pqcrypto``
    package chain under the pre-1.0 names (parents included, so the probe
    behaves identically whether or not pqcrypto is actually installed), so
    the inner ``except ImportError`` fallback runs and the probe must still
    report ``PQCRYPTO_AVAILABLE = True``.
    """
    path = _REPO_ROOT / "zyracrypt/advanced_features/hybrid_pqc_enhanced.py"
    with pytest.MonkeyPatch.context() as mp:
        # Block the pqcrypto >= 1.0 scheme names.
        mp.setitem(sys.modules, "pqcrypto.kem.mceliece_8192128", None)
        mp.setitem(sys.modules, "pqcrypto.kem.ml_kem_1024", None)
        # Stub the pre-1.0 family: parents first (the import machinery walks
        # them), then the leaf schemes, with attribute wiring for the
        # ``import a.b.c as x`` binding fallback.
        pqcrypto = types.ModuleType("pqcrypto")
        kem = types.ModuleType("pqcrypto.kem")
        kyber = types.ModuleType("pqcrypto.kem.kyber1024")
        mceliece = types.ModuleType("pqcrypto.kem.mceliece8192128")
        pqcrypto.__path__ = []  # mark both stubs as packages
        kem.__path__ = []
        pqcrypto.kem = kem
        kem.kyber1024 = kyber
        kem.mceliece8192128 = mceliece
        mp.setitem(sys.modules, "pqcrypto", pqcrypto)
        mp.setitem(sys.modules, "pqcrypto.kem", kem)
        mp.setitem(sys.modules, "pqcrypto.kem.kyber1024", kyber)
        mp.setitem(sys.modules, "pqcrypto.kem.mceliece8192128", mceliece)
        probe = _exec_probe(path, "_probe_hybrid_pqcrypto_pre10")
        assert probe.PQCRYPTO_AVAILABLE is True


def test_aws_flag_false_when_boto3_missing() -> None:
    """AWS_AVAILABLE detects a missing boto3 install (KMS stays optional)."""
    _module_flag_false_when_blocked(
        _REPO_ROOT / "zyracrypt/key_management/envelope_encryption_kms.py",
        "_probe_envelope_no_boto3",
        "boto3",
        "AWS_AVAILABLE",
    )


def test_zxcvbn_flag_false_when_zxcvbn_missing() -> None:
    """ZXCVBN_AVAILABLE detects a missing zxcvbn install (strength check optional)."""
    _module_flag_false_when_blocked(
        _REPO_ROOT / "zyracrypt/key_management/enhanced_kdf_password.py",
        "_probe_kdf_no_zxcvbn",
        "zxcvbn",
        "ZXCVBN_AVAILABLE",
    )


@pytest.mark.parametrize(
    ("module", "blocked", "flag"),
    [
        ("zyracrypt.advanced_features.hybrid_pqc_enhanced", "quantcrypt", "QUANTCRYPT_AVAILABLE"),
        ("zyracrypt.advanced_features.hybrid_pqc_enhanced", "pqcrypto", "PQCRYPTO_AVAILABLE"),
        ("zyracrypt.key_management.envelope_encryption_kms", "boto3", "AWS_AVAILABLE"),
        ("zyracrypt.key_management.enhanced_kdf_password", "zxcvbn", "ZXCVBN_AVAILABLE"),
    ],
)
def test_real_modules_report_true_when_dependency_present(
    module: str, blocked: str, flag: str
) -> None:
    """Positive detection pinned wherever the dependency is actually installed."""
    if importlib.util.find_spec(blocked) is None:
        pytest.skip(f"{blocked} not installed in this environment")
    real = _exec_probe(
        _REPO_ROOT / (module.replace(".", "/") + ".py"),
        "_probe_positive_" + flag.lower(),
    )
    assert getattr(real, flag) is True


# ------------------------------------------------------------------ 3: envelope metadata contract


def test_import_wrapped_key_unknown_level_string_degrades_to_standard() -> None:
    """Unknown ``security_level`` strings degrade to STANDARD (refactor pin)."""
    manager = EnvelopeEncryptionManager()
    _, wrapped = manager.generate_data_encryption_key("quality-round")
    exported = json.loads(manager.export_wrapped_key(wrapped))
    exported["metadata"]["security_level"] = "galaxy_brain_level_9000"
    imported = manager.import_wrapped_key(json.dumps(exported))
    assert imported.metadata.security_level == KeyStorageLevel.STANDARD


def test_import_wrapped_key_non_string_level_passes_through() -> None:
    """Non-string garbage is not coerced — passthrough is the pinned contract."""
    manager = EnvelopeEncryptionManager()
    _, wrapped = manager.generate_data_encryption_key("quality-round")
    exported = json.loads(manager.export_wrapped_key(wrapped))
    exported["metadata"]["security_level"] = 424242
    imported = manager.import_wrapped_key(json.dumps(exported))
    assert imported.metadata.security_level == 424242
