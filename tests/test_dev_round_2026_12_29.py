"""Development round 2026-12-29 06:00 (1/3): EnhancedAlgorithmManager's dead
advanced-features import repaired (the third and last of the pre-2.1.0
migration-defect class) + a package-wide AST regression guard.

``core_cryptography/enhanced_algorithm_manager.py`` imported the in-package
``advanced_features`` / ``key_management`` units through pre-2.1.0 top-level
paths, so ``ADVANCED_FEATURES_AVAILABLE`` was False in every environment and
the manager's PQC/IBE integration was dead since the 2.1.0 package migration
(the same defect class the 2.3.1 round fixed for GroupE2EEncryption and the
2026-12-28 round fixed for KeyManager's PQC unit). Tests here pin:

- the repair itself (import health from a neutral working directory),
- the newly-alive quantum-resistant scheme planning (pure ``select_pqc_algorithm``),
- the fail-closed liboqs degradation (all-or-nothing trio, install-hint
  ``ImportError`` on the QR encryption path, classical paths universal),
- the same-algorithm KEM/hybrid wiring on the QR encryption path
  (a Kyber1024 keypair can no longer be handed to a Kyber512 encryptor),
- the IBE dispatch branch,
- and the class-level guard: no module in the package may import an
  in-package subpackage through a top-level absolute import again.
"""

from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

import zyracrypt
import zyracrypt.core_cryptography.enhanced_algorithm_manager as eam
from zyracrypt.core_cryptography.enhanced_algorithm_manager import (
    ADVANCED_FEATURES_AVAILABLE,
    CryptographicPurpose,
    EnhancedAlgorithmManager,
    SecurityLevel,
)

REPO_ROOT = Path(zyracrypt.__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# The repaired import block
# ---------------------------------------------------------------------------


class TestImportRepair:
    """The migration defect: flag must be True in every import context."""

    def test_flag_is_true(self) -> None:
        # Before the repair this was False even at the repo root: no
        # top-level advanced_features/key_management packages exist anymore.
        assert ADVANCED_FEATURES_AVAILABLE is True

    def test_flag_true_from_neutral_cwd(self, tmp_path: Path) -> None:
        # Simulate the pip-user context: a subprocess whose working directory
        # is NOT the repo (so nothing resolves via cwd), importing the package
        # through PYTHONPATH alone. The absolute pre-2.1.0 paths failed here;
        # the relative import must succeed anywhere.
        probe = textwrap.dedent(
            """
            import zyracrypt.core_cryptography.enhanced_algorithm_manager as m
            print(m.ADVANCED_FEATURES_AVAILABLE)
            """
        )
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
        r = subprocess.run(
            [sys.executable, "-c", probe], cwd=str(tmp_path),
            capture_output=True, text=True, timeout=120, env=env,
        )
        assert r.returncode == 0, r.stderr[-400:]
        assert r.stdout.strip() == "True", r.stdout

    def test_select_pqc_algorithm_is_live_in_module_namespace(self) -> None:
        # The pure planner is now really imported (it used to be None).
        assert eam.select_pqc_algorithm("low") == ("Kyber512", "Dilithium2")
        assert eam.select_pqc_algorithm("medium") == ("Kyber768", "Dilithium3")
        assert eam.select_pqc_algorithm("high") == ("Kyber1024", "Dilithium5")


class TestSchemePlanning:
    """create_hybrid_encryption_scheme: the QR branch is alive again."""

    def test_quantum_resistant_scheme_components(self) -> None:
        # TypeError ('NoneType' not callable) before the repair —
        # select_pqc_algorithm is pure and needs no liboqs.
        scheme = EnhancedAlgorithmManager().create_hybrid_encryption_scheme(
            SecurityLevel.QUANTUM_RESISTANT
        )
        assert scheme["components"] == {
            "key_encapsulation": "Kyber1024",
            "digital_signature": "Dilithium5",
            "symmetric_encryption": "AES-GCM",
            "key_derivation": "HKDF-SHA256",
        }
        assert isinstance(scheme["timestamp"], float)
        assert scheme["security_level"] == "quantum_resistant"

    def test_traditional_scheme_components_unchanged(self) -> None:
        scheme = EnhancedAlgorithmManager().create_hybrid_encryption_scheme(
            SecurityLevel.HIGH
        )
        assert scheme["components"] == {
            "key_exchange": "ECC-P256",
            "digital_signature": "ECC-P256",
            "symmetric_encryption": "AES-GCM",
            "key_derivation": "HKDF-SHA256",
        }


# ---------------------------------------------------------------------------
# Fail-closed liboqs degradation (the live path in a default install)
# ---------------------------------------------------------------------------


class TestLiboqsDegradation:
    """Without liboqs the PQC surface degrades cleanly; classical paths stay."""

    def test_pqc_trio_degrades_all_or_nothing(self) -> None:
        mgr = EnhancedAlgorithmManager()
        # oqs is not installed in the default environment: the PQC classes
        # raise ImportError in their constructors, the manager catches it and
        # leaves the trio consistently None (never half-wired).
        assert mgr.pqc_kem is None
        assert mgr.pqc_sig is None
        assert mgr.pqc_hybrid is None

    def test_qr_encrypt_fails_closed_with_install_hint(self) -> None:
        # The QR encryption path used to crash with
        # TypeError: 'NoneType' object is not callable.
        mgr = EnhancedAlgorithmManager()
        with pytest.raises(ImportError, match="liboqs is required"):
            mgr.encrypt_with_recommended_algorithm(
                b"payload", SecurityLevel.QUANTUM_RESISTANT
            )
        with pytest.raises(ImportError, match=r"zyracrypt\[pqc\]"):
            mgr.encrypt_with_recommended_algorithm(
                b"payload", SecurityLevel.QUANTUM_RESISTANT
            )

    def test_classical_encryption_path_unchanged(self) -> None:
        mgr = EnhancedAlgorithmManager()
        result = mgr.encrypt_with_recommended_algorithm(
            b"classical payload", SecurityLevel.HIGH
        )
        assert result["method"] == "Symmetric"
        assert result["algorithm"] == "AES-GCM"
        assert len(bytes.fromhex(result["iv"])) == 12
        assert len(bytes.fromhex(result["tag"])) == 16
        assert len(bytes.fromhex(result["ciphertext"])) == len(b"classical payload")


# ---------------------------------------------------------------------------
# QR encryption path wiring (faked backend; real liboqs is unavailable here)
# ---------------------------------------------------------------------------


class _RecordingKEM:
    """Stand-in for PQCKeyEncapsulation that records its algorithm."""

    instantiated: list[str] = []

    def __init__(self, algorithm: str = "Kyber512") -> None:
        self.algorithm = algorithm
        _RecordingKEM.instantiated.append(algorithm)

    def generate_keypair(self) -> tuple[bytes, bytes]:
        return b"fake-public-key", b"fake-private-key"


class _RecordingHybrid:
    """Stand-in for PQCHybridEncryption that records its KEM algorithm."""

    instantiated: list[str] = []
    last_public_key: bytes | None = None

    def __init__(self, kem_algorithm: str = "Kyber512") -> None:
        self.kem_algorithm = kem_algorithm
        _RecordingHybrid.instantiated.append(kem_algorithm)

    def encrypt_hybrid(self, public_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
        _RecordingHybrid.last_public_key = public_key
        return b"fake-encapsulated", bytes(plaintext) + b"-wrapped"


class TestQREncryptionWiring:
    """The QR path must wire the SAME algorithm into KEM and hybrid encryptor.

    The pre-repair code generated the keypair with the recommended algorithm
    (Kyber1024 wins the QR ranking) but encapsulated it with the manager's
    Kyber512-hybrid — a cross-algorithm mismatch that would fail with a real
    liboqs backend. Both fakes now receive Kyber1024.
    """

    def test_qr_encrypt_uses_recommended_algorithm_end_to_end(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _RecordingKEM.instantiated.clear()
        _RecordingHybrid.instantiated.clear()
        _RecordingHybrid.last_public_key = None
        monkeypatch.setattr(eam, "PQCKeyEncapsulation", _RecordingKEM)
        monkeypatch.setattr(eam, "PQCHybridEncryption", _RecordingHybrid)

        mgr = EnhancedAlgorithmManager()
        # The manager's own __init__ already built one KEM through the patched
        # global (default Kyber512); clear the recordings so the assertions
        # cover only the QR encryption path under test.
        _RecordingKEM.instantiated.clear()
        _RecordingHybrid.instantiated.clear()
        result = mgr.encrypt_with_recommended_algorithm(
            b"quantum payload", SecurityLevel.QUANTUM_RESISTANT
        )

        # Default QR ranking for DATA_ENCRYPTION is Kyber1024
        assert result["method"] == "PQC_Hybrid"
        assert result["algorithm"] == "Kyber1024"
        # The mismatch fix: KEM and hybrid encryptor share the algorithm
        assert _RecordingKEM.instantiated == ["Kyber1024"]
        assert _RecordingHybrid.instantiated == ["Kyber1024"]
        assert _RecordingHybrid.last_public_key == b"fake-public-key"
        assert result["encapsulated_key"] == b"fake-encapsulated".hex()
        assert result["encrypted_data"] == (b"quantum payload" + b"-wrapped").hex()
        assert result["public_key"] == b"fake-public-key".hex()
        assert "quantum resistance" in result["rationale"]


# ---------------------------------------------------------------------------
# IBE dispatch branch
# ---------------------------------------------------------------------------


class _StubIBEManager:
    def encrypt_to_identity(self, identity: str, data: bytes) -> bytes:
        return b"IBE-encrypted:" + data


class TestIBEDispatch:
    def test_identity_with_manager_uses_ibe(self) -> None:
        mgr = EnhancedAlgorithmManager(ibe_manager=_StubIBEManager())
        result = mgr.encrypt_with_recommended_algorithm(
            b"for alice", SecurityLevel.MEDIUM, recipient_identity="alice@example.com"
        )
        assert result == {
            "method": "IBE",
            "data": b"IBE-encrypted:for alice",
        }

    def test_identity_without_manager_falls_back_to_symmetric(self) -> None:
        result = EnhancedAlgorithmManager().encrypt_with_recommended_algorithm(
            b"for bob", SecurityLevel.MEDIUM, recipient_identity="bob@example.com"
        )
        assert result["method"] == "Symmetric"
        assert result["algorithm"] == "AES-GCM"


# ---------------------------------------------------------------------------
# Class-level regression guard: the whole migration-defect class
# ---------------------------------------------------------------------------


class TestNoTopLevelInPackageImports:
    """No module in the package may import an in-package subpackage absolutely.

    The 2.1.0 package migration left three of these behind over the years
    (GroupE2EEncryption 2.3.1, KeyManager 2.14.1, this module 2.14.1-dev):
    each one silently disabled a documented feature because the surrounding
    try/except swallowed the ImportError. This AST audit fails the suite the
    moment a new one appears, in any module, in any of the six subpackages.
    """

    def test_no_absolute_import_of_in_package_subpackages(self) -> None:
        package_root = Path(zyracrypt.__file__).resolve().parent
        subpackages = sorted(
            p.name for p in package_root.iterdir()
            if p.is_dir() and (p / "__init__.py").exists()
        )
        assert len(subpackages) == 6, subpackages
        violations: list[str] = []
        for f in sorted(package_root.rglob("*.py")):
            tree = ast.parse(f.read_text(encoding="utf-8"), str(f))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    targets = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    targets = [node.module] if node.module and node.level == 0 else []
                else:
                    continue
                for target in targets:
                    if target.split(".")[0] in subpackages:
                        rel = Path(f).relative_to(package_root)
                        violations.append(f"{rel}:{node.lineno} -> {target}")
        assert not violations, (
            "absolute top-level imports of in-package subpackages "
            f"(use relative imports): {violations}"
        )
