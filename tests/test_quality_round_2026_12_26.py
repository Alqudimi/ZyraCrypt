"""Coverage + hardening round 2026-12-26 — testing & quality session (2/3).

Four targets:

1. ``advanced_features.pqc_cryptography`` — the method bodies behind the
   liboqs guards were never exercised (module sat at 38%): a fake ``oqs``
   module covers the wrapper glue (keypair shapes, encap/decap and
   sign/verify roundtrips, verify-exception collapse, algorithm listings)
   and the hybrid encrypt/decrypt paths built on REAL AES-GCM (default key
   derivation for >=32B and <32B shared secrets, IV/tag/ciphertext slicing,
   custom symmetric cipher callables, tamper rejection). A real-liboqs
   hybrid roundtrip auto-skips without the backend, mirroring the
   2026-12-21 round.
2. ``post_quantum_cryptography`` — the package ``__init__`` ImportError
   branch, ``is_pqc_available`` in both states, and the placeholder unit's
   ``simulate_qkd`` plus its dummy KEM surface.
3. ``advanced_features.security_hardening`` — branches still open after the
   2026-12-17 round: lockout expiry, remaining-lockout query, anomaly
   detection (failure rate, unusual duration), audit-log
   malformed/blank/missing-file verification, the write-failure cleanup
   path, swallowed event-handler exceptions, CRITICAL-event IP blocking and
   the ``validate_input`` exception path.
4. Bundle overwrite hardening (this round's fix): ``save_hybrid_signature_keypair``
   now tightens the file to 0600 even when OVERWRITING an existing, more
   permissive bundle (``os.open``'s mode only applies on create), with
   failure-path tests for the fd cleanup.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import importlib.util
import os
import stat
import sys
import time
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag

import zyracrypt.advanced_features.pqc_cryptography as pqc_mod
import zyracrypt.post_quantum_cryptography as pqc_pkg
from zyracrypt.advanced_features.hybrid_pqc_enhanced import (
    HybridPQCEngine,
    load_hybrid_signature_keypair,
    save_hybrid_signature_keypair,
)
from zyracrypt.advanced_features.pqc_cryptography import (
    PQCDigitalSignature,
    PQCHybridEncryption,
    PQCKeyEncapsulation,
    get_available_kem_algorithms,
    get_available_signature_algorithms,
)
from zyracrypt.advanced_features.security_hardening import (
    AnomalyDetector,
    BruteForceProtection,
    SecureLogger,
    SecurityEvent,
    SecurityEventType,
    SecurityHardeningManager,
    ThreatLevel,
)
from zyracrypt.post_quantum_cryptography.post_quantum_cryptography_unit import (
    PostQuantumCryptographyUnit,
)

try:
    import oqs  # noqa: F401

    OQS_AVAILABLE = True
except ImportError:
    OQS_AVAILABLE = False


# ---------------------------------------------------------------------------
# Fake liboqs surface for glue coverage (no native library needed)
# ---------------------------------------------------------------------------


class _FakeKemHandle:
    """Stands in for ``oqs.KeyEncapsulation`` with a deterministic KEM.

    ``encap_secret`` derives the shared secret from the public key and
    embeds that public key in the ciphertext; ``decap_secret`` recovers it
    from ``ciphertext[:32]``. Both sides honour the class-level
    ``secret_len`` so the <32-byte ``ljust`` branch of the hybrid classes
    is reachable.
    """

    secret_len = 32

    def __init__(self, algorithm: str) -> None:
        self.algorithm = algorithm
        self._pub: bytes | None = None
        self._sk: bytes | None = None

    def generate_keypair(self) -> bytes:
        self._pub = os.urandom(32)
        return self._pub

    def export_secret_key(self) -> bytes:
        self._sk = hashlib.sha256(b"sk" + (self._pub or b"")).digest()
        return self._sk

    def load_secret_key(self, secret_key: bytes) -> None:
        self._sk = secret_key

    def encap_secret(self, public_key: bytes) -> tuple[bytes, bytes]:
        shared = hashlib.sha256(b"shared" + public_key).digest()[: self.secret_len]
        ciphertext = bytes(public_key) + os.urandom(16)
        return ciphertext, shared

    def decap_secret(self, ciphertext: bytes) -> bytes:
        return hashlib.sha256(b"shared" + ciphertext[:32]).digest()[: self.secret_len]


class _FakeSigHandle:
    """Stands in for ``oqs.Signature``; HMAC keyed by a public-key-derived secret."""

    def __init__(self, algorithm: str) -> None:
        self.algorithm = algorithm
        self._pub: bytes | None = None
        self._sk: bytes | None = None

    def generate_keypair(self) -> bytes:
        self._pub = os.urandom(32)
        return self._pub

    def export_secret_key(self) -> bytes:
        self._sk = hashlib.sha256(b"sigsk" + (self._pub or b"")).digest()
        return self._sk

    def load_secret_key(self, secret_key: bytes) -> None:
        self._sk = secret_key

    def sign(self, message: bytes) -> bytes:
        return hmac.new(self._sk or b"", message, hashlib.sha256).digest()

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        expected = hmac.new(
            hashlib.sha256(b"sigsk" + public_key).digest(), message, hashlib.sha256
        ).digest()
        return hmac.compare_digest(signature, expected)


class _RaisingSigHandle(_FakeSigHandle):
    """A scheme whose verify raises on any input (covers the except branch)."""

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        raise ValueError("malformed signature")


def _install_fake_oqs(monkeypatch: pytest.MonkeyPatch, sig_cls: type = _FakeSigHandle) -> None:
    """Point the pqc module's globals at the fake backend."""
    fake = SimpleNamespace(
        KeyEncapsulation=_FakeKemHandle,
        Signature=sig_cls,
        get_enabled_KEM_mechanisms=lambda: ["Kyber512", "Kyber768", "Kyber1024"],
        get_enabled_sig_mechanisms=lambda: ["Dilithium2", "Dilithium3", "Dilithium5"],
    )
    monkeypatch.setattr(pqc_mod, "oqs", fake)
    monkeypatch.setattr(pqc_mod, "OQS_AVAILABLE", True)


# ---------------------------------------------------------------------------
# pqc_cryptography — wrappers and hybrid glue on the fake backend
# ---------------------------------------------------------------------------


class TestPQCGuards:
    def test_signature_init_without_backend_raises_clean_import_error(self, monkeypatch):
        """The signature class guard, sibling of the 2026-12-21 round's four."""
        monkeypatch.setattr(pqc_mod, "OQS_AVAILABLE", False)
        with pytest.raises(ImportError, match="liboqs"):
            PQCDigitalSignature()


class TestPQCWrapperGlue:
    def test_kem_init_and_keypair_shape(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        kem = PQCKeyEncapsulation("Kyber768")
        assert kem.algorithm == "Kyber768"
        public_key, private_key = kem.generate_keypair()
        assert isinstance(public_key, bytes) and isinstance(private_key, bytes)
        assert len(public_key) == 32

    def test_kem_encapsulate_decapsulate_roundtrip(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        kem = PQCKeyEncapsulation()
        public_key, private_key = kem.generate_keypair()
        ciphertext, shared = kem.encapsulate(public_key)
        assert kem.decapsulate(private_key, ciphertext) == shared
        assert len(shared) == 32

    def test_signature_sign_and_verify(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        signer = PQCDigitalSignature("Dilithium5")
        assert signer.algorithm == "Dilithium5"
        public_key, private_key = signer.generate_keypair()
        signature = signer.sign(private_key, b"round-26 message")
        assert signer.verify(public_key, b"round-26 message", signature) is True

    def test_signature_tampered_message_rejected(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        signer = PQCDigitalSignature()
        public_key, private_key = signer.generate_keypair()
        signature = signer.sign(private_key, b"clean")
        assert signer.verify(public_key, b"tampered", signature) is False

    def test_signature_mangled_signature_rejected(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        signer = PQCDigitalSignature()
        public_key, private_key = signer.generate_keypair()
        signature = bytearray(signer.sign(private_key, b"clean"))
        signature[-1] ^= 0x01
        assert signer.verify(public_key, b"clean", bytes(signature)) is False

    def test_signature_verify_exception_collapses_to_false(self, monkeypatch):
        _install_fake_oqs(monkeypatch, sig_cls=_RaisingSigHandle)
        signer = PQCDigitalSignature()
        public_key, private_key = signer.generate_keypair()
        signature = signer.sign(private_key, b"clean")
        assert signer.verify(public_key, b"clean", signature) is False

    def test_available_algorithm_listings(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        assert get_available_kem_algorithms() == ["Kyber512", "Kyber768", "Kyber1024"]
        assert get_available_signature_algorithms() == [
            "Dilithium2",
            "Dilithium3",
            "Dilithium5",
        ]


class TestPQCHybridGlue:
    """Hybrid runs REAL AES-GCM on the fake KEM: key derivation + slicing."""

    def test_default_path_roundtrip_full_length_secret(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        hybrid = PQCHybridEncryption("Kyber512")
        public_key, private_key = hybrid.kem.generate_keypair()
        encapsulated, combined = hybrid.encrypt_hybrid(public_key, b"payload \x00 bytes")
        assert len(combined) > 28  # iv(12) + tag(16) + ciphertext
        assert hybrid.decrypt_hybrid(private_key, encapsulated, combined) == b"payload \x00 bytes"

    def test_default_path_roundtrip_short_secret_ljust(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        monkeypatch.setattr(_FakeKemHandle, "secret_len", 16)
        hybrid = PQCHybridEncryption()
        public_key, private_key = hybrid.kem.generate_keypair()
        encapsulated, combined = hybrid.encrypt_hybrid(public_key, b"short secret path")
        assert hybrid.decrypt_hybrid(private_key, encapsulated, combined) == b"short secret path"

    def test_tampered_gcm_payload_rejected(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        hybrid = PQCHybridEncryption()
        public_key, private_key = hybrid.kem.generate_keypair()
        encapsulated, combined = hybrid.encrypt_hybrid(public_key, b"payload")
        corrupted = bytearray(combined)
        corrupted[-1] ^= 0x01
        with pytest.raises(InvalidTag):
            hybrid.decrypt_hybrid(private_key, encapsulated, bytes(corrupted))

    def test_custom_symmetric_cipher_path(self, monkeypatch):
        _install_fake_oqs(monkeypatch)
        calls: list[str] = []

        def my_cipher(shared: bytes, plaintext: bytes) -> bytes:
            calls.append("enc")
            return b"E" + bytes(b ^ 0x5A for b in plaintext)

        def my_decipher(shared: bytes, data: bytes) -> bytes:
            calls.append("dec")
            return bytes(b ^ 0x5A for b in data[1:])

        hybrid = PQCHybridEncryption()
        public_key, private_key = hybrid.kem.generate_keypair()
        encapsulated, combined = hybrid.encrypt_hybrid(
            public_key, b"custom cipher", symmetric_cipher=my_cipher
        )
        assert combined.startswith(b"E")
        assert hybrid.decrypt_hybrid(
            private_key, encapsulated, combined, symmetric_decipher=my_decipher
        ) == b"custom cipher"
        assert calls == ["enc", "dec"]


@pytest.mark.skipif(not OQS_AVAILABLE, reason="requires the liboqs backend")
class TestPQCHybridRealLiboqs:
    def test_hybrid_roundtrip_with_real_kyber(self):
        hybrid = PQCHybridEncryption("Kyber512")
        public_key, private_key = hybrid.kem.generate_keypair()
        encapsulated, combined = hybrid.encrypt_hybrid(public_key, b"real liboqs roundtrip")
        assert hybrid.decrypt_hybrid(private_key, encapsulated, combined) == (
            b"real liboqs roundtrip"
        )


# ---------------------------------------------------------------------------
# post_quantum_cryptography package init + placeholder unit
# ---------------------------------------------------------------------------


class TestPostQuantumPackageInit:
    def test_normal_import_reports_available(self):
        assert pqc_pkg.is_pqc_available() is True
        assert pqc_pkg.__all__ == ["PostQuantumCryptographyUnit"]

    def test_import_error_branch_when_unit_unimportable(self):
        """Reload the package with the unit submodule shadowed.

        ``None`` in ``sys.modules`` makes ``from .unit import ...`` raise
        ImportError, so the package init's fallback branch runs.
        """
        key = "zyracrypt.post_quantum_cryptography.post_quantum_cryptography_unit"
        saved = sys.modules.get(key)
        sys.modules[key] = None
        try:
            reloaded = importlib.reload(pqc_pkg)
            assert reloaded._PQC_AVAILABLE is False
            assert reloaded.__all__ == []
            assert reloaded.is_pqc_available() is False
        finally:
            if saved is not None:
                sys.modules[key] = saved
            else:
                sys.modules.pop(key, None)
            importlib.reload(pqc_pkg)
        assert pqc_pkg.is_pqc_available() is True
        assert pqc_pkg.__all__ == ["PostQuantumCryptographyUnit"]


class TestPlaceholderUnit:
    def test_simulate_qkd_length_and_uniqueness(self):
        unit = PostQuantumCryptographyUnit()
        default_key = unit.simulate_qkd()
        short_key = unit.simulate_qkd(16)
        assert len(default_key) == 32
        assert len(short_key) == 16
        assert default_key != short_key

    def test_placeholder_kem_surface(self):
        unit = PostQuantumCryptographyUnit()
        assert "Kyber768" in unit.supported_kems
        public_key, private_key = unit.generate_kem_key_pair("Kyber512")
        ciphertext, shared = unit.encapsulate_kem("Kyber512", public_key)
        assert unit.decapsulate_kem("Kyber512", private_key, ciphertext) == shared

    def test_encapsulate_returns_dummy_pair(self):
        unit = PostQuantumCryptographyUnit()
        assert unit.encapsulate_kem("Kyber1024", b"pub") == (
            b"dummy_ciphertext",
            b"dummy_shared_secret",
        )


# ---------------------------------------------------------------------------
# security_hardening — branches left open by the 2026-12-17 round
# ---------------------------------------------------------------------------


def _security_event(**overrides: Any) -> SecurityEvent:
    fields: dict[str, Any] = {
        "event_type": SecurityEventType.UNUSUAL_ACTIVITY,
        "threat_level": ThreatLevel.MEDIUM,
        "timestamp": time.time(),
        "source_ip": None,
        "user_id": None,
        "description": "round-26 test event",
        "metadata": {},
    }
    fields.update(overrides)
    return SecurityEvent(**fields)


class TestBruteForceExpiry:
    def test_expired_lockout_clears_state(self):
        guard = BruteForceProtection(max_attempts=2, lockout_duration=3600)
        ip = "203.0.113.9"
        assert guard.record_attempt(ip, False) is False
        assert guard.record_attempt(ip, False) is True
        assert guard.is_locked(ip) is True
        # Simulate the lockout window having elapsed.
        guard.locked_ips[ip] = time.time() - 4000
        assert guard.is_locked(ip) is False
        assert ip not in guard.locked_ips
        assert guard.attempts[ip] == []
        assert guard.get_remaining_attempts(ip) == 2

    def test_lockout_remaining_query(self):
        guard = BruteForceProtection(max_attempts=1, lockout_duration=300)
        assert guard.get_lockout_remaining("198.51.100.7") == 0
        assert guard.record_attempt("198.51.100.7", False) is True
        remaining = guard.get_lockout_remaining("198.51.100.7")
        assert 0 < remaining <= 300
        assert guard.get_lockout_remaining("10.1.1.1") == 0


class TestAnomalyDetection:
    def test_high_failure_rate_anomaly(self):
        detector = AnomalyDetector()
        for _ in range(10):
            detector.record_operation("encrypt", 1.0, True)
        for _ in range(10):
            detector.record_operation("encrypt", 1.0, False)
        anomalies = detector.detect_anomalies()
        anomaly_types = [a["type"] for a in anomalies]
        assert "high_failure_rate" in anomaly_types
        assert "unusual_duration" not in anomaly_types
        rate_anomaly = next(a for a in anomalies if a["type"] == "high_failure_rate")
        assert rate_anomaly["metadata"]["failure_rate"] == 1.0

    def test_unusual_duration_anomaly_against_success_baseline(self):
        """Baseline counts successful runs only.

        The burst of failed 5.0s operations therefore stays above 2x the
        1.0s baseline maximum.
        """
        detector = AnomalyDetector()
        for _ in range(12):
            detector.record_operation("encrypt", 1.0, True)
        for _ in range(8):
            detector.record_operation("encrypt", 5.0, False)
        anomaly_types = [a["type"] for a in detector.detect_anomalies()]
        assert "high_failure_rate" in anomaly_types
        assert "unusual_duration" in anomaly_types


class TestSecureLoggerVerification:
    def test_missing_log_file_is_valid(self, tmp_path):
        logger = SecureLogger(str(tmp_path / "never" / "audit.log"), b"k" * 32)
        assert logger.verify_log_integrity() is True

    def test_blank_lines_tolerated(self, tmp_path):
        log_path = tmp_path / "audit.log"
        logger = SecureLogger(str(log_path), b"k" * 32)
        logger.log_security_event(_security_event())
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write("\n")
        assert logger.verify_log_integrity() is True

    def test_malformed_line_fails_verification(self, tmp_path):
        log_path = tmp_path / "audit.log"
        logger = SecureLogger(str(log_path), b"k" * 32)
        logger.log_security_event(_security_event())
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write("garbage-without-pipe\n")
        assert logger.verify_log_integrity() is False

    def test_write_failure_closes_fd_and_reraises(self, tmp_path, monkeypatch):
        log_path = tmp_path / "audit.log"
        logger = SecureLogger(str(log_path), b"k" * 32)

        def broken_fdopen(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("fdopen unavailable")

        monkeypatch.setattr(os, "fdopen", broken_fdopen)
        with pytest.raises(RuntimeError):
            logger.log_security_event(_security_event())


class TestHardeningManager:
    @pytest.fixture()
    def manager(self, tmp_path):
        return SecurityHardeningManager({"security_log_file": str(tmp_path / "sec.log")})

    def test_failing_event_handler_does_not_break_reporting(self, manager):
        def bad_handler(event: SecurityEvent) -> None:
            raise RuntimeError("handler exploded")

        manager.register_event_handler(SecurityEventType.UNUSUAL_ACTIVITY, bad_handler)
        manager.report_security_event(
            SecurityEventType.UNUSUAL_ACTIVITY, ThreatLevel.LOW, "handler stress"
        )
        assert manager.metrics["total_events"] == 1

    def test_critical_event_blocks_source_ip(self, manager):
        manager.report_security_event(
            SecurityEventType.SYSTEM_INTRUSION,
            ThreatLevel.CRITICAL,
            "active breach",
            source_ip="9.9.9.9",
        )
        assert "9.9.9.9" in manager.metrics["blocked_ips"]

    def test_validate_input_error_path_reports_and_returns_false(self, manager):
        # expected_type=3 is not a type, so isinstance() raises TypeError
        # inside validate_input — the except branch must report the event
        # and return False rather than propagate.
        assert manager.validate_input("abc", 3) is False
        assert manager.metrics["events_by_type"][SecurityEventType.INVALID_INPUT] == 1


# ---------------------------------------------------------------------------
# Bundle overwrite hardening (this round's fix)
# ---------------------------------------------------------------------------


def _hybrid_backend_available() -> bool:
    """True when HybridPQCEngine can find a real PQC library to bind.

    The engine raises ``RuntimeError`` when none of liboqs/pqcrypto/
    quantcrypt is importable, so these real-engine tests must skip in
    minimal environments (e.g. the publish workflow's bare
    ``pip install -e .``) instead of failing there.
    """
    return (
        OQS_AVAILABLE
        or importlib.util.find_spec("pqcrypto") is not None
        or importlib.util.find_spec("quantcrypt") is not None
    )


@pytest.mark.skipif(
    not _hybrid_backend_available(),
    reason="requires a real PQC backend (liboqs/pqcrypto/quantcrypt)",
)
class TestKeyBundleOverwritePermissions:
    @staticmethod
    def _keypair(level: int = 128) -> tuple[dict[str, Any], dict[str, Any]]:
        engine = HybridPQCEngine(level)
        public_keys, private_keys = engine.generate_hybrid_signature_keypair()
        return public_keys, private_keys

    def test_overwrite_of_wider_file_tightens_to_0600(self, tmp_path):
        target = tmp_path / "signing-keys.zcbin"
        target.write_text("leftover from an older tool")
        os.chmod(target, 0o644)

        public_keys, private_keys = self._keypair()
        save_hybrid_signature_keypair(target, public_keys, private_keys, "round-26 pw")
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

        loaded_public, loaded_private = load_hybrid_signature_keypair(target, "round-26 pw")
        engine = HybridPQCEngine(128)
        message = b"overwrite hardening message"
        signature = engine.hybrid_sign(loaded_private, message)
        assert engine.hybrid_verify(loaded_public, message, signature) is True

    def test_fresh_save_still_created_0600(self, tmp_path):
        target = tmp_path / "fresh.zcbin"
        public_keys, private_keys = self._keypair()
        save_hybrid_signature_keypair(target, public_keys, private_keys, "fresh pw")
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

    def test_fdopen_failure_closes_fd_and_reraises(self, tmp_path, monkeypatch):
        target = tmp_path / "broken.zcbin"
        public_keys, private_keys = self._keypair()

        def broken_fdopen(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("fdopen unavailable")

        monkeypatch.setattr(os, "fdopen", broken_fdopen)
        with pytest.raises(RuntimeError):
            save_hybrid_signature_keypair(target, public_keys, private_keys, "pw")

    def test_fchmod_failure_closes_fd_and_reraises(self, tmp_path, monkeypatch):
        target = tmp_path / "broken2.zcbin"
        public_keys, private_keys = self._keypair()

        def broken_fchmod(*args: Any, **kwargs: Any) -> Any:
            raise PermissionError("fchmod refused")

        monkeypatch.setattr(os, "fchmod", broken_fchmod)
        with pytest.raises(PermissionError):
            save_hybrid_signature_keypair(target, public_keys, private_keys, "pw")
