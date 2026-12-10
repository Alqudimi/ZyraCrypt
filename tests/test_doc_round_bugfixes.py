"""Regression tests for the two bugs surfaced while verifying docs examples
for the 2.3.1 documentation round.

1. ``SecureKeyStorage`` wrote ``master.salt`` before ensuring the storage
   directory existed, so first use with a fresh (non-existent) path crashed
   with ``FileNotFoundError``.
2. ``SecurityHardeningManager`` computed audit-log integrity hashes with
   ``hashlib.hmac`` (an attribute that does not exist), so every
   ``report_security_event`` write and every ``verify_log_integrity`` call
   crashed with ``AttributeError``.
"""

import shutil
import tempfile
from pathlib import Path

import pytest

from zyracrypt.advanced_features.security_hardening import (
    SecurityEventType,
    SecurityHardeningManager,
    ThreatLevel,
)
from zyracrypt.key_management.enhanced_key_manager import EnhancedKeyManager


class TestSecureKeyStorageFreshDirectory:
    """SecureKeyStorage must create its storage directory on first use."""

    def test_fresh_directory_is_created_and_key_round_trips(self):
        """Success path: constructor creates the dir; keys persist."""
        path = Path(tempfile.mkdtemp()) / "nested" / "keys"
        try:
            ekm = EnhancedKeyManager(str(path), "correct horse battery staple")
            assert path.is_dir()
            key_id, key = ekm.create_key(algorithm="aes-256", purpose="docs-round")
            assert ekm.get_key(key_id) == key
        finally:
            shutil.rmtree(path.parent, ignore_errors=True)

    def test_salt_file_written_once_and_stable(self):
        """Second manager on the same path reuses the installation salt."""
        path = Path(tempfile.mkdtemp()) / "keys"
        try:
            EnhancedKeyManager(str(path), "passphrase one")
            salt = (path / "master.salt").read_bytes()
            EnhancedKeyManager(str(path), "passphrase one")
            assert (path / "master.salt").read_bytes() == salt
        finally:
            shutil.rmtree(path.parent, ignore_errors=True)


class TestSecurityHardeningAuditIntegrity:
    """The audit-log integrity chain must use the real hmac module."""

    def _manager(self, tmp_path):
        return SecurityHardeningManager(
            {
                "security_log_file": str(tmp_path / "audit.log"),
                "log_integrity_key": b"static-test-integrity-key",
            }
        )

    def test_report_security_event_writes_log(self, tmp_path):
        """Success path: writing an event must not raise AttributeError."""
        sh = self._manager(tmp_path)
        sh.report_security_event(
            SecurityEventType.UNUSUAL_ACTIVITY, ThreatLevel.LOW, "odd access hour"
        )
        assert (tmp_path / "audit.log").exists()

    def test_verify_log_integrity_true_then_false_after_tamper(self, tmp_path):
        """Happy + failure path: verification passes, and fails after tampering."""
        sh = self._manager(tmp_path)
        sh.report_security_event(
            SecurityEventType.INVALID_INPUT, ThreatLevel.MEDIUM, "bad payload"
        )
        assert sh.secure_logger.verify_log_integrity() is True

        log_file = tmp_path / "audit.log"
        lines = log_file.read_text().splitlines()
        tampered = lines[0].replace("bad payload", "evil payload")
        log_file.write_text(tampered + "\n")
        assert sh.secure_logger.verify_log_integrity() is False
