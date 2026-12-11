"""Quality-round tests (2026-12-12): security hardening fixes.

Covers the three fixes from the pip-audit / adversarial-review round:

* ``SecureLogger.verify_log_integrity`` now compares HMACs with
  ``hmac.compare_digest`` (constant time) instead of ``!=``;
* audit log files are created with ``0600`` permissions (they hold
  security events and previously inherited the umask, often 0644);
* ``SecureKeyStorage`` PBKDF2 iterations are versioned: new keystores
  persist and use 600000 (OWASP 2023 recommendation), keystores created
  before the round (salt file, no params file) stay on 100000 so their
  keys remain decryptable, and a persisted ``master.kdf.json`` is
  authoritative.
"""

import json
import os
import stat

import pytest

from zyracrypt.advanced_features.security_hardening import (
    SecurityEventType,
    SecurityHardeningManager,
    ThreatLevel,
)
from zyracrypt.key_management.enhanced_key_manager import (
    SecureKeyStorage,
)


class TestAuditLogHardening:
    """Constant-time HMAC verification + 0600 log file permissions."""

    def _manager(self, tmp_path):
        return SecurityHardeningManager(
            {
                "security_log_file": str(tmp_path / "audit.log"),
                "log_integrity_key": b"static-test-integrity-key",
            }
        )

    def test_log_file_created_with_owner_only_permissions(self, tmp_path):
        """Success path: the audit log must end up 0600, not umask default."""
        sh = self._manager(tmp_path)
        sh.report_security_event(
            SecurityEventType.UNUSUAL_ACTIVITY, ThreatLevel.LOW, "odd access hour"
        )
        mode = stat.S_IMODE(os.stat(tmp_path / "audit.log").st_mode)
        assert mode == 0o600

    def test_single_bitflip_in_hash_fails_verification(self, tmp_path):
        """Failure path: one flipped hex digit in a stored hash -> False."""
        sh = self._manager(tmp_path)
        sh.report_security_event(
            SecurityEventType.INVALID_INPUT, ThreatLevel.MEDIUM, "bad payload"
        )
        log_file = tmp_path / "audit.log"
        lines = log_file.read_text().splitlines()
        data, digest = lines[0].rsplit("|", 1)
        flipped = ("0" if digest[0] != "0" else "1") + digest[1:]
        log_file.write_text(f"{data}|{flipped}\n")
        assert sh.secure_logger.verify_log_integrity() is False

    def test_tampered_content_fails_verification(self, tmp_path):
        """Failure path: editing the JSON payload must break the chain."""
        sh = self._manager(tmp_path)
        sh.report_security_event(
            SecurityEventType.INVALID_INPUT, ThreatLevel.MEDIUM, "bad payload"
        )
        log_file = tmp_path / "audit.log"
        lines = log_file.read_text().splitlines()
        data, digest = lines[0].rsplit("|", 1)
        data = data.replace("bad payload", "evil payload")
        log_file.write_text(f"{data}|{digest}\n")
        assert sh.secure_logger.verify_log_integrity() is False

    def test_valid_log_still_verifies(self, tmp_path):
        """Happy path: unchanged log verifies True after the compare fix."""
        sh = self._manager(tmp_path)
        sh.report_security_event(
            SecurityEventType.INVALID_INPUT, ThreatLevel.MEDIUM, "bad payload"
        )
        assert sh.secure_logger.verify_log_integrity() is True


class TestKeystoreKdfVersioning:
    """PBKDF2 iteration count is persisted per keystore, hardened for new ones."""

    def test_fresh_keystore_uses_and_persists_hardened_count(self, tmp_path):
        """New keystores write master.kdf.json with 600000 and use it."""
        storage = SecureKeyStorage(str(tmp_path / "fresh"), "pw")
        assert storage.master_key is not None
        params = json.loads((tmp_path / "fresh" / "master.kdf.json").read_text())
        assert params["iterations"] == SecureKeyStorage.PBKDF2_ITERATIONS == 600000
        assert params["algorithm"] == "PBKDF2-HMAC-SHA256"

    def test_legacy_keystore_keeps_working(self, tmp_path):
        """Salt-only keystore (pre-hardening layout) derives with 100000."""
        path = tmp_path / "legacy"
        path.mkdir()
        salt = os.urandom(32)
        (path / "master.salt").write_bytes(salt)  # legacy layout: no params file
        storage = SecureKeyStorage(str(path), "old-passphrase")
        assert storage._resolve_iterations() == SecureKeyStorage.LEGACY_PBKDF2_ITERATIONS
        # round trip on the legacy count still encrypts/decrypts keys
        from zyracrypt.key_management.enhanced_key_manager import KeyMetadata

        metadata = KeyMetadata("k1", "aes-256-gcm", "encryption", created_at=0.0)
        storage.store_key("k1", b"0123456789abcdef", metadata)
        assert storage.retrieve_key("k1") == b"0123456789abcdef"

    def test_params_file_is_authoritative(self, tmp_path):
        """A persisted count wins over any default (keystores keep deriving)."""
        path = tmp_path / "custom"
        path.mkdir()
        (path / "master.kdf.json").write_text(
            json.dumps({"version": 2, "algorithm": "PBKDF2-HMAC-SHA256",
                        "iterations": 200000})
        )
        storage = SecureKeyStorage(str(path), "pw")
        assert storage._resolve_iterations() == 200000

    def test_invalid_persisted_count_is_rejected(self, tmp_path):
        """Failure path: iterations < 1 in the params file -> ValueError."""
        path = tmp_path / "broken"
        path.mkdir()
        (path / "master.kdf.json").write_text(
            json.dumps({"version": 2, "iterations": 0})
        )
        with pytest.raises(ValueError, match="iteration count"):
            SecureKeyStorage(str(path), "pw")

    def test_reopen_reuses_persisted_count_for_round_trip(self, tmp_path):
        """Re-opening a keystore must derive the same master key."""
        from zyracrypt.key_management.enhanced_key_manager import KeyMetadata

        path = str(tmp_path / "reopen")
        storage = SecureKeyStorage(path, "passphrase")
        metadata = KeyMetadata("k1", "aes-256-gcm", "encryption", created_at=0.0)
        storage.store_key("k1", b"0123456789abcdef", metadata)
        reopened = SecureKeyStorage(path, "passphrase")
        assert reopened.retrieve_key("k1") == b"0123456789abcdef"
