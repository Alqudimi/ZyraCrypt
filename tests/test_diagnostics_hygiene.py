"""Diagnostics hygiene tests (ROADMAP Week-1 item).

Library modules must not talk to stdout/stderr with ``print()``; diagnostics go
through ``logging`` and user-visible condition changes surface as ``warnings``.
The ``zyracrypt`` CLI (``zyracrypt/cli.py``) is exempt because printing is its
job.

Every behaviour here is verified for both the happy path and the failure path.
"""

import json
import logging
import re
from pathlib import Path

import pytest

import zyracrypt
from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    AlgorithmMigrationManager,
    AlgorithmRegistry,
    AlgorithmStatus,
    VersionedEncryption,
)
from zyracrypt.key_management.envelope_encryption_kms import EnvelopeEncryptionManager
from zyracrypt.advanced_features.memory_encryption_unit import MemoryEncryptionUnit
from zyracrypt.advanced_features.threshold_multisig import MultisigManager
from zyracrypt.post_quantum_cryptography.post_quantum_cryptography_unit import (
    PostQuantumCryptographyUnit,
)
from zyracrypt.specialized_security.secure_deletion_unit import SecureDeletionUnit

# ---------------------------------------------------------------------------
# Regression guard: no print() diagnostics anywhere in the library
# ---------------------------------------------------------------------------


class TestNoPrintDiagnostics:
    PACKAGE_DIR = Path(zyracrypt.__file__).resolve().parent
    PRINT_RE = re.compile(r"(?<![\w.])print\(")

    def test_library_modules_have_no_print_calls(self):
        offenders = []
        for path in sorted(self.PACKAGE_DIR.rglob("*.py")):
            if path.name == "cli.py":  # the CLI legitimately writes to stdout
                continue
            if self.PRINT_RE.search(path.read_text(encoding="utf-8")):
                offenders.append(str(path.relative_to(self.PACKAGE_DIR)))
        assert offenders == [], f"print() diagnostics found in library modules: {offenders}"


# ---------------------------------------------------------------------------
# Post-quantum placeholder unit: logging instead of print
# ---------------------------------------------------------------------------


class TestPostQuantumUnitLogging:
    def test_generate_key_pair_logs_and_writes_nothing_to_stdout(self, caplog, capsys):
        unit = PostQuantumCryptographyUnit()
        with caplog.at_level(
            logging.INFO,
            logger="zyracrypt.post_quantum_cryptography." "post_quantum_cryptography_unit",
        ):
            pub, priv = unit.generate_kem_key_pair("Kyber512")
        assert pub and priv
        assert "Generating dummy key pair for Kyber512" in caplog.text
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""

    def test_encapsulate_and_decapsulate_log_and_stay_silent(self, caplog, capsys):
        unit = PostQuantumCryptographyUnit()
        with caplog.at_level(
            logging.INFO,
            logger="zyracrypt.post_quantum_cryptography." "post_quantum_cryptography_unit",
        ):
            ct, secret = unit.encapsulate_kem("Kyber768", b"pub")
            recovered = unit.decapsulate_kem("Kyber768", b"priv", ct)
        assert recovered == secret
        assert "Encapsulating dummy shared secret for Kyber768" in caplog.text
        assert "Decapsulating dummy shared secret for Kyber768" in caplog.text
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""


# ---------------------------------------------------------------------------
# Envelope encryption: KMS fallback warns instead of printing
# ---------------------------------------------------------------------------


class _ExplodingKMSClient:
    """Fake KMS client whose every call fails (simulates an outage)."""

    def list_keys(self, **kwargs):
        raise RuntimeError("simulated KMS outage")

    def create_key(self, **kwargs):
        raise RuntimeError("simulated KMS outage")


class TestEnvelopeKMSFallback:
    def test_kms_outage_falls_back_to_local_key_with_runtime_warning(self, capsys):
        manager = object.__new__(EnvelopeEncryptionManager)
        manager.kms_available = True
        manager.kms_client = _ExplodingKMSClient()
        manager.use_hsm = False
        manager.master_key_id = None
        manager.local_master_key = None

        with pytest.warns(RuntimeWarning, match="KMS not available"):
            manager._init_master_key()

        # Failure-path behaviour: fallback actually produced a usable local key
        assert manager.master_key_id is None
        assert isinstance(manager.local_master_key, bytes)
        assert len(manager.local_master_key) == 32
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""

    def test_no_kms_configured_builds_local_key_silently(self):
        import warnings as _warnings

        manager = object.__new__(EnvelopeEncryptionManager)
        manager.kms_available = False
        manager.use_hsm = False
        manager.master_key_id = None
        manager.local_master_key = None

        import warnings as _warnings

        with _warnings.catch_warnings():
            _warnings.simplefilter("error")  # any warning would fail the test
            manager._init_master_key()

        assert manager.master_key_id is None
        assert isinstance(manager.local_master_key, bytes)
        assert len(manager.local_master_key) == 32


# ---------------------------------------------------------------------------
# Memory encryption placeholder: RuntimeWarning instead of print
# ---------------------------------------------------------------------------


class TestMemoryEncryptionWarnings:
    def test_encrypt_memory_region_warns_and_returns_data_unchanged(self, capsys):
        unit = MemoryEncryptionUnit()
        payload = b"sensitive-memory-block"
        with pytest.warns(RuntimeWarning, match="not directly implementable"):
            out = unit.encrypt_memory_region(payload)
        assert out == payload
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""

    def test_decrypt_memory_region_warns_and_returns_data_unchanged(self, capsys):
        unit = MemoryEncryptionUnit()
        payload = b"still-not-really-encrypted"
        with pytest.warns(RuntimeWarning, match="not directly implementable"):
            out = unit.decrypt_memory_region(payload)
        assert out == payload
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""

    def test_zeroize_does_not_warn(self):
        unit = MemoryEncryptionUnit()
        buf = bytearray(b"wipe-me")
        import warnings as _warnings

        with _warnings.catch_warnings():
            _warnings.simplefilter("error")
            unit.zeroize_data_in_memory(buf)
        assert buf == bytearray(len(b"wipe-me"))


# ---------------------------------------------------------------------------
# Secure deletion: a failed unlink propagates (fail-closed), never printed
# ---------------------------------------------------------------------------


class TestSecureDeletionLogging:
    def test_successful_erase_removes_file_silently(self, tmp_path, caplog, capsys):
        target = tmp_path / "secret.txt"
        target.write_bytes(b"top secret" * 100)
        SecureDeletionUnit().dod_5220_22_m_erase(str(target))
        assert not target.exists()
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""

    def test_failed_remove_propagates_without_printing(self, tmp_path, monkeypatch, capsys):
        """Fail-closed since the 2026-12-30 dev round: the unlink ``OSError``
        propagates so the caller learns the file survived the erase. The
        diagnostics-hygiene contract is unchanged — nothing reaches
        stdout/stderr (the error travels as an exception, not a print).
        """
        target = tmp_path / "sticky.txt"
        target.write_bytes(b"cannot be removed" * 10)

        def refusing_remove(path):
            raise OSError("permission denied")

        monkeypatch.setattr("os.remove", refusing_remove)
        # Failure path: the error must escape as OSError (the file still exists
        # — swallowing it reported success while the file survived), and must
        # never hit stdout/stderr.
        with pytest.raises(OSError, match="permission denied"):
            SecureDeletionUnit().dod_5220_22_m_erase(str(target))
        assert target.exists()  # removal failed, file kept — reported honestly
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""


# ---------------------------------------------------------------------------
# Multisig manager: corrupt storage is logged, not printed
# ---------------------------------------------------------------------------


class TestMultisigLoadLogging:
    def test_valid_storage_loads_silently(self, tmp_path, capsys):
        store = tmp_path / "multisig.json"
        store.write_text(json.dumps({"policies": {}, "signers": {}, "pending_signatures": {}}))
        manager = MultisigManager(storage_path=str(store))
        assert manager.policies == {}
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""

    def test_corrupt_storage_is_logged_and_swallowed(self, tmp_path, caplog, capsys):
        store = tmp_path / "multisig.json"
        store.write_text("{ this is not valid json !!!")
        manager = MultisigManager(storage_path=str(store))
        # Failure path: defaults kept, error surfaced through logging only
        assert manager.policies == {} and manager.signers == {}
        assert any(
            r.levelno >= logging.ERROR and "Error loading multisig data" in r.getMessage()
            for r in caplog.records
        )
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""


# ---------------------------------------------------------------------------
# Algorithm migration: batch outcome reported through logging
# ---------------------------------------------------------------------------


class TestBatchMigrateLogging:
    def _manager(self) -> AlgorithmMigrationManager:
        return AlgorithmMigrationManager(AlgorithmRegistry())

    def test_successful_migration_logs_info(self, monkeypatch, caplog):
        manager = self._manager()
        monkeypatch.setattr(
            manager,
            "migrate_encrypted_data",
            lambda item, wrapping_key=None: {"migrated": True, "src": item},
        )
        with caplog.at_level(logging.INFO):
            out = manager.batch_migrate([{}])  # {} -> legacy item, migration needed
        assert out and out[0]["migrated"] is True
        assert any("Migrated item" in r.getMessage() for r in caplog.records)

    def test_failed_migration_logs_error_and_keeps_original(self, monkeypatch, caplog):
        manager = self._manager()

        def exploding(item, wrapping_key=None):
            raise ValueError("migration exploded")

        monkeypatch.setattr(manager, "migrate_encrypted_data", exploding)
        original = {"algorithm": "legacy", "payload": "abc"}
        with caplog.at_level(logging.ERROR):
            out = manager.batch_migrate([original])
        assert out == [original]
        assert any(
            r.levelno == logging.ERROR and "Failed to migrate item" in r.getMessage()
            for r in caplog.records
        )


# ---------------------------------------------------------------------------
# Versioned decryption of deprecated/prohibited algorithms
# ---------------------------------------------------------------------------


class TestDeprecatedAlgorithmWarning:
    def test_decrypting_with_deprecated_algorithm_warns_but_succeeds(self):
        registry = AlgorithmRegistry()
        versioned = VersionedEncryption(registry)
        plaintext = b"payload encrypted with an algorithm that later got deprecated"
        encrypted = versioned.encrypt(plaintext, algorithm_id="aes-256-gcm-v1")

        registry.get_algorithm("aes-256-gcm-v1").status = AlgorithmStatus.DEPRECATED
        with pytest.warns(DeprecationWarning, match="deprecated algorithm aes-256-gcm-v1"):
            decrypted = versioned.decrypt(encrypted)
        assert decrypted == plaintext

    def test_decrypting_prohibited_algorithm_raises(self):
        registry = AlgorithmRegistry()
        versioned = VersionedEncryption(registry)
        encrypted = versioned.encrypt(b"do-not-decrypt-me", algorithm_id="aes-256-gcm-v1")

        registry.get_algorithm("aes-256-gcm-v1").status = AlgorithmStatus.PROHIBITED
        with pytest.raises(ValueError, match="Algorithm prohibited"):
            versioned.decrypt(encrypted)
