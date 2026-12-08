"""Targeted coverage for previously unexercised branches (quality round 2/3).

Covers the error/degenerate branches of the algorithm-agility module
(migration paths, context creation guards, unsupported algorithms/formats,
migration target resolution) and the PQC-unavailable guards of
``EncryptionFramework.encrypt_hybrid``/``decrypt_hybrid``. Every test asserts
observable behaviour (exception type + message), not just execution.
"""

import pytest

from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    AlgorithmRegistry,
    AlgorithmSpec,
    AlgorithmStatus,
    AlgorithmType,
    CryptographicContext,
    CryptographicProtocol,
    SecurityLevel,
    VersionedEncryption,
    get_algorithm_registry,
)
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework


def _make_registry() -> AlgorithmRegistry:
    return AlgorithmRegistry()


class TestRegistryHelpers:
    def test_get_migration_path_uses_replacement_algorithm(self):
        registry = _make_registry()
        assert registry.get_migration_path("aes-128-cbc-v1") == "aes-256-gcm-v1"

    def test_get_migration_path_falls_back_to_migration_rules(self):
        registry = _make_registry()
        registry.migration_rules["legacy-box"] = "aes-256-gcm-v1"
        assert registry.get_migration_path("legacy-box") == "aes-256-gcm-v1"

    def test_get_migration_path_unknown_returns_none(self):
        registry = _make_registry()
        assert registry.get_migration_path("not-registered") is None

    def test_global_registry_is_shared_and_usable(self):
        registry = get_algorithm_registry()
        assert registry.get_algorithm("aes-256-gcm-v1") is not None


class TestCreateContextGuards:
    def test_unknown_algorithm_rejected(self):
        protocol = CryptographicProtocol(_make_registry())
        with pytest.raises(ValueError, match="Unknown algorithm: nope-v1"):
            protocol.create_context("nope-v1", "op")

    def test_prohibited_algorithm_rejected(self):
        registry = _make_registry()
        registry.get_algorithm("aes-256-gcm-v1").status = AlgorithmStatus.PROHIBITED
        protocol = CryptographicProtocol(registry)
        with pytest.raises(ValueError, match="Algorithm not allowed"):
            protocol.create_context("aes-256-gcm-v1", "op")


class TestEncryptDecryptErrorBranches:
    def test_encrypt_without_any_registered_algorithm(self, versioned=None):
        registry = _make_registry()
        registry.algorithms.clear()  # degenerate registry: nothing recommended
        versioned = VersionedEncryption(registry)
        with pytest.raises(ValueError, match="No suitable encryption algorithm"):
            versioned.encrypt(b"data")

    def test_encrypt_unsupported_cipher_name(self):
        registry = _make_registry()
        registry.register_algorithm(
            AlgorithmSpec(
                algorithm_id="foo-cipher-v1",
                name="FOO-CIPHER",
                algorithm_type=AlgorithmType.SYMMETRIC_ENCRYPTION,
                security_level=SecurityLevel.LEVEL_128,
                status=AlgorithmStatus.APPROVED,
                version="1.0",
                implementation="cryptography",
            )
        )
        versioned = VersionedEncryption(registry)
        with pytest.raises(ValueError, match="Unsupported encryption algorithm: FOO-CIPHER"):
            versioned.encrypt(b"data", algorithm_id="foo-cipher-v1")

    def test_decrypt_unsupported_format_version(self, versioned):
        envelope = versioned.encrypt(b"payload", wrapping_key=b"unit-wrapping-key-1")
        envelope["format_version"] = "9.9"
        with pytest.raises(ValueError, match="Unsupported format version: 9.9"):
            versioned.decrypt(envelope, wrapping_key=b"unit-wrapping-key-1")

    def test_decrypt_v2_unsupported_cipher_name(self):
        registry = _make_registry()
        registry.register_algorithm(
            AlgorithmSpec(
                algorithm_id="foo-cipher-v1",
                name="FOO-CIPHER",
                algorithm_type=AlgorithmType.SYMMETRIC_ENCRYPTION,
                security_level=SecurityLevel.LEVEL_128,
                status=AlgorithmStatus.APPROVED,
                version="1.0",
                implementation="cryptography",
            )
        )
        versioned = VersionedEncryption(registry)
        protocol = CryptographicProtocol(registry)
        context = protocol.create_context("foo-cipher-v1", "op")
        envelope = {
            "algorithm": "foo-cipher-v1",
            "iv": b"0" * 12,
            "ciphertext": b"junk",
            "tag": b"0" * 16,
            "context": versioned.serialize_context(context),
            "format_version": "2.0",
        }
        with pytest.raises(ValueError, match="Unsupported algorithm: FOO-CIPHER"):
            versioned.decrypt(envelope)

    def test_decrypt_v1_unsupported_legacy_algorithm(self, versioned):
        with pytest.raises(ValueError, match="Unsupported legacy algorithm: rotor-cipher"):
            versioned.decrypt({"algorithm": "rotor-cipher", "format_version": "1.0"})


class TestMigrationTargetResolution:
    def test_migrate_uses_registry_migration_path(self):
        registry = _make_registry()
        # Make chacha deprecated-but-decryptable with a declared replacement
        spec = registry.get_algorithm("chacha20-poly1305-v1")
        spec.replacement_algorithm = "aes-256-gcm-v1"
        versioned = VersionedEncryption(registry)
        envelope = versioned.encrypt(
            b"migrate through the declared path",
            algorithm_id="chacha20-poly1305-v1",
            wrapping_key=b"unit-wrapping-key-1",
        )
        spec.status = AlgorithmStatus.DEPRECATED  # flip after encryption

        from zyracrypt.core_cryptography.algorithm_agility_versioning import (
            AlgorithmMigrationManager,
        )

        migrated = AlgorithmMigrationManager(registry).migrate_encrypted_data(
            envelope, wrapping_key=b"unit-wrapping-key-1"
        )
        # Target resolved via get_migration_path -> replacement algorithm
        assert migrated["algorithm"] == "aes-256-gcm-v1"
        assert versioned.decrypt(migrated, wrapping_key=b"unit-wrapping-key-1") == (
            b"migrate through the declared path"
        )

    def test_check_migration_needed_prohibited(self):
        registry = _make_registry()
        migrator_versioned = VersionedEncryption(registry)
        protocol = CryptographicProtocol(registry)
        context = protocol.create_context("chacha20-poly1305-v1", "op")

        from zyracrypt.core_cryptography.algorithm_agility_versioning import (
            AlgorithmMigrationManager,
        )

        needs, reason = AlgorithmMigrationManager(registry).check_migration_needed(
            {"context": migrator_versioned.serialize_context(context), "format_version": "2.0"}
        )
        assert needs is False  # chacha20 snapshot is approved

        # check_migration_needed evaluates the snapshot embedded in the
        # envelope, so mark the snapshot itself prohibited
        context.algorithm_spec.status = AlgorithmStatus.PROHIBITED
        needs, reason = AlgorithmMigrationManager(registry).check_migration_needed(
            {"context": migrator_versioned.serialize_context(context), "format_version": "2.0"}
        )
        assert needs and "prohibited" in reason

    def test_check_migration_needed_deprecated_expired(self):
        import time

        registry = _make_registry()
        spec = registry.get_algorithm("aes-128-cbc-v1")
        spec.deprecation_date = time.time() - 10  # expired
        versioned = VersionedEncryption(registry)
        protocol = CryptographicProtocol(registry)
        context = protocol.create_context("aes-128-cbc-v1", "op")
        envelope = {"context": versioned.serialize_context(context), "format_version": "2.0"}
        from zyracrypt.core_cryptography.algorithm_agility_versioning import (
            AlgorithmMigrationManager,
        )

        needs, reason = AlgorithmMigrationManager(registry).check_migration_needed(envelope)
        assert needs and "has expired" in reason

    def test_check_migration_needed_deprecated_not_expired(self):
        import time

        registry = _make_registry()
        registry.get_algorithm("aes-128-cbc-v1").deprecation_date = time.time() + 3600
        versioned = VersionedEncryption(registry)
        protocol = CryptographicProtocol(registry)
        context = protocol.create_context("aes-128-cbc-v1", "op")
        envelope = {"context": versioned.serialize_context(context), "format_version": "2.0"}
        from zyracrypt.core_cryptography.algorithm_agility_versioning import (
            AlgorithmMigrationManager,
        )

        needs, reason = AlgorithmMigrationManager(registry).check_migration_needed(envelope)
        assert needs is False and "deprecated but not expired" in reason


class TestEncryptionFrameworkPQCGuards:
    def test_encrypt_hybrid_without_pqc_raises(self):
        framework = EncryptionFramework()
        if framework.pqc_unit is not None:
            pytest.skip("PQC unit available in this environment")
        with pytest.raises(NotImplementedError, match="Post-quantum cryptography unit"):
            framework.encrypt_hybrid(b"data", b"recipient", "Kyber512")

    def test_decrypt_hybrid_without_pqc_raises(self):
        framework = EncryptionFramework()
        if framework.pqc_unit is not None:
            pytest.skip("PQC unit available in this environment")
        with pytest.raises(NotImplementedError, match="Post-quantum cryptography unit"):
            framework.decrypt_hybrid("Kyber512", b"ek", "AES-256-GCM", b"iv", b"ct", b"tag", b"sk")


@pytest.fixture()
def versioned():
    return VersionedEncryption(AlgorithmRegistry())
