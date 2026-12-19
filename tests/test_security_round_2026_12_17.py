"""Security-round tests added on 2026-12-17 (scheduled maintenance 2/3).

Covers previously under-tested, security-relevant modules:

- ``advanced_features.security_hardening`` — brute-force lockout, the
  integrity-protected SecureLogger (including the bare-filename regression
  fixed this round), input validation and the hardening manager flow.
- ``advanced_features.side_channel_protection`` — GCM-backed power masking
  (fresh nonce, authenticated roundtrip, wrong-key rejection), constant-time
  primitives, cache-attack table lookup and the SideChannelGuard.
- ``specialized_security.steganography_unit`` — LSB embed/extract roundtrip
  and the capacity guard.
- ``key_management.kms_provider`` — LocalDevKMSProvider lifecycle and the
  EnvelopeKeyManager DEK lifecycle.
- ``key_management.enhanced_kdf`` — every KDF algorithm, password hashing
  with the pepper provider, and pepper rotation.
- ``advanced_features.group_e2e_api`` — Flask routes via the test client
  (skipped when the ``api`` extra is not installed).
"""

from __future__ import annotations

import base64
import json
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from zyracrypt.advanced_features.security_hardening import (
    BruteForceProtection,
    SecureLogger,
    SecurityEvent,
    SecurityEventType,
    SecurityHardeningManager,
    ThreatLevel,
)
from zyracrypt.advanced_features.side_channel_protection import (
    CacheAttackProtection,
    ConstantTimeOperations,
    PowerAnalysisProtection,
    SecureMemoryManager,
    SideChannelGuard,
    TimingAttackProtection,
)

# ---------------------------------------------------------------------------
# security_hardening
# ---------------------------------------------------------------------------


class TestBruteForceProtection:
    """Brute-force lockout behaviour."""

    def test_locks_after_max_attempts(self):
        bfp = BruteForceProtection(max_attempts=3, lockout_duration=3600)
        assert bfp.record_attempt("10.0.0.1", False) is False
        assert bfp.record_attempt("10.0.0.1", False) is False
        assert bfp.record_attempt("10.0.0.1", False) is True  # lock on 3rd
        assert bfp.is_locked("10.0.0.1") is True

    def test_successful_attempt_resets_counter(self):
        bfp = BruteForceProtection(max_attempts=3, lockout_duration=3600)
        bfp.record_attempt("10.0.0.2", False)
        bfp.record_attempt("10.0.0.2", False)
        assert bfp.get_remaining_attempts("10.0.0.2") == 1
        bfp.record_attempt("10.0.0.2", True)
        assert bfp.is_locked("10.0.0.2") is False
        assert bfp.get_remaining_attempts("10.0.0.2") == 3

    def test_lockout_remaining_positive_while_locked(self):
        bfp = BruteForceProtection(max_attempts=1, lockout_duration=3600)
        bfp.record_attempt("10.0.0.3", False)
        remaining = bfp.get_lockout_remaining("10.0.0.3")
        assert 0 < remaining <= 3600


class TestSecureLogger:
    """Integrity-protected logging, incl. this round's bare-filename fix."""

    def _event(self, description="test event"):
        return SecurityEvent(
            SecurityEventType.AUTHENTICATION_FAILURE,
            ThreatLevel.LOW,
            1234.5,
            "127.0.0.1",
            None,
            description,
            {"k": "v"},
        )

    def test_bare_filename_accepted(self, tmp_path, monkeypatch):
        # Regression: os.path.dirname("") used to raise FileNotFoundError.
        monkeypatch.chdir(tmp_path)
        sl = SecureLogger("security.log", b"k" * 32)
        sl.log_security_event(self._event())
        assert (tmp_path / "security.log").exists()
        assert sl.verify_log_integrity() is True

    def test_log_file_created_0600(self, tmp_path):
        log_path = tmp_path / "sub" / "sec.log"
        sl = SecureLogger(str(log_path), b"k" * 32)
        sl.log_security_event(self._event())
        assert (oct(os.stat(log_path).st_mode & 0o777)) == "0o600"

    def test_tamper_detected(self, tmp_path):
        log_path = tmp_path / "sec.log"
        sl = SecureLogger(str(log_path), b"k" * 32)
        sl.log_security_event(self._event("first"))
        lines = log_path.read_text().splitlines()
        # Modify the payload but keep the (now stale) HMAC.
        tampered = lines[0].rsplit("|", 1)[0].replace("first", "evil")
        log_path.write_text(tampered + "|" + lines[0].rsplit("|", 1)[1] + "\n")
        assert sl.verify_log_integrity() is False

    def test_fresh_key_rejects_old_entries(self, tmp_path):
        log_path = tmp_path / "sec.log"
        SecureLogger(str(log_path), b"a" * 32).log_security_event(self._event())
        other = SecureLogger(str(log_path), b"b" * 32)
        assert other.verify_log_integrity() is False

    def test_multiple_entries_integrity(self, tmp_path):
        log_path = tmp_path / "sec.log"
        sl = SecureLogger(str(log_path), b"k" * 32)
        for i in range(3):
            sl.log_security_event(self._event(f"event {i}"))
        assert sl.verify_log_integrity() is True


class TestSecurityHardeningManager:
    """Manager-level validation, auth flow and status reporting."""

    @pytest.fixture()
    def manager(self, tmp_path):
        return SecurityHardeningManager({"security_log_file": str(tmp_path / "sec.log")})

    def test_validate_input_accepts_valid(self, manager):
        assert manager.validate_input("hello", str, max_length=10) is True
        assert manager.validate_input(b"xy", bytes, max_length=2) is True

    def test_validate_input_rejects_wrong_type(self, manager):
        assert manager.validate_input(123, str) is False
        assert manager.validate_input(b"x", str) is False

    def test_validate_input_rejects_oversized(self, manager):
        assert manager.validate_input("a" * 11, str, max_length=10) is False

    def test_check_authentication_lockout_cycle(self, manager):
        ip = "192.168.1.50"
        for _ in range(5):
            assert manager.check_authentication(ip, False) is True
        # Locked: further attempts are refused with a brute-force event.
        assert manager.check_authentication(ip, False) is False
        status = manager.get_security_status()
        assert status["total_security_events"] > 0
        assert status["events_by_type"][SecurityEventType.BRUTE_FORCE_ATTEMPT] >= 2
        assert status["log_integrity_valid"] is True
        # Only CRITICAL events populate blocked_ips (HIGH only logs).
        assert status["blocked_ips_count"] == 0

    def test_monitor_operation_records_baseline_and_flags_slow_ops(self, manager):
        # Baseline needs >= 10 samples; anomaly detection needs >= 20.
        for _ in range(20):
            manager.monitor_operation("encrypt", 0.5, True)
        status = manager.get_security_status()
        assert status["anomaly_detector_baseline_size"] >= 1

        events_before = status["total_security_events"]
        # A 10x-slower operation must raise an UNUSUAL_ACTIVITY event.
        manager.monitor_operation("encrypt", 5.0, True)
        assert manager.get_security_status()["total_security_events"] > events_before

    def test_event_handler_invoked(self, manager):
        seen = []
        manager.register_event_handler(
            SecurityEventType.INVALID_INPUT,
            lambda event: seen.append(event.description),
        )
        manager.validate_input(123, str)
        assert len(seen) == 1


# ---------------------------------------------------------------------------
# side_channel_protection
# ---------------------------------------------------------------------------


class TestPowerMaskingGCM:
    """The 2026-12-15 ECB→GCM change: authenticated, fresh-nonce masking."""

    def test_roundtrip(self):
        key = os.urandom(32)
        plaintext = b"power-masked payload" * 10
        nonce, ciphertext, tag = PowerAnalysisProtection.power_masking_aes_operation(key, plaintext)
        assert len(nonce) == 12
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        assert decryptor.update(ciphertext) + decryptor.finalize() == plaintext

    def test_fresh_nonce_per_call(self):
        key = os.urandom(32)
        args = (key, b"same plaintext")
        first = PowerAnalysisProtection.power_masking_aes_operation(*args)
        second = PowerAnalysisProtection.power_masking_aes_operation(*args)
        assert first[0] != second[0]  # nonce reuse would break GCM security
        assert first[1] != second[1]  # ciphertexts differ as a consequence

    def test_ciphertext_tampering_detected(self):
        key = os.urandom(32)
        nonce, ciphertext, tag = PowerAnalysisProtection.power_masking_aes_operation(
            key, b"authenticate me"
        )
        bad = bytearray(ciphertext)
        bad[0] ^= 0x01
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.update(bytes(bad))
        with pytest.raises(InvalidTag):
            decryptor.finalize()

    def test_wrong_key_fails(self):
        key = os.urandom(32)
        nonce, ciphertext, tag = PowerAnalysisProtection.power_masking_aes_operation(key, b"secret")
        decryptor = Cipher(algorithms.AES(os.urandom(32)), modes.GCM(nonce, tag)).decryptor()
        decryptor.update(ciphertext)
        with pytest.raises(InvalidTag):
            decryptor.finalize()


class TestConstantTimePrimitives:
    """Timing/cache-attack countermeasures."""

    def test_constant_time_compare(self):
        eq = TimingAttackProtection.constant_time_compare
        assert eq(b"same", b"same") is True
        assert eq(b"same", b"diff") is False
        assert eq(b"", b"") is True

    def test_string_compare_unicode(self):
        eq = TimingAttackProtection.constant_time_string_compare
        assert eq("مرحبا", "مرحبا") is True
        assert eq("مرحبا", "وداعا") is False

    def test_double_hmac_verify(self):
        verify = TimingAttackProtection.timing_safe_hmac_verify
        key = b"hmac-key"
        assert verify(b"token-a", b"token-a", key) is True
        assert verify(b"token-a", b"token-b", key) is False

    def test_constant_time_select(self):
        select = ConstantTimeOperations.constant_time_select
        assert select(True, b"\x01\x02", b"\x03\x04") == b"\x01\x02"
        assert select(False, b"\x01\x02", b"\x03\x04") == b"\x03\x04"
        with pytest.raises(ValueError):
            select(True, b"a", b"bb")

    def test_memset_and_secure_zero(self):
        data = bytearray(b"sensitive")
        ConstantTimeOperations.constant_time_memset(data, 0xAA, len(data))
        assert data == bytearray(b"\xaa" * 9)
        ConstantTimeOperations.secure_zero(data)
        assert data == bytearray(9)

    def test_table_lookup_bounds(self):
        table = [b"aaaa", b"bbbb", b"cccc"]
        assert CacheAttackProtection.constant_time_table_lookup(table, 1) == b"bbbb"
        assert CacheAttackProtection.constant_time_table_lookup(table, 2) == b"cccc"
        with pytest.raises(ValueError):
            CacheAttackProtection.constant_time_table_lookup(table, 3)
        with pytest.raises(ValueError):
            CacheAttackProtection.constant_time_table_lookup([], 0)

    def test_side_channel_guard_context_and_decorator(self):
        guard = SideChannelGuard(random_delay=False)
        with guard:
            assert guard.secure_compare(b"key-a", b"key-a") is True
            assert guard.secure_compare(b"key-a", b"key-b") is False
            assert len(guard.secure_random(16)) == 16

        @SideChannelGuard(random_delay=False)
        def protected(value: bytes) -> bytes:
            return value[::-1]

        assert protected(b"abcdef") == b"fedcba"

    def test_secure_memory_manager_roundtrip(self):
        manager = SecureMemoryManager()
        buf = manager.allocate_secure(64)
        assert isinstance(buf, bytearray) and len(buf) == 64
        secret = b"topsecret!"  # exactly 10 bytes
        buf[: len(secret)] = secret
        assert bytes(buf[: len(secret)]) == secret
        manager.secure_free(buf)
        assert len(buf) == 64  # zeroize must not change the buffer size
        assert buf == bytearray(64)
        manager.cleanup_all()


# ---------------------------------------------------------------------------
# steganography_unit
# ---------------------------------------------------------------------------


class TestSteganography:
    """LSB embed/extract roundtrip and the capacity guard."""

    @pytest.fixture()
    def image_path(self, tmp_path):
        pytest.importorskip("PIL")
        from PIL import Image

        img = Image.new("RGB", (64, 64), color=(200, 100, 50))
        path = tmp_path / "cover.png"
        img.save(path)
        return str(path)

    def test_embed_extract_roundtrip(self, image_path, tmp_path):
        from zyracrypt.specialized_security.steganography_unit import SteganographyUnit

        unit = SteganographyUnit()
        payload = b"hidden secret \xf0\x9f\x94\x92 payload"
        out = str(tmp_path / "stego.png")
        unit.embed_data(image_path, payload, out)
        assert unit.extract_data(out) == payload

    def test_capacity_guard(self, image_path, tmp_path):
        from zyracrypt.specialized_security.steganography_unit import SteganographyUnit

        unit = SteganographyUnit()
        # 64x64x3 = 12288 bit capacity; try to embed far more.
        with pytest.raises(ValueError, match="too large"):
            unit.embed_data(image_path, os.urandom(4096), str(tmp_path / "stego2.png"))


# ---------------------------------------------------------------------------
# kms_provider
# ---------------------------------------------------------------------------


class TestLocalDevKMSProvider:
    """Local KMS lifecycle: generate → encrypt/decrypt → wrap → rotate → delete."""

    def test_full_lifecycle(self, tmp_path):
        from zyracrypt.key_management.kms_provider import KeyPurpose, LocalDevKMSProvider

        kms = LocalDevKMSProvider(storage_path=str(tmp_path / "keys.json"))
        key_id = kms.generate_key("AES-256", KeyPurpose.ENCRYPTION)
        plaintext = b"kms payload \x00\x01 with binary"

        ct = kms.encrypt(key_id, plaintext)
        assert ct != plaintext
        assert kms.decrypt(key_id, ct) == plaintext

        # Context-bound AAD: wrong context must fail.
        with pytest.raises(Exception):
            kms.decrypt(key_id, ct, context={"env": "prod"})

        # Persistence: a second provider instance reads the same store.
        kms2 = LocalDevKMSProvider(storage_path=str(tmp_path / "keys.json"))
        assert kms2.decrypt(key_id, ct) == plaintext

    def test_unknown_key_rejected(self, tmp_path):
        from zyracrypt.key_management.kms_provider import LocalDevKMSProvider

        kms = LocalDevKMSProvider(storage_path=str(tmp_path / "keys.json"))
        with pytest.raises(ValueError, match="not found"):
            kms.encrypt("missing-key", b"data")

    def test_wrap_unwrap_and_rotate(self, tmp_path):
        from zyracrypt.key_management.kms_provider import KeyPurpose, LocalDevKMSProvider

        kms = LocalDevKMSProvider(storage_path=str(tmp_path / "keys.json"))
        kek = kms.generate_key("AES-256", KeyPurpose.KEY_WRAPPING)
        dek = os.urandom(32)

        wrapped = kms.wrap_key(kek, dek)
        assert wrapped != dek
        assert kms.unwrap_key(kek, wrapped) == dek

        metadata = kms.get_key_metadata(kek)
        assert metadata["algorithm"] == "AES-256"

        # Rotating the KEK mints fresh material under a fresh id.
        new_id = kms.rotate_key(kek)
        assert new_id != kek
        assert kms.get_key_metadata(new_id)["algorithm"] == "AES-256"
        # Old key material stays usable during the rotation grace period...
        assert kms.unwrap_key(kek, wrapped) == dek
        assert kms.get_key_metadata(kek)["status"] == "rotated"
        # ...while the new material cannot unwrap blobs wrapped under the old.
        with pytest.raises(InvalidTag):
            kms.unwrap_key(new_id, wrapped)

    def test_unsupported_spec(self, tmp_path):
        from zyracrypt.key_management.kms_provider import KeyPurpose, LocalDevKMSProvider

        kms = LocalDevKMSProvider(storage_path=str(tmp_path / "keys.json"))
        with pytest.raises(ValueError, match="Unsupported"):
            kms.generate_key("RSA-8192", KeyPurpose.SIGNING)


class TestEnvelopeKeyManager:
    """DEK lifecycle on top of the local KMS."""

    def test_dek_lifecycle(self, tmp_path):
        from zyracrypt.key_management.kms_provider import (
            EnvelopeKeyManager,
            KeyPurpose,
            LocalDevKMSProvider,
        )

        kms = LocalDevKMSProvider(storage_path=str(tmp_path / "kms.json"))
        ekm = EnvelopeKeyManager(kms, storage_path=str(tmp_path / "envelope.json"))
        dek_id = ekm.generate_dek("AES-256", KeyPurpose.ENCRYPTION)
        material = ekm.get_dek(dek_id)
        assert len(material) == 32

        # Stored wrapped, never plaintext
        raw = json.loads((tmp_path / "envelope.json").read_text())
        blob = json.dumps(raw)
        assert base64.b64encode(material).decode() not in blob

        assert ekm.list_keys() != []

        # Rotate: same logical key, fresh material.
        new_id = ekm.rotate_dek(dek_id)
        assert new_id != dek_id

        assert ekm.delete_key(new_id) is True

    def test_kek_rewrap(self, tmp_path):
        from zyracrypt.key_management.kms_provider import (
            EnvelopeKeyManager,
            KeyPurpose,
            LocalDevKMSProvider,
        )

        kms = LocalDevKMSProvider(storage_path=str(tmp_path / "kms.json"))
        ekm = EnvelopeKeyManager(kms, storage_path=str(tmp_path / "env.json"))
        dek_id = ekm.generate_dek("AES-256", KeyPurpose.ENCRYPTION)
        old_material = ekm.get_dek(dek_id)

        new_kek = kms.generate_key("AES-256", KeyPurpose.KEY_WRAPPING)
        rewrapped = ekm.rewrap_keys(ekm.master_kek_id, new_kek)
        assert dek_id in rewrapped
        assert ekm.get_dek(dek_id) == old_material  # material unchanged


# ---------------------------------------------------------------------------
# enhanced_kdf
# ---------------------------------------------------------------------------


def _light_params(algorithm):
    from zyracrypt.key_management.enhanced_kdf import KDFParameters

    return KDFParameters(
        algorithm=algorithm,
        iterations=2,
        memory_cost=1024,
        parallelism=1,
        salt_length=16,
        output_length=32,
    )


class TestEnhancedKDF:
    """Every KDF algorithm derives deterministic, salt-sensitive output."""

    @pytest.mark.parametrize(
        "algorithm",
        [
            "ARGON2ID",
            "ARGON2I",
            "ARGON2D",
            "PBKDF2_SHA256",
            "PBKDF2_SHA512",
            "SCRYPT",
            "HKDF_SHA256",
            "HKDF_SHA512",
        ],
    )
    def test_derive_all_algorithms(self, algorithm):
        from zyracrypt.key_management.enhanced_kdf import (
            EnhancedKDF,
            KDFAlgorithm,
        )

        kdf = EnhancedKDF(enable_pepper=False)
        salt = os.urandom(16)
        params = _light_params(KDFAlgorithm[algorithm])
        out = kdf.derive_key(b"password", salt, parameters=params)
        assert len(out) == 32
        # Deterministic for identical input, changes with the salt.
        assert kdf.derive_key(b"password", salt, parameters=params) == out
        assert kdf.derive_key(b"password", os.urandom(16), parameters=params) != out

    def test_hash_and_verify_password(self):
        from zyracrypt.key_management.enhanced_kdf import EnhancedKDF

        kdf = EnhancedKDF(enable_pepper=False)
        digest = kdf.hash_password("correct horse")
        assert digest.startswith("$argon2")
        assert kdf.verify_password("correct horse", digest) is True
        assert kdf.verify_password("wrong horse", digest) is False

    def test_pepper_changes_output_and_rotates(self, tmp_path):
        from zyracrypt.key_management.enhanced_kdf import (
            KMSPepperProvider,
        )
        from zyracrypt.key_management.kms_provider import LocalDevKMSProvider

        kms = LocalDevKMSProvider(storage_path=str(tmp_path / "kms.json"))
        provider = KMSPepperProvider(kms)
        pepper1 = provider.get_pepper("ctx")
        assert len(pepper1) >= 16
        # Stable within a generation
        assert provider.get_pepper("ctx") == pepper1

        provider.rotate_pepper("ctx")
        pepper2 = provider.get_pepper("ctx")
        assert pepper2 != pepper1


# ---------------------------------------------------------------------------
# group_e2e_api (optional flask extra)
# ---------------------------------------------------------------------------


flask = pytest.importorskip("flask", reason="zyracrypt[api] extra not installed")


@pytest.fixture()
def api_client():
    from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

    api = GroupE2EAPI()
    api.app.config["TESTING"] = True
    with api.app.test_client() as client:
        yield client


class TestGroupE2EAPIRoutes:
    """HTTP surface of the group E2E API (Flask test client)."""

    def test_health(self, api_client):
        resp = api_client.get("/api/health")
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["status"] == "healthy"

    def test_create_group_missing_field_400(self, api_client):
        resp = api_client.post("/api/groups", json={"group_id": "g1", "creator_id": "alice"})
        assert resp.status_code == 400
        assert "error" in resp.get_json()

    def test_full_group_message_flow(self, api_client):
        # Real EC member keys: since the 2026-12-20 hardening, key
        # distribution wraps the group key with the member's public key, so
        # registered keys must be loadable PEM public keys.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        def _pem() -> str:
            priv = ec.generate_private_key(ec.SECP256R1())
            return priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode()

        alice_key, bob_key = _pem(), _pem()

        resp = api_client.post(
            "/api/groups",
            json={
                "group_id": "team",
                "creator_id": "alice",
                "creator_public_key": alice_key,
            },
        )
        assert resp.status_code == 200
        assert resp.get_json()["success"] is True

        resp = api_client.get("/api/groups/team")
        assert resp.status_code == 200
        assert "bob" not in resp.get_json()["data"]["members"]

        resp = api_client.post(
            "/api/groups/team/members",
            json={
                "new_member_id": "bob",
                "new_member_public_key": bob_key,
                "inviter_id": "alice",
            },
        )
        assert resp.status_code == 200
        key_distribution = resp.get_json()["data"]["key_distribution"]
        assert key_distribution["status"] == "key_distributed"
        assert key_distribution["new_member_id"] == "bob"
        # Nested binary payloads must arrive as base64 strings, not raw bytes.
        # No plaintext wrap secret (the old ``temp_key``) may appear.
        nested = key_distribution["encrypted_key_data"]
        assert nested["scheme"] == "ecies-p256"
        for field in ("iv", "ciphertext", "tag", "ephemeral_public_key"):
            assert isinstance(nested[field], str)
        assert "temp_key" not in nested
        assert "encrypted_group_key" not in nested

        message = "رسالة سرية بين الفريق"
        resp = api_client.post(
            "/api/groups/team/messages",
            json={"sender_id": "alice", "message": message},
        )
        assert resp.status_code == 200
        counter = resp.get_json()["data"]["message_counter"]

        resp = api_client.get(f"/api/groups/team/messages/{counter}?recipient_id=alice")
        assert resp.status_code == 200
        assert resp.get_json()["data"]["message"] == message

        resp = api_client.get("/api/groups/team/messages?limit=10")
        assert resp.status_code == 200
        assert resp.get_json()["data"]["count"] == 1

    def test_decrypt_requires_recipient(self, api_client):
        api_client.post(
            "/api/groups",
            json={
                "group_id": "g2",
                "creator_id": "alice",
                "creator_public_key": "zk",
            },
        )
        resp = api_client.get("/api/groups/g2/messages/1")
        assert resp.status_code == 400

    def test_unknown_group_500(self, api_client):
        resp = api_client.post(
            "/api/groups/ghost/messages",
            json={"sender_id": "alice", "message": "hi"},
        )
        assert resp.status_code == 500
        assert "error" in resp.get_json()

    def test_key_export_unknown_member_404(self, api_client):
        api_client.post(
            "/api/groups",
            json={
                "group_id": "g3",
                "creator_id": "alice",
                "creator_public_key": "zk",
            },
        )
        resp = api_client.get("/api/groups/g3/key-export/ghost")
        assert resp.status_code == 404

    def test_remove_member(self, api_client):
        api_client.post(
            "/api/groups",
            json={
                "group_id": "g4",
                "creator_id": "alice",
                "creator_public_key": "zk",
            },
        )
        api_client.post(
            "/api/groups/g4/members",
            json={
                "new_member_id": "bob",
                "new_member_public_key": "bk",
                "inviter_id": "alice",
            },
        )
        resp = api_client.delete("/api/groups/g4/members/bob", json={"remover_id": "alice"})
        assert resp.status_code == 200
        assert resp.get_json()["data"]["removed_member_id"] == "bob"
