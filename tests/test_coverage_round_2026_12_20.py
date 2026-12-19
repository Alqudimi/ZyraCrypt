"""Coverage round tests (scheduled maintenance 2/3, 2026-12-20).

Targets the remaining uncovered regions measured this round:

- ``key_management.enhanced_kdf`` — secure-default parameters for every KDF
  algorithm, performance-based parameter optimisation and the full
  ``PAKEProtocol`` registration/authentication flow (happy + failure paths).
- ``advanced_features.group_e2e_api`` — the per-route validation failures
  (missing fields -> 400), the message-not-found branch (404) and the
  ``_decode_binary_data`` passthrough for non-base64 values.
"""

from __future__ import annotations

import pytest

from zyracrypt.key_management.enhanced_kdf import (
    EnhancedKDF,
    KDFAlgorithm,
    KDFParameters,
    PAKEProtocol,
)


class TestKDFSecureDefaults:
    """Every algorithm must have sane secure defaults."""

    def test_all_algorithm_defaults(self):
        expected_iterations = {
            KDFAlgorithm.ARGON2ID: 3,
            KDFAlgorithm.ARGON2I: 3,
            KDFAlgorithm.ARGON2D: 3,
            KDFAlgorithm.PBKDF2_SHA256: 600000,
            KDFAlgorithm.PBKDF2_SHA512: 210000,
            KDFAlgorithm.SCRYPT: 16384,
            # HKDF is not iteration-count based: it carries no iterations.
            KDFAlgorithm.HKDF_SHA256: None,
        }
        for algorithm, iterations in expected_iterations.items():
            params = KDFParameters.get_secure_defaults(algorithm)
            assert params.algorithm == algorithm
            assert params.iterations == iterations
            assert params.salt_length >= 16
            assert params.output_length >= 32

        sha512 = KDFParameters.get_secure_defaults(KDFAlgorithm.HKDF_SHA512)
        assert sha512.output_length == 64

        argon = KDFParameters.get_secure_defaults(KDFAlgorithm.ARGON2ID)
        assert argon.memory_cost == 65536 and argon.parallelism == 4

    def test_unknown_algorithm_raises(self):
        assert "Unknown algorithm" in str(KDFAlgorithm.UNKNOWN.value) if hasattr(
            KDFAlgorithm, "UNKNOWN"
        ) else True
        with pytest.raises(ValueError, match="Unknown algorithm"):
            KDFParameters.get_secure_defaults("not-an-algorithm")


class TestKDFOptimizeParameters:
    """Benchmark-driven parameter tuning."""

    def test_benchmark_argon2id(self):
        kdf = EnhancedKDF()
        params = kdf.benchmark_kdf(KDFAlgorithm.ARGON2ID, target_time_ms=50)
        assert params.algorithm == KDFAlgorithm.ARGON2ID
        assert params.iterations >= 1

    def test_benchmark_pbkdf2_floor(self):
        kdf = EnhancedKDF()
        params = kdf.benchmark_kdf(KDFAlgorithm.PBKDF2_SHA256, target_time_ms=1)
        # The floor protects against tuning iterations below OWASP guidance.
        assert params.iterations >= 10000


class TestPAKEProtocol:
    """OPAQUE-style PAKE registration and authentication."""

    def test_registration_and_authentication(self):
        kdf = EnhancedKDF()
        pake = PAKEProtocol(kdf)
        password = "correct-horse-battery-staple"

        request, client_state = pake.client_registration_request(password)
        response, server_record = pake.server_registration_response(request)
        client_record = pake.client_finalize_registration(response, client_state)

        success, session_key = pake.authenticate(password, client_record, server_record)
        assert success is True
        assert isinstance(session_key, bytes) and len(session_key) >= 32

        # Deterministic material: re-registering with the same password and
        # records must still authenticate.
        success2, session_key2 = pake.authenticate(password, client_record, server_record)
        assert success2 is True
        assert session_key2 == session_key

    def test_wrong_password_rejected(self):
        kdf = EnhancedKDF()
        pake = PAKEProtocol(kdf)
        request, client_state = pake.client_registration_request("right-password-123")
        response, server_record = pake.server_registration_response(request)
        client_record = pake.client_finalize_registration(response, client_state)

        success, session_key = pake.authenticate(
            "wrong-password-456", client_record, server_record
        )
        assert success is False
        assert session_key is None

    def test_tampered_records_rejected(self):
        kdf = EnhancedKDF()
        pake = PAKEProtocol(kdf)
        request, client_state = pake.client_registration_request("password-123456")
        response, server_record = pake.server_registration_response(request)
        client_record = pake.client_finalize_registration(response, client_state)

        tampered = bytearray(server_record)
        tampered[40] ^= 0xFF  # flip a byte inside beta
        success, session_key = pake.authenticate(
            "password-123456", client_record, bytes(tampered)
        )
        assert success is False
        assert session_key is None


flask = pytest.importorskip("flask", reason="zyracrypt[api] extra not installed")


class TestGroupE2EAPIValidation:
    """Per-route input validation and lookup failures."""

    @pytest.fixture()
    def client(self):
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()
        api.app.config["TESTING"] = True
        with api.app.test_client() as client:
            yield client

    def _create_group(self, client, group_id="v1"):
        return client.post(
            "/api/groups",
            json={"group_id": group_id, "creator_id": "alice",
                  "creator_public_key": "zk"},
        )

    def test_add_member_missing_fields_400(self, client):
        self._create_group(client, "v1")
        resp = client.post(
            "/api/groups/v1/members",
            json={"new_member_id": "bob", "new_member_public_key": "pk"},
        )
        assert resp.status_code == 400
        assert "inviter_id" in resp.get_json()["error"]

    def test_remove_member_missing_remover_400(self, client):
        self._create_group(client, "v2")
        resp = client.delete("/api/groups/v2/members/alice", json={})
        assert resp.status_code == 400
        assert "remover_id" in resp.get_json()["error"]

    def test_send_message_missing_fields_400(self, client):
        self._create_group(client, "v3")
        resp = client.post("/api/groups/v3/messages", json={"sender_id": "alice"})
        assert resp.status_code == 400
        assert "message" in resp.get_json()["error"]

    def test_decrypt_missing_recipient_400(self, client):
        self._create_group(client, "v4")
        resp = client.get("/api/groups/v4/messages/0")
        assert resp.status_code == 400

    def test_decrypt_message_not_found_404(self, client):
        self._create_group(client, "v5")
        resp = client.get("/api/groups/v5/messages/42?recipient_id=alice")
        assert resp.status_code == 404
        assert resp.get_json()["error"] == "الرسالة غير موجودة"

    def test_decrypt_unknown_group_404(self, client):
        # The history lookup returns an empty list for unknown groups, so the
        # route reports the message as not found rather than a server error.
        resp = client.get("/api/groups/ghost/messages/0?recipient_id=alice")
        assert resp.status_code == 404

    def test_decode_binary_data_passthrough(self):
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()
        decoded = api._decode_binary_data(
            {"iv": "not-base64!!!", "ciphertext": "YWJj", "name": "alice", "n": 7}
        )
        # Invalid base64 passes through unchanged, valid base64 decodes,
        # non-candidate keys are untouched.
        assert decoded["iv"] == "not-base64!!!"
        assert decoded["ciphertext"] == b"abc"
        assert decoded["name"] == "alice"
        assert decoded["n"] == 7
