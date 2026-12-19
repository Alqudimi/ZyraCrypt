"""Tests for the hardened group-key export (scheduled maintenance 2/3, 2026-12-20).

Background: ``GroupE2EEncryption.export_group_key_for_member`` used to return
``temp_key`` in plaintext next to the AES-GCM payload, which made the "wrapped
group key" readable by anyone who intercepted the response. This round replaced
that with real public-key wrapping (ECIES over P-256 or RSA-OAEP envelope) and
a member-side unwrapping helper. These tests pin the new behaviour: success
paths, failure paths, and the absence of any plaintext secret in the payload.
"""

from __future__ import annotations

import base64
import json
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from zyracrypt.advanced_features.group_e2e_encryption import (
    GroupE2EEncryption,
    GroupKeyDistribution,
    GroupMessageHistory,
    decrypt_exported_group_key,
)
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.key_management.key_manager import KeyManager


def _ec_pair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key, pem


def _rsa_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key, pem


def _make_group(member_id="bob", member_public_key=None):
    owner_priv, owner_pem = _ec_pair()
    group = GroupE2EEncryption(KeyManager(), EncryptionFramework())
    group.create_group("team", "alice", owner_pem)
    if member_id is not None:
        group.add_member_to_group("team", member_id, member_public_key, "alice")
    return group, owner_priv


class TestExportGroupKeyForMember:
    """Public-key wrapping of the exported group master key."""

    def test_ecies_pem_roundtrip(self):
        bob_priv, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        exported = group.export_group_key_for_member("team", "bob", bob_pem)

        assert exported["scheme"] == "ecies-p256"
        assert set(exported) == {"scheme", "iv", "ciphertext", "tag", "ephemeral_public_key"}

        unwrapped = decrypt_exported_group_key(exported, bob_priv)
        assert unwrapped["group_id"] == "team"
        assert unwrapped["key_version"] == 1
        assert bytes.fromhex(unwrapped["group_master_key"]) == (
            group.groups["team"]["group_master_key"]
        )

    def test_ecies_der_bytes(self):
        bob_priv, bob_pem = _ec_pair()
        der = bob_priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        group, _ = _make_group("bob", der)
        exported = group.export_group_key_for_member("team", "bob", der)
        assert exported["scheme"] == "ecies-p256"
        assert decrypt_exported_group_key(exported, bob_priv)["group_id"] == "team"

    def test_ecies_loaded_key_object(self):
        bob_priv, _ = _ec_pair()
        group, _ = _make_group("bob", bob_priv.public_key())
        exported = group.export_group_key_for_member("team", "bob", bob_priv.public_key())
        assert exported["scheme"] == "ecies-p256"
        assert decrypt_exported_group_key(exported, bob_priv)["key_version"] == 1

    def test_rsa_oaep_envelope_roundtrip(self):
        bob_priv, bob_pem = _rsa_pair()
        group, _ = _make_group("bob", bob_pem)
        exported = group.export_group_key_for_member("team", "bob", bob_pem)

        assert exported["scheme"] == "rsa-oaep-envelope"
        assert set(exported) == {"scheme", "iv", "ciphertext", "tag", "encrypted_wrap_key"}

        unwrapped = decrypt_exported_group_key(exported, bob_priv)
        assert bytes.fromhex(unwrapped["group_master_key"]) == (
            group.groups["team"]["group_master_key"]
        )

    def test_nonstandard_curve_key(self):
        bob_priv, bob_pem = _ec_pair()  # P-256 here; P-384 exercises curve portability
        group, _ = _make_group("bob", bob_pem)
        p384_priv = ec.generate_private_key(ec.SECP384R1())
        exported = group.export_group_key_for_member(
            "team", "bob", p384_priv.public_key()
        )
        assert exported["scheme"] == "ecies-p256"
        unwrapped = decrypt_exported_group_key(exported, p384_priv)
        assert unwrapped["group_id"] == "team"
        # bob's own key must NOT unwrap a payload wrapped for another key:
        # the curve-mismatched ECDH surfaces as ValueError, the matching-curve
        # wrong-key case as InvalidTag.
        with pytest.raises((InvalidTag, ValueError)):
            decrypt_exported_group_key(exported, bob_priv)

    def test_no_plaintext_secret_in_payload(self):
        bob_priv, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        master = group.groups["team"]["group_master_key"]
        exported = group.export_group_key_for_member("team", "bob", bob_pem)

        assert "temp_key" not in exported
        blob = json.dumps({k: base64.b64encode(v).decode() if isinstance(v, bytes) else v
                           for k, v in exported.items()})
        assert base64.b64encode(master).decode() not in blob
        assert master.hex() not in blob

    def test_unknown_group_raises(self):
        with pytest.raises(ValueError, match="غير موجودة"):
            GroupE2EEncryption(KeyManager(), EncryptionFramework()).export_group_key_for_member(
                "ghost", "bob", b"-"
            )

    def test_non_member_raises(self):
        _, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        with pytest.raises(ValueError, match="العضو ليس في المجموعة"):
            group.export_group_key_for_member("team", "mallory", bob_pem)

    def test_garbage_public_key_raises(self):
        _, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        for bad in (b"not-a-key", "not-a-key", b"", 12345):
            with pytest.raises(ValueError):
                group.export_group_key_for_member("team", "bob", bad)

    def test_unsupported_key_type_raises(self):
        _, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        ed_pub = ed25519.Ed25519PrivateKey.generate().public_key()
        pem = ed_pub.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with pytest.raises(ValueError, match="غير مدعوم"):
            group.export_group_key_for_member("team", "bob", pem)


class TestDecryptExportedGroupKey:
    """Failure paths of the member-side unwrap helper."""

    def test_unknown_scheme_raises(self):
        with pytest.raises(ValueError, match="unknown wrap scheme"):
            decrypt_exported_group_key({"scheme": "magic"}, None)

    def test_ec_payload_rejects_rsa_key(self):
        bob_priv, bob_pem = _ec_pair()
        rsa_priv, _ = _rsa_pair()
        group, _ = _make_group("bob", bob_pem)
        exported = group.export_group_key_for_member("team", "bob", bob_pem)
        with pytest.raises(ValueError, match="requires an EC private key"):
            decrypt_exported_group_key(exported, rsa_priv)

    def test_rsa_payload_rejects_ec_key(self):
        rsa_priv, rsa_pem = _rsa_pair()
        ec_priv, _ = _ec_pair()
        group, _ = _make_group("bob", rsa_pem)
        exported = group.export_group_key_for_member("team", "bob", rsa_pem)
        with pytest.raises(ValueError, match="requires an RSA private key"):
            decrypt_exported_group_key(exported, ec_priv)

    def test_wrong_ec_key_raises_invalid_tag(self):
        bob_priv, bob_pem = _ec_pair()
        mallory_priv, _ = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        exported = group.export_group_key_for_member("team", "bob", bob_pem)
        with pytest.raises(InvalidTag):
            decrypt_exported_group_key(exported, mallory_priv)

    def test_wrong_rsa_key_raises(self):
        rsa_priv, rsa_pem = _rsa_pair()
        mallory_priv, _ = _rsa_pair()
        group, _ = _make_group("bob", rsa_pem)
        exported = group.export_group_key_for_member("team", "bob", rsa_pem)
        with pytest.raises(Exception):
            decrypt_exported_group_key(exported, mallory_priv)


class TestKeyDistribution:
    """GroupKeyDistribution guard rails around the new export."""

    def test_distribute_to_new_member(self):
        bob_priv, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        distribution = GroupKeyDistribution(group)
        result = distribution.distribute_group_key_to_new_member("team", "bob", "alice")

        assert result["status"] == "key_distributed"
        assert result["new_member_id"] == "bob"
        assert result["encrypted_key_data"]["scheme"] == "ecies-p256"
        unwrapped = decrypt_exported_group_key(result["encrypted_key_data"], bob_priv)
        assert unwrapped["group_id"] == "team"

    def test_unknown_group_raises(self):
        distribution = GroupKeyDistribution(GroupE2EEncryption(KeyManager(), EncryptionFramework()))
        with pytest.raises(ValueError, match="غير موجودة"):
            distribution.distribute_group_key_to_new_member("ghost", "bob", "alice")

    def test_non_member_distributor_raises(self):
        _, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        distribution = GroupKeyDistribution(group)
        with pytest.raises(ValueError, match="الموزع ليس عضواً"):
            distribution.distribute_group_key_to_new_member("team", "bob", "mallory")

    def test_non_member_target_raises(self):
        _, bob_pem = _ec_pair()
        group, _ = _make_group("bob", bob_pem)
        distribution = GroupKeyDistribution(group)
        with pytest.raises(ValueError, match="العضو الجديد ليس في المجموعة"):
            distribution.distribute_group_key_to_new_member("team", "mallory", "alice")


class TestGroupMessageHistory:
    """In-memory encrypted history store."""

    def test_store_get_limit_clear(self):
        history = GroupMessageHistory()
        assert history.get_group_message_history("team") == []
        for i in range(5):
            history.store_encrypted_message("team", {"message_counter": i})
        assert len(history.get_group_message_history("team")) == 5
        assert [m["message_counter"] for m in history.get_group_message_history("team", 2)] == [3, 4]
        history.clear_group_history("team")
        assert history.get_group_message_history("team") == []
        history.clear_group_history("team")  # clearing an unknown group is a no-op


flask = pytest.importorskip("flask", reason="zyracrypt[api] extra not installed")


class TestGroupKeyExportAPI:
    """The /key-export HTTP route end-to-end with real member keys."""

    @pytest.fixture()
    def api(self):
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()
        api.app.config["TESTING"] = True
        return api

    @pytest.fixture()
    def client(self, api):
        with api.app.test_client() as client:
            yield client

    def test_key_export_end_to_end(self, api, client):
        bob_priv, bob_pem = _ec_pair()
        client.post(
            "/api/groups",
            json={"group_id": "team", "creator_id": "alice",
                  "creator_public_key": "unused-for-export"},
        )
        resp = client.post(
            "/api/groups/team/members",
            json={"new_member_id": "bob", "new_member_public_key": bob_pem.decode(),
                  "inviter_id": "alice"},
        )
        assert resp.status_code == 200
        assert resp.get_json()["data"]["key_distribution"]["status"] == "key_distributed"

        resp = client.get("/api/groups/team/key-export/bob")
        assert resp.status_code == 200
        payload = resp.get_json()["data"]
        assert payload["scheme"] == "ecies-p256"
        for field in ("iv", "ciphertext", "tag", "ephemeral_public_key"):
            assert isinstance(payload[field], str)  # base64 over JSON

        unwrapped = decrypt_exported_group_key(
            {k: base64.b64decode(v) if k != "scheme" else v for k, v in payload.items()},
            bob_priv,
        )
        assert unwrapped["group_id"] == "team"
        assert bytes.fromhex(unwrapped["group_master_key"]) == (
            api.group_encryption.groups["team"]["group_master_key"]
        )

    def test_key_export_with_unusable_registered_key_500(self, client):
        client.post(
            "/api/groups",
            json={"group_id": "g5", "creator_id": "alice", "creator_public_key": "zk"},
        )
        resp = client.get("/api/groups/g5/key-export/alice")
        assert resp.status_code == 500
        assert "error" in resp.get_json()

    def test_key_export_unknown_group_500(self, client):
        resp = client.get("/api/groups/ghost/key-export/alice")
        assert resp.status_code == 500
