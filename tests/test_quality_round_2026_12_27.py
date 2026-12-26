"""Quality-round coverage tests (testing & quality round, 2026-12-27).

Closes the specific coverage gaps surfaced by the 2026-12-27 quality round
(``pytest --cov`` found 167 uncovered lines, concentrated in the newest code):

* ``cli.py`` — the hybrid document loaders' validation raises, the three
  ``OSError`` write-failure paths of the hybrid commands and the benchmark's
  wrong-plaintext self-check. The loader tests are pure-function unit tests,
  so they also run in the publish gate's bare environment where no PQC
  backend exists;
* ``doctor.py`` — the OpenSSL probe failure branches, the ChaCha20 and
  ECDSA self-test failure branches, the "cryptography is not importable"
  problem branch and both PQC branches of ``format_diagnostics``;
* ``secure_enclave_mpc.py`` — the abstract-provider contract (a stub
  subclass exercising every ``pass`` body), ``EnclaveCapabilities``
  defaults, ``AttestationReport.to_dict``, share reception and the
  Shamir reconstruction failure path;
* ``white_box_cryptography.py`` — table-transform callbacks, key-length
  validation, unknown-key raises, key-storage obfuscation round trip,
  on-disk table reload and DRM content-key errors;
* ``group_e2e_api.py`` — the 500 error handlers of every route plus the
  binary-field decode helper (skipped when Flask is absent).

Every test pins *existing* behavior: this round adds no product code.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import types

import pytest

FLASK_AVAILABLE = importlib.util.find_spec("flask") is not None
PQC_BACKEND_AVAILABLE = (
    importlib.util.find_spec("oqs") is not None
    or importlib.util.find_spec("pqcrypto") is not None
    or importlib.util.find_spec("quantcrypt") is not None
)

_BACKEND_REASON = (
    "requires a real PQC backend (liboqs/pqcrypto/quantcrypt); "
    "the publish gate runs a bare install without one"
)
_FLASK_REASON = "flask is not installed in this environment"


# ---------------------------------------------------------------------------
# cli.py — hybrid document loaders (pure functions, backend-free)
# ---------------------------------------------------------------------------


class TestHybridDocumentLoaders:
    """Unit-test the JSON document validators behind ``zyracrypt verify``."""

    @staticmethod
    def _public_doc(**overrides: object) -> dict:
        doc: dict = {
            "format": "zyracrypt-hybrid-public-keys",
            "version": 1,
            "level": 192,
            "keys": {
                "classical": base64.b64encode(b"classical-key").decode("ascii"),
                "pq": base64.b64encode(b"pq-key").decode("ascii"),
                "algorithm_info": {"classical": "P-256", "pq": "fake", "library": "test"},
            },
        }
        doc.update(overrides)
        return doc

    @staticmethod
    def _signature_doc(**overrides: object) -> dict:
        doc: dict = {
            "format": "zyracrypt-hybrid-signature",
            "version": 1,
            "file": "doc.txt",
            "size": 7,
            "sha256": "ab" * 32,
            "signatures": {
                "classical": base64.b64encode(b"ecdsa-sig").decode("ascii"),
                "pq": base64.b64encode(b"pq-sig").decode("ascii"),
                "algorithm_info": {"classical": "P-256", "pq": "fake", "library": "test"},
            },
        }
        doc.update(overrides)
        return doc

    def _write(self, tmp_path, name: str, doc: dict) -> str:
        path = tmp_path / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return str(path)

    def test_public_document_roundtrip(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        path = self._write(tmp_path, "ok.pub.json", self._public_doc())
        keys, level = _load_public_keys_document(path)
        assert keys["classical"] == b"classical-key"
        assert keys["pq"] == b"pq-key"
        assert keys["algorithm_info"]["classical"] == "P-256"
        assert level == 192

    def test_public_document_wrong_format(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        path = self._write(tmp_path, "f.pub.json", self._public_doc(format="other"))
        with pytest.raises(ValueError, match="not a ZyraCrypt hybrid public-keys document"):
            _load_public_keys_document(path)

    def test_public_document_wrong_version(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        path = self._write(tmp_path, "v.pub.json", self._public_doc(version=2))
        with pytest.raises(ValueError, match="unsupported public-keys document version"):
            _load_public_keys_document(path)

    def test_public_document_missing_keys(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        path = self._write(tmp_path, "k.pub.json", self._public_doc(keys={"pq": "x"}))
        with pytest.raises(ValueError, match="missing key material"):
            _load_public_keys_document(path)

    def test_public_document_keys_not_a_dict(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        path = self._write(tmp_path, "kd.pub.json", self._public_doc(keys="nope"))
        with pytest.raises(ValueError, match="missing key material"):
            _load_public_keys_document(path)

    def test_public_document_invalid_level_int(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        path = self._write(tmp_path, "l.pub.json", self._public_doc(level=64))
        with pytest.raises(ValueError, match="invalid level"):
            _load_public_keys_document(path)

    def test_public_document_invalid_level_type(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        path = self._write(tmp_path, "lt.pub.json", self._public_doc(level="192"))
        with pytest.raises(ValueError, match="invalid level"):
            _load_public_keys_document(path)

    def test_public_document_non_dict_algorithm_info_is_dropped(self, tmp_path) -> None:
        from zyracrypt.cli import _load_public_keys_document

        doc = self._public_doc()
        doc["keys"]["algorithm_info"] = "not-a-dict"
        path = self._write(tmp_path, "ai.pub.json", doc)
        keys, _level = _load_public_keys_document(path)
        assert "algorithm_info" not in keys

    def test_signature_document_roundtrip(self, tmp_path) -> None:
        from zyracrypt.cli import _load_signature_document

        path = self._write(tmp_path, "ok.sig.json", self._signature_doc())
        doc, signatures = _load_signature_document(path)
        assert doc["sha256"] == "ab" * 32
        assert signatures["classical"] == b"ecdsa-sig"
        assert signatures["pq"] == b"pq-sig"

    def test_signature_document_wrong_format(self, tmp_path) -> None:
        from zyracrypt.cli import _load_signature_document

        path = self._write(tmp_path, "f.sig.json", self._signature_doc(format="nope"))
        with pytest.raises(ValueError, match="not a ZyraCrypt hybrid signature document"):
            _load_signature_document(path)

    def test_signature_document_wrong_version(self, tmp_path) -> None:
        from zyracrypt.cli import _load_signature_document

        path = self._write(tmp_path, "v.sig.json", self._signature_doc(version=99))
        with pytest.raises(ValueError, match="unsupported signature document version"):
            _load_signature_document(path)

    def test_signature_document_missing_material(self, tmp_path) -> None:
        from zyracrypt.cli import _load_signature_document

        doc = self._signature_doc()
        del doc["signatures"]["classical"]
        path = self._write(tmp_path, "m.sig.json", doc)
        with pytest.raises(ValueError, match="missing signature material"):
            _load_signature_document(path)

    def test_signature_document_signatures_not_a_dict(self, tmp_path) -> None:
        from zyracrypt.cli import _load_signature_document

        path = self._write(tmp_path, "s.sig.json", self._signature_doc(signatures=[1, 2]))
        with pytest.raises(ValueError, match="missing signature material"):
            _load_signature_document(path)

    def test_signature_document_non_dict_algorithm_info_is_dropped(self, tmp_path) -> None:
        from zyracrypt.cli import _load_signature_document

        doc = self._signature_doc()
        doc["signatures"]["algorithm_info"] = 42
        path = self._write(tmp_path, "ai.sig.json", doc)
        _doc, signatures = _load_signature_document(path)
        assert "algorithm_info" not in signatures

    def test_b64d_rejects_whitespace_and_bad_padding(self) -> None:
        from zyracrypt.cli import _b64d

        assert _b64d(base64.b64encode(b"payload").decode("ascii")) == b"payload"
        with pytest.raises(Exception):
            _b64d("not base64!")
        with pytest.raises(Exception):
            _b64d(base64.b64encode(b"payload").decode("ascii") + " ")


# ---------------------------------------------------------------------------
# cli.py — benchmark self-check failure path (backend-free)
# ---------------------------------------------------------------------------


class TestBenchmarkSelfCheck:
    """The benchmark's wrong-plaintext guard must fire on a broken cipher."""

    def test_benchmark_raises_on_wrong_roundtrip(self, monkeypatch) -> None:
        from zyracrypt.cli import run_cipher_benchmark
        from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

        monkeypatch.setattr(
            SymmetricEncryption,
            "decrypt_aes_gcm",
            lambda self, key, *sealed: b"wrong-plaintext",
        )
        with pytest.raises(ValueError, match="round trip returned wrong plaintext"):
            run_cipher_benchmark(1, 1)


# ---------------------------------------------------------------------------
# cli.py — OSError write-failure paths of the hybrid commands
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not PQC_BACKEND_AVAILABLE, reason=_BACKEND_REASON)
class TestHybridCommandOSErrorPaths:
    """Write failures must exit 1 with a clean error, never a traceback."""

    def test_keygen_bundle_write_failure(self, tmp_path, capsys, monkeypatch) -> None:
        import zyracrypt.advanced_features.hybrid_pqc_enhanced as hpq
        from zyracrypt.cli import main

        def disk_full(*args: object, **kwargs: object) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(hpq, "save_hybrid_signature_keypair", disk_full)
        rc = main(["hybrid-keygen", "--bundle", str(tmp_path / "s.zck"), "-p", "pw"])
        captured = capsys.readouterr()
        assert rc == 1
        assert "cannot write keypair bundle" in captured.err
        assert "Error" in captured.err

    def test_keygen_public_document_write_failure(self, tmp_path, capsys) -> None:
        from zyracrypt.cli import main

        target_dir = tmp_path / "pub-dir"
        target_dir.mkdir()
        rc = main(
            [
                "hybrid-keygen",
                "--bundle",
                str(tmp_path / "s.zck"),
                "--public-out",
                str(target_dir),
                "-p",
                "pw",
            ]
        )
        captured = capsys.readouterr()
        assert rc == 1
        assert "cannot write public-keys document" in captured.err

    def test_sign_signature_document_write_failure(self, tmp_path, capsys) -> None:
        from zyracrypt.cli import main

        payload = tmp_path / "doc.txt"
        payload.write_bytes(b"payload")
        bundle = tmp_path / "s.zck"
        assert main(["hybrid-keygen", "--bundle", str(bundle), "-p", "pw"]) == 0
        sig_dir = tmp_path / "sig-dir"
        sig_dir.mkdir()
        rc = main(
            ["sign", str(payload), "--bundle", str(bundle), "--sig", str(sig_dir), "-p", "pw"]
        )
        captured = capsys.readouterr()
        assert rc == 1
        assert "cannot write signature document" in captured.err


# ---------------------------------------------------------------------------
# doctor.py — probe and self-test failure branches
# ---------------------------------------------------------------------------


class TestDoctorFailureBranches:
    """A broken environment must produce a readable report, not a crash."""

    def test_openssl_backend_unimportable(self, monkeypatch) -> None:
        from zyracrypt import doctor

        monkeypatch.setitem(
            sys.modules, "cryptography.hazmat.backends.openssl", types.SimpleNamespace()
        )
        report = doctor.collect_diagnostics()
        assert report["backend"]["openssl"] is None

    def test_openssl_version_probe_fails(self, monkeypatch) -> None:
        from cryptography.hazmat.backends.openssl import backend as openssl_backend

        from zyracrypt import doctor

        def boom() -> str:
            raise RuntimeError("probe exploded")

        monkeypatch.setattr(openssl_backend, "openssl_version_text", boom)
        report = doctor.collect_diagnostics()
        assert report["backend"]["openssl"] is None

    def test_chacha_self_test_failure_is_reported(self, monkeypatch) -> None:
        from zyracrypt import doctor
        from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption

        monkeypatch.setattr(
            SymmetricEncryption,
            "decrypt_chacha20_poly1305",
            lambda self, key, *sealed: b"tampered",
        )
        report = doctor.collect_diagnostics()
        assert report["self_tests"]["chacha20-poly1305"].startswith("failed: RuntimeError")
        assert any("self-test chacha20-poly1305" in problem for problem in report["problems"])
        assert report["status"] == "error"

    def test_ecc_self_test_failure_is_reported(self, monkeypatch) -> None:
        from zyracrypt import doctor
        from zyracrypt.core_cryptography.asymmetric_encryption import AsymmetricEncryption

        monkeypatch.setattr(AsymmetricEncryption, "verify_ecc", lambda self, *a, **k: False)
        report = doctor.collect_diagnostics()
        assert report["self_tests"]["ecc-sign-verify"].startswith("failed: RuntimeError")
        assert any("self-test ecc-sign-verify" in problem for problem in report["problems"])

    def test_missing_cryptography_is_a_problem(self, monkeypatch) -> None:
        from zyracrypt import doctor

        real_version = doctor._module_version

        def fake_version(name: str) -> str | None:
            if name in ("cryptography", "nacl"):
                return None
            return real_version(name)

        monkeypatch.setattr(doctor, "_module_version", fake_version)
        report = doctor.collect_diagnostics()
        assert "cryptography is not importable — ZyraCrypt cannot function without it" in (
            report["problems"]
        )
        assert any(
            "is not installed — some features will be unavailable" in warning
            for warning in report["warnings"]
        )
        assert report["status"] == "error"

    def test_format_diagnostics_pqc_available(self, monkeypatch) -> None:
        from zyracrypt import doctor

        monkeypatch.setattr(
            doctor,
            "_pqc_report",
            lambda: {
                "available": True,
                "kem_mechanisms": ["ML-KEM-768"],
                "sig_mechanisms": ["ML-DSA-65"],
                "error": None,
            },
        )
        report = doctor.collect_diagnostics()
        text = doctor.format_diagnostics(report)
        assert "available — 1 KEM(s), 1 signature mechanism(s)" in text

    def test_format_diagnostics_pqc_error(self, monkeypatch) -> None:
        from zyracrypt import doctor

        monkeypatch.setattr(
            doctor,
            "_pqc_report",
            lambda: {
                "available": False,
                "kem_mechanisms": [],
                "sig_mechanisms": [],
                "error": "liboqs exploded",
            },
        )
        report = doctor.collect_diagnostics()
        assert any("liboqs (PQC): liboqs exploded" in w for w in report["warnings"])
        text = doctor.format_diagnostics(report)
        assert "unavailable (liboqs exploded)" in text


# ---------------------------------------------------------------------------
# secure_enclave_mpc.py — abstract contract and failure paths
# ---------------------------------------------------------------------------


class TestSecureEnclaveContract:
    """Every abstract ``pass`` body is reachable through a stub subclass."""

    @staticmethod
    def _make_stub():
        from zyracrypt.advanced_features.secure_enclave_mpc import SecureEnclaveProvider

        class _StubEnclave(SecureEnclaveProvider):
            """Minimal provider that satisfies the ABC by delegating to super()."""

            def get_capabilities(self):
                return super().get_capabilities()

            def generate_key(self, algorithm, key_size, key_id=None):
                return super().generate_key(algorithm, key_size, key_id)

            def sign(self, key_id, data, algorithm="ECDSA"):
                return super().sign(key_id, data, algorithm)

            def encrypt(self, key_id, plaintext, algorithm="AES-GCM"):
                return super().encrypt(key_id, plaintext, algorithm)

            def decrypt(self, key_id, ciphertext, algorithm="AES-GCM"):
                return super().decrypt(key_id, ciphertext, algorithm)

            def derive_key(self, master_key_id, derivation_data, algorithm="HKDF"):
                return super().derive_key(master_key_id, derivation_data, algorithm)

            def attest(self, nonce, user_data=None):
                return super().attest(nonce, user_data)

            def seal_data(self, data, policy=None):
                return super().seal_data(data, policy)

            def unseal_data(self, sealed_data):
                return super().unseal_data(sealed_data)

            def delete_key(self, key_id):
                return super().delete_key(key_id)

        return _StubEnclave()

    def test_stub_exercises_every_abstract_body(self) -> None:
        stub = self._make_stub()
        assert stub.get_capabilities() is None
        assert stub.generate_key("AES", 256) is None
        assert stub.sign("kid", b"data") is None
        assert stub.encrypt("kid", b"plain") is None
        assert stub.decrypt("kid", b"cipher") is None
        assert stub.derive_key("master", b"material") is None
        assert stub.attest(b"nonce") is None
        assert stub.seal_data(b"data") is None
        assert stub.unseal_data(b"sealed") is None
        assert stub.delete_key("kid") is None

    def test_enclave_capabilities_default_algorithms(self) -> None:
        from zyracrypt.advanced_features.secure_enclave_mpc import EnclaveCapabilities

        caps = EnclaveCapabilities()
        assert caps.supported_algorithms == []
        custom = EnclaveCapabilities(supported_algorithms=["AES-256-GCM"])
        assert custom.supported_algorithms == ["AES-256-GCM"]

    def test_attestation_report_to_dict(self) -> None:
        from zyracrypt.advanced_features.secure_enclave_mpc import AttestationReport, EnclaveType

        report = AttestationReport(
            enclave_id="enclave-1",
            enclave_type=EnclaveType.SOFTWARE_SIMULATION,
            report_data=b"\x01\x02",
            signature=b"\x03\x04",
            timestamp=1700000000.0,
            nonce=b"\x05\x06",
            platform_info={"os": "linux"},
            verified=True,
        )
        as_dict = report.to_dict()
        assert as_dict["enclave_id"] == "enclave-1"
        assert as_dict["enclave_type"] == "software_simulation"
        assert as_dict["report_data"] == "0102"
        assert as_dict["signature"] == "0304"
        assert as_dict["nonce"] == "0506"
        assert as_dict["platform_info"] == {"os": "linux"}
        assert as_dict["verified"] is True

    def test_receive_secret_share_new_secret(self) -> None:
        from zyracrypt.advanced_features.secure_enclave_mpc import (
            MPCParticipant,
            SoftwareEnclaveSimulator,
        )

        participant = MPCParticipant("participant-1", SoftwareEnclaveSimulator())
        participant.receive_secret_share("secret-9", (2, 12345))
        stored = participant.shared_secrets["secret-9"]["received_shares"]
        assert (2, 12345) in stored

    def test_reveal_result_reconstruction_failure_returns_none(self) -> None:
        from zyracrypt.advanced_features.secure_enclave_mpc import (
            MPCParticipant,
            SoftwareEnclaveSimulator,
        )

        participant = MPCParticipant("participant-2", SoftwareEnclaveSimulator())
        assert participant.reveal_result("missing-computation", 1) is None
        participant.computation_state["comp-1"] = {"result_shares": [(1, 42)]}
        # Shamir reconstruction needs >= 2 shares, so threshold 1 must fail
        # closed (None), never raise.
        assert participant.reveal_result("comp-1", 1) is None


# ---------------------------------------------------------------------------
# white_box_cryptography.py — validation, reload and DRM gaps
# ---------------------------------------------------------------------------


class TestWhiteBoxGaps:
    """Close the remaining white-box coverage gaps with behavior pins."""

    def test_sbox_transform_callback(self) -> None:
        from zyracrypt.advanced_features.white_box_cryptography import LookupTableGenerator

        plain = LookupTableGenerator().generate_sbox_table(0x5A)
        transformed = LookupTableGenerator().generate_sbox_table(
            0x5A, transform=lambda value: (value * 7 + 3) % 256
        )
        assert len(transformed) == 256
        assert transformed != plain
        for raw, shaped in zip(plain, transformed):
            assert shaped == (raw * 7 + 3) % 256

    def test_create_white_box_key_rejects_bad_length(self) -> None:
        from zyracrypt.advanced_features.white_box_cryptography import WhiteBoxCryptography

        system = WhiteBoxCryptography()
        with pytest.raises(ValueError, match="16, 24, or 32 bytes"):
            system.create_white_box_key(b"too-short")

    def test_unknown_white_box_key_raises(self) -> None:
        from zyracrypt.advanced_features.white_box_cryptography import WhiteBoxCryptography

        system = WhiteBoxCryptography()
        with pytest.raises(ValueError, match="Unknown white-box key"):
            system.encrypt_white_box(b"plain", "ghost")
        with pytest.raises(ValueError, match="Unknown white-box key"):
            system.decrypt_white_box(b"cipher", "ghost")
        with pytest.raises(ValueError, match="Unknown white-box key"):
            system.export_white_box_key("ghost")

    def test_key_storage_obfuscation_roundtrip(self) -> None:
        from zyracrypt.advanced_features.white_box_cryptography import WhiteBoxCryptography

        system = WhiteBoxCryptography()
        key = bytes(range(32))
        obfuscated, deobfuscation_data = system.obfuscate_key_storage(key)
        assert obfuscated != key
        assert system.deobfuscate_key_storage(obfuscated, deobfuscation_data) == key

    def test_tables_reload_from_key_data_after_cache_loss(self) -> None:
        from zyracrypt.advanced_features.white_box_cryptography import WhiteBoxCryptography

        system = WhiteBoxCryptography()
        key_id = system.create_white_box_key(b"K" * 16)
        plaintext = b"reload probe payload"
        ciphertext = system.encrypt_white_box(plaintext, key_id)
        system.wb_aes.tables.pop(key_id, None)
        system.wb_aes.encodings.pop(key_id, None)
        assert system.decrypt_white_box(ciphertext, key_id) == plaintext

    def test_drm_unknown_content_key_raises(self) -> None:
        from zyracrypt.advanced_features.white_box_cryptography import DRMProtection

        drm = DRMProtection()
        with pytest.raises(ValueError, match="No key for content"):
            drm.encrypt_content("ghost-content", b"plain")
        with pytest.raises(ValueError, match="No key for content"):
            drm.decrypt_content("ghost-content", b"cipher")

    def test_create_white_box_system_convenience(self) -> None:
        from zyracrypt.advanced_features.white_box_cryptography import (
            WhiteBoxCryptography,
            create_white_box_system,
        )

        assert isinstance(create_white_box_system(), WhiteBoxCryptography)


# ---------------------------------------------------------------------------
# group_e2e_api.py — 500 error handlers and binary decode helper
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not FLASK_AVAILABLE, reason=_FLASK_REASON)
class TestGroupE2eApiErrorHandlers:
    """Every route's failure handler must answer 500 with a JSON error."""

    @staticmethod
    def _client():
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()
        return api.app.test_client()

    def test_create_group_invalid_payload_returns_500(self) -> None:
        client = self._client()
        response = client.post("/api/groups")
        assert response.status_code == 500
        assert "error" in response.get_json()

    def test_remove_member_invalid_payload_returns_500(self) -> None:
        client = self._client()
        response = client.delete("/api/groups/ghost/members/ghost-member")
        assert response.status_code == 500
        assert "error" in response.get_json()

    def test_get_message_unknown_group_returns_500(self, monkeypatch) -> None:
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()

        def store_unavailable(group_id, limit=50):
            raise RuntimeError("message history store unavailable")

        monkeypatch.setattr(api.message_history, "get_group_message_history", store_unavailable)
        client = api.app.test_client()
        response = client.get("/api/groups/ghost/messages/1?recipient_id=member-1")
        assert response.status_code == 500
        assert "error" in response.get_json()

    def test_get_group_info_unknown_group_returns_500(self) -> None:
        client = self._client()
        response = client.get("/api/groups/ghost")
        assert response.status_code == 500
        assert "error" in response.get_json()

    def test_get_messages_unknown_group_returns_500(self, monkeypatch) -> None:
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()

        def store_unavailable(group_id, limit=50):
            raise RuntimeError("message history store unavailable")

        monkeypatch.setattr(api.message_history, "get_group_message_history", store_unavailable)
        client = api.app.test_client()
        response = client.get("/api/groups/ghost/messages")
        assert response.status_code == 500
        assert "error" in response.get_json()

    def test_decode_binary_data_roundtrip_and_fallbacks(self) -> None:
        from zyracrypt.advanced_features.group_e2e_api import GroupE2EAPI

        api = GroupE2EAPI()
        encoded = base64.b64encode(b"raw-group-key").decode("ascii")
        decoded = api._decode_binary_data(
            {
                "encrypted_group_key": encoded,
                "encrypted_wrap_key": "%%%not-base64%%%",
                "note": "plain text stays",
                "count": 5,
            }
        )
        assert decoded["encrypted_group_key"] == b"raw-group-key"
        assert decoded["encrypted_wrap_key"] == "%%%not-base64%%%"
        assert decoded["note"] == "plain text stays"
        assert decoded["count"] == 5
