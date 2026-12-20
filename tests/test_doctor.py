"""Tests for the ``zyracrypt doctor`` environment diagnostics.

Every behaviour is verified for both the happy path (a healthy environment
produces a full ``ok`` report and exit code 0) and the failure path (broken
ciphers, unsupported interpreters, missing dependencies, a half-broken
liboqs — each is surfaced without crashing and drives the right status).
"""

import copy
import importlib
import json
import sys

import pytest

import zyracrypt.cli as cli_module
import zyracrypt.doctor as doctor_module
from zyracrypt import __version__
from zyracrypt.cli import main
from zyracrypt.core_cryptography.symmetric_encryption import SymmetricEncryption
from zyracrypt.doctor import collect_diagnostics, format_diagnostics


@pytest.fixture(scope="module")
def report():
    """One real diagnostics report shared by the read-only happy-path tests."""
    return collect_diagnostics()


# ---------------------------------------------------------------------------
# Happy path: collect_diagnostics on a healthy environment
# ---------------------------------------------------------------------------


class TestCollectDiagnostics:
    def test_report_has_all_sections(self, report):
        for key in (
            "zyracrypt_version",
            "python",
            "platform",
            "dependencies",
            "backend",
            "pqc",
            "optional_extras",
            "self_tests",
            "status",
            "problems",
            "warnings",
        ):
            assert key in report

    def test_versions_are_reported(self, report):
        assert report["zyracrypt_version"] == __version__
        assert report["python"]["implementation"] in {"CPython", "PyPy", "IronPython"}
        assert report["python"]["version"].count(".") == 2
        assert isinstance(report["platform"], str) and report["platform"]

    def test_supported_interpreter_range(self, report):
        assert report["python"]["supported"] is True
        assert report["problems"] == []

    def test_all_self_tests_ok(self, report):
        assert report["self_tests"] == {
            "aes-256-gcm": "ok",
            "chacha20-poly1305": "ok",
            "ecc-sign-verify": "ok",
            "simplecrypt-round-trip": "ok",
        }
        assert report["status"] == "ok"

    def test_hard_dependencies_present(self, report):
        deps = report["dependencies"]
        assert deps["cryptography"]
        assert isinstance(report["backend"]["openssl"], str)
        assert "OpenSSL" in report["backend"]["openssl"]

    def test_pqc_report_shape(self, report):
        pqc = report["pqc"]
        assert isinstance(pqc["available"], bool)
        assert isinstance(pqc["kem_mechanisms"], list)
        assert isinstance(pqc["sig_mechanisms"], list)
        if not pqc["available"]:
            assert pqc["error"] is None

    def test_optional_extras_are_flags(self, report):
        extras = report["optional_extras"]
        assert {"api", "database", "email"} <= set(extras)
        assert all(isinstance(value, bool) for value in extras.values())

    def test_report_is_json_serialisable(self, report):
        assert json.loads(json.dumps(report)) == report


# ---------------------------------------------------------------------------
# Happy path: the formatter and the CLI
# ---------------------------------------------------------------------------


class TestFormattingAndCli:
    def test_text_report_sections(self, report):
        text = format_diagnostics(report)
        assert "ZyraCrypt doctor — environment diagnostics" in text
        assert __version__ in text
        for name in report["self_tests"]:
            assert name in text
        assert "Status: OK" in text

    def test_cli_doctor_text_exits_zero(self, capsys):
        assert main(["doctor"]) == 0
        assert "ZyraCrypt doctor" in capsys.readouterr().out

    def test_cli_doctor_json_exits_zero_and_parses(self, capsys):
        assert main(["doctor", "--json"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "ok"
        assert payload["zyracrypt_version"] == __version__

    def test_cli_doctor_registered_in_parser_help(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main(["--help"])
        assert exc.value.code == 0
        assert "doctor" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Failure paths: broken primitives, wrong interpreter, missing deps
# ---------------------------------------------------------------------------


class TestFailurePaths:
    def test_broken_cipher_is_reported_not_raised(self, monkeypatch):
        def lying_decrypt(self, key, iv, ciphertext, tag):
            return b"\x00" * len(ciphertext)

        monkeypatch.setattr(SymmetricEncryption, "decrypt_aes_gcm", lying_decrypt)
        broken = collect_diagnostics()
        assert broken["self_tests"]["aes-256-gcm"].startswith("failed: RuntimeError")
        assert broken["status"] == "error"
        assert any("aes-256-gcm" in problem for problem in broken["problems"])

    def test_broken_round_trip_formatter_shows_fail_and_exit_code_one(self, capsys, monkeypatch):
        def lying_decrypt_text(self, armored):
            return "not the payload"

        monkeypatch.setattr("zyracrypt.simple.SimpleCrypt.decrypt_text", lying_decrypt_text)
        broken = collect_diagnostics()
        text = format_diagnostics(broken)
        assert "FAIL — failed: RuntimeError" in text
        assert "Problems" in text
        assert "Status: ERROR" in text

        monkeypatch.setattr(cli_module, "collect_diagnostics", lambda: broken)
        assert main(["doctor", "--json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "error"
        assert payload["problems"]

    def test_python_below_minimum_is_an_error(self, monkeypatch):
        monkeypatch.setattr(sys, "version_info", (3, 9, 1))
        broken = collect_diagnostics()
        assert broken["python"]["supported"] is False
        assert broken["python"]["version"] == "3.9.1"
        assert broken["status"] == "error"
        assert any("older than the minimum" in problem for problem in broken["problems"])

    def test_python_above_ceiling_is_only_a_warning(self, monkeypatch):
        monkeypatch.setattr(sys, "version_info", (3, 14, 2))
        futuristic = collect_diagnostics()
        assert futuristic["python"]["supported"] is False
        assert futuristic["status"] == "ok"
        assert any(
            "newer than the officially tested" in warning for warning in futuristic["warnings"]
        )

    def test_missing_cryptography_is_fatal(self, monkeypatch):
        real = doctor_module._module_version
        monkeypatch.setattr(
            doctor_module,
            "_module_version",
            lambda name: None if name == "cryptography" else real(name),
        )
        broken = collect_diagnostics()
        assert broken["dependencies"]["cryptography"] is None
        assert broken["status"] == "error"
        assert any("cryptography is not importable" in problem for problem in broken["problems"])

    def test_missing_pillow_is_reported_as_optional_stego_extra(self, monkeypatch):
        """pillow is no longer a hard dependency: its absence is a silent
        ``stego`` extra flag, not a warning (packaging round 2026-12-21)."""
        real = doctor_module._module_version
        monkeypatch.setattr(
            doctor_module, "_module_version", lambda name: None if name == "PIL" else real(name)
        )
        degraded = collect_diagnostics()
        assert degraded["status"] == "ok"
        # pillow left the hard-dependency table entirely
        assert "pillow" not in degraded["dependencies"]
        # ...and joined the optional extras as the stego flag
        assert degraded["optional_extras"]["stego"] is False
        # absence of an optional extra never warns
        assert not any("pillow" in warning for warning in degraded["warnings"])

    def test_openssl_probe_failure_is_only_a_warning(self, monkeypatch):
        monkeypatch.setattr(
            doctor_module, "_openssl_report", lambda: {"openssl": None, "error": "probe exploded"}
        )
        degraded = collect_diagnostics()
        assert degraded["backend"]["openssl"] is None
        assert degraded["status"] == "ok"
        assert any("OpenSSL backend: probe exploded" in warning for warning in degraded["warnings"])
        assert "unavailable" in format_diagnostics(degraded)


# ---------------------------------------------------------------------------
# Failure paths: the optional liboqs backend (faked, since real liboqs is
# optional and absent in most environments)
# ---------------------------------------------------------------------------


class _FakeOqsGood:
    @staticmethod
    def get_enabled_KEM_mechanisms():
        return {"Kyber512", "Kyber768"}

    @staticmethod
    def get_enabled_sig_mechanisms():
        return ["Dilithium2"]


class _FakeOqsBroken:
    @staticmethod
    def get_enabled_KEM_mechanisms():
        raise RuntimeError("native library broken")

    @staticmethod
    def get_enabled_sig_mechanisms():
        raise RuntimeError("native library broken")


class TestPqcReporting:
    def test_available_liboqs_lists_mechanisms(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "oqs", _FakeOqsGood)
        healthy = collect_diagnostics()
        assert healthy["pqc"]["available"] is True
        assert healthy["pqc"]["kem_mechanisms"] == ["Kyber512", "Kyber768"]
        assert healthy["pqc"]["sig_mechanisms"] == ["Dilithium2"]
        assert healthy["pqc"]["error"] is None
        assert healthy["status"] == "ok"

    def test_half_broken_liboqs_is_a_warning(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "oqs", _FakeOqsBroken)
        degraded = collect_diagnostics()
        assert degraded["pqc"]["available"] is True
        assert degraded["pqc"]["kem_mechanisms"] == []
        assert "mechanism listing failed" in degraded["pqc"]["error"]
        assert degraded["status"] == "ok"
        assert any(
            "liboqs (PQC): mechanism listing failed" in warning for warning in degraded["warnings"]
        )

    def test_broken_liboqs_import_is_a_warning(self, monkeypatch):
        real_import = importlib.import_module

        def fake_import(name, *args, **kwargs):
            if name == "oqs":
                raise OSError("shared library missing")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(importlib, "import_module", fake_import)
        degraded = collect_diagnostics()
        assert degraded["pqc"]["available"] is False
        assert "liboqs import failed" in degraded["pqc"]["error"]
        assert degraded["status"] == "ok"
        assert any(
            "liboqs (PQC): liboqs import failed" in warning for warning in degraded["warnings"]
        )


# ---------------------------------------------------------------------------
# Unit details
# ---------------------------------------------------------------------------


class TestUnitDetails:
    def test_module_version_of_missing_module_is_none(self):
        assert doctor_module._module_version("definitely-not-a-real-module-xyz") is None

    def test_module_version_without_version_attribute_is_unknown(self):
        assert doctor_module._module_version("sys") == "unknown"

    def test_formatter_on_synthetic_broken_report(self, report):
        synthetic = copy.deepcopy(report)
        synthetic["self_tests"]["ecc-sign-verify"] = "failed: RuntimeError: boom"
        synthetic["problems"] = ["self-test ecc-sign-verify: failed: RuntimeError: boom"]
        synthetic["warnings"] = ["something minor"]
        synthetic["status"] = "error"
        text = format_diagnostics(synthetic)
        assert "ecc-sign-verify" in text
        assert "FAIL — failed: RuntimeError: boom" in text
        assert "- self-test ecc-sign-verify" in text
        assert "- something minor" in text
        assert "Warnings" in text
        assert "Status: ERROR" in text
