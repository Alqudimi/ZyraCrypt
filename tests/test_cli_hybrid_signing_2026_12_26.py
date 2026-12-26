"""CLI hybrid-signing commands (development round 2026-12-26).

Pins the new ``zyracrypt hybrid-keygen`` / ``sign`` / ``verify`` subcommands
end to end through the in-process ``main()`` entry point:

* ``hybrid-keygen`` writes a passphrase-encrypted keypair bundle (mode 0600)
  and a shareable public-keys JSON document, and reports the backend that
  will provide the PQ half;
* ``sign`` loads the bundle, signs the file's actual bytes and writes a
  self-describing signature document carrying the file name, size and
  SHA-256 digest;
* ``verify`` is fail-closed: VALID (exit 0) only for the exact bytes that
  were signed — a modified file, a tampered signature document, a foreign
  public key, malformed JSON or missing files all report INVALID or an
  error with exit code 1, never a traceback and never a false VALID.
"""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import json
import stat

import pytest

from zyracrypt.cli import main

PWD = "signing-passphrase-2026"

# Every command in this module builds a real hybrid signing keypair, which
# needs a PQ backend. The publish gate runs a bare install (no quantcrypt /
# pqcrypto / liboqs), so without this guard the next release round would
# re-break the publish workflow exactly like the 2026-12-26 incident.
_HYBRID_BACKEND_AVAILABLE = (
    importlib.util.find_spec("oqs") is not None
    or importlib.util.find_spec("pqcrypto") is not None
    or importlib.util.find_spec("quantcrypt") is not None
)
_BACKEND_SKIP_REASON = (
    "requires a real PQC backend (liboqs/pqcrypto/quantcrypt); "
    "the publish gate runs a bare install without one"
)


def run(capsys, *argv: str) -> tuple[int, str, str]:
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out.strip(), out.err.strip()


def run_quiet(*argv: str) -> tuple[int, str, str]:
    """Run main() capturing output without pytest's capsys fixture."""
    buf_out, buf_err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = main(list(argv))
    return rc, buf_out.getvalue().strip(), buf_err.getvalue().strip()


@pytest.fixture()
def workspace(tmp_path):
    """A fresh directory plus the paths every test needs."""
    return {
        "dir": tmp_path,
        "file": tmp_path / "report.txt",
        "bundle": tmp_path / "signer.zck",
        "pub": tmp_path / "signer.zck.pub.json",
        "sig": tmp_path / "report.txt.sig.json",
    }


def _make_keypair(workspace, level: int = 128, password: str = PWD) -> None:
    """Prepare the input file and generate the signing keypair for a test."""
    workspace["file"].write_bytes(b"quarterly report contents\n")
    rc, _, err = run_quiet(
        "hybrid-keygen",
        "--level",
        str(level),
        "--bundle",
        str(workspace["bundle"]),
        "--public-out",
        str(workspace["pub"]),
        "-p",
        password,
    )
    assert rc == 0, err


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestHybridKeygen:
    def test_keygen_writes_bundle_and_public_document(self, capsys, workspace):
        workspace["file"].write_bytes(b"data")
        rc, out, err = run(
            capsys,
            "hybrid-keygen",
            "--bundle",
            str(workspace["bundle"]),
            "--public-out",
            str(workspace["pub"]),
            "-p",
            PWD,
        )
        assert rc == 0, err
        assert "Signing keypair bundle" in out
        assert "Public keys document" in out
        assert stat.S_IMODE(workspace["bundle"].stat().st_mode) == 0o600
        doc = json.loads(workspace["pub"].read_text())
        assert doc["format"] == "zyracrypt-hybrid-public-keys"
        assert doc["version"] == 1
        assert doc["level"] == 128
        base64.b64decode(doc["keys"]["classical"], validate=True)
        base64.b64decode(doc["keys"]["pq"], validate=True)
        assert doc["keys"]["algorithm_info"]["classical"] == "ECDSA-P256"

    def test_keygen_levels_change_curve_naming(self, capsys, tmp_path):
        for level, curve in ((192, "ECDSA-P384"), (256, "ECDSA-P521")):
            bundle = tmp_path / f"signer-{level}.zck"
            pub = tmp_path / f"signer-{level}.pub.json"
            rc, _, err = run(
                capsys,
                "hybrid-keygen",
                "--level",
                str(level),
                "--bundle",
                str(bundle),
                "--public-out",
                str(pub),
                "-p",
                PWD,
            )
            assert rc == 0, err
            doc = json.loads(pub.read_text())
            assert doc["level"] == level
            assert doc["keys"]["algorithm_info"]["classical"] == curve

    def test_keygen_rejects_bad_level(self, capsys, tmp_path):
        with pytest.raises(SystemExit) as excinfo:
            run(
                capsys,
                "hybrid-keygen",
                "--level",
                "256x",
                "--bundle",
                str(tmp_path / "b.zck"),
                "-p",
                PWD,
            )
        assert excinfo.value.code == 2  # argparse usage error

    def test_keygen_empty_stdin_passphrase_is_usage_error(self, capsys, monkeypatch, tmp_path):
        monkeypatch.setattr("sys.stdin", __import__("io").StringIO("\n"))
        with pytest.raises(SystemExit) as excinfo:
            run(
                capsys,
                "hybrid-keygen",
                "--bundle",
                str(tmp_path / "b.zck"),
                "--public-out",
                str(tmp_path / "b.pub.json"),
                "--password-stdin",
            )
        assert excinfo.value.code == 2
        assert "empty password" in capsys.readouterr().err

    def test_keygen_password_stdin(self, capsys, monkeypatch, tmp_path):
        monkeypatch.setattr("sys.stdin", __import__("io").StringIO(PWD + "\n"))
        bundle = tmp_path / "b.zck"
        rc, _, err = run(
            capsys,
            "hybrid-keygen",
            "--bundle",
            str(bundle),
            "--public-out",
            str(tmp_path / "b.pub.json"),
            "--password-stdin",
        )
        assert rc == 0, err
        assert bundle.is_file()


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestSign:
    def test_sign_writes_signature_document(self, capsys, workspace):
        _make_keypair(workspace)
        rc, out, err = run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "--sig",
            str(workspace["sig"]),
            "-p",
            PWD,
        )
        assert rc == 0, err
        assert "Signed" in out
        doc = json.loads(workspace["sig"].read_text())
        assert doc["format"] == "zyracrypt-hybrid-signature"
        assert doc["file"] == "report.txt"
        assert doc["size"] == len(b"quarterly report contents\n")
        assert doc["sha256"]
        base64.b64decode(doc["signatures"]["classical"], validate=True)
        base64.b64decode(doc["signatures"]["pq"], validate=True)

    def test_sign_default_sig_path(self, capsys, workspace):
        _make_keypair(workspace)
        rc, _, err = run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        assert rc == 0, err
        assert workspace["sig"].is_file()

    def test_sign_wrong_passphrase_fails_clean(self, capsys, workspace):
        _make_keypair(workspace)
        rc, _, err = run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            "not-the-passphrase",
        )
        assert rc == 1
        assert "Error" in err

    def test_sign_missing_bundle_fails_clean(self, capsys, workspace):
        workspace["file"].write_bytes(b"data")
        rc, _, err = run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["dir"] / "absent.zck"),
            "-p",
            PWD,
        )
        assert rc == 1
        assert "Error" in err

    def test_sign_missing_input_file(self, capsys, workspace):
        _make_keypair(workspace)
        rc, _, err = run(
            capsys,
            "sign",
            str(workspace["dir"] / "ghost.txt"),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        assert rc == 1
        assert "cannot read input file" in err


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestVerify:
    def test_verify_valid_signature(self, capsys, workspace):
        _make_keypair(workspace)
        run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        rc, out, err = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["pub"]),
        )
        assert rc == 0, err or out
        assert "VALID" in out

    def test_verify_rejects_modified_file(self, capsys, workspace):
        _make_keypair(workspace)
        run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        workspace["file"].write_bytes(b"quarterly report contents\nALTERED")
        rc, out, err = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["pub"]),
        )
        assert rc == 1
        assert "INVALID" in out

    def test_verify_rejects_tampered_signature_document(self, capsys, workspace):
        _make_keypair(workspace)
        run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        doc = json.loads(workspace["sig"].read_text())
        sig = bytearray(base64.b64decode(doc["signatures"]["classical"]))
        sig[0] ^= 0x01
        doc["signatures"]["classical"] = base64.b64encode(bytes(sig)).decode()
        workspace["sig"].write_text(json.dumps(doc))
        rc, out, _ = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["pub"]),
        )
        assert rc == 1
        assert "INVALID" in out

    def test_verify_rejects_foreign_public_key(self, capsys, workspace):
        _make_keypair(workspace)
        run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        # A second, unrelated keypair:
        other_pub = workspace["dir"] / "other.pub.json"
        run(
            capsys,
            "hybrid-keygen",
            "--bundle",
            str(workspace["dir"] / "other.zck"),
            "--public-out",
            str(other_pub),
            "-p",
            PWD,
        )
        rc, out, _ = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(other_pub),
        )
        assert rc == 1
        assert "INVALID" in out

    def test_verify_rejects_malformed_signature_document(self, capsys, workspace):
        _make_keypair(workspace)
        workspace["sig"].write_text('{"format": "not-zyracrypt"}')
        rc, _, err = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["pub"]),
        )
        assert rc == 1
        assert "not a ZyraCrypt hybrid signature document" in err

    def test_verify_rejects_corrupt_base64(self, capsys, workspace):
        _make_keypair(workspace)
        run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        doc = json.loads(workspace["sig"].read_text())
        doc["signatures"]["pq"] = "!!not-base64!!"
        workspace["sig"].write_text(json.dumps(doc))
        rc, _, err = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["pub"]),
        )
        assert rc == 1
        assert "Error" in err

    def test_verify_missing_public_document(self, capsys, workspace):
        _make_keypair(workspace)
        run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        rc, _, err = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["dir"] / "absent.pub.json"),
        )
        assert rc == 1
        assert "Error" in err

    def test_verify_cross_level_signature(self, capsys, tmp_path):
        """A 256-level signature verifies with no level flag on verify."""
        bundle = tmp_path / "s256.zck"
        pub = tmp_path / "s256.pub.json"
        doc_file = tmp_path / "doc.txt"
        doc_file.write_bytes(b"high security document")
        rc, _, err = run(
            capsys,
            "hybrid-keygen",
            "--level",
            "256",
            "--bundle",
            str(bundle),
            "--public-out",
            str(pub),
            "-p",
            PWD,
        )
        assert rc == 0, err
        rc, _, err = run(capsys, "sign", str(doc_file), "--bundle", str(bundle), "-p", PWD)
        assert rc == 0, err
        rc, out, err = run(
            capsys,
            "verify",
            str(doc_file),
            "--sig",
            str(tmp_path / "doc.txt.sig.json"),
            "--public",
            str(pub),
        )
        assert rc == 0, err or out
        assert "VALID" in out

    def test_verify_missing_file_is_operational_error(self, capsys, workspace):
        _make_keypair(workspace)
        rc, _, err = run(
            capsys,
            "verify",
            str(workspace["dir"] / "ghost.txt"),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["pub"]),
        )
        assert rc == 1
        assert "cannot read input file" in err

    def test_verify_requires_public_document_flag(self, capsys, workspace):
        with pytest.raises(SystemExit) as excinfo:
            run(
                capsys,
                "verify",
                str(workspace["file"]),
            )
        assert excinfo.value.code == 2  # argparse: --public is required


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestEndToEndWorkflow:
    def test_keygen_sign_verify_re_sign(self, capsys, workspace):
        """The full persistence story: sign, verify, re-sign from the bundle."""
        _make_keypair(workspace)
        run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "-p",
            PWD,
        )
        rc1, out1, _ = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(workspace["sig"]),
            "--public",
            str(workspace["pub"]),
        )
        assert rc1 == 0 and "VALID" in out1
        # Signing twice from the same bundle must yield two fresh, both-valid
        # signatures (ECDSA is randomized; the bundle is reusable).
        second_sig = workspace["dir"] / "second.sig.json"
        rc2, _, err = run(
            capsys,
            "sign",
            str(workspace["file"]),
            "--bundle",
            str(workspace["bundle"]),
            "--sig",
            str(second_sig),
            "-p",
            PWD,
        )
        assert rc2 == 0, err
        first_doc = json.loads(workspace["sig"].read_text())
        second_doc = json.loads(second_sig.read_text())
        assert first_doc["signatures"]["classical"] != second_doc["signatures"]["classical"]
        rc3, out3, _ = run(
            capsys,
            "verify",
            str(workspace["file"]),
            "--sig",
            str(second_sig),
            "--public",
            str(workspace["pub"]),
        )
        assert rc3 == 0 and "VALID" in out3
