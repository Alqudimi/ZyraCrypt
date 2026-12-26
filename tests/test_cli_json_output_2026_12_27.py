"""Machine-readable JSON output for the hybrid signing commands (2026-12-27).

Pins the ``--json`` flag added to ``zyracrypt hybrid-keygen`` / ``sign`` /
``verify`` end to end through the in-process ``main()`` entry point:

* ``hybrid-keygen --json`` prints one JSON object naming the bundle, the
  public-keys document, the level and the algorithms; errors still exit 1
  but emit a JSON ``{"error": ...}`` object on stderr;
* ``sign --json`` prints the signed file, the signature-document path,
  size and SHA-256; failure paths emit JSON errors on stderr;
* ``verify --json`` prints a single verdict object for EVERY outcome —
  ``{"valid": true, ...}`` with exit 0, ``{"valid": false, ...}`` with a
  ``reason`` or ``error`` field and exit 1 — so scripts can parse one
  channel while the exit codes stay exactly as documented.

The human-readable output is asserted unchanged in the no-flag mode so the
flag is purely additive.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import stat

import pytest

from zyracrypt.cli import main

PWD = "json-round-passphrase"

# Every command in this module builds a real hybrid signing keypair, which
# needs a PQ backend. The publish gate runs a bare install (no quantcrypt /
# pqcrypto / liboqs); without this guard the next release round would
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


def parse_json(text: str) -> dict:
    """Parse stdout/stderr text as a JSON object (helper for verdict asserts)."""
    doc = json.loads(text)
    assert isinstance(doc, dict), f"expected a JSON object, got: {text!r}"
    return doc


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


def _make_keypair(workspace, password: str = PWD) -> None:
    """Prepare the input file and generate the signing keypair for a test."""
    workspace["file"].write_bytes(b"quarterly report contents\n")
    rc, _, err = run_quiet(
        "hybrid-keygen",
        "--bundle",
        str(workspace["bundle"]),
        "--public-out",
        str(workspace["pub"]),
        "-p",
        password,
    )
    assert rc == 0, err


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestJsonHybridKeygen:
    def test_json_happy_path(self, capsys, workspace):
        rc, out, err = run(
            capsys,
            "hybrid-keygen",
            "--bundle",
            str(workspace["bundle"]),
            "--public-out",
            str(workspace["pub"]),
            "--json",
            "-p",
            PWD,
        )
        assert rc == 0, err
        doc = parse_json(out)
        assert doc["bundle"] == str(workspace["bundle"])
        assert doc["public_keys"] == str(workspace["pub"])
        assert doc["level"] == 128
        assert doc["classical"] == "ECDSA-P256"
        assert doc["pq"].startswith("ML-DSA")
        assert isinstance(doc["backend"], str) and doc["backend"]
        # nothing human-readable leaked into the JSON stream
        assert "Signing keypair bundle" not in out
        # artifacts still created exactly as in text mode
        assert stat.S_IMODE(workspace["bundle"].stat().st_mode) == 0o600
        pub_doc = json.loads(workspace["pub"].read_text())
        assert pub_doc["format"] == "zyracrypt-hybrid-public-keys"

    def test_json_unwritable_bundle(self, capsys, tmp_path):
        missing_dir = tmp_path / "no-such-dir"
        rc, out, err = run(
            capsys,
            "hybrid-keygen",
            "--bundle",
            str(missing_dir / "s.zck"),
            "--json",
            "-p",
            PWD,
        )
        assert rc == 1
        assert out == ""
        doc = parse_json(err)
        assert "error" in doc and "cannot write keypair bundle" in doc["error"]

    def test_json_unwritable_public_document(self, capsys, tmp_path):
        rc, out, err = run(
            capsys,
            "hybrid-keygen",
            "--bundle",
            str(tmp_path / "ok.zck"),
            "--public-out",
            str(tmp_path / "no-such-dir" / "pub.json"),
            "--json",
            "-p",
            PWD,
        )
        assert rc == 1
        assert out == ""
        doc = parse_json(err)
        assert "cannot write public-keys document" in doc["error"]

    def test_text_mode_unchanged(self, capsys, workspace):
        """Without --json the human-readable report is byte-for-byte the old one."""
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
        assert "Signing keypair bundle ->" in out
        assert "(encrypted, mode 0600)" in out
        assert "Security level: 128 | classical: ECDSA-P256" in out
        assert "{" not in out


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestJsonSign:
    def test_json_happy_path(self, capsys, workspace):
        _make_keypair(workspace)
        rc, out, err = run(
            capsys, "sign", str(workspace["file"]), "--bundle",
            str(workspace["bundle"]), "--json", "-p", PWD,
        )
        assert rc == 0, err
        doc = parse_json(out)
        assert doc["signed"] == str(workspace["file"])
        assert doc["signature_document"] == str(workspace["sig"])
        payload = workspace["file"].read_bytes()
        assert doc["size"] == len(payload)
        assert doc["sha256"] == hashlib.sha256(payload).hexdigest()
        # signature document on disk is the real thing
        sig_doc = json.loads(workspace["sig"].read_text())
        assert sig_doc["format"] == "zyracrypt-hybrid-signature"
        assert "Signed '" not in out

    def test_json_missing_input_file(self, capsys, tmp_path):
        bundle = tmp_path / "s.zck"
        pub = tmp_path / "s.pub.json"
        run_quiet("hybrid-keygen", "--bundle", str(bundle), "--public-out", str(pub), "-p", PWD)
        rc, out, err = run(
            capsys, "sign", str(tmp_path / "ghost.txt"), "--bundle",
            str(bundle), "--json", "-p", PWD,
        )
        assert rc == 1
        assert out == ""
        doc = parse_json(err)
        assert "cannot read input file" in doc["error"]

    def test_json_wrong_passphrase(self, capsys, workspace):
        _make_keypair(workspace)
        rc, out, err = run(
            capsys, "sign", str(workspace["file"]), "--bundle",
            str(workspace["bundle"]), "--json", "-p", "definitely-wrong",
        )
        assert rc == 1
        assert out == ""
        doc = parse_json(err)
        assert "cannot load keypair from bundle" in doc["error"]
        assert "error" in doc

    def test_json_unwritable_signature_document(self, capsys, workspace):
        _make_keypair(workspace)
        bad_sig = workspace["dir"] / "no-such-dir" / "x.sig.json"
        rc, out, err = run(
            capsys, "sign", str(workspace["file"]), "--bundle",
            str(workspace["bundle"]), "--sig", str(bad_sig), "--json", "-p", PWD,
        )
        assert rc == 1
        assert out == ""
        doc = parse_json(err)
        assert "cannot write signature document" in doc["error"]


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestJsonVerify:
    def test_json_valid_verdict(self, capsys, workspace):
        _make_keypair(workspace)
        run_quiet("sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD)
        rc, out, err = run(
            capsys, "verify", str(workspace["file"]), "--public", str(workspace["pub"]), "--json",
        )
        assert rc == 0, err
        doc = parse_json(out)
        assert doc["valid"] is True
        assert doc["file"] == str(workspace["file"])
        payload = workspace["file"].read_bytes()
        assert doc["size"] == len(payload)
        assert doc["sha256"] == hashlib.sha256(payload).hexdigest()
        assert doc["sig_document"] == str(workspace["sig"])
        assert doc["algorithm"]["classical"] == "ECDSA-P256"
        assert doc["algorithm"]["pq"].startswith("ML-DSA")
        assert "VALID —" not in out

    def test_json_tampered_file_verdict(self, capsys, workspace):
        _make_keypair(workspace)
        run_quiet("sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD)
        workspace["file"].write_bytes(b"quarterly report contents TAMPERED\n")
        rc, out, err = run(
            capsys, "verify", str(workspace["file"]), "--public", str(workspace["pub"]), "--json",
        )
        assert rc == 1
        doc = parse_json(out)
        assert doc["valid"] is False
        assert doc["sha256"] == hashlib.sha256(workspace["file"].read_bytes()).hexdigest()
        assert doc["recorded_sha256"] != doc["sha256"]
        assert "digest" in doc["reason"]
        assert "INVALID" not in out

    def test_json_foreign_public_key_verdict(self, capsys, workspace):
        _make_keypair(workspace)
        run_quiet("sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD)
        other = workspace["dir"] / "other.zck"
        other_pub = workspace["dir"] / "other.pub.json"
        rc, _, err = run_quiet(
            "hybrid-keygen", "--bundle", str(other), "--public-out", str(other_pub), "-p", PWD
        )
        assert rc == 0, err
        # same bytes -> digest matches; the foreign key fails the signature check
        rc, out, _ = run(
            capsys, "verify", str(workspace["file"]), "--public", str(other_pub), "--json",
        )
        assert rc == 1
        doc = parse_json(out)
        assert doc["valid"] is False
        payload = workspace["file"].read_bytes()
        assert doc["sha256"] == hashlib.sha256(payload).hexdigest()
        assert "recorded_sha256" not in doc
        assert "does not verify" in doc["reason"]

    def test_json_malformed_signature_document(self, capsys, workspace):
        _make_keypair(workspace)
        # valid JSON, wrong format marker -> hits the document-type guard
        workspace["sig"].write_text('{"hello": "world"}')
        rc, out, err = run(
            capsys, "verify", str(workspace["file"]), "--sig", str(workspace["sig"]),
            "--public", str(workspace["pub"]), "--json",
        )
        assert rc == 1
        doc = parse_json(out)
        assert doc["valid"] is False
        assert "not a ZyraCrypt hybrid signature document" in doc["error"]

    def test_json_non_json_signature_document(self, capsys, workspace):
        _make_keypair(workspace)
        workspace["sig"].write_text("this is not json at all")
        rc, out, err = run(
            capsys, "verify", str(workspace["file"]), "--sig", str(workspace["sig"]),
            "--public", str(workspace["pub"]), "--json",
        )
        assert rc == 1
        doc = parse_json(out)
        assert doc["valid"] is False
        assert "error" in doc

    def test_json_missing_signature_document(self, capsys, workspace):
        _make_keypair(workspace)
        rc, out, err = run(
            capsys, "verify", str(workspace["file"]), "--sig", str(workspace["dir"] / "gone.json"),
            "--public", str(workspace["pub"]), "--json",
        )
        assert rc == 1
        doc = parse_json(out)
        assert doc["valid"] is False
        assert "error" in doc

    def test_json_missing_public_document(self, capsys, workspace):
        _make_keypair(workspace)
        run_quiet("sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD)
        rc, out, err = run(
            capsys, "verify", str(workspace["file"]), "--public", str(workspace["dir"] / "gone.json"),
            "--json",
        )
        assert rc == 1
        doc = parse_json(out)
        assert doc["valid"] is False
        assert "error" in doc

    def test_json_missing_input_file(self, capsys, workspace):
        _make_keypair(workspace)
        rc, out, err = run(
            capsys, "verify", str(workspace["dir"] / "ghost.txt"),
            "--public", str(workspace["pub"]), "--json",
        )
        assert rc == 1
        doc = parse_json(out)
        assert doc["valid"] is False
        assert "cannot read input file" in doc["error"]

    def test_text_mode_unchanged_valid_and_invalid(self, capsys, workspace):
        """Without --json the human verdicts are byte-for-byte the old ones."""
        _make_keypair(workspace)
        run_quiet("sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD)
        rc, out, _ = run(
            capsys, "verify", str(workspace["file"]), "--public", str(workspace["pub"]),
        )
        assert rc == 0
        assert out == f"VALID — hybrid signature over '{workspace['file']}' verifies"
        workspace["file"].write_bytes(b"quarterly report contents TAMPERED\n")
        rc, out, _ = run(
            capsys, "verify", str(workspace["file"]), "--public", str(workspace["pub"]),
        )
        assert rc == 1
        assert "INVALID —" in out
        assert "{" not in out


@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestJsonWorkflowEndToEnd:
    def test_full_pipeline_scripted(self, capsys, workspace):
        """A scripted keygen -> sign -> verify round trip driven only by JSON."""
        workspace["file"].write_bytes(b"quarterly report contents\n")
        rc, out, err = run(
            capsys, "hybrid-keygen", "--bundle", str(workspace["bundle"]),
            "--public-out", str(workspace["pub"]), "--json", "-p", PWD,
        )
        assert rc == 0, err
        keygen_doc = parse_json(out)

        rc, out, err = run(
            capsys, "sign", str(workspace["file"]), "--bundle",
            str(workspace["bundle"]), "--json", "-p", PWD,
        )
        assert rc == 0, err
        sign_doc = parse_json(out)

        rc, out, err = run(
            capsys, "verify", str(workspace["file"]), "--public", str(workspace["pub"]), "--json",
        )
        assert rc == 0, err
        verdict = parse_json(out)

        assert verdict["valid"] is True
        assert verdict["sha256"] == sign_doc["sha256"]
        assert verdict["size"] == sign_doc["size"] == workspace["file"].stat().st_size
        assert verdict["algorithm"]["pq"] == keygen_doc["pq"]
        assert verdict["sig_document"] == sign_doc["signature_document"]
