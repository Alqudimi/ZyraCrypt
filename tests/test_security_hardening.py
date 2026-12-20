"""Security-hardening tests.

Covers the fixes from the quality/security session:

- ``key_management.key_exchange`` — no CryptographyDeprecationWarning at
  import time, legacy FFDH now emits a clear DeprecationWarning when used,
  ECDH round-trips.
- ``core_cryptography.plausible_deniability`` — hidden layer is now
  authenticated (HMAC-SHA256 over IV||ciphertext, HKDF-split subkeys);
  tampering with any segment must fail loudly.
- Dependency floors (CVE fixes) are pinned in pyproject.toml +
  requirements.txt and enforced in the installed environment.
"""

import importlib.metadata as md
import os
import subprocess
import sys
from pathlib import Path

import pytest

from zyracrypt.core_cryptography.plausible_deniability import PlausibleDeniability
from zyracrypt.key_management.key_exchange import KeyExchange

_REPO = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# KeyExchange: import hygiene + ECDH + legacy DH behaviour
# ---------------------------------------------------------------------------


class TestKeyExchangeImportHygiene:
    def test_importing_package_emits_no_cryptography_deprecation(self):
        """``import zyracrypt`` and the key-management modules must be clean
        under ``warnings.simplefilter("error", CryptographyDeprecationWarning)``.

        The filter is installed *inside* the child interpreter before the
        first ``import zyracrypt``: the equivalent ``-W error::...`` command
        line option is silently ignored by CPython at startup (the category
        module is not importable yet), which used to make this test vacuous —
        the regression this test now catches is real: evaluating the FFDH
        return annotations in ``key_manager`` leaked an upstream FFDH
        CryptographyDeprecationWarning on ``cryptography`` >= 51.
        """
        code = (
            "import warnings\n"
            "from cryptography.utils import CryptographyDeprecationWarning\n"
            "warnings.simplefilter('error', CryptographyDeprecationWarning)\n"
            "import zyracrypt\n"
            "import zyracrypt.key_management.key_exchange\n"
            "import zyracrypt.key_management.key_manager\n"
            "print('clean-import-ok')\n"
        )
        out = subprocess.run(
            [sys.executable, "-c", code],
            cwd="/",
            capture_output=True,
            text=True,
        )
        assert out.returncode == 0, out.stderr
        assert "clean-import-ok" in out.stdout


class TestKeyExchange:
    def test_ecdh_round_trip_both_parties_derive_same_secret(self):
        kx = KeyExchange()
        priv_a, pub_a = kx.generate_ecdh_key_pair()
        priv_b, pub_b = kx.generate_ecdh_key_pair()
        secret_a = kx.derive_shared_secret_ecdh(priv_a, pub_b)
        secret_b = kx.derive_shared_secret_ecdh(priv_b, pub_a)
        assert secret_a == secret_b
        assert len(secret_a) == 32

    def test_ecdh_custom_key_length(self):
        kx = KeyExchange()
        priv_a, pub_a = kx.generate_ecdh_key_pair()
        priv_b, pub_b = kx.generate_ecdh_key_pair()
        assert len(kx.derive_shared_secret_ecdh(priv_a, pub_b, length=64)) == 64
        assert len(kx.derive_shared_secret_ecdh(priv_b, pub_a, length=64)) == 64

    def test_legacy_dh_round_trip_and_deprecation_warning(self):
        """Legacy FFDH still works, but warns loudly that it is deprecated."""
        kx = KeyExchange()
        with pytest.warns(DeprecationWarning, match="Finite-field Diffie-Hellman"):
            parameters = kx.generate_dh_parameters(2048)
        with pytest.warns(DeprecationWarning):
            priv_a, pub_a = kx.generate_dh_key_pair(parameters)
            priv_b, pub_b = kx.generate_dh_key_pair(parameters)
        with pytest.warns(DeprecationWarning):
            secret_a = kx.derive_shared_secret_dh(priv_a, pub_b)
            secret_b = kx.derive_shared_secret_dh(priv_b, pub_a)
        assert secret_a == secret_b
        assert len(secret_a) == 32


# ---------------------------------------------------------------------------
# PlausibleDeniability: authenticated hidden layer
# ---------------------------------------------------------------------------


class TestPlausibleDeniabilityAuth:
    def _combined(self):
        pd = PlausibleDeniability()
        fake = b"cover" * 8
        real = b"authenticated secret payload"
        key = os.urandom(32)
        combined = pd.create_hidden_layer(real, fake, key)
        return pd, fake, real, key, combined

    def test_round_trip_recovers_real_data(self):
        pd, fake, real, key, combined = self._combined()
        assert combined.startswith(fake)
        assert pd.reveal_hidden_layer(combined, key, len(fake)) == real

    def test_wire_layout(self):
        """28-byte secret -> one padded AES block of 32 bytes."""
        pd, fake, _real, _key, combined = self._combined()
        # 28 bytes plaintext -> 32 bytes after PKCS7 padding
        assert len(combined) == len(fake) + 16 + 32 + 32

    @pytest.mark.parametrize("segment", ["iv", "ciphertext", "mac"])
    def test_tampering_any_segment_is_detected(self, segment):
        pd, fake, _real, key, combined = self._combined()
        data = bytearray(combined)
        start = len(fake)
        if segment == "iv":
            data[start] ^= 0xFF
        elif segment == "ciphertext":
            data[start + 16] ^= 0xFF
        else:
            data[-1] ^= 0xFF
        with pytest.raises(ValueError, match="authentication failed"):
            pd.reveal_hidden_layer(bytes(data), key, len(fake))

    def test_wrong_key_fails_with_clear_error(self):
        pd, fake, _real, _key, combined = self._combined()
        with pytest.raises(ValueError, match="wrong key or tampered"):
            pd.reveal_hidden_layer(combined, os.urandom(32), len(fake))

    @pytest.mark.parametrize("key_size", [16, 24, 32])
    def test_round_trip_all_key_sizes(self, key_size):
        pd = PlausibleDeniability()
        fake = b"cover data"
        real = b"secret " + bytes([key_size])
        key = os.urandom(key_size)
        combined = pd.create_hidden_layer(real, fake, key)
        assert pd.reveal_hidden_layer(combined, key, len(fake)) == real

    def test_truncated_payload_rejected(self):
        pd = PlausibleDeniability()
        fake = b"cover"
        key = os.urandom(32)
        combined = pd.create_hidden_layer(b"secret", fake, key)
        with pytest.raises(ValueError, match="truncated"):
            pd.reveal_hidden_layer(combined[: len(fake) + 40], key, len(fake))

    def test_oversized_fake_length_rejected(self):
        pd = PlausibleDeniability()
        key = os.urandom(32)
        with pytest.raises(ValueError, match="truncated"):
            pd.reveal_hidden_layer(b"A" * 100, key, 90)

    def test_negative_fake_length_rejected(self):
        with pytest.raises(ValueError, match="negative"):
            PlausibleDeniability().reveal_hidden_layer(b"A" * 64, os.urandom(16), -1)

    def test_rejects_non_bytes_inputs(self):
        pd = PlausibleDeniability()
        key = os.urandom(16)
        with pytest.raises(TypeError):
            pd.create_hidden_layer("text", b"fake", key)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            pd.reveal_hidden_layer("text", key, 4)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            pd.reveal_hidden_layer(b"A" * 64, key, True)  # bool is not int here

    @pytest.mark.parametrize("bad_key", [b"", b"x" * 15, b"x" * 33])
    def test_rejects_bad_key_lengths(self, bad_key):
        with pytest.raises(ValueError, match="128, 192, or 256"):
            PlausibleDeniability().create_hidden_layer(b"r", b"f", bad_key)
        with pytest.raises(ValueError, match="128, 192, or 256"):
            PlausibleDeniability().reveal_hidden_layer(b"A" * 64, bad_key, 0)


# ---------------------------------------------------------------------------
# Dependency floors (CVE fixes)
# ---------------------------------------------------------------------------


class TestDependencyFloors:
    def test_pyproject_pins_patched_versions(self):
        text = (_REPO / "pyproject.toml").read_text(encoding="utf-8")
        assert "cryptography>=50.0.0" in text
        # pillow floors live in the optional stego extra since the
        # 2026-12-21 packaging round (pillow is no longer a core dependency)
        assert "pillow>=13.0.0; python_version >= '3.11'" in text
        assert "pillow>=12.3.0; python_version < '3.11'" in text

    def test_requirements_txt_matches_pyproject_core_floors(self):
        """requirements.txt mirrors the *core* floors of pyproject.toml.

        pillow is optional (stego extra) and must not appear as a hard
        requirement line; its CVE floors are pinned in pyproject.toml.
        """
        text = (_REPO / "requirements.txt").read_text(encoding="utf-8")
        assert "cryptography>=50.0.0" in text
        assert "pynacl>=1.5.0" in text
        assert "argon2-cffi>=23.1.0" in text
        assert "defusedxml>=0.7.1" in text
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            assert "pillow" not in stripped, (
                f"pillow must stay an optional extra, not a core line: {line!r}"
            )

    def test_installed_environment_meets_floors(self):
        def ver(name):
            return tuple(int(part) for part in md.version(name).split(".")[:3])

        assert ver("cryptography") >= (50, 0, 0)
        # pillow is optional since the stego extra round: the floor applies
        # only when it is actually installed
        try:
            pillow_version = ver("pillow")
        except md.PackageNotFoundError:
            pytest.skip("pillow not installed (optional stego extra)")
        assert pillow_version >= (12, 3, 0)
