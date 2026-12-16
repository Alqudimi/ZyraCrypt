"""Property-based (hypothesis) tests for the SimpleCrypt round trips.

The first open ROADMAP item of Week 3: instead of hand-picked vectors,
hypothesis explores the whole input space — arbitrary binary payloads,
full-unicode text, every truncation position, single-byte tampering at
every offset, and arbitrary wrong passwords — and asserts the round-trip
invariant plus the exact failure class for every malformed input.

Skipped cleanly (like the PQC suite) when ``hypothesis`` is not installed:
CI installs it, plain ``pytest`` runs for pip users keep working.
"""

import io
import re
import tempfile
import warnings
from pathlib import Path

import pytest

hypothesis = pytest.importorskip(
    "hypothesis", reason="property tests need the dev extra (pip install hypothesis)"
)

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from zyracrypt import CorruptedDataError, SimpleCrypt, WrongPasswordError  # noqa: E402

# Container layout constants (mirror zyracrypt/simple.py): the smallest
# valid ZC1 envelope is magic(3) + version(1) + salt(16) + nonce(12) + tag(16).
_MIN_BLOB = 3 + 1 + 16 + 12 + 16
_MAGIC = b"ZC1"
_CORRECT = "hypothesis-correct-pw"

# Fast scrypt parameters for the property suite: the real defaults
# (n=2**14, r=8) burn ~64 MiB per derivation which is far too slow to
# explore thousands of examples; the derivation path itself is identical.
_FAST = {"scrypt_n": 1024, "scrypt_r": 8, "scrypt_p": 1}

_EXAMPLES = settings(max_examples=60, deadline=None)


def _crypt(password: str = _CORRECT) -> SimpleCrypt:
    """Build a SimpleCrypt with fast scrypt parameters, warnings muted."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return SimpleCrypt(password, **_FAST)


_PAYLOADS = st.binary(max_size=4096)
_SMALL_PAYLOADS = st.binary(max_size=1024)


# ----------------------------------------------------------------------
# Happy paths: the round-trip invariant over the whole input space
# ----------------------------------------------------------------------

@_EXAMPLES
@given(data=_PAYLOADS)
def test_bytes_roundtrip_preserves_arbitrary_payloads(data: bytes) -> None:
    """decrypt_bytes(encrypt_bytes(data)) == data for any binary payload."""
    sc = _crypt()
    assert sc.decrypt_bytes(sc.encrypt_bytes(data)) == data


@_EXAMPLES
@given(data=_PAYLOADS)
def test_bytes_roundtrip_accepts_bytearray(data: bytes) -> None:
    """The bytearray aliases documented in the API round-trip too."""
    sc = _crypt()
    assert sc.decrypt_bytes(sc.encrypt_bytes(bytearray(data))) == data


@_EXAMPLES
@given(text=st.text(max_size=2048))
def test_text_roundtrip_preserves_full_unicode(text: str) -> None:
    """Armored text round-trips for arbitrary unicode, empty included."""
    sc = _crypt()
    armored = sc.encrypt_text(text)
    # The armor must be pure ASCII base64 — safe for config files / JSON.
    assert re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", armored)
    assert sc.decrypt_text(armored) == text


@_EXAMPLES
@given(
    text=st.text(
        alphabet="ابتثجحخدذرزسشصضطظعغفقكلمنهوي ءآأة.,!?0-9—؛",
        min_size=0,
        max_size=500,
    )
)
def test_text_roundtrip_preserves_arabic_heavy_text(text: str) -> None:
    """Arabic-dominant text (RTL + combining diacritics + punctuation)."""
    sc = _crypt()
    assert sc.decrypt_text(sc.encrypt_text(text)) == text


@_EXAMPLES
@given(data=_PAYLOADS)
def test_file_roundtrip_preserves_payload_and_original(data: bytes) -> None:
    """encrypt_file/decrypt_file round-trips and never mutates the source."""
    sc = _crypt()
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "payload.bin"
        source.write_bytes(data)
        encrypted = sc.encrypt_file(source)
        assert encrypted.name == "payload.bin.zc"
        assert source.read_bytes() == data  # original untouched
        decrypted = sc.decrypt_file(encrypted, output=Path(tmp) / "restored.bin")
        assert decrypted.read_bytes() == data


@_EXAMPLES
@given(
    data=st.binary(max_size=6000),
    chunk_size=st.sampled_from([64, 128, 999]),
    algorithm=st.sampled_from(["aes-256-gcm", "chacha20-poly1305"]),
)
def test_stream_roundtrip_preserves_multi_chunk_payloads(
    data: bytes, chunk_size: int, algorithm: str
) -> None:
    """Streaming round-trips arbitrary payloads across arbitrary chunk sizes."""
    sc = _crypt()
    source = io.BytesIO(data)
    sink = io.BytesIO()
    meta = sc.encrypt_stream(source, sink, algorithm=algorithm, chunk_size=chunk_size)
    assert meta["algorithm"] == algorithm
    assert meta["plaintext_bytes"] == len(data)
    restored = io.BytesIO()
    sc.decrypt_stream(io.BytesIO(sink.getvalue()), restored)
    assert restored.getvalue() == data


# ----------------------------------------------------------------------
# Failure paths: malformed input can never yield plaintext
# ----------------------------------------------------------------------

@_EXAMPLES
@given(data=_PAYLOADS, cut=st.integers(min_value=0, max_value=8191))
def test_any_truncation_raises(data: bytes, cut: int) -> None:
    """Cutting a valid envelope at ANY position raises the mapped error."""
    sc = _crypt()
    envelope = sc.encrypt_bytes(data)
    position = cut % len(envelope)  # every position 0..len-1 is reachable
    truncated = envelope[:position]
    if position < _MIN_BLOB:
        expected = CorruptedDataError
    else:
        expected = WrongPasswordError
    with pytest.raises(expected):
        sc.decrypt_bytes(truncated)


@_EXAMPLES
@given(data=_SMALL_PAYLOADS, flip=st.integers(min_value=0, max_value=2100))
def test_single_byte_flip_raises_mapped_error(data: bytes, flip: int) -> None:
    """Flipping one byte fails loudly with the position-determined class.

    Magic/version bytes flip to CorruptedDataError (format rejection);
    salt/nonce/ciphertext flips break GCM authentication and surface as
    WrongPasswordError — never a silent wrong plaintext.
    """
    sc = _crypt()
    envelope = bytearray(sc.encrypt_bytes(data))
    position = flip % len(envelope)
    envelope[position] ^= 0x01
    if position < 4:  # magic (3 bytes) or version byte
        expected = CorruptedDataError
    else:
        expected = WrongPasswordError
    with pytest.raises(expected):
        sc.decrypt_bytes(bytes(envelope))


@_EXAMPLES
@given(
    wrong=st.text(min_size=1, max_size=64).filter(lambda s: s != _CORRECT)
)
def test_any_wrong_password_raises(wrong: str) -> None:
    """Every password except the correct one fails with WrongPasswordError."""
    sc = _crypt(_CORRECT)
    attacker = _crypt(wrong)
    blob = sc.encrypt_bytes(b"secret payload")
    with pytest.raises(WrongPasswordError):
        attacker.decrypt_bytes(blob)


@_EXAMPLES
@given(garbage=st.binary(max_size=2048))
def test_garbage_blobs_never_decrypt(garbage: bytes) -> None:
    """Blobs without the ZC1 magic are rejected as CorruptedDataError.

    A drawn payload may coincidentally start with the magic bytes; forcing
    the first byte off-magic guarantees the format-rejection path, which
    fires before any key derivation.
    """
    sc = _crypt()
    blob = garbage if not garbage.startswith(_MAGIC) else b"Q" + garbage[1:]
    with pytest.raises(CorruptedDataError):
        sc.decrypt_bytes(blob)


# ----------------------------------------------------------------------
# Helpers: generated credentials are usable
# ----------------------------------------------------------------------

@_EXAMPLES
@given(length=st.integers(min_value=8, max_value=64))
def test_generated_password_length_and_usability(length: int) -> None:
    """generate_password honours the requested length and is accepted."""
    password = SimpleCrypt.generate_password(length)
    assert len(password) == length
    # Usable without warnings tripping the suite (>= 8 chars policy).
    sc = _crypt(password)
    assert sc.decrypt_bytes(sc.encrypt_bytes(b"ok")) == b"ok"


@_EXAMPLES
@given(length=st.integers(min_value=8, max_value=32))
def test_generated_password_respects_custom_alphabet(length: int) -> None:
    """A custom alphabet constrains every generated character."""
    alphabet = "abc123"
    password = SimpleCrypt.generate_password(length, alphabet=alphabet)
    assert len(password) == length
    assert set(password) <= set(alphabet)


def test_generate_key_is_256_bits() -> None:
    """generate_key returns 32 fresh random bytes per call."""
    key1 = SimpleCrypt.generate_key()
    key2 = SimpleCrypt.generate_key()
    assert len(key1) == 32 and len(key2) == 32
    assert key1 != key2
