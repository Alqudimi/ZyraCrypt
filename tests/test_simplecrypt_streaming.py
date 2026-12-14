"""Tests for the SimpleCrypt streaming convenience wrappers (ZCS v1).

Covers the happy paths (round trips over BytesIO and real file handles,
both algorithms, multi-chunk payloads, empty input, non-seekable
readers, cross-compatibility with StreamingEncryption.from_password)
and the failure paths (wrong password, tampered chunk, truncated
stream, garbage input, non-stream arguments, invalid options).
"""

import io

import pytest

from zyracrypt import CorruptedDataError, SimpleCrypt, WrongPasswordError
from zyracrypt.core_cryptography.streaming_encryption import StreamingEncryption

PASSWORD = "correct horse battery staple"
# Password mode: 27-byte fixed header + 16-byte scrypt salt.
HEADER_LEN = 43


def _plaintext(size: int) -> bytes:
    return bytes(i % 256 for i in range(size))


# ----------------------------------------------------------------- happy --
class TestSimpleCryptStreamingHappy:
    def test_roundtrip_bytesio_default_options(self) -> None:
        crypt = SimpleCrypt(PASSWORD)
        plaintext = _plaintext(10_000)  # 10 KiB -> a single 1 MiB chunk
        sink = io.BytesIO()
        meta = crypt.encrypt_stream(io.BytesIO(plaintext), sink)
        assert meta["algorithm"] == "aes-256-gcm"
        assert meta["kdf"] == "scrypt"
        assert meta["plaintext_bytes"] == len(plaintext)
        out = io.BytesIO()
        dec_meta = SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext
        assert dec_meta["plaintext_bytes"] == len(plaintext)

    def test_roundtrip_multi_chunk_chacha20(self) -> None:
        crypt = SimpleCrypt(PASSWORD)
        plaintext = _plaintext(1000)
        sink = io.BytesIO()
        meta = crypt.encrypt_stream(
            io.BytesIO(plaintext), sink, algorithm="chacha20-poly1305", chunk_size=64
        )
        assert meta["algorithm"] == "chacha20-poly1305"
        assert meta["chunks"] == 16  # 1000 / 64 -> 15 full + 8-byte final
        out = io.BytesIO()
        SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext

    def test_roundtrip_empty_input(self) -> None:
        crypt = SimpleCrypt(PASSWORD)
        sink = io.BytesIO()
        meta = crypt.encrypt_stream(io.BytesIO(b""), sink)
        assert meta["plaintext_bytes"] == 0
        out = io.BytesIO()
        SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == b""

    def test_roundtrip_non_seekable_reader(self) -> None:
        class OneByteReader:
            """A blocking reader that never returns more than one byte."""

            def __init__(self, data: bytes) -> None:
                self._buf = io.BytesIO(data)

            def read(self, size: int = -1) -> bytes:
                if size == 0:
                    return b""
                return self._buf.read(1 if size is None or size < 0 else min(size, 1))

        crypt = SimpleCrypt(PASSWORD)
        plaintext = _plaintext(500)
        sink = io.BytesIO()
        crypt.encrypt_stream(OneByteReader(plaintext), sink, chunk_size=128)
        out = io.BytesIO()
        SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext

    def test_roundtrip_real_file_handles(self, tmp_path) -> None:
        crypt = SimpleCrypt(PASSWORD)
        src = tmp_path / "big.bin"
        data = _plaintext(4096)
        src.write_bytes(data)
        zcs = tmp_path / "big.bin.zcs"
        back = tmp_path / "big.bin.out"
        with src.open("rb") as r, zcs.open("wb") as w:
            crypt.encrypt_stream(r, w)
        with zcs.open("rb") as r, back.open("wb") as w:
            crypt.decrypt_stream(r, w)
        assert back.read_bytes() == data
        assert src.read_bytes() == data  # original untouched

    def test_cross_compatible_with_streaming_encryption(self) -> None:
        """The wrapper speaks the same ZCS v1 dialect as the module API."""
        plaintext = _plaintext(300)
        sink = io.BytesIO()
        SimpleCrypt(PASSWORD).encrypt_stream(io.BytesIO(plaintext), sink, chunk_size=100)
        out = io.BytesIO()
        StreamingEncryption.from_password(PASSWORD).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext

        sink2 = io.BytesIO()
        StreamingEncryption.from_password(PASSWORD).encrypt_stream(
            io.BytesIO(plaintext), sink2, chunk_size=100
        )
        out2 = io.BytesIO()
        SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(sink2.getvalue()), out2)
        assert out2.getvalue() == plaintext

    def test_fresh_salt_per_stream(self) -> None:
        crypt = SimpleCrypt(PASSWORD)
        a = io.BytesIO()
        b = io.BytesIO()
        crypt.encrypt_stream(io.BytesIO(b"same"), a)
        crypt.encrypt_stream(io.BytesIO(b"same"), b)
        assert a.getvalue() != b.getvalue()


# --------------------------------------------------------------- failure --
class TestSimpleCryptStreamingFailures:
    def test_wrong_password_raises_wrongpassworderror(self) -> None:
        sink = io.BytesIO()
        SimpleCrypt(PASSWORD).encrypt_stream(io.BytesIO(b"secret"), sink)
        with pytest.raises(WrongPasswordError):
            SimpleCrypt("a different password").decrypt_stream(
                io.BytesIO(sink.getvalue()), io.BytesIO()
            )

    def test_tampered_chunk_raises_wrongpassworderror(self) -> None:
        sink = io.BytesIO()
        SimpleCrypt(PASSWORD).encrypt_stream(io.BytesIO(b"secret payload"), sink, chunk_size=64)
        buf = bytearray(sink.getvalue())
        buf[HEADER_LEN + 4] ^= 0x01  # flip one ciphertext byte in chunk 0
        with pytest.raises(WrongPasswordError):
            SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(bytes(buf)), io.BytesIO())

    def test_truncated_stream_raises_corrupteddataerror(self) -> None:
        sink = io.BytesIO()
        SimpleCrypt(PASSWORD).encrypt_stream(io.BytesIO(b"x" * 200), sink, chunk_size=64)
        truncated = sink.getvalue()[:HEADER_LEN]  # header only
        with pytest.raises(CorruptedDataError):
            SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(truncated), io.BytesIO())

    def test_garbage_stream_raises_corrupteddataerror(self) -> None:
        with pytest.raises(CorruptedDataError):
            SimpleCrypt(PASSWORD).decrypt_stream(
                io.BytesIO(b"definitely not a ZCS stream"), io.BytesIO()
            )

    def test_reader_without_read_raises_typeerror(self) -> None:
        crypt = SimpleCrypt(PASSWORD)
        with pytest.raises(TypeError, match="reader"):
            crypt.encrypt_stream(object(), io.BytesIO())
        with pytest.raises(TypeError, match="reader"):
            crypt.decrypt_stream(None, io.BytesIO())

    def test_writer_without_write_raises_typeerror(self) -> None:
        crypt = SimpleCrypt(PASSWORD)
        with pytest.raises(TypeError, match="writer"):
            crypt.encrypt_stream(io.BytesIO(b"data"), object())
        with pytest.raises(TypeError, match="writer"):
            crypt.decrypt_stream(io.BytesIO(b"data"), None)

    def test_reader_with_non_callable_read_raises_typeerror(self) -> None:
        class NotCallable:
            read = None

        with pytest.raises(TypeError, match="reader"):
            SimpleCrypt(PASSWORD).encrypt_stream(NotCallable(), io.BytesIO())

    def test_invalid_chunk_size_raises_valueerror(self) -> None:
        crypt = SimpleCrypt(PASSWORD)
        with pytest.raises(ValueError, match="chunk_size"):
            crypt.encrypt_stream(io.BytesIO(b"data"), io.BytesIO(), chunk_size=0)
        with pytest.raises(ValueError, match="chunk_size"):
            crypt.encrypt_stream(io.BytesIO(b"data"), io.BytesIO(), chunk_size=65 * 1024 * 1024)

    def test_non_integer_chunk_size_raises_typeerror(self) -> None:
        with pytest.raises(TypeError, match="chunk_size"):
            SimpleCrypt(PASSWORD).encrypt_stream(io.BytesIO(b"data"), io.BytesIO(), chunk_size="64")

    def test_unknown_algorithm_raises_valueerror(self) -> None:
        with pytest.raises(ValueError, match="algorithm"):
            SimpleCrypt(PASSWORD).encrypt_stream(
                io.BytesIO(b"data"), io.BytesIO(), algorithm="rot13"
            )


# ------------------------------------------- partial-output contract --
class TestPartialOutputContract:
    """Pin the decryption failure boundary documented in ``decrypt_stream``.

    A chunk is written only after it authenticates, so when a mid-stream
    failure raises, the writer holds exactly the plaintext of the chunks
    verified before the failing one. Callers must discard that output;
    these tests keep the boundary pinned so it cannot drift silently.
    """

    CHUNK = 16

    def _three_chunk_stream(self) -> bytes:
        plaintext = b"A" * (2 * self.CHUNK) + b"B" * 5
        sink = io.BytesIO()
        SimpleCrypt(PASSWORD).encrypt_stream(io.BytesIO(plaintext), sink, chunk_size=self.CHUNK)
        return sink.getvalue()

    def test_wrong_password_writes_nothing(self) -> None:
        stream = self._three_chunk_stream()
        out = io.BytesIO()
        with pytest.raises(WrongPasswordError):
            SimpleCrypt("not the password").decrypt_stream(io.BytesIO(stream), out)
        # Authentication fails on chunk 0, before any plaintext is written.
        assert out.getvalue() == b""

    def test_mid_stream_tamper_leaves_only_verified_chunks(self) -> None:
        stream = bytearray(self._three_chunk_stream())
        first_chunk_framing = 4 + self.CHUNK + 16  # prefix + ciphertext + tag
        stream[HEADER_LEN + first_chunk_framing + 4] ^= 0xFF  # corrupt chunk 1
        out = io.BytesIO()
        with pytest.raises(WrongPasswordError):
            SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(bytes(stream)), out)
        # Exactly chunk 0's plaintext was written before the failure.
        assert out.getvalue() == b"A" * self.CHUNK

    def test_truncated_after_first_chunk_leaves_only_that_chunk(self) -> None:
        stream = self._three_chunk_stream()
        cut = HEADER_LEN + 4 + self.CHUNK + 16  # keep header + chunk 0 only
        out = io.BytesIO()
        with pytest.raises(CorruptedDataError):
            SimpleCrypt(PASSWORD).decrypt_stream(io.BytesIO(stream[:cut]), out)
        assert out.getvalue() == b"A" * self.CHUNK
