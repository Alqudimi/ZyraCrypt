"""Tests for the chunked streaming encryption API (ZCS v1 format).

Covers the happy paths (both algorithms, both key modes, file and
stream I/O, short-read readers, boundary-aligned sizes, empty input)
and the failure paths a streaming AEAD must reject: tampering with any
header field or chunk, reordering and removing chunks, truncation (mid
stream and down to the bare header), trailing data, wrong keys and
cross-mode instance misuse.
"""

import hashlib
import io
import struct

import pytest

import zyracrypt.core_cryptography.streaming_encryption as streaming_module
from zyracrypt import StreamingEncryption as ExportedStreamingEncryption
from zyracrypt.core_cryptography.streaming_encryption import (
    StreamAuthenticationError,
    StreamFormatError,
    StreamingEncryption,
)

KEY = hashlib.sha256(b"streaming-round-test-key").digest()

HEADER_RAW_LEN = 27
TAG_LEN = 16


def _three_chunk_stream() -> bytes:
    """A valid raw-key stream carrying three 64-byte chunks."""
    enc = StreamingEncryption(KEY)
    sink = io.BytesIO()
    enc.encrypt_stream(io.BytesIO(b"\x00" * 192), sink, chunk_size=64)
    return sink.getvalue()


class OneByteReader:
    """A blocking binary reader that returns at most one byte per read."""

    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        return self._buf.read(1 if size is None or size < 0 else min(size, 1))


def split_stream(data: bytes, header_len: int = HEADER_RAW_LEN) -> tuple[bytes, list[bytes]]:
    """Split a raw-key ZCS stream into (header, list of chunk payloads)."""
    header = data[:header_len]
    chunks = []
    pos = header_len
    while pos < len(data):
        (payload_len,) = struct.unpack(">I", data[pos:pos + 4])
        chunks.append(data[pos:pos + 4 + payload_len])
        pos += 4 + payload_len
    return header, chunks


def flip_byte(data: bytes, offset: int) -> bytes:
    buf = bytearray(data)
    buf[offset] ^= 0x01
    return bytes(buf)


class TestStreamingRoundTrip:
    def test_exported_from_package_root(self) -> None:
        assert ExportedStreamingEncryption is StreamingEncryption

    def test_roundtrip_bytesio_tiny_chunks(self) -> None:
        enc = StreamingEncryption(KEY)
        plaintext = bytes(range(256)) * 40  # 10240 bytes, unaligned with chunk_size=64
        sink = io.BytesIO()
        meta = enc.encrypt_stream(io.BytesIO(plaintext), sink, chunk_size=64)
        assert meta["algorithm"] == "aes-256-gcm"
        assert meta["kdf"] == "raw-key"
        assert meta["plaintext_bytes"] == len(plaintext)
        out = io.BytesIO()
        dec_meta = StreamingEncryption(KEY).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext
        assert dec_meta["plaintext_bytes"] == len(plaintext)

    def test_roundtrip_chacha20(self) -> None:
        enc = StreamingEncryption(KEY)
        plaintext = b"chacha streaming payload" * 100
        sink = io.BytesIO()
        meta = enc.encrypt_stream(
            io.BytesIO(plaintext), sink, algorithm="chacha20-poly1305", chunk_size=512
        )
        assert meta["algorithm"] == "chacha20-poly1305"
        out = io.BytesIO()
        StreamingEncryption(KEY).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext

    def test_roundtrip_exact_chunk_multiple(self) -> None:
        enc = StreamingEncryption(KEY)
        plaintext = b"A" * 192  # exactly 3 * 64
        sink = io.BytesIO()
        meta = enc.encrypt_stream(io.BytesIO(plaintext), sink, chunk_size=64)
        assert meta["chunks"] == 4  # 3 full chunks + empty final chunk
        out = io.BytesIO()
        StreamingEncryption(KEY).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext

    def test_roundtrip_empty_input(self) -> None:
        enc = StreamingEncryption(KEY)
        sink = io.BytesIO()
        meta = enc.encrypt_stream(io.BytesIO(b""), sink, chunk_size=64)
        assert meta["chunks"] == 1 and meta["plaintext_bytes"] == 0
        out = io.BytesIO()
        StreamingEncryption(KEY).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == b""

    def test_file_roundtrip_with_hash_compare(self, tmp_path) -> None:
        enc = StreamingEncryption(KEY)
        src = tmp_path / "big.bin"
        plaintext = bytes((i * 7) % 256 for i in range(1536 * 1024))  # 1.5 MiB
        src.write_bytes(plaintext)
        meta = enc.encrypt_file(src, tmp_path / "big.zc", chunk_size=256 * 1024)
        assert meta["chunks"] == 7  # 6 full 256 KiB chunks + final 128 KiB chunk
        dec_meta = StreamingEncryption(KEY).decrypt_file(
            tmp_path / "big.zc", tmp_path / "big.out"
        )
        assert dec_meta["plaintext_bytes"] == len(plaintext)
        assert (
            hashlib.sha256((tmp_path / "big.out").read_bytes()).hexdigest()
            == hashlib.sha256(plaintext).hexdigest()
        )

    def test_short_reads_are_accumulated(self) -> None:
        enc = StreamingEncryption(KEY)
        plaintext = b"short-reader" * 20
        sink = io.BytesIO()
        enc.encrypt_stream(OneByteReader(plaintext), sink, chunk_size=64)
        out = io.BytesIO()
        StreamingEncryption(KEY).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext

    def test_fresh_nonce_seed_per_message(self) -> None:
        enc = StreamingEncryption(KEY)
        plaintext = b"same plaintext twice" * 50
        first = io.BytesIO()
        second = io.BytesIO()
        enc.encrypt_stream(io.BytesIO(plaintext), first, chunk_size=128)
        enc.encrypt_stream(io.BytesIO(plaintext), second, chunk_size=128)
        assert first.getvalue() != second.getvalue()

    def test_password_roundtrip(self) -> None:
        enc = StreamingEncryption.from_password("correct horse battery staple")
        plaintext = b"password protected stream" * 30
        sink = io.BytesIO()
        meta = enc.encrypt_stream(io.BytesIO(plaintext), sink, chunk_size=96)
        assert meta["kdf"] == "scrypt"
        out = io.BytesIO()
        dec_meta = StreamingEncryption.from_password(
            "correct horse battery staple"
        ).decrypt_stream(io.BytesIO(sink.getvalue()), out)
        assert out.getvalue() == plaintext
        assert dec_meta["kdf"] == "scrypt"

    def test_short_password_warns(self) -> None:
        with pytest.warns(UserWarning, match="shorter than 8"):
            StreamingEncryption.from_password("short")


class TestStreamingFailure:
    def _encrypted(self, plaintext: bytes = b"attack surface" * 100, chunk_size: int = 128):
        sink = io.BytesIO()
        StreamingEncryption(KEY).encrypt_stream(io.BytesIO(plaintext), sink, chunk_size=chunk_size)
        return sink.getvalue()

    def test_wrong_key(self) -> None:
        stream = self._encrypted()
        other = hashlib.sha256(b"not-the-key").digest()
        with pytest.raises(StreamAuthenticationError, match="chunk 0"):
            StreamingEncryption(other).decrypt_stream(io.BytesIO(stream), io.BytesIO())

    def test_tampered_chunk_ciphertext(self) -> None:
        stream = self._encrypted()
        header, chunks = split_stream(stream)
        chunk = flip_byte(chunks[1], 10)
        rebuilt = header + chunks[0] + chunk + chunks[2]
        with pytest.raises(StreamAuthenticationError):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(rebuilt), io.BytesIO())

    def test_tampered_header_chunk_size(self) -> None:
        stream = self._encrypted()
        corrupted = flip_byte(stream, 7)  # chunk_size field
        with pytest.raises((StreamFormatError, StreamAuthenticationError)):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(corrupted), io.BytesIO())

    def test_tampered_header_nonce_seed(self) -> None:
        stream = self._encrypted()
        corrupted = flip_byte(stream, 11)  # nonce_seed field
        with pytest.raises(StreamAuthenticationError):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(corrupted), io.BytesIO())

    def test_bad_magic(self) -> None:
        with pytest.raises(StreamFormatError, match="magic"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(b"XXX" + b"\x00" * 40), io.BytesIO())

    def test_bad_version(self) -> None:
        stream = bytearray(self._encrypted())
        stream[3] = 2
        with pytest.raises(StreamFormatError, match="version"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(bytes(stream)), io.BytesIO())

    def test_bad_flags(self) -> None:
        stream = bytearray(self._encrypted())
        stream[6] = 0x80
        with pytest.raises(StreamFormatError, match="flags"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(bytes(stream)), io.BytesIO())

    def test_truncate_mid_stream(self) -> None:
        stream = self._encrypted()
        truncated = stream[: HEADER_RAW_LEN + 100]
        with pytest.raises(StreamFormatError, match="truncated|ended before the final chunk"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(truncated), io.BytesIO())

    def test_truncate_to_bare_header(self) -> None:
        stream = self._encrypted()
        header, _ = split_stream(stream)
        with pytest.raises(StreamFormatError, match="ended before the final chunk"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(header), io.BytesIO())

    def test_trailing_data_after_final_chunk(self) -> None:
        stream = self._encrypted() + b"smuggled"
        with pytest.raises(StreamFormatError, match="trailing data"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(stream), io.BytesIO())

    def test_reordered_chunks(self) -> None:
        stream = self._encrypted()
        header, chunks = split_stream(stream)
        if len(chunks) < 2:
            pytest.skip("need at least two chunks")
        rebuilt = header + chunks[1] + chunks[0]
        with pytest.raises((StreamAuthenticationError, StreamFormatError)):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(rebuilt), io.BytesIO())

    def test_removed_chunk(self) -> None:
        stream = self._encrypted()
        header, chunks = split_stream(stream)
        if len(chunks) < 2:
            pytest.skip("need at least two chunks")
        rebuilt = header + chunks[0]  # drop the middle and final chunks
        with pytest.raises((StreamAuthenticationError, StreamFormatError)):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(rebuilt), io.BytesIO())

    def test_password_instance_rejects_raw_header(self) -> None:
        stream = self._encrypted()
        enc = StreamingEncryption.from_password("correct horse battery staple")
        with pytest.raises(StreamFormatError, match="raw-key"):
            enc.decrypt_stream(io.BytesIO(stream), io.BytesIO())

    def test_raw_instance_rejects_password_header(self) -> None:
        sink = io.BytesIO()
        StreamingEncryption.from_password("correct horse battery staple").encrypt_stream(
            io.BytesIO(b"secret"), sink, chunk_size=64
        )
        with pytest.raises(StreamFormatError, match="password-based"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(sink.getvalue()), io.BytesIO())

    def test_wrong_password(self) -> None:
        sink = io.BytesIO()
        StreamingEncryption.from_password("correct horse battery staple").encrypt_stream(
            io.BytesIO(b"secret"), sink, chunk_size=64
        )
        with pytest.raises(StreamAuthenticationError):
            StreamingEncryption.from_password("wrong password entirely").decrypt_stream(
                io.BytesIO(sink.getvalue()), io.BytesIO()
            )

    def test_failed_decrypt_file_removes_partial_output(self, tmp_path) -> None:
        src = tmp_path / "s.zc"
        src.write_bytes(self._encrypted()[:20])
        dst = tmp_path / "out.bin"
        with pytest.raises(StreamFormatError):
            StreamingEncryption(KEY).decrypt_file(src, dst)
        assert not dst.exists()


class TestStreamingValidation:
    def test_key_length(self) -> None:
        with pytest.raises(ValueError, match="32 bytes"):
            StreamingEncryption(b"k" * 31)
        with pytest.raises(ValueError, match="32 bytes"):
            StreamingEncryption(b"k" * 33)

    def test_key_type(self) -> None:
        with pytest.raises(TypeError):
            StreamingEncryption("not bytes")

    def test_chunk_size_bounds(self) -> None:
        enc = StreamingEncryption(KEY)
        for bad in (0, -1, 64 * 1024 * 1024 + 1):
            with pytest.raises(ValueError, match="chunk_size"):
                enc.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), chunk_size=bad)

    def test_chunk_size_type(self) -> None:
        enc = StreamingEncryption(KEY)
        with pytest.raises(TypeError):
            enc.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), chunk_size=True)
        with pytest.raises(TypeError):
            enc.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), chunk_size="64")

    def test_unknown_algorithm(self) -> None:
        enc = StreamingEncryption(KEY)
        with pytest.raises(ValueError, match="unknown algorithm"):
            enc.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), algorithm="rsa")

    def test_algorithm_type(self) -> None:
        enc = StreamingEncryption(KEY)
        with pytest.raises(TypeError):
            enc.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), algorithm=123)

    def test_password_type_and_empty(self) -> None:
        with pytest.raises(TypeError):
            StreamingEncryption.from_password(b"bytes password")
        with pytest.raises(ValueError):
            StreamingEncryption.from_password("")


# ------------------------------------------------- size/length guards (2/3) --
class TestStreamingSizeGuards:
    """Guard branches on chunk counts and per-chunk lengths.

    The 2**32 chunk ceilings and the per-chunk length checks are hard to
    reach with real data, so the chunk-count tests monkeypatch the module
    constant and the length tests rewrite a chunk's 4-byte length prefix.
    """

    def test_encrypt_rejects_more_than_max_chunks(self, monkeypatch) -> None:
        monkeypatch.setattr(streaming_module, "_MAX_INDEX", 1)
        enc = StreamingEncryption(KEY)
        with pytest.raises(StreamFormatError, match="message too large"):
            enc.encrypt_stream(
                io.BytesIO(b"\x00" * 192), io.BytesIO(), chunk_size=64
            )

    def test_decrypt_rejects_more_than_max_chunks(self, monkeypatch) -> None:
        stream = _three_chunk_stream()
        monkeypatch.setattr(streaming_module, "_MAX_INDEX", 1)
        with pytest.raises(StreamFormatError, match="stream too large"):
            StreamingEncryption(KEY).decrypt_stream(
                io.BytesIO(stream), io.BytesIO()
            )

    def test_decrypt_rejects_chunk_shorter_than_tag(self) -> None:
        stream = _three_chunk_stream()
        buf = bytearray(stream)
        # rewrite the first chunk's length prefix to a value below the tag
        buf[HEADER_RAW_LEN:HEADER_RAW_LEN + 4] = struct.pack(">I", TAG_LEN - 1)
        with pytest.raises(StreamFormatError, match="too short to carry a tag"):
            StreamingEncryption(KEY).decrypt_stream(
                io.BytesIO(bytes(buf)), io.BytesIO()
            )

    def test_decrypt_rejects_chunk_longer_than_header_chunk_size(self) -> None:
        stream = _three_chunk_stream()
        buf = bytearray(stream)
        # a length prefix implying more plaintext than the header chunk_size
        buf[HEADER_RAW_LEN:HEADER_RAW_LEN + 4] = struct.pack(">I", TAG_LEN + 65)
        with pytest.raises(StreamFormatError, match="exceeds the header chunk_size"):
            StreamingEncryption(KEY).decrypt_stream(
                io.BytesIO(bytes(buf)), io.BytesIO()
            )

    def test_encrypt_file_cleans_up_partial_output_on_failure(
        self, tmp_path, monkeypatch
    ) -> None:
        enc = StreamingEncryption(KEY)
        src = tmp_path / "plain.txt"
        src.write_bytes(b"payload that fails mid-encryption")
        dst = tmp_path / "out.zcs"

        def boom(src_io, dst_io, **kwargs):
            dst_io.write(b"partial garbage")  # dst is open -> must be cleaned up
            raise RuntimeError("boom")

        monkeypatch.setattr(enc, "encrypt_stream", boom)
        with pytest.raises(RuntimeError, match="boom"):
            enc.encrypt_file(src, dst)
        assert not dst.exists()

    def test_remove_quietly_deletes_existing_file(self, tmp_path) -> None:
        target = tmp_path / "gone.zcs"
        target.write_bytes(b"x")
        StreamingEncryption._remove_quietly(target)
        assert not target.exists()

    def test_remove_quietly_ignores_missing_file(self, tmp_path) -> None:
        missing = tmp_path / "never-was.zcs"
        StreamingEncryption._remove_quietly(missing)  # must not raise
        assert not missing.exists()

    def test_parse_header_rejects_unknown_kdf_id(self) -> None:
        stream = _three_chunk_stream()
        buf = bytearray(stream)
        buf[4] = 0x7F  # kdf id byte: neither raw-key nor scrypt
        with pytest.raises(StreamFormatError, match="unsupported kdf id"):
            StreamingEncryption(KEY).decrypt_stream(
                io.BytesIO(bytes(buf)), io.BytesIO()
            )

    def test_parse_header_rejects_unknown_algorithm_id(self) -> None:
        stream = _three_chunk_stream()
        buf = bytearray(stream)
        buf[5] = 0x7F  # algorithm id byte: not a registered algorithm
        with pytest.raises(StreamFormatError, match="unsupported algorithm id"):
            StreamingEncryption(KEY).decrypt_stream(
                io.BytesIO(bytes(buf)), io.BytesIO()
            )


# ------------------------------------------------ partial-output contract --
class TestDecryptPartialOutputContract:
    """Pin the decryption failure boundary documented in ``decrypt_stream``.

    A chunk is written only after it authenticates, so when a mid-stream
    failure raises, the writer holds exactly the plaintext of the chunks
    verified before the failing one. Callers must discard that output;
    these tests keep the boundary pinned so it cannot drift silently.
    """

    def test_wrong_key_writes_nothing(self) -> None:
        stream = _three_chunk_stream()
        out = io.BytesIO()
        wrong = StreamingEncryption(hashlib.sha256(b"another-key").digest())
        with pytest.raises(StreamAuthenticationError):
            wrong.decrypt_stream(io.BytesIO(stream), out)
        # Authentication fails on chunk 0, before any plaintext is written.
        assert out.getvalue() == b""

    def test_mid_stream_tamper_leaves_only_verified_chunks(self) -> None:
        stream = bytearray(_three_chunk_stream())
        first_chunk_framing = 4 + 64 + TAG_LEN  # prefix + ciphertext + tag
        stream[HEADER_RAW_LEN + first_chunk_framing + 4] ^= 0xFF  # corrupt chunk 1
        out = io.BytesIO()
        with pytest.raises(StreamAuthenticationError, match="chunk 1"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(bytes(stream)), out)
        # Exactly chunk 0's plaintext was written before the failure.
        assert out.getvalue() == b"\x00" * 64

    def test_truncation_after_verified_chunks_keeps_them_only(self) -> None:
        stream = _three_chunk_stream()
        cut = HEADER_RAW_LEN + 4 + 64 + TAG_LEN  # keep header + chunk 0 only
        out = io.BytesIO()
        with pytest.raises(StreamFormatError, match="truncated"):
            StreamingEncryption(KEY).decrypt_stream(io.BytesIO(stream[:cut]), out)
        assert out.getvalue() == b"\x00" * 64
