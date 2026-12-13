import pytest

from compression_simulator.huffman import (
    HuffmanError,
    compress,
    decompress,
)


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"A",
        b"aaaa" * 100,
        b"mississippi river" * 50,
        bytes(range(256)),
        bytes(range(255, -1, -1)),
    ],
)
def test_round_trip_preserves_payload(payload):
    compressed = compress(payload)

    assert decompress(compressed) == payload


def test_compression_is_deterministic():
    payload = b"the quick brown fox jumps over the lazy dog" * 20

    assert compress(payload) == compress(payload)


def test_compressed_data_has_versioned_header():
    compressed = compress(b"versioned")

    assert compressed.startswith(b"HUF1")
    assert len(compressed) > 4


@pytest.mark.parametrize(
    "corrupted",
    [
        b"",
        b"HUF",
        b"HUF2" + b"\x00" * 8,
    ],
)
def test_invalid_or_truncated_data_is_rejected(corrupted):
    with pytest.raises(HuffmanError):
        decompress(corrupted)


def test_truncated_payload_is_rejected():
    compressed = compress(b"a useful payload" * 20)

    with pytest.raises(HuffmanError):
        decompress(compressed[:-2])


def test_unknown_symbol_is_rejected():
    compressed = bytearray(compress(b"known data"))
    compressed[8] = 255

    with pytest.raises(HuffmanError):
        decompress(bytes(compressed))
