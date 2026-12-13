"""Deterministic Huffman codec for byte sequences."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import heapq


class HuffmanError(ValueError):
    """Raised when Huffman data is invalid or truncated."""


@dataclass(frozen=True)
class _Node:
    frequency: int
    symbol: int | None = None
    left: "_Node | None" = None
    right: "_Node | None" = None

    @property
    def is_leaf(self) -> bool:
        return self.symbol is not None


def _build_tree(frequencies: dict[int, int]) -> _Node:
    heap: list[tuple[int, int, _Node]] = []
    for serial, (symbol, frequency) in enumerate(sorted(frequencies.items())):
        heapq.heappush(heap, (frequency, serial, _Node(frequency, symbol=symbol)))

    serial = len(heap)
    while len(heap) > 1:
        left_frequency, _, left = heapq.heappop(heap)
        right_frequency, _, right = heapq.heappop(heap)
        heapq.heappush(
            heap,
            (
                left_frequency + right_frequency,
                serial,
                _Node(left_frequency + right_frequency, left=left, right=right),
            ),
        )
        serial += 1

    return heap[0][2]


def _assign_codes(root: _Node) -> dict[int, bytes]:
    codes: dict[int, bytes] = {}
    stack: list[tuple[_Node, bytes]] = [(root, b"")]
    while stack:
        node, prefix = stack.pop()
        if node.is_leaf:
            if node.symbol is None:
                raise HuffmanError("invalid Huffman tree")
            codes[node.symbol] = prefix
            continue
        if node.left is None or node.right is None:
            raise HuffmanError("invalid Huffman tree")
        stack.append((node.right, prefix + b"1"))
        stack.append((node.left, prefix + b"0"))
    return codes


def _ensure_decodable_codes(codes: dict[int, bytes]) -> dict[int, bytes]:
    """Give a single-symbol tree a non-empty code."""
    if len(codes) == 1:
        symbol = next(iter(codes))
        return {symbol: b"0"}
    return codes


def _encode_bits(data: bytes, codes: dict[int, bytes]) -> tuple[bytes, int]:
    output = bytearray()
    current = 0
    bit_count = 0
    total_bits = 0
    for byte in data:
        for bit in codes[byte]:
            current = (current << 1) | (bit == ord("1"))
            bit_count += 1
            total_bits += 1
            if bit_count == 8:
                output.append(current)
                current = 0
                bit_count = 0
    if bit_count:
        output.append(current << (8 - bit_count))
    return bytes(output), total_bits


def _iter_bits(data: bytes, count: int):
    for byte in data:
        for shift in range(7, -1, -1):
            if count <= 0:
                return
            yield (byte >> shift) & 1
            count -= 1


def _decode_payload(data: bytes, bit_count: int, codes: dict[bytes, int]) -> bytes:
    output = bytearray()
    current = bytearray()
    for bit in _iter_bits(data, bit_count):
        current.append(48 + bit)
        symbol = codes.get(bytes(current))
        if symbol is not None:
            output.append(symbol)
            current.clear()
    if current:
        raise HuffmanError("truncated Huffman payload")
    return bytes(output)


def compress(data: bytes) -> bytes:
    """Compress bytes into a deterministic HUF1 payload."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not data:
        return b"HUF1" + (0).to_bytes(2, "big") + (0).to_bytes(4, "big")

    frequencies = dict(Counter(data))
    root = _build_tree(frequencies)
    codes = _ensure_decodable_codes(_assign_codes(root))
    encoded, bit_count = _encode_bits(data, codes)
    symbols = sorted(frequencies)

    header = bytearray(b"HUF1")
    header.extend(len(symbols).to_bytes(2, "big"))
    header.extend(len(data).to_bytes(4, "big"))
    for symbol in symbols:
        header.append(symbol)
        header.extend(frequencies[symbol].to_bytes(4, "big"))
    header.extend(len(encoded).to_bytes(4, "big"))
    header.extend(bit_count.to_bytes(4, "big"))
    for symbol in symbols:
        header.extend(len(codes[symbol]).to_bytes(2, "big"))
    for symbol in symbols:
        header.extend(codes[symbol])
    return bytes(header) + encoded


def decompress(data: bytes) -> bytes:
    """Decode a HUF1 payload."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if len(data) < 10 or data[:4] != b"HUF1":
        raise HuffmanError("invalid Huffman header")

    symbol_count = int.from_bytes(data[4:6], "big")
    original_length = int.from_bytes(data[6:10], "big")
    if symbol_count == 0:
        if original_length != 0:
            raise HuffmanError("invalid empty Huffman payload")
        return b""
    if symbol_count > 256:
        raise HuffmanError("invalid Huffman symbol count")

    position = 10
    frequencies: dict[int, int] = {}
    for _ in range(symbol_count):
        if position + 5 > len(data):
            raise HuffmanError("truncated Huffman header")
        symbol = data[position]
        frequency = int.from_bytes(data[position + 1 : position + 5], "big")
        frequencies[symbol] = frequency
        position += 5
    if sum(frequencies.values()) != original_length:
        raise HuffmanError("invalid Huffman frequency table")

    if position + 8 > len(data):
        raise HuffmanError("truncated Huffman header")
    encoded_length = int.from_bytes(data[position : position + 4], "big")
    bit_count = int.from_bytes(data[position + 4 : position + 8], "big")
    position += 8
    lengths = []
    for _ in range(symbol_count):
        if position + 2 > len(data):
            raise HuffmanError("truncated Huffman header")
        lengths.append(int.from_bytes(data[position : position + 2], "big"))
        position += 2

    codes: dict[bytes, int] = {}
    for symbol, length in zip(sorted(frequencies), lengths):
        if length == 0 or length > 255:
            raise HuffmanError("invalid Huffman code length")
        code = data[position : position + length]
        if len(code) != length:
            raise HuffmanError("truncated Huffman codes")
        position += length
        if code in codes:
            raise HuffmanError("duplicate Huffman code")
        codes[code] = symbol

    if bit_count > encoded_length * 8 or encoded_length != len(data) - position:
        raise HuffmanError("invalid Huffman payload length")

    decoded = _decode_payload(data[position:], bit_count, codes)
    if len(decoded) != original_length:
        raise HuffmanError("invalid Huffman payload")
    return decoded
