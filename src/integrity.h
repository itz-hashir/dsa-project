#pragma once

#include "huffman.h"

#include <array>
#include <cstdint>

namespace integrity {
using Digest = std::array<std::uint8_t, 32>;
constexpr std::uint64_t headerSize = 4 + Digest{}.size();

Digest sha256(const huffman::Bytes& data);
bool hasMagic(const huffman::Bytes& data);
huffman::Bytes wrap(huffman::Bytes original, huffman::Bytes archive);
bool unwrap(huffman::Bytes& archive, Digest& expected);
bool matches(const Digest& expected, const huffman::Bytes& original);
}
