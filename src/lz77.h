#pragma once

#include "huffman.h"

namespace lz77 {
using Bytes = huffman::Bytes;

constexpr std::uint64_t windowSize = 4096;
constexpr std::uint64_t maxInputSize = huffman::maxInputSize;
constexpr std::uint64_t maxArchiveSize = 8 + 2 * maxInputSize;

Bytes compress(const Bytes& input);
Bytes decompress(const Bytes& archive);
}
