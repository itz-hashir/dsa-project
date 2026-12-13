#pragma once

#include <cstdint>
#include <vector>

namespace huffman {
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint64_t maxInputSize = UINT32_MAX;
constexpr std::uint64_t maxArchiveSize = maxInputSize + 6 + 256 * 5;

Bytes compress(const Bytes& input);
Bytes decompress(const Bytes& archive);
}
