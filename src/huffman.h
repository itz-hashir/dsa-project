#pragma once

#include <cstdint>
#include <vector>

namespace huffman {
using Bytes = std::vector<std::uint8_t>;

Bytes compress(const Bytes& input);
Bytes decompress(const Bytes& archive);
}
