#pragma once

#include "huffman.h"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace protection {
using Bytes = huffman::Bytes;

constexpr std::size_t saltSize = 16;
constexpr std::size_t nonceSize = 12;
constexpr std::size_t tagSize = 16;
constexpr std::size_t headerSize = 4 + 1 + 1 + saltSize + nonceSize + 8;
constexpr std::size_t maxPasswordSize = 1024;
constexpr std::uint64_t maxPayloadSize = 256ULL * 1024 * 1024;
constexpr std::uint64_t maxArchiveSize = headerSize + maxPayloadSize + tagSize;
constexpr int pbkdf2Iterations = 600000;

bool hasMagic(const Bytes& data);
bool validateHeader(const std::uint8_t* header, std::size_t headerLength,
                    std::uint64_t archiveLength);
Bytes encrypt(Bytes checkedArchive, std::string_view password);
Bytes decrypt(const Bytes& archive, std::string_view password);
}
