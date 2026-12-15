#include "integrity.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <stdexcept>

namespace integrity {
Digest sha256(const huffman::Bytes& data) {
    Digest digest{};
    unsigned int length = 0;
    static const std::uint8_t empty = 0;
    const auto* input = data.empty() ? &empty : data.data();
    if (EVP_Digest(input, data.size(), digest.data(), &length, EVP_sha256(), nullptr) != 1 ||
        length != digest.size()) {
        throw std::runtime_error("SHA-256 calculation failed");
    }
    return digest;
}

bool hasMagic(const huffman::Bytes& data) {
    return data.size() >= 4 && data[0] == 'C' && data[1] == 'H' &&
           data[2] == 'K' && data[3] == '1';
}

huffman::Bytes wrap(huffman::Bytes original, huffman::Bytes archive) {
    if (archive.size() > huffman::Bytes{}.max_size() - headerSize) {
        throw std::runtime_error("Checked archive too large");
    }
    const Digest digest = sha256(original);
    huffman::Bytes{}.swap(original);
    std::array<std::uint8_t, headerSize> header{};
    header[0] = 'C';
    header[1] = 'H';
    header[2] = 'K';
    header[3] = '1';
    std::copy(digest.begin(), digest.end(), header.begin() + 4);
    archive.reserve(static_cast<std::size_t>(headerSize) + archive.size());
    archive.insert(archive.begin(), header.begin(), header.end());
    return archive;
}

bool unwrap(huffman::Bytes& archive, Digest& expected) {
    if (!hasMagic(archive) || archive.size() < headerSize) {
        return false;
    }
    for (std::size_t i = 0; i < expected.size(); ++i) {
        expected[i] = archive[4 + i];
    }
    archive.erase(archive.begin(), archive.begin() + static_cast<std::ptrdiff_t>(headerSize));
    return true;
}

bool matches(const Digest& expected, const huffman::Bytes& original) {
    const Digest actual = sha256(original);
    return CRYPTO_memcmp(expected.data(), actual.data(), expected.size()) == 0;
}
}
